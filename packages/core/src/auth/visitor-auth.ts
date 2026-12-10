/**
 * Managed visitor-authentication helpers (coexisting with external subject SSO).
 *
 * Visitors are strictly partitioned from platform-managed CMS accounts:
 * - Role capped at Role.SUBSCRIBER (10) at issuance, redemption, and resolution.
 * - Disabled users and accounts linked in `oauth_accounts` with an `external:*`
 *   provider are rejected from all local visitor auth, recovery, and passkey flows.
 * - Sensitive request inputs extracted at the outer Worker boundary are read
 *   exclusively through the statically imported `virtual:emdash/visitor-auth`
 *   module backed by a private per-request AsyncLocalStorage context.
 */

import { Role, type AuthAdapter, type User } from "@emdash-cms/auth";
import { defineChallengeContext } from "@emdash-cms/auth/passkey";
import type { z } from "zod";

import { apiError } from "../api/error.js";
import { parseBody, validate } from "../api/parse.js";
import type { EmDashConfig } from "../astro/integration/runtime.js";

export type VisitorAuthEmailKind = "signup" | "magic_link" | "recovery" | "invite";

export interface VisitorAuthEmailPayload {
	kind: VisitorAuthEmailKind;
	to: string;
	token: string;
	siteName: string;
	locale?: string;
	expiresInMinutes: number;
}

export interface VisitorAuthConfig {
	/** Static module entrypoint exporting trusted visitor-auth runtime hooks. */
	entrypoint: string;
	/** Canonical public HTTPS origin for visitor auth (`null` when unassigned -> disabled). */
	publicOrigin?: string | null;
	/** Authoritative client-IP header injected by the platform proxy. */
	trustedClientIpHeader?: string;
	/** Reserved platform-owned landing paths for emailed auth links. */
	landingPaths?: {
		signup?: string;
		invite?: string;
		magicLink?: string;
	};
}

export interface VisitorAuthIngressContext {
	readonly ingressPath: string;
	readonly isReservedIngress: boolean;
	readonly editMode: boolean;
	readonly previewToken: string | null;
	readonly visitorSessionId: string | null;
	readonly cmsToken: string | null;
	readonly cmsPkce: string | null;
	readonly cmsAssertion: string | null;
	readonly authorization: string | null;
	readonly visualActionToken: string | null;
	readonly authMailGrant: string | null;
	readonly queryToken: string | null;
	readonly cmsCallbackParams: { code: string | null; state: string | null } | null;
}

export interface VisitorAuthRuntimeModule {
	sendAuthEmail?: (payload: VisitorAuthEmailPayload, grant: string) => Promise<void>;
	getAuthMailGrant?: (expectedPath: string) => string | null;
	getIngressContext?: () => VisitorAuthIngressContext | undefined;
	getVisualActionToken?: (expectedPath: string) => string | null;
	getQueryToken?: (expectedPath: string) => string | null;
	consumeAuthPostBody?: (expectedPath: string) => string | null;
	readSessionUserId?: (sessionId: string) => Promise<string | null>;
	persistSession?: (sessionId: string, userId: string) => Promise<void>;
	revokeSession?: (sessionId: string) => Promise<void>;
}

/** Whether managed visitor authentication is configured for this build. */
export function isVisitorAuthConfigured(config: EmDashConfig | null | undefined): boolean {
	return (
		typeof config?.visitorAuth?.entrypoint === "string" && config.visitorAuth.entrypoint.length > 0
	);
}

/** Parse and validate an exact canonical HTTPS origin (`https://host`, no path/query/hash). */
export function exactHttpsOrigin(value: unknown): string | null {
	if (typeof value !== "string" || !value) return null;
	try {
		const url = new URL(value);
		if (
			url.protocol !== "https:" ||
			url.username ||
			url.password ||
			url.pathname !== "/" ||
			url.search ||
			url.hash ||
			url.origin !== value
		) {
			return null;
		}
		return url.origin;
	} catch {
		return null;
	}
}

/** Whether managed visitor authentication is both configured and bound to a canonical public origin. */
export function isVisitorAuthActive(config: EmDashConfig | null | undefined): boolean {
	return (
		isVisitorAuthConfigured(config) && exactHttpsOrigin(config?.visitorAuth?.publicOrigin) !== null
	);
}

export function visitorAuthUnavailableError(): Response {
	return apiError(
		"VISITOR_AUTH_UNAVAILABLE",
		"Visitor authentication is not active until a canonical public hostname is published.",
		503,
	);
}

/** Authoritative client-IP headers configured for visitor auth rate limiting. */
export function getAuthoritativeClientIpHeaders(config: EmDashConfig | null | undefined): string[] {
	const header = config?.visitorAuth?.trustedClientIpHeader?.trim().toLowerCase();
	return header ? [header] : [];
}

/**
 * Verify that `user` is eligible for local visitor authentication/session resolution:
 * - exists and is not disabled
 * - role is strictly Role.SUBSCRIBER (10)
 * - has no `external:*` linked account in `oauth_accounts`
 */
export async function isEligibleVisitorUser(
	adapter: Pick<AuthAdapter, "getOAuthAccountsByUserId">,
	user: User | null | undefined,
): Promise<boolean> {
	if (!user || user.disabled) return false;
	if (user.role !== Role.SUBSCRIBER) return false;
	const linkedAccounts = await adapter.getOAuthAccountsByUserId(user.id);
	return !linkedAccounts.some((account) => account.provider.startsWith("external:"));
}

/** Default reserved platform-owned landing path for magic-link confirmation. */
export function getVisitorMagicLinkLandingPath(config: EmDashConfig | null | undefined): string {
	return config?.visitorAuth?.landingPaths?.magicLink || "/siteboulder-auth/magic-link";
}

/**
 * Parse a JSON request body from either a pre-extracted outer-boundary raw body
 * string (when credentials were stripped before entering Astro) or `request`.
 */
export async function parseAuthBody<T extends z.ZodType>(
	request: Request,
	schema: T,
	extractedRawBody: string | null | undefined,
): Promise<z.output<T> | Response> {
	if (extractedRawBody !== undefined && extractedRawBody !== null) {
		let raw: unknown;
		try {
			raw = JSON.parse(extractedRawBody);
		} catch {
			return apiError("INVALID_JSON", "Invalid JSON in request body", 400);
		}
		return validate(schema, raw);
	}
	return parseBody(request, schema);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Registration challenge context for adding a passkey to an authenticated user. */
export const PASSKEY_REGISTER_CONTEXT = defineChallengeContext(
	"emdash.passkey.register",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "passkey_register" ||
			typeof value.userId !== "string" ||
			!value.userId
		) {
			throw new Error("Invalid passkey registration challenge context");
		}
		return { op: "passkey_register" as const, userId: value.userId };
	},
);

/** Registration challenge context for completing self-signup with a single-use token. */
export const SIGNUP_COMPLETE_CONTEXT = defineChallengeContext(
	"emdash.signup.complete",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "signup_complete" ||
			typeof value.tokenHash !== "string" ||
			!value.tokenHash
		) {
			throw new Error("Invalid signup registration challenge context");
		}
		return { op: "signup_complete" as const, tokenHash: value.tokenHash };
	},
);

/** Registration challenge context for completing an invite with a single-use token. */
export const INVITE_COMPLETE_CONTEXT = defineChallengeContext(
	"emdash.invite.complete",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "invite_complete" ||
			typeof value.tokenHash !== "string" ||
			!value.tokenHash
		) {
			throw new Error("Invalid invite registration challenge context");
		}
		return { op: "invite_complete" as const, tokenHash: value.tokenHash };
	},
);
