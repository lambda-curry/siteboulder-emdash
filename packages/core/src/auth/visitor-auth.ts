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

import {
	canSignup,
	hashToken,
	InviteError,
	Role,
	SignupError,
	validateInvite,
	validateSignupToken,
	type AuthAdapter,
	type User,
} from "@emdash-cms/auth";
import {
	defineChallengeContext,
	registerPasskey,
	type VerifiedRegistration,
} from "@emdash-cms/auth/passkey";
import type { Kysely } from "kysely";
import { ulid } from "ulidx";
import type { z } from "zod";

import { apiError } from "../api/error.js";
import { parseBody, validate } from "../api/parse.js";
import type { EmDashConfig } from "../astro/integration/runtime.js";
import type { Database } from "../database/types.js";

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

const PENDING_VISITOR_ENROLLMENT_KEY = "_sbo_pending_visitor_enrollment";

function parseUserData(raw: string | null | undefined): Record<string, unknown> | null {
	if (!raw) return null;
	try {
		const parsed: unknown = JSON.parse(raw);
		return isPlainRecord(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

function getPendingEnrollmentHash(raw: string | null | undefined): string | null {
	const data = parseUserData(raw);
	const value = data?.[PENDING_VISITOR_ENROLLMENT_KEY];
	return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Verify that `user` is eligible for local visitor authentication/session resolution:
 * - exists and is not disabled
 * - role is strictly Role.SUBSCRIBER (10)
 * - has no `external:*` linked account in `oauth_accounts`
 * - is not an incomplete 0-passkey pending enrollment row
 */
export async function isEligibleVisitorUser(
	adapter: Pick<AuthAdapter, "getOAuthAccountsByUserId" | "countCredentialsByUserId">,
	user: User | null | undefined,
	db?: Kysely<Database>,
): Promise<boolean> {
	if (!user || user.disabled) return false;
	if (user.role !== Role.SUBSCRIBER) return false;
	if (db) {
		const row = await db
			.selectFrom("users")
			.select("data")
			.where("id", "=", user.id)
			.executeTakeFirst();
		if (getPendingEnrollmentHash(row?.data) !== null) {
			const credCount = await adapter.countCredentialsByUserId(user.id);
			if (credCount === 0) return false;
		}
	}
	const linkedAccounts = await adapter.getOAuthAccountsByUserId(user.id);
	return !linkedAccounts.some((account) => account.provider.startsWith("external:"));
}

async function isIncompletePendingVisitorRow(
	adapter: Pick<AuthAdapter, "countCredentialsByUserId" | "getOAuthAccountsByUserId">,
	row: { id: string; role: number; disabled: number; data: string | null },
): Promise<boolean> {
	if (row.role !== Role.SUBSCRIBER || row.disabled !== 0) return false;
	if (getPendingEnrollmentHash(row.data) === null) return false;
	const [credCount, linkedAccounts] = await Promise.all([
		adapter.countCredentialsByUserId(row.id),
		adapter.getOAuthAccountsByUserId(row.id),
	]);
	return credCount === 0 && !linkedAccounts.some((a) => a.provider.startsWith("external:"));
}

/**
 * Atomically delete a pending visitor row ONLY if it still carries the exact
 * pending `data` payload, is an active Subscriber, has zero passkey credentials,
 * and has no `external:*` OAuth account links. Prevents TOCTOU races where
 * cleanup pauses while enrollment finishes and persists a passkey.
 */
async function deletePendingVisitorUserAtomically(
	db: Kysely<Database>,
	userId: string,
	expectedData: string,
): Promise<void> {
	await db
		.deleteFrom("users")
		.where("id", "=", userId)
		.where("role", "=", Role.SUBSCRIBER)
		.where("disabled", "=", 0)
		.where("data", "=", expectedData)
		.where(({ not, exists, selectFrom }) =>
			not(
				exists(
					selectFrom("credentials").select("id").whereRef("credentials.user_id", "=", "users.id"),
				),
			),
		)
		.where(({ not, exists, selectFrom }) =>
			not(
				exists(
					selectFrom("oauth_accounts")
						.select("id")
						.whereRef("oauth_accounts.user_id", "=", "users.id")
						.where("oauth_accounts.provider", "like", "external:%"),
				),
			),
		)
		.execute();
}

/**
 * Remove a stale incomplete visitor user row (left behind only if both passkey
 * persistence and its compensating delete failed on a prior attempt) so a fresh
 * signup request or admin invite for that email is never blocked by USER_EXISTS.
 */
export async function cleanupStalePendingVisitorUser(
	db: Kysely<Database>,
	adapter: Pick<AuthAdapter, "countCredentialsByUserId" | "getOAuthAccountsByUserId">,
	email: string,
	beforeDelete?: () => Promise<void>,
): Promise<void> {
	const normalized = email.toLowerCase().trim();
	const row = await db
		.selectFrom("users")
		.select(["id", "role", "disabled", "data"])
		.where("email", "=", normalized)
		.executeTakeFirst();
	if (!row || !row.data) return;
	if (await isIncompletePendingVisitorRow(adapter, row)) {
		if (beforeDelete) await beforeDelete();
		await deletePendingVisitorUserAtomically(db, row.id, row.data);
	}
}

/**
 * Complete visitor signup or invite enrollment resiliently on backends without
 * multi-statement SQL transactions (including Cloudflare D1):
 * 1. Validates the token (and rechecks signup policy) WITHOUT consuming it yet.
 * 2. Inserts the Subscriber user tagged with `_sbo_pending_visitor_enrollment`
 *    in a single INSERT (or resumes an existing incomplete pending row with 0
 *    credentials if a prior attempt failed mid-write and could not be deleted).
 * 3. Persists the passkey credential; on failure, best-effort deletes the
 *    pending user while leaving the token unspent so either retry or a fresh
 *    signup/invite succeeds cleanly.
 * 4. Atomically consumes the single-use token; if another concurrent request
 *    won the token, removes ONLY this request's credential and fails closed.
 * 5. Clears the pending marker to finalize the account.
 */
export async function completeVisitorEnrollment(params: {
	db: Kysely<Database>;
	adapter: AuthAdapter;
	token: string;
	tokenType: "email_verify" | "invite";
	name?: string;
	verified: VerifiedRegistration;
	persistPasskey?: (
		adapter: AuthAdapter,
		userId: string,
		verified: VerifiedRegistration,
		name: string,
	) => Promise<unknown>;
	deletePendingUser?: (userId: string, expectedData: string) => Promise<void>;
	clearPendingMarker?: (userId: string) => Promise<void>;
}): Promise<User> {
	const { db, adapter, token, tokenType, name, verified } = params;
	const savePasskey = params.persistPasskey ?? registerPasskey;
	const deletePending =
		params.deletePendingUser ??
		((userId: string, expectedData: string) =>
			deletePendingVisitorUserAtomically(db, userId, expectedData));
	const tokenHash = hashToken(token);

	const validated =
		tokenType === "email_verify"
			? await validateSignupToken(adapter, token)
			: await validateInvite(adapter, token);

	if (tokenType === "email_verify") {
		const allowed = await canSignup(adapter, validated.email, {
			allowWildcard: true,
			maxRole: Role.SUBSCRIBER,
		});
		if (!allowed) {
			throw new SignupError(
				"domain_not_allowed",
				"Self-signup is no longer enabled for this email",
			);
		}
	}

	const normalizedEmail = validated.email.toLowerCase().trim();
	const trimmedName = name?.trim() ? name.trim() : null;
	const existingRow = await db
		.selectFrom("users")
		.select([
			"id",
			"email",
			"name",
			"avatar_url",
			"role",
			"email_verified",
			"disabled",
			"data",
			"created_at",
			"updated_at",
		])
		.where("email", "=", normalizedEmail)
		.executeTakeFirst();

	let user: User;
	let createdFresh = false;
	let pendingDataJson: string;
	if (existingRow) {
		if (!(await isIncompletePendingVisitorRow(adapter, existingRow))) {
			if (tokenType === "email_verify") {
				throw new SignupError("user_exists", "An account with this email already exists");
			}
			throw new InviteError("user_exists", "A user with this email already exists");
		}
		// Resume interrupted pending enrollment (either same token retry or replacement token).
		const nowIso = new Date().toISOString();
		pendingDataJson = JSON.stringify({
			...parseUserData(existingRow.data),
			[PENDING_VISITOR_ENROLLMENT_KEY]: tokenHash,
		});
		await db
			.updateTable("users")
			.set({
				name: trimmedName ?? existingRow.name,
				data: pendingDataJson,
				updated_at: nowIso,
			})
			.where("id", "=", existingRow.id)
			.execute();
		user = {
			id: existingRow.id,
			email: existingRow.email,
			name: trimmedName ?? existingRow.name,
			avatarUrl: existingRow.avatar_url,
			role: Role.SUBSCRIBER,
			emailVerified: true,
			data: null,
			disabled: false,
			createdAt: new Date(existingRow.created_at),
			updatedAt: new Date(nowIso),
		};
	} else {
		const id = ulid();
		const nowIso = new Date().toISOString();
		pendingDataJson = JSON.stringify({ [PENDING_VISITOR_ENROLLMENT_KEY]: tokenHash });
		await db
			.insertInto("users")
			.values({
				id,
				email: normalizedEmail,
				name: trimmedName,
				avatar_url: null,
				role: Role.SUBSCRIBER,
				email_verified: 1,
				data: pendingDataJson,
				disabled: 0,
				created_at: nowIso,
				updated_at: nowIso,
			})
			.execute();
		createdFresh = true;
		user = {
			id,
			email: normalizedEmail,
			name: trimmedName,
			avatarUrl: null,
			role: Role.SUBSCRIBER,
			emailVerified: true,
			data: null,
			disabled: false,
			createdAt: new Date(nowIso),
			updatedAt: new Date(nowIso),
		};
	}

	try {
		await savePasskey(adapter, user.id, verified, "Initial passkey");
	} catch (credError) {
		if (createdFresh) {
			try {
				await deletePending(user.id, pendingDataJson);
			} catch (cleanupError) {
				console.error(
					"[visitor-auth] compensating pending-user delete failed; row remains resumable:",
					cleanupError,
				);
			}
		}
		throw credError;
	}

	const consumed = await adapter.consumeToken(tokenHash, tokenType);
	if (!consumed || consumed.expiresAt < new Date()) {
		await adapter.deleteCredential(verified.credentialId).catch((cleanupError: unknown) => {
			console.error(
				"[visitor-auth] failed to remove losing-race passkey credential:",
				cleanupError,
			);
		});
		if (tokenType === "email_verify") {
			throw new SignupError("invalid_token", "Invalid or expired verification");
		}
		throw new InviteError("invalid_token", "Invalid or expired invite");
	}

	// Best-effort clear of the pending marker. Even if this final housekeeping write
	// fails transiently, the user + passkey are durably committed, `isEligibleVisitorUser`
	// treats any Subscriber with >= 1 passkey as eligible, and atomic pending cleanup
	// never deletes users that have a credential.
	try {
		if (params.clearPendingMarker) {
			await params.clearPendingMarker(user.id);
		} else {
			const currentRow = await db
				.selectFrom("users")
				.select("data")
				.where("id", "=", user.id)
				.executeTakeFirst();
			const currentData = parseUserData(currentRow?.data);
			if (currentData && PENDING_VISITOR_ENROLLMENT_KEY in currentData) {
				delete currentData[PENDING_VISITOR_ENROLLMENT_KEY];
				const finalizedData =
					Object.keys(currentData).length > 0 ? JSON.stringify(currentData) : null;
				await db
					.updateTable("users")
					.set({ data: finalizedData, updated_at: new Date().toISOString() })
					.where("id", "=", user.id)
					.execute();
			}
		}
	} catch (finalizeError) {
		console.error(
			"[visitor-auth] non-fatal pending marker cleanup error after credential commit:",
			finalizeError,
		);
	}

	return user;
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
