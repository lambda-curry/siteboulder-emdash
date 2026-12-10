/**
 * POST /_emdash/api/auth/passkey/verify
 *
 * Verify a passkey authentication and create a session
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { authenticateWithPasskey, PasskeyAuthenticationError } from "@emdash-cms/auth/passkey";
// @ts-ignore - virtual module
import virtualConfig from "virtual:emdash/config";
import {
	consumeAuthPostBody as virtualConsumeAuthPostBody,
	getIngressContext as virtualGetIngressContext,
	persistSession as virtualPersistSession,
	revokeSession as virtualRevokeSession,
} from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isParseError } from "#api/parse.js";
import { getPublicOrigin } from "#api/public-url.js";
import { passkeyVerifyBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { getConfiguredAllowedOrigins, validateAllowedOrigins } from "#auth/allowed-origins.js";
import { createChallengeStore } from "#auth/challenge-store.js";
import { getPasskeyConfig, getVisitorPasskeyConfig } from "#auth/passkey-config.js";
import { startUserSession } from "#auth/start-user-session.js";
import {
	isEligibleVisitorUser,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	parseAuthBody,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";
import { OptionsRepository } from "#db/repositories/options.js";

import { sessionUnavailableError } from "../../../../session-user.js";

export const POST: APIRoute = async (context) => {
	const { request, locals, cookies } = context;
	const { emdash } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "EmDash is not initialized", 500);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}
	if (
		visitorAuth &&
		(typeof virtualPersistSession !== "function" || typeof virtualRevokeSession !== "function")
	) {
		return apiError(
			"SESSION_STORE_UNAVAILABLE",
			"Managed visitor session store is unavailable",
			500,
		);
	}
	const session = visitorAuth ? undefined : context.session;
	if (!visitorAuth && !session) return sessionUnavailableError();

	try {
		const body = await parseAuthBody(
			request,
			passkeyVerifyBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/passkey/verify"),
		);
		if (isParseError(body)) return body;

		// Get passkey config
		const url = new URL(request.url);
		const options = new OptionsRepository(emdash.db);
		const siteName = await getSiteTitle(options);
		const passkeyConfig = visitorAuth
			? getVisitorPasskeyConfig(emdash.config.visitorAuth?.publicOrigin, siteName)
			: (() => {
					const siteUrl = getPublicOrigin(url, emdash?.config);
					const allowedOrigins = validateAllowedOrigins(
						siteUrl,
						getConfiguredAllowedOrigins(emdash?.config),
					);
					return getPasskeyConfig(url, siteName, siteUrl, allowedOrigins);
				})();
		if (!passkeyConfig) return visitorAuthUnavailableError();

		// Authenticate with passkey using atomic single-statement challenge consumption
		const adapter = createKyselyAdapter(emdash.db);
		const challengeStore = createChallengeStore(emdash.db);

		const user = await authenticateWithPasskey(
			passkeyConfig,
			adapter,
			body.credential,
			challengeStore,
		);

		if (visitorAuth && !(await isEligibleVisitorUser(adapter, user, emdash.db))) {
			return apiError("UNAUTHORIZED", "Authentication failed", 401);
		}
		if (user.disabled) {
			return apiError("UNAUTHORIZED", "Authentication failed", 401);
		}

		if (visitorAuth) {
			const cookieName = virtualConfig?.sessionCookieName ?? "__Host-sbo-session";
			await startUserSession(emdash.db, undefined, user.id, {
				cookies,
				cookieName,
				oldSessionId:
					virtualGetIngressContext?.()?.visitorSessionId ?? cookies.get(cookieName)?.value ?? null,
				persistSession: virtualPersistSession!,
				revokeSession: virtualRevokeSession!,
			});
		} else {
			await startUserSession(emdash.db, session, user.id);
		}

		return apiSuccess({
			success: true,
			user: {
				id: user.id,
				email: user.email,
				name: user.name,
				role: user.role,
			},
		});
	} catch (error) {
		if (error instanceof PasskeyAuthenticationError) {
			return apiError("UNAUTHORIZED", "Authentication failed", 401);
		}

		return handleError(error, "Authentication failed", "PASSKEY_VERIFY_ERROR");
	}
};
