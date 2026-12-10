/**
 * POST /_emdash/api/auth/signup/complete
 *
 * Complete self-signup by registering a passkey for the new user.
 * This creates the user account and establishes a session.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { completeSignup, hashToken, SignupError } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { verifyRegistrationResponse, registerPasskey } from "@emdash-cms/auth/passkey";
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
import { signupCompleteBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { getConfiguredAllowedOrigins, validateAllowedOrigins } from "#auth/allowed-origins.js";
import { createChallengeStore } from "#auth/challenge-store.js";
import { getPasskeyConfig, getVisitorPasskeyConfig } from "#auth/passkey-config.js";
import { startUserSession } from "#auth/start-user-session.js";
import {
	completeVisitorEnrollment,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	parseAuthBody,
	SIGNUP_COMPLETE_CONTEXT,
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
			signupCompleteBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/signup/complete"),
		);
		if (isParseError(body)) return body;

		const adapter = createKyselyAdapter(emdash.db);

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

		// Atomically consume and verify the token-bound registration challenge
		const challengeStore = createChallengeStore(emdash.db);
		const verified = await verifyRegistrationResponse(
			passkeyConfig,
			body.credential,
			challengeStore,
			SIGNUP_COMPLETE_CONTEXT,
		);
		if (verified.challengeContext.tokenHash !== hashToken(body.token)) {
			return apiError(
				"CHALLENGE_MISMATCH",
				"Registration challenge does not match signup token",
				400,
			);
		}

		// Under visitorAuth, use resilient pending-enrollment flow so passkey write
		// or cleanup failures never spend the token or leave an unrecoverable USER_EXISTS row.
		let user;
		if (visitorAuth) {
			user = await completeVisitorEnrollment({
				db: emdash.db,
				adapter,
				token: body.token,
				tokenType: "email_verify",
				name: body.name,
				verified,
			});
		} else {
			user = await completeSignup(adapter, body.token, { name: body.name });
			await registerPasskey(adapter, user.id, verified, "Initial passkey");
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
		if (error instanceof SignupError) {
			const statusMap: Record<string, number> = {
				invalid_token: 404,
				token_expired: 410,
				user_exists: 409,
				domain_not_allowed: 403,
			};
			return apiError(error.code.toUpperCase(), error.message, statusMap[error.code] ?? 400);
		}

		return handleError(error, "Failed to complete signup", "SIGNUP_COMPLETE_ERROR");
	}
};
