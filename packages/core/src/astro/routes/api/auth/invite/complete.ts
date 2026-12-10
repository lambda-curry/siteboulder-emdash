/**
 * POST /_emdash/api/auth/invite/complete
 *
 * Complete the invite by registering a passkey for the new user.
 * This creates the user account and establishes a session.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { completeInvite, hashToken, InviteError, Role } from "@emdash-cms/auth";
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
import { inviteCompleteBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { getConfiguredAllowedOrigins, validateAllowedOrigins } from "#auth/allowed-origins.js";
import { createChallengeStore } from "#auth/challenge-store.js";
import { getPasskeyConfig, getVisitorPasskeyConfig } from "#auth/passkey-config.js";
import { startUserSession } from "#auth/start-user-session.js";
import {
	INVITE_COMPLETE_CONTEXT,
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
			inviteCompleteBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/invite/complete"),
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
			INVITE_COMPLETE_CONTEXT,
		);
		if (verified.challengeContext.tokenHash !== hashToken(body.token)) {
			return apiError(
				"CHALLENGE_MISMATCH",
				"Registration challenge does not match invite token",
				400,
			);
		}

		// Complete the invite - clamps role to SUBSCRIBER under visitorAuth
		const user = await completeInvite(
			adapter,
			body.token,
			{ name: body.name },
			visitorAuth ? { maxRole: Role.SUBSCRIBER } : undefined,
		);

		// Register the passkey for the new user. If credential persistence fails
		// after account creation, clean up the passkey-less user so an admin can
		// issue a fresh invite instead of hitting USER_EXISTS.
		try {
			await registerPasskey(adapter, user.id, verified, "Initial passkey");
		} catch (credError) {
			if (visitorAuth) {
				await adapter.deleteUser(user.id).catch(() => {});
			}
			throw credError;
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
		if (error instanceof InviteError) {
			const statusMap: Record<string, number> = {
				invalid_token: 404,
				token_expired: 410,
				user_exists: 409,
			};
			return apiError(error.code.toUpperCase(), error.message, statusMap[error.code] ?? 400);
		}

		return handleError(error, "Failed to complete invite", "INVITE_COMPLETE_ERROR");
	}
};
