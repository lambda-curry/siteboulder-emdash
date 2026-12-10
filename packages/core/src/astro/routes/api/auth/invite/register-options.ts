/**
 * POST /_emdash/api/auth/invite/register-options
 *
 * Generate WebAuthn registration options for an invited user.
 * Validates the invite token and creates a temporary user identity
 * for the passkey registration flow.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { hashToken, validateInvite, InviteError } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { bindChallengeContext, generateRegistrationOptions } from "@emdash-cms/auth/passkey";
import { ulid } from "ulidx";
import { consumeAuthPostBody as virtualConsumeAuthPostBody } from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isParseError } from "#api/parse.js";
import { getPublicOrigin } from "#api/public-url.js";
import { inviteRegisterOptionsBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { createChallengeStore } from "#auth/challenge-store.js";
import { getPasskeyConfig, getVisitorPasskeyConfig } from "#auth/passkey-config.js";
import {
	INVITE_COMPLETE_CONTEXT,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	parseAuthBody,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";
import { OptionsRepository } from "#db/repositories/options.js";

export const POST: APIRoute = async ({ request, locals }) => {
	const { emdash } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "EmDash is not initialized", 500);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}

	try {
		const body = await parseAuthBody(
			request,
			inviteRegisterOptionsBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/invite/register-options"),
		);
		if (isParseError(body)) return body;

		// Validate the invite token to get the email
		const adapter = createKyselyAdapter(emdash.db);
		const invite = await validateInvite(adapter, body.token);

		const url = new URL(request.url);
		const options = new OptionsRepository(emdash.db);
		const siteName = await getSiteTitle(options);
		const passkeyConfig = visitorAuth
			? getVisitorPasskeyConfig(emdash.config.visitorAuth?.publicOrigin, siteName)
			: getPasskeyConfig(url, siteName, getPublicOrigin(url, emdash?.config));
		if (!passkeyConfig) return visitorAuthUnavailableError();

		// Generate registration options with a temporary user identity, bound to token hash
		const challengeStore = createChallengeStore(emdash.db);
		const tempUser = {
			id: ulid(),
			email: invite.email,
			name: body.name || null,
		};

		const registrationOptions = await generateRegistrationOptions(
			passkeyConfig,
			tempUser,
			[],
			challengeStore,
			bindChallengeContext(INVITE_COMPLETE_CONTEXT, {
				op: "invite_complete",
				tokenHash: hashToken(body.token),
			}),
		);

		return apiSuccess({ options: registrationOptions });
	} catch (error) {
		if (error instanceof InviteError) {
			const statusMap: Record<string, number> = {
				invalid_token: 404,
				token_expired: 410,
				user_exists: 409,
			};
			return apiError(error.code.toUpperCase(), error.message, statusMap[error.code] ?? 400);
		}

		return handleError(
			error,
			"Failed to generate registration options",
			"INVITE_REGISTER_OPTIONS_ERROR",
		);
	}
};
