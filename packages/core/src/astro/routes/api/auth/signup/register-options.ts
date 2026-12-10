export const prerender = false;

import { canSignup, hashToken, Role, validateSignupToken, SignupError } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { bindChallengeContext, generateRegistrationOptions } from "@emdash-cms/auth/passkey";
import type { APIRoute } from "astro";
import { ulid } from "ulidx";
import { consumeAuthPostBody as virtualConsumeAuthPostBody } from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isParseError } from "#api/parse.js";
import { getPublicOrigin } from "#api/public-url.js";
import { signupRegisterOptionsBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { createChallengeStore } from "#auth/challenge-store.js";
import { getPasskeyConfig, getVisitorPasskeyConfig } from "#auth/passkey-config.js";
import {
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	parseAuthBody,
	SIGNUP_COMPLETE_CONTEXT,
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
			signupRegisterOptionsBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/signup/register-options"),
		);
		if (isParseError(body)) return body;

		const adapter = createKyselyAdapter(emdash.db);
		const signup = await validateSignupToken(adapter, body.token);
		if (visitorAuth) {
			const allowed = await canSignup(adapter, signup.email, {
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
			});
			if (!allowed) {
				return apiError(
					"DOMAIN_NOT_ALLOWED",
					"Self-signup is no longer enabled for this email",
					403,
				);
			}
		}

		const url = new URL(request.url);
		const options = new OptionsRepository(emdash.db);
		const siteName = await getSiteTitle(options);
		const passkeyConfig = visitorAuth
			? getVisitorPasskeyConfig(emdash.config.visitorAuth?.publicOrigin, siteName)
			: getPasskeyConfig(url, siteName, getPublicOrigin(url, emdash.config));
		if (!passkeyConfig) return visitorAuthUnavailableError();

		const challengeStore = createChallengeStore(emdash.db);
		const tempUser = {
			id: ulid(),
			email: signup.email,
			name: body.name || null,
		};
		const registrationOptions = await generateRegistrationOptions(
			passkeyConfig,
			tempUser,
			[],
			challengeStore,
			bindChallengeContext(SIGNUP_COMPLETE_CONTEXT, {
				op: "signup_complete",
				tokenHash: hashToken(body.token),
			}),
		);

		return apiSuccess({ options: registrationOptions });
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

		return handleError(
			error,
			"Failed to generate registration options",
			"SIGNUP_REGISTER_OPTIONS_ERROR",
		);
	}
};
