/**
 * GET /_emdash/api/auth/invite/accept
 *
 * Validate an invite token and return invite data for the UI.
 * This is called when the invitee clicks the email link.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { Role, validateInvite, InviteError, roleFromLevel } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { getQueryToken as virtualGetQueryToken } from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess, handleError } from "#api/error.js";
import {
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";

export const GET: APIRoute = async ({ url, locals }) => {
	const { emdash } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "EmDash is not initialized", 500);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}

	const token =
		virtualGetQueryToken?.("/_emdash/api/auth/invite/accept") ?? url.searchParams.get("token");

	if (!token) {
		return apiError("MISSING_PARAM", "Token is required", 400);
	}

	try {
		const adapter = createKyselyAdapter(emdash.db);
		const invite = await validateInvite(adapter, token);

		const role = visitorAuth ? Role.SUBSCRIBER : invite.role;
		return apiSuccess({
			success: true,
			email: invite.email,
			role,
			roleName: roleFromLevel(role),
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

		return handleError(error, "Failed to validate invite", "INVITE_VALIDATE_ERROR");
	}
};
