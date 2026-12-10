/**
 * GET  /_emdash/api/auth/magic-link/verify
 * POST /_emdash/api/auth/magic-link/verify
 *
 * GET is the link in the email. It only forwards to the admin confirmation
 * page, because mail scanners fetch every link in a message and would
 * otherwise use up the single-use token before the recipient clicks.
 *
 * POST verifies the token and creates the session.
 * Tokens are single-use and expire after 15 minutes, or 5 minutes for
 * sign-in handover links.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { verifyMagicLink, MagicLinkError } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
// @ts-ignore - virtual module
import virtualConfig from "virtual:emdash/config";
import {
	consumeAuthPostBody as virtualConsumeAuthPostBody,
	getIngressContext as virtualGetIngressContext,
	getQueryToken as virtualGetQueryToken,
	persistSession as virtualPersistSession,
	revokeSession as virtualRevokeSession,
} from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isParseError } from "#api/parse.js";
import { isSafeRedirect } from "#api/redirect.js";
import { magicLinkVerifyBody } from "#api/schemas.js";
import { startUserSession } from "#auth/start-user-session.js";
import {
	getVisitorMagicLinkLandingPath,
	isEligibleVisitorUser,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	parseAuthBody,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";

import { after } from "../../../../../after.js";
import { sessionUnavailableError } from "../../../../session-user.js";

export const GET: APIRoute = async ({ url, redirect, locals }) => {
	const visitorAuth = isVisitorAuthConfigured(locals?.emdash?.config);
	const token = visitorAuth
		? (virtualGetQueryToken?.("/_emdash/api/auth/magic-link/verify") ??
			url.searchParams.get("token"))
		: url.searchParams.get("token");

	if (visitorAuth) {
		const landingPath = getVisitorMagicLinkLandingPath(locals?.emdash?.config);
		const headers = new Headers({
			"Cache-Control": "private, no-store",
			"Referrer-Policy": "no-referrer",
			"Cross-Origin-Opener-Policy": "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"X-Frame-Options": "DENY",
			"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
			"X-Robots-Tag": "noindex",
		});
		if (!token) {
			headers.set("Location", `${landingPath}?error=missing_token`);
			return new Response(null, { status: 302, headers });
		}
		const confirmUrl = new URLSearchParams({ token });
		const rawRedirect = url.searchParams.get("redirect");
		if (isSafeRedirect(rawRedirect)) confirmUrl.set("redirect", rawRedirect);
		headers.set("Location", `${landingPath}?${confirmUrl.toString()}`);
		return new Response(null, { status: 302, headers });
	}

	if (!token) {
		return redirect("/_emdash/admin/login?error=missing_token");
	}

	const confirmUrl = new URLSearchParams({ token });
	const rawRedirect = url.searchParams.get("redirect");
	if (rawRedirect) confirmUrl.set("redirect", rawRedirect);
	return redirect(`/_emdash/admin/login/magic-link?${confirmUrl.toString()}`);
};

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
			magicLinkVerifyBody,
			virtualConsumeAuthPostBody?.("/_emdash/api/auth/magic-link/verify"),
		);
		if (isParseError(body)) return body;

		const adapter = createKyselyAdapter(emdash.db);
		const user = await verifyMagicLink(adapter, body.token);

		if (visitorAuth && !(await isEligibleVisitorUser(adapter, user, emdash.db))) {
			return apiError("FORBIDDEN", "This account cannot sign in with a magic link", 403);
		}
		if (user.disabled) {
			return apiError("FORBIDDEN", "Account disabled", 403);
		}

		// Cleanup of expired tokens -- prevents accumulation
		after(async () => {
			try {
				await adapter.deleteExpiredTokens();
			} catch (error) {
				console.error("[magic-link] failed to delete expired tokens:", error);
			}
		});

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

		return apiSuccess({ success: true });
	} catch (error) {
		if (error instanceof MagicLinkError) {
			const statusMap: Record<MagicLinkError["code"], number> = {
				invalid_token: 400,
				token_expired: 410,
				user_not_found: 404,
				email_not_configured: 500,
			};
			return apiError(error.code.toUpperCase(), error.message, statusMap[error.code]);
		}

		return handleError(error, "Failed to verify magic link", "MAGIC_LINK_VERIFY_ERROR");
	}
};
