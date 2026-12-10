/**
 * POST /_emdash/api/auth/logout
 *
 * Destroys the current session and logs the user out.
 */

import type { APIRoute } from "astro";
// @ts-ignore - virtual module
import virtualConfig from "virtual:emdash/config";
import {
	getIngressContext as virtualGetIngressContext,
	revokeSession as virtualRevokeSession,
} from "virtual:emdash/visitor-auth";

export const prerender = false;

import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isSafeRedirect } from "#api/redirect.js";
import { isVisitorAuthConfigured } from "#auth/visitor-auth.js";

export const POST: APIRoute = async (context) => {
	const { url, cookies, locals } = context;
	try {
		if (isVisitorAuthConfigured(locals?.emdash?.config ?? virtualConfig)) {
			if (typeof virtualRevokeSession !== "function") {
				return apiError(
					"SESSION_STORE_UNAVAILABLE",
					"Managed visitor session store is unavailable",
					500,
				);
			}
			const cookieName = virtualConfig?.sessionCookieName ?? "__Host-sbo-session";
			const oldSessionId =
				virtualGetIngressContext?.()?.visitorSessionId ?? cookies.get(cookieName)?.value ?? null;
			if (oldSessionId) {
				// Await durable D1 tombstone revocation BEFORE clearing the cookie.
				// Any storage error propagates as a 500 instead of silently returning 200.
				await virtualRevokeSession(oldSessionId);
			}
			// Clear the cookie directly without touching AstroSession so finalize() is never armed.
			cookies.delete(cookieName, {
				httpOnly: true,
				secure: true,
				sameSite: "lax",
				path: "/",
			});
		} else if (context.session) {
			context.session.destroy();
		}

		// Check for redirect parameter
		const redirect = url.searchParams.get("redirect");

		if (isSafeRedirect(redirect)) {
			return new Response(null, {
				status: 302,
				headers: { Location: redirect },
			});
		}

		return apiSuccess({
			success: true,
			message: "Logged out successfully",
		});
	} catch (error) {
		return handleError(error, "Logout failed", "LOGOUT_ERROR");
	}
};

// No GET handler — logout must be POST-only to prevent CSRF via link/img tags
