/**
 * POST /_emdash/api/auth/signup/request
 *
 * Request self-signup. Sends verification email if domain is allowed.
 * Always returns 200 to prevent email enumeration.
 *
 * Rate limited: 3 requests per 5 minutes per IP. Mirrors magic-link/send.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { requestSignup, Role, type SignupConfig } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import {
	getAuthMailGrant as virtualGetAuthMailGrant,
	sendAuthEmail as virtualSendAuthEmail,
} from "virtual:emdash/visitor-auth";

import { apiError, apiSuccess } from "#api/error.js";
import { isParseError, parseBody } from "#api/parse.js";
import { signupRequestBody } from "#api/schemas.js";
import { getSiteTitle } from "#api/site-title.js";
import { getSiteBaseUrl } from "#api/site-url.js";
import { checkRateLimit, checkRateLimitWithFallback, getClientNetwork } from "#auth/rate-limit.js";
import { getTrustedProxyHeaders } from "#auth/trusted-proxy.js";
import {
	cleanupStalePendingVisitorUser,
	getAuthoritativeClientIpHeaders,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";
import { OptionsRepository } from "#db/repositories/options.js";

import { after, canRunAfterResponse } from "../../../../../after.js";

// Generic response body used for both the real success path and the
// rate-limited / domain-disallowed paths. Keeping them identical prevents
// the caller from distinguishing between them.
const GENERIC_SUCCESS = {
	success: true,
	message: "If your email domain is allowed, you'll receive a verification email.",
};

export const POST: APIRoute = async ({ request, locals }) => {
	const { emdash } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "EmDash is not initialized", 500);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}

	// Capture the short-lived auth-mail grant synchronously BEFORE any deferral.
	const mailGrant = visitorAuth
		? (virtualGetAuthMailGrant?.("/_emdash/api/auth/signup/request") ?? null)
		: null;

	// Check if email delivery is available
	if (visitorAuth) {
		if (!mailGrant || typeof virtualSendAuthEmail !== "function") {
			return apiError(
				"EMAIL_NOT_CONFIGURED",
				"Email not configured. Self-signup is unavailable.",
				503,
			);
		}
	} else if (!emdash.email?.isAvailable()) {
		return apiError(
			"EMAIL_NOT_CONFIGURED",
			"Email not configured. Self-signup is unavailable.",
			503,
		);
	}

	try {
		// Parse the body first — this avoids burning a rate-limit slot on
		// malformed input and keeps the timing of the rate-limited and
		// real paths aligned.
		const body = await parseBody(request, signupRequestBody);
		if (isParseError(body)) return body;

		// Rate limit: 3 requests per 300 seconds per IP. Matches magic-link/send.
		const client = getClientNetwork(
			request,
			getTrustedProxyHeaders(emdash.config),
			getAuthoritativeClientIpHeaders(emdash.config),
		);
		const rateLimit = visitorAuth
			? await checkRateLimitWithFallback(emdash.db, client, "signup/request", 3, 300, {
					unknownIpMax: 3,
					siteGlobalMax: 30,
				})
			: await checkRateLimit(emdash.db, client, "signup/request", 3, 300);
		if (!rateLimit.allowed) {
			// Return success-shaped response to avoid revealing rate limiting
			// (and by extension, the fact that the caller is probing).
			return apiSuccess(GENERIC_SUCCESS);
		}

		const adapter = createKyselyAdapter(emdash.db);

		// Get site config for signup email
		const options = new OptionsRepository(emdash.db);
		const siteName = (await getSiteTitle(options)) || "EmDash";

		// Use the configured site URL (stored option as fallback) to prevent Host header spoofing in signup emails
		const baseUrl = visitorAuth
			? emdash.config.visitorAuth!.publicOrigin!
			: await getSiteBaseUrl(emdash.db, request, emdash.config);

		// requestSignup() does the existing-user and allowed-domain checks and
		// sends nothing when either fails. Deferred, the response time doesn't
		// depend on their outcome. Hosts that may stop the process after the
		// response send inline behind a pause.
		const deferred = await canRunAfterResponse();
		const config: SignupConfig = visitorAuth
			? {
					baseUrl,
					siteName,
					allowWildcard: true,
					maxRole: Role.SUBSCRIBER,
					sendStructuredEmail: (payload) => virtualSendAuthEmail!(payload, mailGrant!),
					delayWhenUnsent: !deferred,
				}
			: {
					baseUrl,
					siteName,
					email: (message) => emdash.email!.send(message, "system"),
					delayWhenUnsent: !deferred,
				};
		const email = body.email.toLowerCase().trim();
		const runSignup = async () => {
			if (visitorAuth) {
				await cleanupStalePendingVisitorUser(emdash.db, adapter, email);
			}
			await requestSignup(config, adapter, email);
		};
		if (deferred) {
			after(async () => {
				try {
					// Yield a macrotask: a synchronous driver (SQLite) would otherwise
					// run the lookup before the response is written.
					await new Promise((resolve) => setTimeout(resolve, 0));
					await runSignup();
				} catch (error) {
					console.error("Signup request error:", error);
				}
			});
		} else {
			await runSignup();
		}

		// Always return success to prevent email enumeration
		return apiSuccess(GENERIC_SUCCESS);
	} catch (error) {
		console.error("Signup request error:", error);

		// Don't reveal internal errors - just return generic success
		// to prevent information leakage
		return apiSuccess(GENERIC_SUCCESS);
	}
};
