/**
 * Send recovery link endpoint
 *
 * POST /_emdash/api/admin/users/:id/send-recovery
 *
 * Admin-initiated account recovery — sends a recovery magic link to the user's email.
 */

import { getMagicLinkEmailStrings } from "@emdash-cms/admin/locales/emails";
import { Role, sendMagicLink, type MagicLinkConfig } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { APIRoute } from "astro";
import {
	getAuthMailGrant as virtualGetAuthMailGrant,
	sendAuthEmail as virtualSendAuthEmail,
} from "virtual:emdash/visitor-auth";

import { resolveEmailLocale } from "#api/email-locale.js";
import { apiError, apiSuccess, handleError } from "#api/error.js";
import { resolveSiteTitle } from "#api/site-title.js";
import { getSiteBaseUrl } from "#api/site-url.js";
import {
	isEligibleVisitorUser,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";
import { OptionsRepository } from "#db/repositories/options.js";

export const prerender = false;

export const POST: APIRoute = async ({ request, params, locals }) => {
	const { emdash, user } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "Database not configured", 500);
	}

	if (!user || user.role < Role.ADMIN) {
		return apiError("FORBIDDEN", "Admin privileges required", 403);
	}

	const { id } = params;

	if (!id) {
		return apiError("VALIDATION_ERROR", "User ID required", 400);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}

	try {
		const adapter = createKyselyAdapter(emdash.db);

		// Verify target user exists
		const targetUser = await adapter.getUserById(id);
		if (!targetUser) {
			return apiError("NOT_FOUND", "User not found", 404);
		}

		if (visitorAuth) {
			if (!(await isEligibleVisitorUser(adapter, targetUser, emdash.db))) {
				return apiError(
					"FORBIDDEN",
					"Recovery links can only be sent to active visitor Subscriber accounts",
					403,
				);
			}
			const expectedPath = new URL(request.url).pathname;
			const mailGrant = virtualGetAuthMailGrant?.(expectedPath) ?? null;
			const sendEmail = virtualSendAuthEmail;
			if (!mailGrant || typeof sendEmail !== "function") {
				return apiError(
					"EMAIL_NOT_CONFIGURED",
					"Managed visitor auth email is unavailable for this request.",
					503,
				);
			}

			const options = new OptionsRepository(emdash.db);
			const siteOptions = await options.getMany<string>([
				"site:title",
				"emdash:site_title",
				"emdash:locale",
			]);
			const siteName =
				resolveSiteTitle(siteOptions.get("site:title"), siteOptions.get("emdash:site_title")) ??
				"EmDash";
			const emailLocale = resolveEmailLocale(siteOptions.get("emdash:locale"), request);

			await sendMagicLink(
				{
					baseUrl: emdash.config.visitorAuth!.publicOrigin!,
					siteName,
					emailLocale,
					isUserEligible: (candidate) => isEligibleVisitorUser(adapter, candidate, emdash.db),
					sendStructuredEmail: (payload) => sendEmail(payload, mailGrant),
				},
				adapter,
				targetUser.email,
				"recovery",
			);

			return apiSuccess({ success: true, message: "Recovery link sent" });
		}

		// Check if email pipeline is available
		if (!emdash.email?.isAvailable()) {
			return apiError(
				"EMAIL_NOT_CONFIGURED",
				"Email is not configured. Recovery links require an email provider.",
				503,
			);
		}

		// Build config using the configured site URL, stored option as fallback (not request Host header)
		const options = new OptionsRepository(emdash.db);
		const baseUrl = await getSiteBaseUrl(emdash.db, request, emdash.config);
		const siteOptions = await options.getMany<string>([
			"site:title",
			"emdash:site_title",
			"emdash:locale",
		]);
		const siteName =
			resolveSiteTitle(siteOptions.get("site:title"), siteOptions.get("emdash:site_title")) ??
			"EmDash";

		// Localized copy following the site locale; the locale also
		// drives lang/dir on the email HTML so RTL copy renders correctly.
		const emailLocale = resolveEmailLocale(siteOptions.get("emdash:locale"), request);
		const config: MagicLinkConfig = {
			baseUrl,
			siteName,
			email: (message) => emdash.email!.send(message, "system"),
			emailStrings: await getMagicLinkEmailStrings(emailLocale, siteName),
			emailLocale,
		};

		// Send recovery link
		await sendMagicLink(config, adapter, targetUser.email, "recovery");

		return apiSuccess({ success: true, message: "Recovery link sent" });
	} catch (error) {
		return handleError(error, "Failed to send recovery link", "RECOVERY_SEND_ERROR");
	}
};
