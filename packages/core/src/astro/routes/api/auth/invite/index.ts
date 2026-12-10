/**
 * POST /_emdash/api/auth/invite
 *
 * Create an invite for a new user. Admin only.
 *
 * When an email provider is configured (via the plugin email pipeline),
 * the invite email is sent automatically.
 * When no provider is configured, returns the invite URL for the admin
 * to share manually (copy-link fallback).
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { getInviteEmailStrings } from "@emdash-cms/admin/locales/emails";
import { createInvite, InviteError, Role } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import {
	getAuthMailGrant as virtualGetAuthMailGrant,
	sendAuthEmail as virtualSendAuthEmail,
} from "virtual:emdash/visitor-auth";

import { resolveEmailLocale } from "#api/email-locale.js";
import { apiError, apiSuccess, handleError } from "#api/error.js";
import { isParseError, parseBody } from "#api/parse.js";
import { inviteCreateBody } from "#api/schemas.js";
import { resolveSiteTitle } from "#api/site-title.js";
import { getSiteBaseUrl } from "#api/site-url.js";
import {
	cleanupStalePendingVisitorUser,
	isVisitorAuthActive,
	isVisitorAuthConfigured,
	visitorAuthUnavailableError,
} from "#auth/visitor-auth.js";
import { OptionsRepository } from "#db/repositories/options.js";

export const POST: APIRoute = async ({ request, locals }) => {
	const { emdash, user } = locals;

	if (!emdash?.db) {
		return apiError("NOT_CONFIGURED", "EmDash is not initialized", 500);
	}

	if (!user || user.role < Role.ADMIN) {
		return apiError("FORBIDDEN", "Admin privileges required", 403);
	}

	const visitorAuth = isVisitorAuthConfigured(emdash.config);
	if (visitorAuth && !isVisitorAuthActive(emdash.config)) {
		return visitorAuthUnavailableError();
	}

	const adapter = createKyselyAdapter(emdash.db);

	try {
		const body = await parseBody(request, inviteCreateBody);
		if (isParseError(body)) return body;

		if (visitorAuth && body.role !== undefined && body.role > Role.SUBSCRIBER) {
			return apiError(
				"FORBIDDEN_ROLE",
				"Site visitor invites are restricted to the Subscriber role",
				400,
			);
		}
		// Default to SUBSCRIBER under visitorAuth, AUTHOR in standard passkey mode
		const role = visitorAuth ? Role.SUBSCRIBER : (body.role ?? Role.AUTHOR);

		// Get site config for invite email
		const options = new OptionsRepository(emdash.db);
		const siteOptions = await options.getMany<string>([
			"site:title",
			"emdash:site_title",
			"emdash:locale",
		]);
		const siteName =
			resolveSiteTitle(siteOptions.get("site:title"), siteOptions.get("emdash:site_title")) ||
			"EmDash";

		if (visitorAuth) {
			await cleanupStalePendingVisitorUser(emdash.db, adapter, body.email);
			const mailGrant = virtualGetAuthMailGrant?.("/_emdash/api/auth/invite") ?? null;
			const publicOrigin = emdash.config.visitorAuth!.publicOrigin!;
			const emailLocale = resolveEmailLocale(siteOptions.get("emdash:locale"), request);
			const canSendManaged = Boolean(mailGrant && typeof virtualSendAuthEmail === "function");

			const result = await createInvite(
				{
					baseUrl: publicOrigin,
					siteName,
					emailLocale,
					sendStructuredEmail: canSendManaged
						? (payload) => virtualSendAuthEmail!(payload, mailGrant!)
						: undefined,
				},
				adapter,
				body.email,
				Role.SUBSCRIBER,
				user.id,
			);

			if (canSendManaged) {
				return apiSuccess({
					success: true,
					message: `Invite sent to ${body.email}`,
				});
			}

			const landingPath =
				emdash.config.visitorAuth?.landingPaths?.invite || "/siteboulder-auth/invite";
			const inviteUrl = new URL(landingPath, publicOrigin);
			const inviteToken = new URL(result.url).searchParams.get("token");
			if (inviteToken) inviteUrl.searchParams.set("token", inviteToken);
			return apiSuccess(
				{
					success: true,
					message: "Invite created. Managed email is unavailable — share the link manually.",
					inviteUrl: inviteUrl.toString(),
				},
				200,
			);
		}

		// Use the configured site URL (stored option as fallback) to prevent Host header spoofing in invite emails
		const baseUrl = await getSiteBaseUrl(emdash.db, request, emdash.config);

		// Build email sender from the plugin pipeline (if available)
		const emailSend = emdash.email?.isAvailable()
			? (message: { to: string; subject: string; text: string; html?: string }) =>
					emdash.email!.send(message, "system")
			: undefined;

		// Localize the invite email copy. Only resolved when an
		// email will actually be sent — the copy-link fallback has no copy.
		const emailLocale = emailSend
			? resolveEmailLocale(siteOptions.get("emdash:locale"), request)
			: undefined;
		const emailStrings = emailLocale
			? await getInviteEmailStrings(emailLocale, siteName)
			: undefined;

		const result = await createInvite(
			{
				baseUrl,
				siteName,
				email: emailSend,
				emailStrings,
				emailLocale,
			},
			adapter,
			body.email,
			role,
			user.id,
		);

		if (emailSend) {
			// Email was sent
			return apiSuccess({
				success: true,
				message: `Invite sent to ${body.email}`,
			});
		}

		// No email provider — return the invite URL for manual sharing
		return apiSuccess(
			{
				success: true,
				message: "Invite created. No email provider configured — share the link manually.",
				inviteUrl: result.url,
			},
			200,
		);
	} catch (error) {
		if (error instanceof InviteError) {
			const statusMap: Record<string, number> = {
				user_exists: 409,
				invalid_token: 400,
				token_expired: 400,
			};
			return apiError(error.code.toUpperCase(), error.message, statusMap[error.code] ?? 400);
		}

		return handleError(error, "Failed to create invite", "INVITE_CREATE_ERROR");
	}
};
