/**
 * Self-signup for allowed email domains
 */

import { escapeHtml } from "./invite.js";
import { generateTokenWithHash, hashToken } from "./tokens.js";
import { Role, type AuthAdapter, type RoleLevel, type EmailMessage, type User } from "./types.js";

const TOKEN_EXPIRY_MS = 15 * 60 * 1000; // 15 minutes

/** Function that sends an email (matches the EmailPipeline.send signature) */
export type EmailSendFn = (message: EmailMessage) => Promise<void>;

export interface SignupPolicyOptions {
	/** When true, an enabled `*` row in allowed_domains permits any email domain at Role.SUBSCRIBER. */
	allowWildcard?: boolean;
	/** Optional maximum role level (clamps granted roles, e.g. Role.SUBSCRIBER for visitor auth). */
	maxRole?: RoleLevel;
}

export interface StructuredSignupEmailPayload {
	kind: "signup";
	to: string;
	token: string;
	siteName: string;
	expiresInMinutes: number;
}

function clampRole(role: RoleLevel, maxRole?: RoleLevel): RoleLevel {
	if (maxRole === undefined) return role;
	return role <= maxRole ? role : maxRole;
}

/**
 * Add artificial delay with jitter to prevent timing attacks.
 * Range approximates the time for token creation + email send.
 */
async function timingDelay(): Promise<void> {
	const delay = 100 + Math.random() * 150; // 100-250ms
	await new Promise((resolve) => setTimeout(resolve, delay));
}

export interface SignupConfig extends SignupPolicyOptions {
	baseUrl: string;
	siteName: string;
	/** Optional email sender. When omitted, signup verification cannot be sent. */
	email?: EmailSendFn;
	/** Optional trusted structured email sender (bypasses plugin email pipeline). */
	sendStructuredEmail?: (payload: StructuredSignupEmailPayload) => Promise<void>;
	/**
	 * Wait 100-250 ms before resolving when nothing is sent. Defaults to true.
	 * Set to false when the call runs after the response has been sent.
	 */
	delayWhenUnsent?: boolean;
}

/**
 * Check if an email domain is allowed for self-signup.
 *
 * Exact-domain rows always take precedence over wildcard (`*`), so an
 * explicitly disabled exact domain blocks signup even when `*` is enabled.
 */
export async function canSignup(
	adapter: AuthAdapter,
	email: string,
	options?: SignupPolicyOptions,
): Promise<{ allowed: boolean; role: RoleLevel } | null> {
	const domain = email.split("@")[1]?.toLowerCase();
	if (!domain) return null;

	const allowedDomain = await adapter.getAllowedDomain(domain);
	if (allowedDomain) {
		if (!allowedDomain.enabled) {
			return null;
		}
		return {
			allowed: true,
			role: clampRole(allowedDomain.defaultRole, options?.maxRole),
		};
	}

	if (options?.allowWildcard) {
		const wildcard = await adapter.getAllowedDomain("*");
		if (wildcard && wildcard.enabled) {
			return {
				allowed: true,
				role: clampRole(Role.SUBSCRIBER, options.maxRole),
			};
		}
	}

	return null;
}

/**
 * Request self-signup (sends verification email).
 *
 * Requires `config.email` or `config.sendStructuredEmail` to be set.
 */
export async function requestSignup(
	config: SignupConfig,
	adapter: AuthAdapter,
	email: string,
): Promise<void> {
	if (!config.email && !config.sendStructuredEmail) {
		throw new SignupError("email_not_configured", "Email is not configured");
	}

	// Check if user already exists
	const existing = await adapter.getUserByEmail(email);
	if (existing) {
		// Don't reveal that user exists - add delay to match successful path timing
		if (config.delayWhenUnsent !== false) await timingDelay();
		return;
	}

	// Check if domain is allowed
	const signup = await canSignup(adapter, email, {
		allowWildcard: config.allowWildcard,
		maxRole: config.maxRole,
	});
	if (!signup) {
		// Don't reveal that domain is not allowed - add delay to match successful path timing
		if (config.delayWhenUnsent !== false) await timingDelay();
		return;
	}

	// Generate token
	const { token, hash } = generateTokenWithHash();

	// Store token with role info
	await adapter.createToken({
		hash,
		email,
		type: "email_verify",
		role: clampRole(signup.role, config.maxRole),
		expiresAt: new Date(Date.now() + TOKEN_EXPIRY_MS),
	});

	if (config.sendStructuredEmail) {
		await config.sendStructuredEmail({
			kind: "signup",
			to: email,
			token,
			siteName: config.siteName,
			expiresInMinutes: 15,
		});
		return;
	}

	// Build the verification URL pointing at the admin UI page, not the API
	// endpoint: the page reads `?token=` and calls the API itself. Same shape
	// as the invite link (see invite.ts).
	const url = new URL(`${config.baseUrl}/admin/signup`);
	url.searchParams.set("token", token);

	// Send email
	const safeName = escapeHtml(config.siteName);
	await config.email!({
		to: email,
		subject: `Verify your email for ${config.siteName}`,
		text: `Click this link to verify your email and create your account:\n\n${url.toString()}\n\nThis link expires in 15 minutes.\n\nIf you didn't request this, you can safely ignore this email.`,
		html: `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.5; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
  <h1 style="font-size: 24px; margin-bottom: 20px;">Verify your email</h1>
  <p>Click the button below to verify your email and create your ${safeName} account:</p>
  <p style="margin: 30px 0;">
    <a href="${url.toString()}" style="background-color: #0066cc; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Verify Email</a>
  </p>
  <p style="color: #666; font-size: 14px;">This link expires in 15 minutes.</p>
  <p style="color: #666; font-size: 14px;">If you didn't request this, you can safely ignore this email.</p>
</body>
</html>`,
	});
}

/**
 * Validate a signup verification token
 */
export async function validateSignupToken(
	adapter: AuthAdapter,
	token: string,
): Promise<{ email: string; role: RoleLevel }> {
	const hash = hashToken(token);

	const authToken = await adapter.getToken(hash, "email_verify");
	if (!authToken) {
		throw new SignupError("invalid_token", "Invalid or expired verification link");
	}

	if (authToken.expiresAt < new Date()) {
		await adapter.deleteToken(hash);
		throw new SignupError("token_expired", "This link has expired");
	}

	if (!authToken.email || authToken.role === null) {
		throw new SignupError("invalid_token", "Invalid token data");
	}

	return {
		email: authToken.email,
		role: authToken.role,
	};
}

/**
 * Complete signup process (after passkey registration)
 */
export async function completeSignup(
	adapter: AuthAdapter,
	token: string,
	userData: {
		name?: string;
		avatarUrl?: string;
	},
	options?: SignupPolicyOptions & { recheckPolicy?: boolean },
): Promise<User> {
	const hash = hashToken(token);

	const authToken = await adapter.consumeToken(hash, "email_verify");
	if (!authToken || authToken.expiresAt < new Date()) {
		throw new SignupError("invalid_token", "Invalid or expired verification");
	}

	if (!authToken.email || authToken.role === null) {
		throw new SignupError("invalid_token", "Invalid token data");
	}

	if (options?.recheckPolicy) {
		const allowed = await canSignup(adapter, authToken.email, options);
		if (!allowed) {
			throw new SignupError(
				"domain_not_allowed",
				"Self-signup is no longer enabled for this email",
			);
		}
	}

	// Check user doesn't already exist
	const existing = await adapter.getUserByEmail(authToken.email);
	if (existing) {
		throw new SignupError("user_exists", "An account with this email already exists");
	}

	// Create user
	const user = await adapter.createUser({
		email: authToken.email,
		name: userData.name,
		avatarUrl: userData.avatarUrl,
		role: clampRole(authToken.role, options?.maxRole),
		emailVerified: true,
	});

	return user;
}

export class SignupError extends Error {
	constructor(
		public code:
			| "invalid_token"
			| "token_expired"
			| "user_exists"
			| "domain_not_allowed"
			| "email_not_configured",
		message: string,
	) {
		super(message);
		this.name = "SignupError";
	}
}
