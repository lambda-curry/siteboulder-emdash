/**
 * Managed visitor-authentication helpers (coexisting with external subject SSO).
 *
 * Visitors are strictly partitioned from platform-managed CMS accounts:
 * - Role capped at Role.SUBSCRIBER (10) at issuance, redemption, and resolution.
 * - Disabled users and accounts linked in `oauth_accounts` with an `external:*`
 *   provider are rejected from all local visitor auth, recovery, and passkey flows.
 * - Sensitive request inputs extracted at the outer Worker boundary are read
 *   exclusively through the statically imported `virtual:emdash/visitor-auth`
 *   module backed by a private per-request AsyncLocalStorage context.
 */

import {
	canSignup,
	hashToken,
	InviteError,
	Role,
	SignupError,
	validateInvite,
	validateSignupToken,
	type AuthAdapter,
	type User,
} from "@emdash-cms/auth";
import { defineChallengeContext, type VerifiedRegistration } from "@emdash-cms/auth/passkey";
import { sql, type Kysely } from "kysely";
import { ulid } from "ulidx";
import type { z } from "zod";

import { apiError } from "../api/error.js";
import { parseBody, validate } from "../api/parse.js";
import type { EmDashConfig } from "../astro/integration/runtime.js";
import { isPostgres } from "../database/dialect-helpers.js";
import type { Database } from "../database/types.js";

export type VisitorAuthEmailKind = "signup" | "magic_link" | "recovery" | "invite";

export interface VisitorAuthEmailPayload {
	kind: VisitorAuthEmailKind;
	to: string;
	token: string;
	siteName: string;
	locale?: string;
	expiresInMinutes: number;
}

export interface VisitorAuthConfig {
	/** Static module entrypoint exporting trusted visitor-auth runtime hooks. */
	entrypoint: string;
	/** Canonical public HTTPS origin for visitor auth (`null` when unassigned -> disabled). */
	publicOrigin?: string | null;
	/** Authoritative client-IP header injected by the platform proxy. */
	trustedClientIpHeader?: string;
	/** Reserved platform-owned landing paths for emailed auth links. */
	landingPaths?: {
		signup?: string;
		invite?: string;
		magicLink?: string;
	};
}

export interface VisitorAuthIngressContext {
	readonly ingressPath: string;
	readonly isReservedIngress: boolean;
	readonly editMode: boolean;
	readonly previewToken: string | null;
	readonly visitorSessionId: string | null;
	readonly cmsToken: string | null;
	readonly cmsPkce: string | null;
	readonly cmsAssertion: string | null;
	readonly authorization: string | null;
	readonly visualActionToken: string | null;
	readonly authMailGrant: string | null;
	readonly queryToken: string | null;
	readonly cmsCallbackParams: { code: string | null; state: string | null } | null;
}

export interface VisitorAuthRuntimeModule {
	sendAuthEmail?: (payload: VisitorAuthEmailPayload, grant: string) => Promise<void>;
	getAuthMailGrant?: (expectedPath: string) => string | null;
	getIngressContext?: () => VisitorAuthIngressContext | undefined;
	getVisualActionToken?: (expectedPath: string) => string | null;
	getQueryToken?: (expectedPath: string) => string | null;
	consumeAuthPostBody?: (expectedPath: string) => string | null;
	readSessionUserId?: (sessionId: string) => Promise<string | null>;
	persistSession?: (sessionId: string, userId: string) => Promise<void>;
	revokeSession?: (sessionId: string) => Promise<void>;
}

/** Whether managed visitor authentication is configured for this build. */
export function isVisitorAuthConfigured(config: EmDashConfig | null | undefined): boolean {
	return (
		typeof config?.visitorAuth?.entrypoint === "string" && config.visitorAuth.entrypoint.length > 0
	);
}

/** Parse and validate an exact canonical HTTPS origin (`https://host`, no path/query/hash). */
export function exactHttpsOrigin(value: unknown): string | null {
	if (typeof value !== "string" || !value) return null;
	try {
		const url = new URL(value);
		if (
			url.protocol !== "https:" ||
			url.username ||
			url.password ||
			url.pathname !== "/" ||
			url.search ||
			url.hash ||
			url.origin !== value
		) {
			return null;
		}
		return url.origin;
	} catch {
		return null;
	}
}

/** Whether managed visitor authentication is both configured and bound to a canonical public origin. */
export function isVisitorAuthActive(config: EmDashConfig | null | undefined): boolean {
	return (
		isVisitorAuthConfigured(config) && exactHttpsOrigin(config?.visitorAuth?.publicOrigin) !== null
	);
}

export function visitorAuthUnavailableError(): Response {
	return apiError(
		"VISITOR_AUTH_UNAVAILABLE",
		"Visitor authentication is not active until a canonical public hostname is published.",
		503,
	);
}

/** Authoritative client-IP headers configured for visitor auth rate limiting. */
export function getAuthoritativeClientIpHeaders(config: EmDashConfig | null | undefined): string[] {
	const header = config?.visitorAuth?.trustedClientIpHeader?.trim().toLowerCase();
	return header ? [header] : [];
}

const PENDING_VISITOR_ENROLLMENT_KEY = "_sbo_pending_visitor_enrollment";
const PENDING_VISITOR_ATTEMPT_KEY = "_sbo_pending_visitor_attempt";
const CONSUMED_VISITOR_ENROLLMENT_TYPE = "consumed_visitor_enrollment";
const RECEIPT_NO_EXPIRY = "9999-12-31T23:59:59.999Z";

function parseUserData(raw: string | null | undefined): Record<string, unknown> | null {
	if (!raw) return null;
	try {
		const parsed: unknown = JSON.parse(raw);
		return isPlainRecord(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

function getPendingEnrollmentHash(raw: string | null | undefined): string | null {
	const data = parseUserData(raw);
	const value = data?.[PENDING_VISITOR_ENROLLMENT_KEY];
	return typeof value === "string" && value.length > 0 ? value : null;
}

async function hasConsumedEnrollmentReceipt(
	db: Kysely<Database>,
	userId: string,
	pendingHash: string,
): Promise<boolean> {
	const receipt = await db
		.selectFrom("auth_tokens")
		.select("hash")
		.where("hash", "=", pendingHash)
		.where("user_id", "=", userId)
		.where("type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE)
		.executeTakeFirst();
	return receipt !== undefined;
}

/**
 * Verify that `user` is eligible for local visitor authentication/session resolution:
 * - exists and is not disabled
 * - role is strictly Role.SUBSCRIBER (10)
 * - has no `external:*` linked account in `oauth_accounts`
 * - if a pending-enrollment marker is still present in `users.data`, requires
 *   BOTH a stored passkey AND the durable `consumed_visitor_enrollment` receipt
 *   written atomically when the single-use token was spent
 */
export async function isEligibleVisitorUser(
	adapter: Pick<AuthAdapter, "getOAuthAccountsByUserId" | "countCredentialsByUserId">,
	user: User | null | undefined,
	db?: Kysely<Database>,
): Promise<boolean> {
	if (!user || user.disabled) return false;
	if (user.role !== Role.SUBSCRIBER) return false;
	if (db) {
		const row = await db
			.selectFrom("users")
			.select("data")
			.where("id", "=", user.id)
			.executeTakeFirst();
		const pendingHash = getPendingEnrollmentHash(row?.data);
		if (pendingHash !== null) {
			const [credCount, consumedReceipt] = await Promise.all([
				adapter.countCredentialsByUserId(user.id),
				hasConsumedEnrollmentReceipt(db, user.id, pendingHash),
			]);
			if (Number(credCount) === 0 || !consumedReceipt) return false;
		}
	}
	const linkedAccounts = await adapter.getOAuthAccountsByUserId(user.id);
	return !linkedAccounts.some((account) => account.provider.startsWith("external:"));
}

async function isIncompletePendingVisitorRow(
	db: Kysely<Database>,
	adapter: Pick<AuthAdapter, "getOAuthAccountsByUserId">,
	row: { id: string; role: number; disabled: number; data: string | null },
): Promise<boolean> {
	if (row.role !== Role.SUBSCRIBER || row.disabled !== 0) return false;
	const pendingHash = getPendingEnrollmentHash(row.data);
	if (pendingHash === null) return false;
	const [linkedAccounts, consumedReceipt] = await Promise.all([
		adapter.getOAuthAccountsByUserId(row.id),
		hasConsumedEnrollmentReceipt(db, row.id, pendingHash),
	]);
	if (consumedReceipt) return false;
	return !linkedAccounts.some((a) => a.provider.startsWith("external:"));
}

/**
 * Serialize pending-enrollment mutations per user row on PostgreSQL by taking a
 * `FOR UPDATE` row lock on `users(id)` inside a transaction before checking
 * `users.data`, `auth_tokens`, `oauth_accounts`, or `credentials`. Prevents
 * PostgreSQL `READ COMMITTED` snapshot reads from racing with attempt takeover
 * or commit. SQLite/D1/libSQL serialize writes via the single-writer lock and
 * use single-statement atomic SQL instead.
 */
async function withLockedPendingUserOnPostgres<T>(
	db: Kysely<Database>,
	userId: string,
	run: (
		trx: Kysely<Database>,
		lockedUser: { id: string; role: number; disabled: number; data: string | null } | undefined,
	) => Promise<T>,
): Promise<T> {
	return db
		.transaction()
		.setIsolationLevel("read committed")
		.execute(async (trx) => {
			const lockedUser = await trx
				.selectFrom("users")
				.select(["id", "role", "disabled", "data"])
				.where("id", "=", userId)
				.forUpdate()
				.executeTakeFirst();
			return run(trx, lockedUser);
		});
}

async function hasAnyConsumedReceiptForUser(
	db: Kysely<Database>,
	userId: string,
): Promise<boolean> {
	const receipt = await db
		.selectFrom("auth_tokens")
		.select("hash")
		.where("user_id", "=", userId)
		.where("type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE)
		.executeTakeFirst();
	return receipt !== undefined;
}

async function hasExternalOAuthLinkForUser(db: Kysely<Database>, userId: string): Promise<boolean> {
	const ext = await db
		.selectFrom("oauth_accounts")
		.select("provider")
		.where("user_id", "=", userId)
		.where("provider", "like", "external:%")
		.executeTakeFirst();
	return ext !== undefined;
}

/**
 * Atomically delete an uncommitted pending visitor row ONLY if it still carries
 * the exact pending `data` payload, is an active Subscriber, has no durable
 * `consumed_visitor_enrollment` receipt, and has no `external:*` OAuth links.
 * Because finalization clears `users.data` BEFORE deleting the receipt, no
 * committed or finalized user can ever match this predicate.
 */
async function deletePendingVisitorUserAtomically(
	db: Kysely<Database>,
	userId: string,
	expectedData: string,
): Promise<void> {
	if (isPostgres(db)) {
		await withLockedPendingUserOnPostgres(db, userId, async (trx, locked) => {
			if (
				!locked ||
				locked.role !== Role.SUBSCRIBER ||
				locked.disabled !== 0 ||
				locked.data !== expectedData
			) {
				return;
			}
			const [hasReceipt, hasExternal] = await Promise.all([
				hasAnyConsumedReceiptForUser(trx, userId),
				hasExternalOAuthLinkForUser(trx, userId),
			]);
			if (hasReceipt || hasExternal) return;
			await trx.deleteFrom("users").where("id", "=", userId).execute();
		});
		return;
	}
	const deleted = await db
		.deleteFrom("users")
		.where("id", "=", userId)
		.where("role", "=", Role.SUBSCRIBER)
		.where("disabled", "=", 0)
		.where("data", "=", expectedData)
		.where(({ not, exists, selectFrom }) =>
			not(
				exists(
					selectFrom("auth_tokens")
						.select("hash")
						.whereRef("auth_tokens.user_id", "=", "users.id")
						.where("auth_tokens.type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE),
				),
			),
		)
		.where(({ not, exists, selectFrom }) =>
			not(
				exists(
					selectFrom("oauth_accounts")
						.select("provider")
						.whereRef("oauth_accounts.user_id", "=", "users.id")
						.where("oauth_accounts.provider", "like", "external:%"),
				),
			),
		)
		.returning(["id"])
		.executeTakeFirst();
	if (deleted) {
		await db.deleteFrom("credentials").where("user_id", "=", userId).execute();
	}
}

/**
 * Remove a stale incomplete visitor user row (left behind only if both passkey
 * persistence and its compensating delete failed on a prior attempt) so a fresh
 * signup request or admin invite for that email is never blocked by USER_EXISTS.
 */
export async function cleanupStalePendingVisitorUser(
	db: Kysely<Database>,
	adapter: Pick<AuthAdapter, "countCredentialsByUserId" | "getOAuthAccountsByUserId">,
	email: string,
	beforeDelete?: () => Promise<void>,
): Promise<void> {
	const normalized = email.toLowerCase().trim();
	const row = await db
		.selectFrom("users")
		.select(["id", "role", "disabled", "data"])
		.where("email", "=", normalized)
		.executeTakeFirst();
	if (!row || !row.data) return;
	if (await isIncompletePendingVisitorRow(db, adapter, row)) {
		if (beforeDelete) await beforeDelete();
		await deletePendingVisitorUserAtomically(db, row.id, row.data);
	}
}

async function insertPasskeyForPendingAttempt(
	db: Kysely<Database>,
	userId: string,
	verified: VerifiedRegistration,
	name: string,
	expectedPendingData: string,
): Promise<boolean> {
	const now = new Date().toISOString();
	const transports = verified.transports.length > 0 ? JSON.stringify(verified.transports) : null;
	if (isPostgres(db)) {
		return withLockedPendingUserOnPostgres(db, userId, async (trx, locked) => {
			if (
				!locked ||
				locked.role !== Role.SUBSCRIBER ||
				locked.disabled !== 0 ||
				locked.data !== expectedPendingData
			) {
				return false;
			}
			if (await hasAnyConsumedReceiptForUser(trx, userId)) return false;
			await trx
				.insertInto("credentials")
				.values({
					id: verified.credentialId,
					user_id: userId,
					public_key: verified.publicKey,
					algorithm: verified.algorithm,
					counter: verified.counter,
					device_type: verified.deviceType,
					backed_up: verified.backedUp ? 1 : 0,
					transports,
					name,
					created_at: now,
					last_used_at: now,
				})
				.execute();
			return true;
		});
	}
	const inserted = await db
		.insertInto("credentials")
		.columns([
			"id",
			"user_id",
			"public_key",
			"algorithm",
			"counter",
			"device_type",
			"backed_up",
			"transports",
			"name",
			"created_at",
			"last_used_at",
		])
		.expression((eb) =>
			eb
				.selectFrom("users")
				.select([
					sql<string>`${verified.credentialId}`.as("id"),
					sql<string>`${userId}`.as("user_id"),
					sql<Uint8Array>`${verified.publicKey}`.as("public_key"),
					sql<number>`${verified.algorithm}`.as("algorithm"),
					sql<number>`${verified.counter}`.as("counter"),
					sql<string>`${verified.deviceType}`.as("device_type"),
					sql<number>`${verified.backedUp ? 1 : 0}`.as("backed_up"),
					sql<string | null>`${transports}`.as("transports"),
					sql<string | null>`${name}`.as("name"),
					sql<string>`${now}`.as("created_at"),
					sql<string>`${now}`.as("last_used_at"),
				])
				.where("users.id", "=", userId)
				.where("users.role", "=", Role.SUBSCRIBER)
				.where("users.disabled", "=", 0)
				.where("users.data", "=", expectedPendingData)
				.where(({ not, exists, selectFrom }) =>
					not(
						exists(
							selectFrom("auth_tokens")
								.select("hash")
								.where("auth_tokens.user_id", "=", userId)
								.where("auth_tokens.type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE),
						),
					),
				),
		)
		.returning(["id"])
		.executeTakeFirst();
	return inserted !== undefined;
}

async function clearStaleUncommittedCredentialsForAttempt(
	db: Kysely<Database>,
	userId: string,
	expectedPendingData: string,
): Promise<void> {
	if (isPostgres(db)) {
		await withLockedPendingUserOnPostgres(db, userId, async (trx, locked) => {
			if (!locked || locked.data !== expectedPendingData) return;
			if (await hasAnyConsumedReceiptForUser(trx, userId)) return;
			await trx.deleteFrom("credentials").where("user_id", "=", userId).execute();
		});
		return;
	}
	await db
		.deleteFrom("credentials")
		.where("user_id", "=", userId)
		.where(({ exists, selectFrom }) =>
			exists(
				selectFrom("users")
					.select("id")
					.where("users.id", "=", userId)
					.where("users.data", "=", expectedPendingData),
			),
		)
		.where(({ not, exists, selectFrom }) =>
			not(
				exists(
					selectFrom("auth_tokens")
						.select("hash")
						.where("auth_tokens.user_id", "=", userId)
						.where("auth_tokens.type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE),
				),
			),
		)
		.execute();
}

/**
 * Complete visitor signup or invite enrollment resiliently on backends without
 * multi-statement SQL transactions (including Cloudflare D1):
 * 1. Validates the token (and rechecks signup policy) WITHOUT consuming it yet.
 * 2. Inserts the Subscriber user tagged with `_sbo_pending_visitor_enrollment`
 *    in a single INSERT (or resumes an existing incomplete pending row with 0
 *    credentials if a prior attempt failed mid-write and could not be deleted).
 * 3. Persists the passkey credential; on failure, best-effort deletes the
 *    pending user while leaving the token unspent so either retry or a fresh
 *    signup/invite succeeds cleanly.
 * 4. Atomically consumes the single-use token; if another concurrent request
 *    won the token, removes ONLY this request's credential and fails closed.
 * 5. Clears the pending marker to finalize the account.
 */
export async function completeVisitorEnrollment(params: {
	db: Kysely<Database>;
	adapter: AuthAdapter;
	token: string;
	tokenType: "email_verify" | "invite";
	name?: string;
	verified: VerifiedRegistration;
	persistPasskey?: (
		adapter: AuthAdapter,
		userId: string,
		verified: VerifiedRegistration,
		name: string,
	) => Promise<unknown>;
	beforePersistPasskey?: () => Promise<void>;
	deletePendingUser?: (userId: string, expectedData: string) => Promise<void>;
	deleteUncommittedCredential?: (
		userId: string,
		credentialId: string,
		expectedPendingData: string,
	) => Promise<void>;
	consumeEnrollmentToken?: (
		tokenHash: string,
		tokenType: "email_verify" | "invite",
		userId: string,
		expectedPendingData: string,
	) => Promise<boolean>;
	clearPendingMarker?: (userId: string, tokenHash: string) => Promise<void>;
}): Promise<User> {
	const { db, adapter, token, tokenType, name, verified } = params;
	const deletePending =
		params.deletePendingUser ??
		((userId: string, expectedData: string) =>
			deletePendingVisitorUserAtomically(db, userId, expectedData));
	const deleteUncommittedCredential =
		params.deleteUncommittedCredential ??
		(async (userId: string, credentialId: string, expectedPendingData: string): Promise<void> => {
			if (isPostgres(db)) {
				await withLockedPendingUserOnPostgres(db, userId, async (trx, locked) => {
					const hasReceipt = await hasAnyConsumedReceiptForUser(trx, userId);
					const canDeleteByAttempt = locked?.data === expectedPendingData && !hasReceipt;
					if (!canDeleteByAttempt) {
						const otherCred = await trx
							.selectFrom("credentials")
							.select("id")
							.where("user_id", "=", userId)
							.where("id", "!=", credentialId)
							.executeTakeFirst();
						if (!otherCred) return;
					}
					await trx
						.deleteFrom("credentials")
						.where("id", "=", credentialId)
						.where("user_id", "=", userId)
						.execute();
				});
				return;
			}
			await db
				.deleteFrom("credentials")
				.where("id", "=", credentialId)
				.where("user_id", "=", userId)
				.where(({ or, and, exists, not, selectFrom }) =>
					or([
						and([
							exists(
								selectFrom("users")
									.select("id")
									.where("users.id", "=", userId)
									.where("users.data", "=", expectedPendingData),
							),
							not(
								exists(
									selectFrom("auth_tokens")
										.select("hash")
										.where("auth_tokens.user_id", "=", userId)
										.where("auth_tokens.type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE),
								),
							),
						]),
						exists(
							selectFrom("credentials as other_creds")
								.select("other_creds.id")
								.where("other_creds.user_id", "=", userId)
								.where("other_creds.id", "!=", credentialId),
						),
					]),
				)
				.execute();
		});
	const consumeTokenWithReceipt =
		params.consumeEnrollmentToken ??
		(async (
			hash: string,
			type: "email_verify" | "invite",
			userId: string,
			expectedPendingData: string,
		): Promise<boolean> => {
			if (isPostgres(db)) {
				return withLockedPendingUserOnPostgres(db, userId, async (trx, locked) => {
					if (!locked || locked.disabled !== 0 || locked.data !== expectedPendingData) {
						return false;
					}
					const updated = await trx
						.updateTable("auth_tokens")
						.set({
							type: CONSUMED_VISITOR_ENROLLMENT_TYPE,
							user_id: userId,
							expires_at: RECEIPT_NO_EXPIRY,
						})
						.where("hash", "=", hash)
						.where("type", "=", type)
						.where("expires_at", ">", new Date().toISOString())
						.returning(["hash"])
						.executeTakeFirst();
					return updated !== undefined;
				});
			}
			const updated = await db
				.updateTable("auth_tokens")
				.set({
					type: CONSUMED_VISITOR_ENROLLMENT_TYPE,
					user_id: userId,
					expires_at: RECEIPT_NO_EXPIRY,
				})
				.where("hash", "=", hash)
				.where("type", "=", type)
				.where("expires_at", ">", new Date().toISOString())
				.where(({ exists, selectFrom }) =>
					exists(
						selectFrom("users")
							.select("id")
							.where("id", "=", userId)
							.where("disabled", "=", 0)
							.where("data", "=", expectedPendingData),
					),
				)
				.returning(["hash"])
				.executeTakeFirst();
			return updated !== undefined;
		});
	const tokenHash = hashToken(token);
	const attemptId = ulid();

	const validated =
		tokenType === "email_verify"
			? await validateSignupToken(adapter, token)
			: await validateInvite(adapter, token);

	if (tokenType === "email_verify") {
		const allowed = await canSignup(adapter, validated.email, {
			allowWildcard: true,
			maxRole: Role.SUBSCRIBER,
		});
		if (!allowed) {
			throw new SignupError(
				"domain_not_allowed",
				"Self-signup is no longer enabled for this email",
			);
		}
	}

	const normalizedEmail = validated.email.toLowerCase().trim();
	const trimmedName = name?.trim() ? name.trim() : null;
	const existingRow = await db
		.selectFrom("users")
		.select([
			"id",
			"email",
			"name",
			"avatar_url",
			"role",
			"email_verified",
			"disabled",
			"data",
			"created_at",
			"updated_at",
		])
		.where("email", "=", normalizedEmail)
		.executeTakeFirst();

	let user: User;
	let createdFresh = false;
	let pendingDataJson: string;
	if (existingRow) {
		if (!existingRow.data || !(await isIncompletePendingVisitorRow(db, adapter, existingRow))) {
			if (tokenType === "email_verify") {
				throw new SignupError("user_exists", "An account with this email already exists");
			}
			throw new InviteError("user_exists", "A user with this email already exists");
		}
		// Atomically resume interrupted pending enrollment (either same token retry
		// or replacement token), refusing if a concurrent enrollment committed or
		// finalized this row in the meantime.
		const nowIso = new Date().toISOString();
		pendingDataJson = JSON.stringify({
			...parseUserData(existingRow.data),
			[PENDING_VISITOR_ENROLLMENT_KEY]: tokenHash,
			[PENDING_VISITOR_ATTEMPT_KEY]: attemptId,
		});
		const resumed = isPostgres(db)
			? await withLockedPendingUserOnPostgres(db, existingRow.id, async (trx, locked) => {
					if (
						!locked ||
						locked.role !== Role.SUBSCRIBER ||
						locked.disabled !== 0 ||
						locked.data !== existingRow.data
					) {
						return undefined;
					}
					const [hasReceipt, hasExternal] = await Promise.all([
						hasAnyConsumedReceiptForUser(trx, existingRow.id),
						hasExternalOAuthLinkForUser(trx, existingRow.id),
					]);
					if (hasReceipt || hasExternal) return undefined;
					return trx
						.updateTable("users")
						.set({
							name: trimmedName ?? existingRow.name,
							data: pendingDataJson,
							updated_at: nowIso,
						})
						.where("id", "=", existingRow.id)
						.returning(["id"])
						.executeTakeFirst();
				})
			: await db
					.updateTable("users")
					.set({
						name: trimmedName ?? existingRow.name,
						data: pendingDataJson,
						updated_at: nowIso,
					})
					.where("id", "=", existingRow.id)
					.where("role", "=", Role.SUBSCRIBER)
					.where("disabled", "=", 0)
					.where("data", "=", existingRow.data)
					.where(({ not, exists, selectFrom }) =>
						not(
							exists(
								selectFrom("auth_tokens")
									.select("hash")
									.whereRef("auth_tokens.user_id", "=", "users.id")
									.where("auth_tokens.type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE),
							),
						),
					)
					.where(({ not, exists, selectFrom }) =>
						not(
							exists(
								selectFrom("oauth_accounts")
									.select("provider")
									.whereRef("oauth_accounts.user_id", "=", "users.id")
									.where("oauth_accounts.provider", "like", "external:%"),
							),
						),
					)
					.returning(["id"])
					.executeTakeFirst();
		if (!resumed) {
			if (tokenType === "email_verify") {
				throw new SignupError("user_exists", "An account with this email already exists");
			}
			throw new InviteError("user_exists", "A user with this email already exists");
		}
		user = {
			id: existingRow.id,
			email: existingRow.email,
			name: trimmedName ?? existingRow.name,
			avatarUrl: existingRow.avatar_url,
			role: Role.SUBSCRIBER,
			emailVerified: true,
			data: null,
			disabled: false,
			createdAt: new Date(existingRow.created_at),
			updatedAt: new Date(nowIso),
		};
	} else {
		const id = ulid();
		const nowIso = new Date().toISOString();
		pendingDataJson = JSON.stringify({
			[PENDING_VISITOR_ENROLLMENT_KEY]: tokenHash,
			[PENDING_VISITOR_ATTEMPT_KEY]: attemptId,
		});
		await db
			.insertInto("users")
			.values({
				id,
				email: normalizedEmail,
				name: trimmedName,
				avatar_url: null,
				role: Role.SUBSCRIBER,
				email_verified: 1,
				data: pendingDataJson,
				disabled: 0,
				created_at: nowIso,
				updated_at: nowIso,
			})
			.execute();
		createdFresh = true;
		user = {
			id,
			email: normalizedEmail,
			name: trimmedName,
			avatarUrl: null,
			role: Role.SUBSCRIBER,
			emailVerified: true,
			data: null,
			disabled: false,
			createdAt: new Date(nowIso),
			updatedAt: new Date(nowIso),
		};
	}

	let savedPasskeyThisAttempt = false;
	try {
		const existingCred = await adapter.getCredentialById(verified.credentialId);
		if (existingCred && existingCred.userId !== user.id) {
			throw new Error("Credential already registered");
		}
		if (!existingCred) {
			if (!createdFresh) {
				await clearStaleUncommittedCredentialsForAttempt(db, user.id, pendingDataJson);
			}
			if (params.beforePersistPasskey) {
				await params.beforePersistPasskey();
			}
			if (params.persistPasskey) {
				await params.persistPasskey(adapter, user.id, verified, "Initial passkey");
				savedPasskeyThisAttempt = true;
			} else {
				const inserted = await insertPasskeyForPendingAttempt(
					db,
					user.id,
					verified,
					"Initial passkey",
					pendingDataJson,
				);
				if (!inserted) {
					if (tokenType === "email_verify") {
						throw new SignupError("invalid_token", "Invalid or expired verification");
					}
					throw new InviteError("invalid_token", "Invalid or expired invite");
				}
				savedPasskeyThisAttempt = true;
			}
		}
	} catch (credError) {
		if (createdFresh) {
			try {
				await deletePending(user.id, pendingDataJson);
			} catch (cleanupError) {
				console.error(
					"[visitor-auth] compensating pending-user delete failed; row remains resumable:",
					cleanupError,
				);
			}
		}
		throw credError;
	}

	let consumed: boolean;
	try {
		consumed = await consumeTokenWithReceipt(tokenHash, tokenType, user.id, pendingDataJson);
	} catch (consumeError) {
		// Token was NOT consumed: best-effort remove ONLY this attempt's uncommitted
		// credential; even if cleanup fails, `isEligibleVisitorUser` strictly rejects
		// the user until a `consumed_visitor_enrollment` receipt exists.
		if (savedPasskeyThisAttempt) {
			await deleteUncommittedCredential(user.id, verified.credentialId, pendingDataJson).catch(
				(cleanupError: unknown) => {
					console.error(
						"[visitor-auth] failed to remove uncommitted passkey after token consumption error:",
						cleanupError,
					);
				},
			);
		}
		if (createdFresh) {
			await deletePending(user.id, pendingDataJson).catch(() => {});
		}
		throw consumeError;
	}

	if (!consumed) {
		if (savedPasskeyThisAttempt) {
			await deleteUncommittedCredential(user.id, verified.credentialId, pendingDataJson).catch(
				(cleanupError: unknown) => {
					console.error(
						"[visitor-auth] failed to remove losing-race passkey credential:",
						cleanupError,
					);
				},
			);
		}
		if (tokenType === "email_verify") {
			throw new SignupError("invalid_token", "Invalid or expired verification");
		}
		throw new InviteError("invalid_token", "Invalid or expired invite");
	}

	// Best-effort housekeeping: clear the pending markers in `users.data` FIRST
	// (guarded on this attempt's exact `pendingDataJson`), then delete the
	// `consumed_visitor_enrollment` receipt from `auth_tokens` ONLY if `users.data`
	// was cleared. If either write fails transiently, the durable receipt remains in
	// `auth_tokens`, so `isEligibleVisitorUser` stays `true` and atomic cleanup never
	// deletes the user.
	try {
		if (params.clearPendingMarker) {
			await params.clearPendingMarker(user.id, tokenHash);
		} else {
			const currentData = parseUserData(pendingDataJson);
			if (currentData) {
				delete currentData[PENDING_VISITOR_ENROLLMENT_KEY];
				delete currentData[PENDING_VISITOR_ATTEMPT_KEY];
			}
			const finalizedData =
				currentData && Object.keys(currentData).length > 0 ? JSON.stringify(currentData) : null;
			const cleared = await db
				.updateTable("users")
				.set({ data: finalizedData, updated_at: new Date().toISOString() })
				.where("id", "=", user.id)
				.where("data", "=", pendingDataJson)
				.returning(["id"])
				.executeTakeFirst();
			if (cleared) {
				await db
					.deleteFrom("auth_tokens")
					.where("hash", "=", tokenHash)
					.where("type", "=", CONSUMED_VISITOR_ENROLLMENT_TYPE)
					.execute();
			}
		}
	} catch (finalizeError) {
		console.error(
			"[visitor-auth] non-fatal pending marker cleanup error after token consumption receipt:",
			finalizeError,
		);
	}

	return user;
}

/** Default reserved platform-owned landing path for magic-link confirmation. */
export function getVisitorMagicLinkLandingPath(config: EmDashConfig | null | undefined): string {
	return config?.visitorAuth?.landingPaths?.magicLink || "/siteboulder-auth/magic-link";
}

/**
 * Parse a JSON request body from either a pre-extracted outer-boundary raw body
 * string (when credentials were stripped before entering Astro) or `request`.
 */
export async function parseAuthBody<T extends z.ZodType>(
	request: Request,
	schema: T,
	extractedRawBody: string | null | undefined,
): Promise<z.output<T> | Response> {
	if (extractedRawBody !== undefined && extractedRawBody !== null) {
		let raw: unknown;
		try {
			raw = JSON.parse(extractedRawBody);
		} catch {
			return apiError("INVALID_JSON", "Invalid JSON in request body", 400);
		}
		return validate(schema, raw);
	}
	return parseBody(request, schema);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Registration challenge context for adding a passkey to an authenticated user. */
export const PASSKEY_REGISTER_CONTEXT = defineChallengeContext(
	"emdash.passkey.register",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "passkey_register" ||
			typeof value.userId !== "string" ||
			!value.userId
		) {
			throw new Error("Invalid passkey registration challenge context");
		}
		return { op: "passkey_register" as const, userId: value.userId };
	},
);

/** Registration challenge context for completing self-signup with a single-use token. */
export const SIGNUP_COMPLETE_CONTEXT = defineChallengeContext(
	"emdash.signup.complete",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "signup_complete" ||
			typeof value.tokenHash !== "string" ||
			!value.tokenHash
		) {
			throw new Error("Invalid signup registration challenge context");
		}
		return { op: "signup_complete" as const, tokenHash: value.tokenHash };
	},
);

/** Registration challenge context for completing an invite with a single-use token. */
export const INVITE_COMPLETE_CONTEXT = defineChallengeContext(
	"emdash.invite.complete",
	1,
	(value) => {
		if (
			!isPlainRecord(value) ||
			value.op !== "invite_complete" ||
			typeof value.tokenHash !== "string" ||
			!value.tokenHash
		) {
			throw new Error("Invalid invite registration challenge context");
		}
		return { op: "invite_complete" as const, tokenHash: value.tokenHash };
	},
);
