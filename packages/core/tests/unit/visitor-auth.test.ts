import { fileURLToPath } from "node:url";

import {
	canSignup,
	completeInvite,
	completeSignup,
	createInvite,
	requestSignup,
	Role,
	sendMagicLink,
} from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { APIContext, AstroConfig, AstroCookies } from "astro";
import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createViteConfig } from "../../src/astro/integration/vite-config.js";
import { POST as postLogout } from "../../src/astro/routes/api/auth/logout.js";
import { createChallengeStore } from "../../src/auth/challenge-store.js";
import { getVisitorPasskeyConfig } from "../../src/auth/passkey-config.js";
import { checkRateLimitWithFallback, getClientIp } from "../../src/auth/rate-limit.js";
import { startUserSession } from "../../src/auth/start-user-session.js";
import { isEligibleVisitorUser } from "../../src/auth/visitor-auth.js";
import type { Database } from "../../src/database/types.js";
import { dispatchPluginApiRequest } from "../../src/plugins/http-route-dispatch.js";
import { setupTestDatabase, teardownTestDatabase } from "../utils/test-db.js";

describe("visitor auth core invariants", () => {
	let db: Kysely<Database>;

	beforeEach(async () => {
		db = await setupTestDatabase();
	});

	afterEach(async () => {
		await teardownTestDatabase(db);
	});

	it("enforces wildcard (*) Subscriber-only signup with exact-domain disable precedence and rechecks policy on completion", async () => {
		const adapter = createKyselyAdapter(db);
		await adapter.createAllowedDomain("*", Role.ADMIN);
		await adapter.createAllowedDomain("blocked.example.com", Role.SUBSCRIBER);
		await adapter.updateAllowedDomain("blocked.example.com", false, Role.SUBSCRIBER);

		// Wildcard is clamped to SUBSCRIBER even if stored with a higher role
		const allowed = await canSignup(adapter, "member@anywhere.test", {
			allowWildcard: true,
			maxRole: Role.SUBSCRIBER,
		});
		expect(allowed).toEqual({ allowed: true, role: Role.SUBSCRIBER });

		// Explicitly disabled exact domain overrides wildcard `*`
		const blocked = await canSignup(adapter, "user@blocked.example.com", {
			allowWildcard: true,
			maxRole: Role.SUBSCRIBER,
		});
		expect(blocked).toBeNull();

		// Structured email bypasses plugin pipeline and receives raw token
		let capturedToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					capturedToken = payload.token;
				},
			},
			adapter,
			"newmember@anywhere.test",
		);
		expect(capturedToken.length).toBeGreaterThan(10);

		// Disabling `*` invalidates in-flight signup token at redemption time
		await adapter.updateAllowedDomain("*", false, Role.SUBSCRIBER);
		await expect(
			completeSignup(
				adapter,
				capturedToken,
				{ name: "New Member" },
				{ allowWildcard: true, maxRole: Role.SUBSCRIBER, recheckPolicy: true },
			),
		).rejects.toThrow("Self-signup is no longer enabled");
	});

	it("clamps invited visitors to Role.SUBSCRIBER and rejects duplicate email on completion", async () => {
		const adapter = createKyselyAdapter(db);
		const admin = await adapter.createUser({
			email: "owner@example.com",
			name: "Owner",
			role: Role.ADMIN,
		});
		let capturedToken = "";
		const invite = await createInvite(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				sendStructuredEmail: async (payload) => {
					capturedToken = payload.token;
				},
			},
			adapter,
			"invitee@example.com",
			Role.ADMIN,
			admin.id,
		);
		expect("token" in invite).toBe(false);
		expect(capturedToken).toBeTruthy();
		const created = await completeInvite(
			adapter,
			capturedToken,
			{ name: "Invitee" },
			{ maxRole: Role.SUBSCRIBER },
		);
		expect(created.role).toBe(Role.SUBSCRIBER);

		// A second invite for an email that subsequently became registered must fail on completion
		let secondToken = "";
		await createInvite(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				sendStructuredEmail: async (payload) => {
					secondToken = payload.token;
				},
			},
			adapter,
			"race@example.com",
			Role.SUBSCRIBER,
			admin.id,
		);
		await adapter.createUser({
			email: "race@example.com",
			name: "Existing",
			role: Role.SUBSCRIBER,
		});
		await expect(
			completeInvite(adapter, secondToken, { name: "Duplicate" }, { maxRole: Role.SUBSCRIBER }),
		).rejects.toThrow("already exists");
	});

	it("rejects disabled, elevated, and external:* oauth_accounts users from visitor eligibility and magic links", async () => {
		const adapter = createKyselyAdapter(db);
		const visitor = await adapter.createUser({
			email: "visitor@example.com",
			name: "Visitor",
			role: Role.SUBSCRIBER,
		});
		const disabledVisitorRow = await adapter.createUser({
			email: "disabled@example.com",
			name: "Disabled",
			role: Role.SUBSCRIBER,
		});
		await adapter.updateUser(disabledVisitorRow.id, { disabled: true });
		const disabledVisitor = (await adapter.getUserById(disabledVisitorRow.id))!;

		const linkedManager = await adapter.createUser({
			email: "manager@example.com",
			name: "Manager",
			role: Role.SUBSCRIBER,
		});
		await adapter.createOAuthAccount({
			provider: "external:siteboulder",
			providerAccountId: "sub_123",
			userId: linkedManager.id,
		});

		const localAdmin = await adapter.createUser({
			email: "localadmin@example.com",
			name: "Local Admin",
			role: Role.ADMIN,
		});

		expect(await isEligibleVisitorUser(adapter, visitor)).toBe(true);
		expect(await isEligibleVisitorUser(adapter, disabledVisitor)).toBe(false);
		expect(await isEligibleVisitorUser(adapter, linkedManager)).toBe(false);
		expect(await isEligibleVisitorUser(adapter, localAdmin)).toBe(false);

		const sentTo: string[] = [];
		for (const email of [
			visitor.email,
			disabledVisitor.email,
			linkedManager.email,
			localAdmin.email,
		]) {
			await sendMagicLink(
				{
					baseUrl: "https://community.siteboulder.com",
					siteName: "Community",
					delayWhenUnsent: false,
					isUserEligible: (candidate) => isEligibleVisitorUser(adapter, candidate),
					sendStructuredEmail: async (payload) => {
						sentTo.push(payload.to);
					},
				},
				adapter,
				email,
			);
		}
		expect(sentTo).toEqual(["visitor@example.com"]);
	});

	it("pins visitor WebAuthn rpId and sole accepted origin to visitorAuth.publicOrigin", () => {
		expect(getVisitorPasskeyConfig(null, "Site")).toBeNull();
		expect(getVisitorPasskeyConfig("http://insecure.example.com", "Site")).toBeNull();
		expect(getVisitorPasskeyConfig("https://community.siteboulder.com/path", "Site")).toBeNull();
		expect(getVisitorPasskeyConfig("https://community.siteboulder.com", "Community")).toEqual({
			rpName: "Community",
			rpId: "community.siteboulder.com",
			origins: ["https://community.siteboulder.com"],
		});
	});

	it("atomically consumes passkey challenges once under concurrent claims", async () => {
		const store = createChallengeStore(db);
		expect(store.atomic).toBe(true);
		await store.set("challenge-abc", {
			type: "authentication",
			expiresAt: Date.now() + 60_000,
		});
		const [first, second] = await Promise.all([
			store.consume("challenge-abc"),
			store.consume("challenge-abc"),
		]);
		const winners = [first, second].filter(Boolean);
		expect(winners).toHaveLength(1);
	});

	it("prefers authoritative proxy IP header over cf-connecting-ip and enforces fallback caps when IP is absent", async () => {
		const req = new Request("https://community.siteboulder.com/_emdash/api/auth/magic-link/send", {
			headers: {
				"cf-connecting-ip": "198.51.100.1",
				"x-siteboulder-client-ip": "203.0.113.42",
			},
		});
		Object.defineProperty(req, "cf", { value: { colo: "DFW" } });
		expect(getClientIp(req, [], ["x-siteboulder-client-ip"])).toBe("203.0.113.42");

		// Unknown IP must NOT bypass rate limiting when unknownIpMax is configured
		const r1 = await checkRateLimitWithFallback(db, null, "magic-link/send", 3, 300, {
			unknownIpMax: 1,
			siteGlobalMax: 10,
		});
		const r2 = await checkRateLimitWithFallback(db, null, "magic-link/send", 3, 300, {
			unknownIpMax: 1,
			siteGlobalMax: 10,
		});
		expect(r1.allowed).toBe(true);
		expect(r2.allowed).toBe(false);
	});

	it("persists and revokes visitor sessions in D1 BEFORE setting the host-only cookie, and sets no cookie on D1 failure", async () => {
		const adapter = createKyselyAdapter(db);
		const visitor = await adapter.createUser({
			email: "session-user@example.com",
			name: "Session User",
			role: Role.SUBSCRIBER,
		});
		const cookieSet = vi.fn();
		const cookies = { set: cookieSet } as unknown as AstroCookies;

		// Failure path: persistSession throws -> zero cookie queued
		await expect(
			startUserSession(db, undefined, visitor.id, {
				cookies,
				cookieName: "__Host-sbo-session",
				oldSessionId: "old-id",
				revokeSession: vi.fn(async () => {}),
				persistSession: vi.fn(async () => {
					throw new Error("D1 unavailable");
				}),
			}),
		).rejects.toThrow("D1 unavailable");
		expect(cookieSet).not.toHaveBeenCalled();

		// Success path: revoke -> persist -> cookie set with strict attributes
		const order: string[] = [];
		await startUserSession(db, undefined, visitor.id, {
			cookies: {
				set: (...args: unknown[]) => {
					order.push("cookie");
					cookieSet(...args);
				},
			} as unknown as AstroCookies,
			cookieName: "__Host-sbo-session",
			oldSessionId: "old-id",
			revokeSession: async () => {
				order.push("revoke");
			},
			persistSession: async () => {
				order.push("persist");
			},
		});
		expect(order).toEqual(["revoke", "persist", "cookie"]);
		expect(cookieSet).toHaveBeenCalledWith(
			"__Host-sbo-session",
			expect.any(String),
			expect.objectContaining({
				httpOnly: true,
				secure: true,
				sameSite: "lax",
				path: "/",
			}),
		);
	});

	it("requires explicit Subscriber-level permission on private plugin routes for visitor callers", async () => {
		const handlePluginApiRoute = vi.fn(async () => ({ success: true, data: { ok: true } }));
		const runtimeDefaultPrivate = {
			getPluginRouteMeta: () => ({ public: false }),
			handlePluginApiRoute,
		};
		const deniedDefault = await dispatchPluginApiRequest({
			runtime: runtimeDefaultPrivate,
			pluginId: "board",
			path: "/admin-action",
			request: new Request(
				"https://community.siteboulder.com/_emdash/api/plugins/board/admin-action",
				{
					method: "POST",
					headers: { "X-EmDash-Request": "1" },
				},
			),
			user: { id: "u1", email: "m@example.com", name: "M", role: Role.SUBSCRIBER },
			authKind: "visitor",
		});
		expect(deniedDefault.status).toBe(403);
		expect(handlePluginApiRoute).not.toHaveBeenCalled();

		const runtimeMemberRoute = {
			getPluginRouteMeta: () => ({ public: false, permission: "content:read" }),
			handlePluginApiRoute,
		};
		const allowedMember = await dispatchPluginApiRequest({
			runtime: runtimeMemberRoute,
			pluginId: "board",
			path: "/posts",
			request: new Request("https://community.siteboulder.com/_emdash/api/plugins/board/posts", {
				method: "POST",
				headers: { "X-EmDash-Request": "1" },
			}),
			user: { id: "u1", email: "m@example.com", name: "M", role: Role.SUBSCRIBER },
			authKind: "visitor",
		});
		expect(allowedMember.status).toBe(200);
		expect(handlePluginApiRoute).toHaveBeenCalledTimes(1);
	});

	it("does not charge site-global rate limit when a single client is already rejected by per-IP cap", async () => {
		const r1 = await checkRateLimitWithFallback(db, "203.0.113.10", "signup", 1, 60, {
			siteGlobalMax: 2,
		});
		expect(r1.allowed).toBe(true);

		// Abusive client floods 5 more requests — all rejected at per-IP cap, zero global charge
		for (let i = 0; i < 5; i++) {
			const blocked = await checkRateLimitWithFallback(db, "203.0.113.10", "signup", 1, 60, {
				siteGlobalMax: 2,
			});
			expect(blocked.allowed).toBe(false);
		}

		// A legitimate second client must still succeed under the site-global cap (2)
		const otherClient = await checkRateLimitWithFallback(db, "198.51.100.20", "signup", 1, 60, {
			siteGlobalMax: 2,
		});
		expect(otherClient.allowed).toBe(true);
	});

	it("blocks authored imports of virtual:emdash/visitor-auth and the configured entrypoint in Vite", () => {
		const viteConfig = createViteConfig(
			{
				serializableConfig: {
					visitorAuth: {
						entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
						publicOrigin: "https://community.siteboulder.com",
					},
				} as never,
				resolvedConfig: {
					database: { type: "sqlite", entrypoint: "sqlite", config: {} },
					visitorAuth: {
						entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
						publicOrigin: "https://community.siteboulder.com",
					},
				} as never,
				pluginDescriptors: [],
				astroConfig: { root: new URL("file:///site/") } as AstroConfig,
			},
			"build",
		);
		const plugins = (viteConfig.plugins ?? []) as Array<{
			name?: string;
			resolveId?: (id: string, importer?: string) => unknown;
		}>;
		const emdashPlugin = plugins.find((p) => p?.name === "emdash-virtual-modules");
		expect(emdashPlugin?.resolveId).toBeTypeOf("function");

		const coreImporter = fileURLToPath(
			new URL("../../src/astro/middleware/auth.ts", import.meta.url),
		);
		expect(emdashPlugin!.resolveId!("virtual:emdash/visitor-auth", coreImporter)).toBe(
			"\0virtual:emdash/visitor-auth",
		);
		expect(() =>
			emdashPlugin!.resolveId!("virtual:emdash/visitor-auth", "/site/src/pages/index.astro"),
		).toThrow(/restricted to trusted EmDash core modules/);
		expect(() =>
			emdashPlugin!.resolveId!(
				"../siteboulder/visitor-auth-runtime.ts",
				"/site/src/pages/index.astro",
			),
		).toThrow(/cannot be imported by authored source/);
		// Trusted worker boundary under src/siteboulder/ is allowed
		expect(() =>
			emdashPlugin!.resolveId!(
				"./visitor-auth-runtime.ts",
				"/site/src/siteboulder/worker-boundary.ts",
			),
		).not.toThrow();
	});

	it("never accesses Astro's session getter on managed visitor logout and fails closed when hooks are absent", async () => {
		const sessionGetter = vi.fn(() => ({ destroy: vi.fn() }));
		const cookieDelete = vi.fn();
		const context = {
			url: new URL("https://community.siteboulder.com/_emdash/api/auth/logout"),
			cookies: { get: vi.fn(), delete: cookieDelete },
			locals: {
				emdash: {
					config: {
						visitorAuth: {
							entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
							publicOrigin: "https://community.siteboulder.com",
						},
					},
				},
			},
		};
		Object.defineProperty(context, "session", { get: sessionGetter });

		const response = await postLogout(context as unknown as APIContext);
		expect(sessionGetter).not.toHaveBeenCalled();
		// In unit test stubs virtualRevokeSession is undefined -> must fail closed 500 without clearing cookie
		expect(response.status).toBe(500);
		expect(cookieDelete).not.toHaveBeenCalled();
	});
});
