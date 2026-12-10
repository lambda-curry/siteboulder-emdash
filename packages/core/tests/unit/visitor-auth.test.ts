import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
	canSignup,
	completeInvite,
	completeSignup,
	createInvite,
	hashToken,
	requestSignup,
	Role,
	sendMagicLink,
} from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { APIContext, AstroConfig, AstroCookies } from "astro";
import { Kysely, sql } from "kysely";
import { Pool } from "pg";
import { build as viteBuild } from "vite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createViteConfig } from "../../src/astro/integration/vite-config.js";
import { POST as postLogout } from "../../src/astro/routes/api/auth/logout.js";
import { createChallengeStore } from "../../src/auth/challenge-store.js";
import { getVisitorPasskeyConfig } from "../../src/auth/passkey-config.js";
import { checkRateLimitWithFallback, getClientIp } from "../../src/auth/rate-limit.js";
import { startUserSession } from "../../src/auth/start-user-session.js";
import {
	cleanupStalePendingVisitorUser,
	completeVisitorEnrollment,
	isEligibleVisitorUser,
} from "../../src/auth/visitor-auth.js";
import { FailFastPostgresDialect } from "../../src/database/pg-migration-lock.js";
import type { Database } from "../../src/database/types.js";
import { dispatchPluginApiRequest } from "../../src/plugins/http-route-dispatch.js";
import {
	hasPgTestDatabase,
	PG_CONNECTION_STRING,
	setupTestDatabase,
	setupTestPostgresDatabase,
	teardownTestDatabase,
	teardownTestPostgresDatabase,
} from "../utils/test-db.js";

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

	it("blocks authored imports of virtual:emdash/visitor-auth and the configured entrypoint in a real Vite build", async () => {
		const tmpRoot = mkdtempSync(join(tmpdir(), "emdash-visitor-guard-"));
		try {
			mkdirSync(join(tmpRoot, "src/siteboulder"), { recursive: true });
			mkdirSync(join(tmpRoot, "src/pages"), { recursive: true });
			writeFileSync(
				join(tmpRoot, "src/siteboulder/visitor-auth-runtime.ts"),
				'export const getIngressContext = () => ({ visitorSessionId: "secret" });\n',
			);
			writeFileSync(
				join(tmpRoot, "src/siteboulder/worker-boundary.ts"),
				'import { getIngressContext } from "./visitor-auth-runtime.ts";\nexport const boundary = () => getIngressContext();\n',
			);
			writeFileSync(
				join(tmpRoot, "src/pages/relative-leak.ts"),
				'import { getIngressContext } from "../siteboulder/visitor-auth-runtime.ts";\nexport default getIngressContext;\n',
			);
			writeFileSync(
				join(tmpRoot, "src/pages/root-relative-leak.ts"),
				'import { getIngressContext } from "/src/siteboulder/visitor-auth-runtime.ts";\nexport default getIngressContext;\n',
			);
			writeFileSync(
				join(tmpRoot, "src/pages/alias-leak.ts"),
				'import { getIngressContext } from "@sbo/visitor-auth-runtime";\nexport default getIngressContext;\n',
			);
			writeFileSync(
				join(tmpRoot, "src/pages/virtual-leak.ts"),
				'import { getIngressContext } from "virtual:emdash/visitor-auth";\nexport default getIngressContext;\n',
			);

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
					astroConfig: { root: pathToFileURL(`${tmpRoot}/`) } as AstroConfig,
				},
				"build",
			);

			const runBuild = (entry: string) =>
				viteBuild({
					root: tmpRoot,
					logLevel: "silent",
					resolve: {
						alias: {
							"@sbo": join(tmpRoot, "src/siteboulder"),
						},
					},
					plugins: viteConfig.plugins as never,
					build: {
						write: false,
						ssr: true,
						rollupOptions: {
							input: join(tmpRoot, entry),
						},
					},
				});

			// Trusted managed boundary inside src/siteboulder/ builds cleanly
			await expect(runBuild("src/siteboulder/worker-boundary.ts")).resolves.toBeDefined();

			// Trusted EmDash core importer resolving `virtual:emdash/visitor-auth` against a
			// relative entrypoint that omits optional hooks must link and build cleanly.
			const trustedCoreConsumer = fileURLToPath(
				new URL("../../src/astro/middleware/auth.ts", import.meta.url),
			);
			const coreEntryPlugin = {
				name: "test-core-virtual-consumer",
				resolveId(id: string) {
					if (id === "\0test-core-consumer") return trustedCoreConsumer;
					return null;
				},
				load(id: string) {
					if (id === trustedCoreConsumer) {
						return 'import { getIngressContext, sendAuthEmail } from "virtual:emdash/visitor-auth";\nexport const check = () => [typeof getIngressContext, typeof sendAuthEmail];\n';
					}
					return null;
				},
			};
			await expect(
				viteBuild({
					root: tmpRoot,
					logLevel: "silent",
					plugins: [coreEntryPlugin, ...(viteConfig.plugins as never[])],
					build: {
						write: false,
						ssr: true,
						rollupOptions: {
							input: "\0test-core-consumer",
						},
					},
				}),
			).resolves.toBeDefined();

			// All authored import vectors fail in a real Vite build
			await expect(runBuild("src/pages/relative-leak.ts")).rejects.toThrow(
				/cannot be imported by authored source/,
			);
			await expect(runBuild("src/pages/root-relative-leak.ts")).rejects.toThrow(
				/cannot be imported by authored source/,
			);
			await expect(runBuild("src/pages/alias-leak.ts")).rejects.toThrow(
				/cannot be imported by authored source/,
			);
			await expect(runBuild("src/pages/virtual-leak.ts")).rejects.toThrow(
				/restricted to trusted EmDash core modules/,
			);

			// Also verify the guard plugin itself resolves core importers cleanly and rejects sibling packages
			const guardPlugin = (
				(viteConfig.plugins ?? []) as Array<{
					name?: string;
					enforce?: string;
					resolveId?: (id: string, importer?: string) => unknown;
				}>
			).find((p) => p?.name === "emdash-visitor-auth-import-guard");
			expect(guardPlugin?.enforce).toBe("pre");
			const coreImporter = fileURLToPath(
				new URL("../../src/astro/middleware/auth.ts", import.meta.url),
			);
			expect(guardPlugin!.resolveId!("virtual:emdash/visitor-auth", coreImporter)).toBe(
				"\0virtual:emdash/visitor-auth",
			);
			const siblingPackageImporter = fileURLToPath(
				new URL("../../../admin/src/index.ts", import.meta.url),
			);
			expect(() =>
				guardPlugin!.resolveId!("virtual:emdash/visitor-auth", siblingPackageImporter),
			).toThrow(/restricted to trusted EmDash core modules/);

			// When dist/astro/index.mjs is built, verify packaged integration enforces the same boundary
			const distAstroPath = fileURLToPath(new URL("../../dist/astro/index.mjs", import.meta.url));
			if (existsSync(distAstroPath)) {
				const distMod = (await import(pathToFileURL(distAstroPath).href)) as {
					default: (opts: unknown) => {
						hooks: {
							"astro:config:setup": (ctx: {
								config: AstroConfig;
								command: string;
								injectRoute: () => void;
								addMiddleware: () => void;
								updateConfig: (cfg: { vite?: { plugins?: unknown[] } }) => void;
								logger: { info: () => void; warn: () => void; error: () => void };
							}) => Promise<void> | void;
						};
					};
				};
				let packagedPlugins: unknown[] = [];
				const integration = distMod.default({
					database: { type: "sqlite", entrypoint: "sqlite", config: {} },
					visitorAuth: {
						entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
						publicOrigin: "https://community.siteboulder.com",
					},
				});
				await integration.hooks["astro:config:setup"]({
					config: {
						root: pathToFileURL(`${tmpRoot}/`),
						srcDir: pathToFileURL(`${tmpRoot}/src/`),
						base: "/",
						integrations: [],
						image: {},
						security: {},
					} as unknown as AstroConfig,
					command: "build",
					injectRoute: () => {},
					addMiddleware: () => {},
					updateConfig: (cfg) => {
						if (cfg.vite?.plugins) packagedPlugins = cfg.vite.plugins;
					},
					logger: { info: () => {}, warn: () => {}, error: () => {} },
				});
				expect(packagedPlugins.length).toBeGreaterThan(0);
				await expect(
					viteBuild({
						root: tmpRoot,
						logLevel: "silent",
						plugins: packagedPlugins as never,
						build: {
							write: false,
							ssr: true,
							rollupOptions: {
								input: join(tmpRoot, "src/pages/relative-leak.ts"),
							},
						},
					}),
				).rejects.toThrow(/cannot be imported by authored source/);
				const packagedGuard = (
					packagedPlugins as Array<{
						name?: string;
						resolveId?: (id: string, importer?: string) => unknown;
					}>
				).find((p) => p?.name === "emdash-visitor-auth-import-guard");
				expect(() =>
					packagedGuard!.resolveId!("virtual:emdash/visitor-auth", siblingPackageImporter),
				).toThrow(/restricted to trusted EmDash core modules/);
			}
		} finally {
			rmSync(tmpRoot, { recursive: true, force: true });
		}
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

	it("keeps visitor signup and invite enrollment recoverable even when both passkey persistence and compensating delete fail", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		const adapter = createKyselyAdapter(db);
		await adapter.createAllowedDomain("*", Role.SUBSCRIBER);

		// --- 1. Signup double-failure -> same-token retry succeeds ---
		let signupToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					signupToken = payload.token;
				},
			},
			adapter,
			"resumable-signup@example.com",
		);
		expect(signupToken).toBeTruthy();

		const verifiedCred = {
			credentialId: "cred-signup-1",
			publicKey: new Uint8Array([1, 2, 3, 4]),
			algorithm: -7,
			counter: 0,
			deviceType: "multiDevice" as const,
			backedUp: true,
			transports: ["internal"],
		};

		const failingDeletePending = vi.fn(async () => {
			throw new Error("D1 delete unavailable");
		});

		// Both passkey persistence AND compensating delete fail:
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: signupToken,
				tokenType: "email_verify",
				name: "Resumable Member",
				verified: verifiedCred,
				persistPasskey: async () => {
					throw new Error("D1 credential write failed");
				},
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("D1 credential write failed");
		expect(failingDeletePending).toHaveBeenCalledTimes(1);

		// Pending user row cannot authenticate via magic link / session while incomplete
		const pendingSignupUser = await adapter.getUserByEmail("resumable-signup@example.com");
		expect(pendingSignupUser).not.toBeNull();
		expect(await isEligibleVisitorUser(adapter, pendingSignupUser, db)).toBe(false);

		// --- TOCTOU check: pause cleanupStalePendingVisitorUser after its checks,
		// let enrollment finish in between, then resume cleanup -> atomic DELETE must NOT
		// delete the finalized user or its passkey! ---
		let completedSignupUser!: Awaited<ReturnType<typeof completeVisitorEnrollment>>;
		await cleanupStalePendingVisitorUser(db, adapter, "resumable-signup@example.com", async () => {
			completedSignupUser = await completeVisitorEnrollment({
				db,
				adapter,
				token: signupToken,
				tokenType: "email_verify",
				name: "Resumable Member",
				verified: verifiedCred,
			});
		});
		expect(completedSignupUser.id).toBe(pendingSignupUser!.id);
		expect(completedSignupUser.role).toBe(Role.SUBSCRIBER);
		expect(await adapter.getUserByEmail("resumable-signup@example.com")).not.toBeNull();
		expect(await adapter.countCredentialsByUserId(completedSignupUser.id)).toBe(1);
		expect(await isEligibleVisitorUser(adapter, completedSignupUser, db)).toBe(true);

		// Replaying the now-consumed signup token fails closed
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: signupToken,
				tokenType: "email_verify",
				name: "Replay",
				verified: { ...verifiedCred, credentialId: "cred-replay" },
			}),
		).rejects.toThrow(/Invalid or expired/);

		// --- 2. Invite double-failure -> fresh invite succeeds, AND failed finalization
		// marker cleanup never strands the enrolled user ---
		const admin = await adapter.createUser({
			email: "admin-inviter@example.com",
			name: "Admin",
			role: Role.ADMIN,
		});
		let inviteToken1 = "";
		await createInvite(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				sendStructuredEmail: async (payload) => {
					inviteToken1 = payload.token;
				},
			},
			adapter,
			"resumable-invite@example.com",
			Role.SUBSCRIBER,
			admin.id,
		);

		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: inviteToken1,
				tokenType: "invite",
				name: "Invited Member",
				verified: { ...verifiedCred, credentialId: "cred-invite-1" },
				persistPasskey: async () => {
					throw new Error("D1 credential write failed");
				},
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("D1 credential write failed");

		// Admin issues a fresh invite after cleanupStalePendingVisitorUser -> no USER_EXISTS
		await cleanupStalePendingVisitorUser(db, adapter, "resumable-invite@example.com");
		let inviteToken2 = "";
		await createInvite(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				sendStructuredEmail: async (payload) => {
					inviteToken2 = payload.token;
				},
			},
			adapter,
			"resumable-invite@example.com",
			Role.SUBSCRIBER,
			admin.id,
		);
		expect(inviteToken2).toBeTruthy();

		// Even if clearing the pending marker throws after credential + token commit,
		// the enrolled user is NOT stranded: enrollment succeeds, sign-in eligibility is true,
		// and cleanupStalePendingVisitorUser refuses to delete a user with a passkey.
		const completedInviteUser = await completeVisitorEnrollment({
			db,
			adapter,
			token: inviteToken2,
			tokenType: "invite",
			name: "Invited Member",
			verified: { ...verifiedCred, credentialId: "cred-invite-2" },
			clearPendingMarker: async () => {
				throw new Error("D1 finalization marker clear failed");
			},
		});
		expect(completedInviteUser.role).toBe(Role.SUBSCRIBER);
		expect(await adapter.countCredentialsByUserId(completedInviteUser.id)).toBe(1);
		expect(await isEligibleVisitorUser(adapter, completedInviteUser, db)).toBe(true);
		await cleanupStalePendingVisitorUser(db, adapter, "resumable-invite@example.com");
		expect(await adapter.getUserByEmail("resumable-invite@example.com")).not.toBeNull();

		// --- 3. Interval between savePasskey and consumeToken:
		// If token consumption fails AND credential cleanup also fails, the user has
		// a stored credential with NO consumed-enrollment receipt -> MUST stay INELIGIBLE
		// until a subsequent retry actually consumes the token. ---
		let intervalToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					intervalToken = payload.token;
				},
			},
			adapter,
			"interval-failure@example.com",
		);
		const failingDeleteCredential = vi.fn(async () => {
			throw new Error("D1 credential cleanup unavailable");
		});
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: intervalToken,
				tokenType: "email_verify",
				name: "Interval Member",
				verified: { ...verifiedCred, credentialId: "cred-interval-1" },
				consumeEnrollmentToken: async () => {
					throw new Error("D1 token consume failed");
				},
				deleteUncommittedCredential: failingDeleteCredential,
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("D1 token consume failed");

		const uncommittedUser = await adapter.getUserByEmail("interval-failure@example.com");
		expect(uncommittedUser).not.toBeNull();
		expect(await adapter.countCredentialsByUserId(uncommittedUser!.id)).toBe(1);
		// Must NOT be eligible before durable token consumption receipt exists!
		expect(await isEligibleVisitorUser(adapter, uncommittedUser, db)).toBe(false);

		// Retrying with the unspent token commits the receipt and flips eligibility to true
		const committedUser = await completeVisitorEnrollment({
			db,
			adapter,
			token: intervalToken,
			tokenType: "email_verify",
			name: "Interval Member",
			verified: { ...verifiedCred, credentialId: "cred-interval-1" },
		});
		expect(committedUser.id).toBe(uncommittedUser!.id);
		expect(await isEligibleVisitorUser(adapter, committedUser, db)).toBe(true);

		// --- 4. Abandoned interval failure (dangling credential, no receipt) ->
		// cleanupStalePendingVisitorUser reclaims both row and uncommitted credential
		// so a fresh signup/invite is never stranded. ---
		let abandonedToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					abandonedToken = payload.token;
				},
			},
			adapter,
			"abandoned-interval@example.com",
		);
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: abandonedToken,
				tokenType: "email_verify",
				name: "Abandoned Member",
				verified: { ...verifiedCred, credentialId: "cred-abandoned-1" },
				consumeEnrollmentToken: async () => {
					throw new Error("D1 token consume failed");
				},
				deleteUncommittedCredential: failingDeleteCredential,
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("D1 token consume failed");
		const abandonedUser = await adapter.getUserByEmail("abandoned-interval@example.com");
		expect(abandonedUser).not.toBeNull();
		expect(await isEligibleVisitorUser(adapter, abandonedUser, db)).toBe(false);
		await cleanupStalePendingVisitorUser(db, adapter, "abandoned-interval@example.com");
		expect(await adapter.getUserByEmail("abandoned-interval@example.com")).toBeNull();
		expect(await adapter.getCredentialById("cred-abandoned-1")).toBeNull();

		// --- 5. Interleaved concurrent resume: pause Request A right between
		// guarded resume UPDATE and stale-credential DELETE while Request B
		// commits AND finalizes (clearing users.data and deleting the receipt).
		// Request A must fail closed and leave Request B's credential untouched. ---
		let raceToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					raceToken = payload.token;
				},
			},
			adapter,
			"interleaved-resume@example.com",
		);
		// Seed an uncommitted pending row first
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: raceToken,
				tokenType: "email_verify",
				name: "Race Seed",
				verified: { ...verifiedCred, credentialId: "cred-race-seed" },
				persistPasskey: async () => {
					throw new Error("seed failure");
				},
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("seed failure");

		let raceWinner!: Awaited<ReturnType<typeof completeVisitorEnrollment>>;
		const pausedAdapter = {
			...adapter,
			getCredentialById: async (credentialId: string) => {
				// Runs right after Request A's guarded resume UPDATE and right before
				// Request A's stale-credential DELETE: run Request B to full State C!
				raceWinner = await completeVisitorEnrollment({
					db,
					adapter,
					token: raceToken,
					tokenType: "email_verify",
					name: "Race Winner",
					verified: { ...verifiedCred, credentialId: "cred-race-winner" },
				});
				return adapter.getCredentialById(credentialId);
			},
		};

		await expect(
			completeVisitorEnrollment({
				db,
				adapter: pausedAdapter,
				token: raceToken,
				tokenType: "email_verify",
				name: "Race Loser",
				verified: { ...verifiedCred, credentialId: "cred-race-loser" },
			}),
		).rejects.toThrow(/Invalid or expired/);

		expect(raceWinner.role).toBe(Role.SUBSCRIBER);
		expect(await adapter.getCredentialById("cred-race-winner")).not.toBeNull();
		expect(await adapter.getCredentialById("cred-race-loser")).toBeNull();
		expect(await adapter.countCredentialsByUserId(raceWinner.id)).toBe(1);
		expect(await isEligibleVisitorUser(adapter, raceWinner, db)).toBe(true);

		// --- 6. Interleaved insert-vs-takeover gap: pause Attempt A right BEFORE its
		// credential INSERT while Attempt B takes over and finishes stale-credential
		// cleanup (but has NOT yet inserted its own passkey). Attempt A's attempt-guarded
		// INSERT ... SELECT must insert 0 rows and fail closed so Attempt B finalizes
		// with ONLY Attempt B's passkey attached. ---
		let gapToken = "";
		await requestSignup(
			{
				baseUrl: "https://community.siteboulder.com",
				siteName: "Community",
				allowWildcard: true,
				maxRole: Role.SUBSCRIBER,
				delayWhenUnsent: false,
				sendStructuredEmail: async (payload) => {
					gapToken = payload.token;
				},
			},
			adapter,
			"insert-gap@example.com",
		);
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: gapToken,
				tokenType: "email_verify",
				name: "Gap Seed",
				verified: { ...verifiedCred, credentialId: "cred-gap-seed" },
				persistPasskey: async () => {
					throw new Error("seed failure");
				},
				deletePendingUser: failingDeletePending,
			}),
		).rejects.toThrow("seed failure");

		let releaseWinner!: () => void;
		const winnerHold = new Promise<void>((resolve) => {
			releaseWinner = resolve;
		});
		let winnerReady!: () => void;
		const winnerAtInsert = new Promise<void>((resolve) => {
			winnerReady = resolve;
		});

		let winnerPromise!: Promise<Awaited<ReturnType<typeof completeVisitorEnrollment>>>;
		await expect(
			completeVisitorEnrollment({
				db,
				adapter,
				token: gapToken,
				tokenType: "email_verify",
				name: "Gap Loser",
				verified: { ...verifiedCred, credentialId: "cred-gap-loser" },
				beforePersistPasskey: async () => {
					// Attempt A has passed resume UPDATE + stale-credential DELETE and is
					// about to INSERT its passkey. Start Attempt B and wait until Attempt B
					// has taken over users.data and completed stale-credential cleanup,
					// still holding Attempt B BEFORE inserting cred-gap-winner.
					winnerPromise = completeVisitorEnrollment({
						db,
						adapter,
						token: gapToken,
						tokenType: "email_verify",
						name: "Gap Winner",
						verified: { ...verifiedCred, credentialId: "cred-gap-winner" },
						beforePersistPasskey: async () => {
							winnerReady();
							await winnerHold;
						},
					});
					await winnerAtInsert;
				},
			}),
		).rejects.toThrow(/Invalid or expired/);

		// Attempt A inserted 0 rows; cred-gap-loser must not exist before or after B finishes
		expect(await adapter.getCredentialById("cred-gap-loser")).toBeNull();
		releaseWinner();
		const gapWinner = await winnerPromise;

		const winnerCred = await adapter.getCredentialById("cred-gap-winner");
		expect(winnerCred).not.toBeNull();
		expect([...winnerCred!.publicKey]).toEqual([1, 2, 3, 4]);
		expect(winnerCred!.algorithm).toBe(-7);
		expect(await adapter.getCredentialById("cred-gap-loser")).toBeNull();
		expect(await adapter.countCredentialsByUserId(gapWinner.id)).toBe(1);
		expect(await isEligibleVisitorUser(adapter, gapWinner, db)).toBe(true);
	});
});

describe.skipIf(!hasPgTestDatabase)("visitor auth PostgreSQL concurrency", () => {
	it("preserves a committed receipt against a competing takeover on REPEATABLE READ connections and blocks stale inserts", async () => {
		const pgCtx = await setupTestPostgresDatabase();
		let connA: Kysely<Database> | undefined;
		let connB: Kysely<Database> | undefined;
		try {
			const dbNameResult = await sql<{ db: string }>`SELECT current_database() AS db`.execute(
				pgCtx.db,
			);
			const workerUrl = new URL(PG_CONNECTION_STRING);
			workerUrl.pathname = `/${dbNameResult.rows[0]!.db}`;

			const createRepeatableReadConnection = async () => {
				const conn = new Kysely<Database>({
					dialect: new FailFastPostgresDialect({
						pool: new Pool({
							connectionString: workerUrl.toString(),
							max: 1,
							options: `-c search_path=${pgCtx.schemaName},public`,
						}),
					}),
				});
				await sql`SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ`.execute(
					conn,
				);
				return conn;
			};

			connA = await createRepeatableReadConnection();
			connB = await createRepeatableReadConnection();

			const adapterA = createKyselyAdapter(connA);
			const adapterB = createKyselyAdapter(connB);
			await adapterA.createAllowedDomain("*", Role.SUBSCRIBER);

			const verifiedCred = {
				credentialId: "cred-pg-winner",
				publicKey: new Uint8Array([1, 2, 3, 4]),
				algorithm: -7,
				counter: 0,
				deviceType: "multiDevice" as const,
				backedUp: true,
				transports: ["internal"],
			};

			// --- 1. Two-connection REPEATABLE READ receipt-vs-takeover race ---
			// Issue two valid signup tokens for the same email before creating any user.
			let token1 = "";
			let token2 = "";
			for (const assign of [
				(t: string) => {
					token1 = t;
				},
				(t: string) => {
					token2 = t;
				},
			]) {
				await requestSignup(
					{
						baseUrl: "https://community.siteboulder.com",
						siteName: "Community",
						allowWildcard: true,
						maxRole: Role.SUBSCRIBER,
						delayWhenUnsent: false,
						sendStructuredEmail: async (payload) => {
							assign(payload.token);
						},
					},
					adapterA,
					"pg-repeatable-race@example.com",
				);
			}
			expect(token1).toBeTruthy();
			expect(token2).toBeTruthy();

			// Seed an uncommitted pending row (with cred-pg-winner persisted, token1 still unspent)
			await expect(
				completeVisitorEnrollment({
					db: connA,
					adapter: adapterA,
					token: token1,
					tokenType: "email_verify",
					name: "PG Original",
					verified: verifiedCred,
					consumeEnrollmentToken: async () => {
						throw new Error("pause before receipt");
					},
					deleteUncommittedCredential: async () => {
						throw new Error("keep credential");
					},
					deletePendingUser: async () => {
						throw new Error("keep pending user");
					},
				}),
			).rejects.toThrow("pause before receipt");

			const seededUser = await adapterA.getUserByEmail("pg-repeatable-race@example.com");
			expect(seededUser).not.toBeNull();
			expect(await isEligibleVisitorUser(adapterA, seededUser, connA)).toBe(false);

			// Connection A locks users(id) FOR UPDATE and writes the consumed_visitor_enrollment
			// receipt inside an open transaction. While A holds the lock, Connection B (whose
			// default isolation is REPEATABLE READ) runs completeVisitorEnrollment with token2
			// and blocks on A's FOR UPDATE lock. When A commits, B MUST read the committed
			// receipt at READ COMMITTED and reject takeover instead of overwriting users.data.
			let releaseCommitA!: () => void;
			const holdCommitA = new Promise<void>((resolve) => {
				releaseCommitA = resolve;
			});
			let lockAcquiredA!: () => void;
			const waitLockA = new Promise<void>((resolve) => {
				lockAcquiredA = resolve;
			});

			const txA = connA
				.transaction()
				.setIsolationLevel("read committed")
				.execute(async (trx) => {
					await trx
						.selectFrom("users")
						.select(["id"])
						.where("id", "=", seededUser!.id)
						.forUpdate()
						.executeTakeFirstOrThrow();
					await trx
						.updateTable("auth_tokens")
						.set({
							type: "consumed_visitor_enrollment",
							user_id: seededUser!.id,
							expires_at: "9999-12-31T23:59:59.999Z",
						})
						.where("hash", "=", hashToken(token1))
						.where("type", "=", "email_verify")
						.execute();
					lockAcquiredA();
					await holdCommitA;
				});

			await waitLockA;

			const competingTakeover = completeVisitorEnrollment({
				db: connB,
				adapter: adapterB,
				token: token2,
				tokenType: "email_verify",
				name: "PG Competitor",
				verified: { ...verifiedCred, credentialId: "cred-pg-competitor" },
			});
			// Prevent unhandled rejection if competingTakeover settles before expect()
			competingTakeover.catch(() => {});

			// Wait until Connection B is actively blocked on Connection A's row lock in Postgres
			const deadline = Date.now() + 5_000;
			let waitingOnLock = false;
			while (Date.now() < deadline) {
				const lockCheck = await sql<{ waiting: number }>`
					SELECT COUNT(*)::int AS waiting
					FROM pg_stat_activity
					WHERE datname = current_database()
					  AND wait_event_type = 'Lock'
					  AND query LIKE '%for update%'
				`.execute(pgCtx.db);
				if ((lockCheck.rows[0]?.waiting ?? 0) > 0) {
					waitingOnLock = true;
					break;
				}
				await new Promise((resolve) => setTimeout(resolve, 25));
			}
			expect(waitingOnLock).toBe(true);

			// Commit Connection A's receipt while Connection B is already inside its transaction
			releaseCommitA();
			await txA;

			await expect(competingTakeover).rejects.toThrow(/already exists/);

			// Original user keeps its pending receipt + credential and remains sign-in eligible
			const survivingUser = await adapterA.getUserByEmail("pg-repeatable-race@example.com");
			expect(survivingUser).not.toBeNull();
			expect(await isEligibleVisitorUser(adapterA, survivingUser, connA)).toBe(true);
			expect(await adapterA.getCredentialById("cred-pg-winner")).not.toBeNull();
			expect(await adapterA.getCredentialById("cred-pg-competitor")).toBeNull();
			expect(Number(await adapterA.countCredentialsByUserId(survivingUser!.id))).toBe(1);

			// --- 2. Two-connection PostgreSQL insert-vs-takeover gap ---
			let gapToken = "";
			await requestSignup(
				{
					baseUrl: "https://community.siteboulder.com",
					siteName: "Community",
					allowWildcard: true,
					maxRole: Role.SUBSCRIBER,
					delayWhenUnsent: false,
					sendStructuredEmail: async (payload) => {
						gapToken = payload.token;
					},
				},
				adapterA,
				"pg-insert-gap@example.com",
			);
			await expect(
				completeVisitorEnrollment({
					db: connA,
					adapter: adapterA,
					token: gapToken,
					tokenType: "email_verify",
					name: "PG Gap Seed",
					verified: { ...verifiedCred, credentialId: "cred-pg-gap-seed" },
					persistPasskey: async () => {
						throw new Error("seed failure");
					},
					deletePendingUser: async () => {
						throw new Error("keep pending user");
					},
				}),
			).rejects.toThrow("seed failure");

			let releaseWinner!: () => void;
			const winnerHold = new Promise<void>((resolve) => {
				releaseWinner = resolve;
			});
			let winnerReady!: () => void;
			const winnerAtInsert = new Promise<void>((resolve) => {
				winnerReady = resolve;
			});
			let winnerPromise!: Promise<Awaited<ReturnType<typeof completeVisitorEnrollment>>>;

			await expect(
				completeVisitorEnrollment({
					db: connA,
					adapter: adapterA,
					token: gapToken,
					tokenType: "email_verify",
					name: "PG Gap Loser",
					verified: { ...verifiedCred, credentialId: "cred-pg-gap-loser" },
					beforePersistPasskey: async () => {
						winnerPromise = completeVisitorEnrollment({
							db: connB!,
							adapter: adapterB,
							token: gapToken,
							tokenType: "email_verify",
							name: "PG Gap Winner",
							verified: { ...verifiedCred, credentialId: "cred-pg-gap-winner" },
							beforePersistPasskey: async () => {
								winnerReady();
								await winnerHold;
							},
						});
						await winnerAtInsert;
					},
				}),
			).rejects.toThrow(/Invalid or expired/);

			expect(await adapterA.getCredentialById("cred-pg-gap-loser")).toBeNull();
			releaseWinner();
			const gapWinner = await winnerPromise;
			expect(await adapterA.getCredentialById("cred-pg-gap-winner")).not.toBeNull();
			expect(await adapterA.getCredentialById("cred-pg-gap-loser")).toBeNull();
			expect(Number(await adapterA.countCredentialsByUserId(gapWinner.id))).toBe(1);
			expect(await isEligibleVisitorUser(adapterA, gapWinner, connA)).toBe(true);
		} finally {
			if (connA) await connA.destroy();
			if (connB) await connB.destroy();
			await teardownTestPostgresDatabase(pgCtx);
		}
	}, 30_000);
});
