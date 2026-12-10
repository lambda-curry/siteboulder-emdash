import { Role } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { Kysely } from "kysely";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import type { Database } from "../../../src/database/types.js";
import { setupTestDatabase, teardownTestDatabase } from "../../utils/test-db.js";

const { authenticate, getIngressContext, readSessionUserId } = vi.hoisted(() => ({
	authenticate: vi.fn(),
	getIngressContext: vi.fn(),
	readSessionUserId: vi.fn(),
}));

vi.mock("virtual:emdash/auth", () => ({ authenticate }));
vi.mock("virtual:emdash/config", () => ({ default: {} }));
vi.mock("virtual:emdash/visitor-auth", () => ({
	getIngressContext,
	readSessionUserId,
	persistSession: vi.fn(),
	revokeSession: vi.fn(),
	sendAuthEmail: vi.fn(),
	consumeAuthPostBody: vi.fn(),
	getAuthMailGrant: vi.fn(),
	getVisualActionToken: vi.fn(),
	getQueryToken: vi.fn(),
}));
vi.mock("astro:middleware", () => ({
	defineMiddleware: (handler: unknown) => handler,
}));

type AuthMiddlewareModule = typeof import("../../../src/astro/middleware/auth.js");

let onRequest: AuthMiddlewareModule["onRequest"];
let db: Kysely<Database>;

beforeAll(async () => {
	({ onRequest } = await import("../../../src/astro/middleware/auth.js"));
});

beforeEach(async () => {
	vi.stubEnv("DEV", false);
	authenticate.mockReset();
	getIngressContext.mockReset();
	readSessionUserId.mockReset();
	db = await setupTestDatabase();
});

afterEach(async () => {
	vi.unstubAllEnvs();
	vi.restoreAllMocks();
	await teardownTestDatabase(db);
});

describe("visitor auth middleware routing", () => {
	it("returns 403 (not 401) for signed-in visitors on deferred passkey mutations", async () => {
		const adapter = createKyselyAdapter(db);
		const visitor = await adapter.createUser({
			email: "member@example.com",
			name: "Member",
			role: Role.SUBSCRIBER,
		});
		getIngressContext.mockReturnValue({
			ingressPath: "/_emdash/api/auth/passkey/register/options",
			ingressMethod: "POST",
			isReservedIngress: true,
			visitorSessionId: "sess-1",
		});
		readSessionUserId.mockResolvedValue(visitor.id);

		const cases: Array<{ method: string; path: string }> = [
			{ method: "POST", path: "/_emdash/api/auth/passkey/register/options" },
			{ method: "POST", path: "/_emdash/api/auth/passkey/register/verify" },
			{ method: "DELETE", path: "/_emdash/api/auth/passkey/cred-123" },
			{ method: "PATCH", path: "/_emdash/api/auth/passkey/cred-123" },
		];

		for (const testCase of cases) {
			const url = new URL(testCase.path, "https://community.siteboulder.com");
			const next = vi.fn(async () => new Response("should not reach"));
			const res = await onRequest(
				{
					url,
					request: new Request(url, {
						method: testCase.method,
						headers: {
							origin: "https://community.siteboulder.com",
							"x-emdash-request": "1",
						},
					}),
					locals: {
						emdash: {
							db,
							config: {
								auth: {
									type: "siteboulder",
									entrypoint: "test-auth",
									config: { identityMode: "subject" },
								},
								visitorAuth: {
									entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
									publicOrigin: "https://community.siteboulder.com",
								},
							},
						},
					},
				} as unknown as Parameters<AuthMiddlewareModule["onRequest"]>[0],
				next,
			);
			expect(res.status).toBe(403);
			expect(next).not.toHaveBeenCalled();
			expect(authenticate).not.toHaveBeenCalled();
		}
	});

	it("routes non-EmDash Bearer tokens in ingress authorization to external auth instead of returning 401", async () => {
		authenticate.mockResolvedValue({
			subject: "cms-owner-1",
			email: "owner@example.com",
			name: "Owner",
			role: Role.ADMIN,
		});
		getIngressContext.mockReturnValue({
			ingressPath: "/_emdash/api/auth/me",
			ingressMethod: "GET",
			isReservedIngress: true,
			authorization: "Bearer external-cms-oauth-token-value",
		});
		const url = new URL("/_emdash/api/auth/me", "https://community.siteboulder.com");
		const next = vi.fn(async () => new Response("ok", { status: 200 }));
		const res = await onRequest(
			{
				url,
				request: new Request(url, { method: "GET" }),
				locals: {
					emdash: {
						db,
						config: {
							auth: {
								type: "siteboulder",
								entrypoint: "test-auth",
								config: { identityMode: "subject" },
							},
							visitorAuth: {
								entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
								publicOrigin: "https://community.siteboulder.com",
							},
						},
					},
				},
			} as unknown as Parameters<AuthMiddlewareModule["onRequest"]>[0],
			next,
		);
		expect(res.status).toBe(200);
		expect(authenticate).toHaveBeenCalledOnce();
		expect(next).toHaveBeenCalledOnce();
	});
});
