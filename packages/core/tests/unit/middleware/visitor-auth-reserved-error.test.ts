import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const { createDialect, getIngressContext } = vi.hoisted(() => ({
	createDialect: vi.fn(),
	getIngressContext: vi.fn(),
}));

vi.mock("astro:middleware", () => ({
	defineMiddleware: (handler: unknown) => handler,
}));
vi.mock("virtual:emdash/build", () => ({ devServer: false, buildTime: 0 }));
vi.mock("virtual:emdash/config", () => ({
	default: {
		database: { type: "d1", entrypoint: "emdash/db/d1", config: {} },
		visitorAuth: {
			entrypoint: "./src/siteboulder/visitor-auth-runtime.ts",
			publicOrigin: "https://community.siteboulder.com",
		},
	},
}));
vi.mock("virtual:emdash/dialect", () => ({
	createDialect,
	createCoalescingDialect: undefined,
	createRequestScopedDb: undefined,
}));
vi.mock("virtual:emdash/media-providers", () => ({ mediaProviders: [] }));
vi.mock("virtual:emdash/plugins", () => ({ plugins: [] }));
vi.mock("virtual:emdash/rooms", () => ({ createRoomHost: undefined }));
vi.mock("virtual:emdash/sandbox-runner", () => ({}));
vi.mock("virtual:emdash/sandboxed-plugins", () => ({ sandboxedPlugins: [] }));
vi.mock("virtual:emdash/scheduler", () => ({ createScheduler: undefined }));
vi.mock("virtual:emdash/storage", () => ({ createStorage: undefined }));
vi.mock("virtual:emdash/visitor-auth", () => ({
	getIngressContext,
}));

type CoreMiddlewareModule = typeof import("../../../src/astro/middleware.js");

let onRequest: CoreMiddlewareModule["onRequest"];

beforeAll(async () => {
	({ onRequest } = await import("../../../src/astro/middleware.js"));
});

beforeEach(() => {
	createDialect.mockReset();
	getIngressContext.mockReset();
});

afterEach(() => {
	vi.restoreAllMocks();
});

describe("reserved managed route error isolation", () => {
	it("returns a trusted 500 response on runtime initialization failure without invoking next() or Astro's session getter", async () => {
		vi.spyOn(console, "error").mockImplementation(() => {});
		createDialect.mockImplementation(() => {
			throw new Error("D1 binding unavailable");
		});
		getIngressContext.mockReturnValue({
			ingressPath: "/_emdash/api/auth/logout",
			ingressMethod: "POST",
			isReservedIngress: true,
			visitorSessionId: "sess-1",
		});

		const sessionGetter = vi.fn(() => {
			throw new Error("Astro session must not be accessed");
		});
		const next = vi.fn(async () => new Response("should not fall through"));
		const url = new URL("https://community.siteboulder.com/_emdash/api/auth/logout");
		const context = {
			url,
			request: new Request(url, { method: "POST" }),
			cookies: { get: vi.fn(), set: vi.fn(), delete: vi.fn(), has: vi.fn(), headers: () => [] },
			locals: {},
			isPrerendered: false,
		};
		Object.defineProperty(context, "session", { get: sessionGetter });

		const response = await onRequest(
			context as unknown as Parameters<CoreMiddlewareModule["onRequest"]>[0],
			next,
		);
		expect(response.status).toBe(500);
		expect(response.headers.get("Cache-Control")).toContain("no-store");
		expect(next).not.toHaveBeenCalled();
		expect(sessionGetter).not.toHaveBeenCalled();
	});
});
