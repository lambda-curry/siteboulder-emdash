import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { EmDashConfigurationError } from "../../../src/config/errors.js";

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
vi.mock("virtual:emdash/sandbox-runner", () => ({
	sandboxEnabled: false,
	sandboxBypassed: false,
	createSandboxRunner: null,
}));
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
	it.each([
		{ method: "POST", path: "/_emdash/api/auth/logout", expectJson: true, withIngress: true },
		{ method: "GET", path: "/siteboulder-cms/login", expectJson: false, withIngress: true },
		{ method: "GET", path: "/siteboulder-cms/callback", expectJson: false, withIngress: true },
		{ method: "GET", path: "/siteboulder-auth/magic-link", expectJson: false, withIngress: false },
	])(
		"returns a trusted 500 on runtime initialization failure for $method $path without invoking next() or Astro's session getter",
		async ({ method, path, expectJson, withIngress }) => {
			vi.spyOn(console, "error").mockImplementation(() => {});
			createDialect.mockImplementation(() => {
				throw new EmDashConfigurationError("BINDING_NOT_FOUND", "D1 binding DB not found");
			});
			getIngressContext.mockReturnValue(
				withIngress
					? {
							ingressPath: path,
							ingressMethod: method,
							isReservedIngress: true,
							visitorSessionId: method === "POST" ? "sess-1" : null,
						}
					: undefined,
			);

			const sessionGetter = vi.fn(() => {
				throw new Error("Astro session must not be accessed");
			});
			const next = vi.fn(async () => new Response("should not fall through"));
			const url = new URL(`https://community.siteboulder.com${path}`);
			const context = {
				url,
				request: new Request(url, { method }),
				cookies: {
					get: vi.fn(),
					set: vi.fn(),
					delete: vi.fn(),
					has: vi.fn(),
					headers: () => [],
				},
				locals: {},
				isPrerendered: false,
			};
			Object.defineProperty(context, "session", { get: sessionGetter });

			const response = await onRequest(
				context as unknown as Parameters<CoreMiddlewareModule["onRequest"]>[0],
				next,
			);
			expect(createDialect).toHaveBeenCalled();
			expect(response.status).toBe(500);
			expect(response.headers.get("Cache-Control")).toContain("no-store");
			const bodyText = await response.text();
			expect(bodyText).not.toContain("BINDING_NOT_FOUND");
			if (expectJson) {
				expect(response.headers.get("Content-Type")).toContain("application/json");
				expect(JSON.parse(bodyText)).toMatchObject({
					error: { code: "INTERNAL_ERROR", message: "Internal server error" },
				});
			} else {
				expect(response.headers.get("Content-Type")).toContain("text/plain");
				expect(bodyText).toBe("Internal server error");
			}
			expect(next).not.toHaveBeenCalled();
			expect(sessionGetter).not.toHaveBeenCalled();
		},
	);
});
