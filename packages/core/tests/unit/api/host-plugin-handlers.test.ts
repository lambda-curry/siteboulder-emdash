import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
	handleHostPluginCheck,
	handleHostPluginInstall,
	handleHostPluginUninstall,
	type HostPluginBundle,
} from "../../../src/api/handlers/host-plugins.js";
import { PluginStorageRepository } from "../../../src/database/repositories/plugin-storage.js";
import type { Database } from "../../../src/database/types.js";
import type { SandboxRunner } from "../../../src/plugins/sandbox/types.js";
import { PluginStateRepository } from "../../../src/plugins/state.js";
import type { ListResult, Storage } from "../../../src/storage/types.js";
import { setupTestDatabase, teardownTestDatabase } from "../../utils/test-db.js";

class MemoryStorage implements Storage {
	files = new Map<string, Uint8Array>();
	async upload(options: { key: string; body: Buffer | Uint8Array | ReadableStream<Uint8Array> }) {
		if (!(options.body instanceof Uint8Array)) throw new Error("Test storage expects bytes");
		this.files.set(options.key, options.body);
		return { key: options.key, url: `memory://${options.key}`, size: options.body.byteLength };
	}
	async download(key: string) {
		const bytes = this.files.get(key);
		if (!bytes) throw new Error(`Missing ${key}`);
		return { body: new Blob([bytes]).stream(), contentType: "text/plain", size: bytes.byteLength };
	}
	async delete(key: string) {
		this.files.delete(key);
	}
	async exists(key: string) {
		return this.files.has(key);
	}
	async list(options?: { prefix?: string }): Promise<ListResult> {
		const keys = [...this.files.keys()].filter((key) => key.startsWith(options?.prefix ?? ""));
		return {
			files: keys.map((key) => ({
				key,
				size: this.files.get(key)!.byteLength,
				lastModified: new Date(),
			})),
		};
	}
	async getSignedUploadUrl() {
		return { url: "memory://", method: "PUT" as const, headers: {}, expiresAt: "" };
	}
	getPublicUrl(key: string) {
		return `memory://${key}`;
	}
}

const runner = { isAvailable: () => true } as unknown as SandboxRunner;

function bundle(
	version: string,
	opts: {
		code?: string;
		adminCode?: string;
		publicRoutes?: string[];
		capabilities?: string[];
		tools?: string[];
		uniqueIndexes?: string[];
	} = {},
): HostPluginBundle {
	const publicRoutes = opts.publicRoutes ?? ["submit"];
	return {
		manifest: {
			id: "inquiries",
			version,
			capabilities: opts.capabilities ?? [],
			allowedHosts: [],
			storage: {
				inquiries: {
					indexes: ["createdAt"],
					...(opts.uniqueIndexes ? { uniqueIndexes: opts.uniqueIndexes } : {}),
				},
			},
			hooks: [],
			routes: [
				...publicRoutes.map((name) => ({ name, public: true })),
				{ name: "list", permission: "content:edit_any" },
			],
			admin: {},
			...(opts.tools
				? {
						mcp: {
							tools: opts.tools.map((name) => ({
								name,
								description: name,
								route: "list",
								permission: "content:edit_any",
								destructive: false,
								inputSchema: { type: "object" },
							})),
						},
					}
				: {}),
		},
		backendCode: opts.code ?? `export default { version: "${version}" };`,
		...(opts.adminCode !== undefined ? { adminCode: opts.adminCode } : {}),
	};
}

describe("host plugin handlers", () => {
	let db: Kysely<Database>;
	let storage: MemoryStorage;
	let states: PluginStateRepository;

	beforeEach(async () => {
		db = await setupTestDatabase();
		storage = new MemoryStorage();
		states = new PluginStateRepository(db);
	});
	afterEach(async () => {
		await teardownTestDatabase(db);
	});

	const install = (b: HostPluginBundle, expectedVersion: string | null) =>
		handleHostPluginInstall(db, storage, runner, b, { expectedVersion });

	it("installs, upgrades, rolls back and uninstalls while keeping plugin data", async () => {
		expect(await install(bundle("1.0.0"), null)).toMatchObject({
			success: true,
			data: { version: "1.0.0", installedVersion: null, changed: true },
		});
		const records = new PluginStorageRepository(db, "inquiries", "inquiries", ["createdAt"]);
		await records.put("a", { name: "Ada" });

		expect(await install(bundle("2.0.0"), "1.0.0")).toMatchObject({
			success: true,
			data: { version: "2.0.0", installedVersion: "1.0.0" },
		});
		expect(await install(bundle("1.0.0"), "2.0.0")).toMatchObject({
			success: true,
			data: { version: "1.0.0", installedVersion: "2.0.0", bundleStored: true },
		});
		expect((await states.get("inquiries"))?.version).toBe("1.0.0");
		expect(await records.get("a")).toEqual({ name: "Ada" });

		const generation = await states.getGeneration();
		const removed = await handleHostPluginUninstall(db, storage, "inquiries", {
			expectedVersion: "1.0.0",
		});
		expect(removed).toMatchObject({ success: true, data: { dataDeleted: false } });
		expect(await states.getGeneration()).toBeGreaterThan(generation);
		expect(await states.get("inquiries")).toBeNull();
		expect([...storage.files.keys()].filter((key) => key.startsWith("host/"))).toEqual([]);
		expect(await records.get("a")).toEqual({ name: "Ada" });
	});

	it("refuses stale expected versions without writing", async () => {
		await install(bundle("1.0.0"), null);
		const generation = await states.getGeneration();

		expect(await install(bundle("2.0.0"), null)).toMatchObject({
			success: false,
			error: { code: "VERSION_CONFLICT", details: { installedVersion: "1.0.0" } },
		});
		expect(
			await handleHostPluginUninstall(db, storage, "inquiries", { expectedVersion: "0.9.0" }),
		).toMatchObject({ success: false, error: { code: "VERSION_CONFLICT" } });
		expect(await states.getGeneration()).toBe(generation);
		expect(storage.files.has("host/inquiries/2.0.0/backend.js")).toBe(false);
	});

	it("keeps each version's bytes immutable and makes an identical reinstall a no-op", async () => {
		await install(bundle("1.0.0"), null);
		const generation = await states.getGeneration();
		expect(await install(bundle("1.0.0"), "1.0.0")).toMatchObject({
			success: true,
			data: { changed: false },
		});
		expect(await install(bundle("1.0.0", { code: "export default {};" }), "1.0.0")).toMatchObject({
			success: false,
			error: { code: "BUNDLE_CONFLICT" },
		});
		expect(await states.getGeneration()).toBe(generation);
	});

	it("reports consent changes from a check without writing anything", async () => {
		await install(bundle("1.0.0", { tools: ["list"] }), null);
		const generation = await states.getGeneration();
		const keys = [...storage.files.keys()];

		const checked = await handleHostPluginCheck(
			db,
			storage,
			bundle("2.0.0", {
				publicRoutes: ["submit", "webhook"],
				capabilities: ["content:read"],
				tools: ["list", "export"],
			}),
			{ expectedVersion: "1.0.0" },
		);
		expect(checked).toMatchObject({
			success: true,
			data: {
				bundleStored: false,
				changes: {
					capabilityChanges: { added: ["content:read"], removed: [] },
					newlyPublicRoutes: ["webhook"],
					mcpToolsChanged: true,
				},
			},
		});
		expect(await states.getGeneration()).toBe(generation);
		expect([...storage.files.keys()]).toEqual(keys);
	});

	it("clears MCP tool consent only when the tool definitions change", async () => {
		await install(bundle("1.0.0", { tools: ["list"] }), null);
		await states.upsert("inquiries", "1.0.0", "active", {
			mcpToolsEnabled: true,
			mcpToolsConsent: "consented",
		});

		await install(bundle("1.1.0", { tools: ["list"] }), "1.0.0");
		expect(await states.get("inquiries")).toMatchObject({
			mcpToolsEnabled: true,
			mcpToolsConsent: "consented",
		});

		await install(bundle("2.0.0", { tools: ["list", "export"] }), "1.1.0");
		expect(await states.get("inquiries")).toMatchObject({
			mcpToolsEnabled: false,
			mcpToolsConsent: null,
		});
	});

	it("explains an invalid manifest and refuses plugin IDs it does not own", async () => {
		const invalid = bundle("1.0.0");
		(invalid.manifest as { capabilities: string[] }).capabilities = ["content:teleport"];
		const result = await handleHostPluginCheck(db, storage, invalid, { expectedVersion: null });
		expect(result).toMatchObject({
			success: false,
			error: {
				code: "INVALID_MANIFEST",
				details: {
					issues: [expect.objectContaining({ path: expect.stringMatching(/^capabilities/) })],
				},
			},
		});

		expect(
			await handleHostPluginCheck(db, storage, bundle("1.0.0"), {
				expectedVersion: null,
				reservedPluginIds: new Set(["inquiries"]),
			}),
		).toMatchObject({ success: false, error: { code: "PLUGIN_ID_CONFLICT" } });

		await states.upsert("inquiries", "1.0.0", "active", { source: "registry" });
		expect(await install(bundle("1.0.0"), "1.0.0")).toMatchObject({
			success: false,
			error: { code: "PLUGIN_ID_CONFLICT" },
		});
	});
	it("destroys nothing when a concurrent upgrade wins the uninstall", async () => {
		await install(bundle("1.0.0"), null);
		const records = new PluginStorageRepository(db, "inquiries", "inquiries", ["createdAt"]);
		await records.put("a", { name: "Ada" });

		const result = await handleHostPluginUninstall(db, storage, "inquiries", {
			expectedVersion: "1.0.0",
			deleteData: true,
			beforeDelete: async () => {
				expect(await install(bundle("2.0.0"), "1.0.0")).toMatchObject({ success: true });
			},
		});

		expect(result).toMatchObject({ success: false, error: { code: "VERSION_CONFLICT" } });
		expect(await states.get("inquiries")).toMatchObject({ version: "2.0.0", status: "active" });
		expect(await records.get("a")).toEqual({ name: "Ada" });
		expect(
			await db
				.selectFrom("_plugin_indexes")
				.select("index_name")
				.where("plugin_id", "=", "inquiries")
				.execute(),
		).not.toEqual([]);
		expect(storage.files.has("host/inquiries/2.0.0/backend.js")).toBe(true);
	});

	it("leaves the plugin active and unchanged when its uninstall lifecycle fails", async () => {
		await install(bundle("1.0.0"), null);
		const generation = await states.getGeneration();

		const result = await handleHostPluginUninstall(db, storage, "inquiries", {
			expectedVersion: "1.0.0",
			deleteData: true,
			beforeDelete: async () => {
				throw new Error("uninstall hook failed");
			},
		});

		expect(result).toMatchObject({ success: false, error: { code: "UNINSTALL_FAILED" } });
		expect(await states.get("inquiries")).toMatchObject({ version: "1.0.0", status: "active" });
		expect(await states.getGeneration()).toBe(generation);
		expect(storage.files.has("host/inquiries/1.0.0/backend.js")).toBe(true);
	});

	it("removes the bundle it stored when it loses the install race, so the version stays installable", async () => {
		let raced = false;
		const upload = storage.upload.bind(storage);
		storage.upload = async (options) => {
			if (!raced) {
				raced = true;
				await states.createActiveIfAbsent("inquiries", "0.9.0", "host");
			}
			return upload(options);
		};

		expect(await install(bundle("1.0.0"), null)).toMatchObject({
			success: false,
			error: { code: "VERSION_CONFLICT" },
		});
		expect(
			[...storage.files.keys()].filter((key) => key.startsWith("host/inquiries/1.0.0/")),
		).toEqual([]);

		await states.delete("inquiries");
		expect(await install(bundle("1.0.0", { code: "export default {};" }), null)).toMatchObject({
			success: true,
		});
	});

	it("reverts to the previous version when the new version's indexes cannot be built", async () => {
		await install(bundle("1.0.0"), null);
		const records = new PluginStorageRepository(db, "inquiries", "inquiries", ["createdAt"]);
		await records.put("a", { email: "same@example.test" });
		await records.put("b", { email: "same@example.test" });

		const result = await install(bundle("2.0.0", { uniqueIndexes: ["email"] }), "1.0.0");

		expect(result).toMatchObject({ success: false, error: { code: "INDEX_SYNC_FAILED" } });
		expect((await states.get("inquiries"))?.version).toBe("1.0.0");
		expect(storage.files.has("host/inquiries/2.0.0/backend.js")).toBe(false);
	});

	it("treats an empty admin bundle like none, so a repeat install is a no-op", async () => {
		await install(bundle("1.0.0", { adminCode: "" }), null);

		expect(await install(bundle("1.0.0", { adminCode: "" }), "1.0.0")).toMatchObject({
			success: true,
			data: { changed: false },
		});
	});
});
