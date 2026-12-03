/**
 * Host plugin handlers
 *
 * Install, check and uninstall sandboxed plugins supplied by the hosting
 * application rather than fetched from a catalog. The host is trusted to
 * vouch for the bundle; EmDash still validates the manifest, enforces
 * plugin ID reservations and keeps each `(id, version)` immutable.
 *
 * Writes are conditional on the version the caller expects to be
 * installed, so a host can serialize changes without a separate lock.
 */

import type { Kysely } from "kysely";

import { OptionsRepository } from "../../database/repositories/options.js";
import type { Database } from "../../database/types.js";
import { validatePluginIdentifier } from "../../database/validate.js";
import { pluginManifestSchema, reconcileManifestAccess } from "../../plugins/manifest-schema.js";
import type { SandboxRunner } from "../../plugins/sandbox/types.js";
import { PluginStateRepository } from "../../plugins/state.js";
import type { PluginState } from "../../plugins/state.js";
import {
	removeAllPluginIndexes,
	syncDeclaredStorageIndexes,
} from "../../plugins/storage-indexes.js";
import type { PluginManifest } from "../../plugins/types.js";
import type { Storage } from "../../storage/types.js";
import type { ApiResult } from "../types.js";
import {
	diffCapabilities,
	diffRouteVisibility,
	loadBundleFromR2,
	storeBundleInR2,
} from "./marketplace.js";

const SOURCE = "host";
const VERSION_PATTERN = /^[a-z0-9][a-z0-9._+-]*$/i;
const MAX_ISSUES = 20;

export interface HostPluginBundle {
	/** Unvalidated manifest object, as built by the plugin CLI. */
	manifest: unknown;
	backendCode: string;
	adminCode?: string;
}

export interface HostPluginOptions {
	/** The version the host expects to be installed now, or null for none. */
	expectedVersion: string | null;
	/** IDs owned by configured or build-time sandboxed plugins. */
	reservedPluginIds?: ReadonlySet<string>;
	/** Receives the state an install replaced, so a caller can roll back to exactly it. */
	observePrevious?: (state: PluginState | null) => void;
}

export interface HostPluginChanges {
	capabilityChanges: { added: string[]; removed: string[] };
	newlyPublicRoutes: string[];
	mcpToolsChanged: boolean;
}

export interface HostPluginCheckResult {
	pluginId: string;
	version: string;
	installedVersion: string | null;
	/** True when identical bytes for this version are already stored. */
	bundleStored: boolean;
	changes: HostPluginChanges;
}

export interface HostPluginInstallResult extends HostPluginCheckResult {
	/** False when the expected version was already installed with identical bytes. */
	changed: boolean;
	/** Plugin state generation after the write, as a decimal string. */
	generation: string;
}

export interface HostPluginUninstallResult {
	pluginId: string;
	dataDeleted: boolean;
	generation: string;
}

interface Prepared {
	manifest: PluginManifest;
	existing: PluginState | null;
	adminCode: string | undefined;
	result: HostPluginCheckResult;
}

function failure(code: string, message: string, details?: Record<string, unknown>) {
	return {
		success: false as const,
		error: { code, message, ...(details ? { details } : {}) },
	};
}

function sortedTools(manifest: PluginManifest | undefined) {
	return [...(manifest?.mcp?.tools ?? [])].toSorted((a, b) => a.name.localeCompare(b.name));
}

async function readText(storage: Storage, key: string): Promise<string | undefined> {
	try {
		return await new Response((await storage.download(key)).body).text();
	} catch {
		return undefined;
	}
}

/** The exact stored bytes for a version, compared as written rather than as re-parsed. */
async function readStoredBundle(storage: Storage, pluginId: string, version: string) {
	const prefix = `${SOURCE}/${pluginId}/${version}`;
	const [manifest, backendCode, adminCode] = await Promise.all([
		readText(storage, `${prefix}/manifest.json`),
		readText(storage, `${prefix}/backend.js`),
		readText(storage, `${prefix}/admin.js`),
	]);
	if (manifest === undefined && backendCode === undefined) return null;
	return { manifest, backendCode, adminCode };
}

async function prepare(
	db: Kysely<Database>,
	storage: Storage | null,
	bundle: HostPluginBundle,
	opts: HostPluginOptions,
): Promise<ApiResult<Prepared>> {
	if (!storage) return failure("STORAGE_NOT_CONFIGURED", "Storage is required for host plugins");
	if (bundle.adminCode === "") bundle = { ...bundle, adminCode: undefined };
	if (
		typeof bundle.backendCode !== "string" ||
		bundle.backendCode.length === 0 ||
		(bundle.adminCode !== undefined && typeof bundle.adminCode !== "string")
	) {
		return failure("INVALID_BUNDLE", "Plugin bundle code is missing or malformed");
	}

	const parsed = pluginManifestSchema.safeParse(bundle.manifest);
	if (!parsed.success) {
		return failure("INVALID_MANIFEST", "Plugin manifest is not valid for this EmDash version", {
			issues: parsed.error.issues.slice(0, MAX_ISSUES).map((issue) => ({
				path: issue.path.join("."),
				message: issue.message,
			})),
		});
	}
	const manifest = reconcileManifestAccess(parsed.data);
	try {
		validatePluginIdentifier(manifest.id, "plugin ID");
	} catch (error) {
		return failure(
			"INVALID_MANIFEST",
			error instanceof Error ? error.message : "Invalid plugin ID",
		);
	}
	if (manifest.version.includes("..") || !VERSION_PATTERN.test(manifest.version)) {
		return failure("INVALID_MANIFEST", "Invalid plugin version");
	}
	if (opts.reservedPluginIds?.has(manifest.id)) {
		return failure(
			"PLUGIN_ID_CONFLICT",
			`A configured plugin already uses the ID "${manifest.id}"`,
		);
	}

	const existing = await new PluginStateRepository(db).get(manifest.id);
	if (existing && existing.source !== SOURCE) {
		return failure(
			"PLUGIN_ID_CONFLICT",
			`Plugin "${manifest.id}" is already installed from ${existing.source}`,
		);
	}
	const installedVersion = existing?.version ?? null;
	if (installedVersion !== opts.expectedVersion) {
		return failure("VERSION_CONFLICT", "The installed plugin version is not the expected one", {
			installedVersion,
		});
	}

	const stored = await readStoredBundle(storage, manifest.id, manifest.version);
	if (
		stored &&
		(stored.backendCode !== bundle.backendCode ||
			stored.adminCode !== bundle.adminCode ||
			stored.manifest !== JSON.stringify(manifest))
	) {
		return failure(
			"BUNDLE_CONFLICT",
			`Different bytes are already stored for ${manifest.id}@${manifest.version}; publish a new version`,
		);
	}

	const previous = existing
		? (await loadBundleFromR2(storage, manifest.id, existing.version, SOURCE))?.manifest
		: undefined;
	return {
		success: true,
		data: {
			manifest,
			existing,
			adminCode: bundle.adminCode,
			result: {
				pluginId: manifest.id,
				version: manifest.version,
				installedVersion,
				bundleStored: stored !== null,
				changes: {
					capabilityChanges: diffCapabilities(previous?.capabilities ?? [], manifest.capabilities),
					newlyPublicRoutes: diffRouteVisibility(previous, manifest).newlyPublic.toSorted(),
					mcpToolsChanged:
						JSON.stringify(sortedTools(previous)) !== JSON.stringify(sortedTools(manifest)),
				},
			},
		},
	};
}

async function checkHostPlugin(
	db: Kysely<Database>,
	storage: Storage | null,
	bundle: HostPluginBundle,
	opts: HostPluginOptions,
): Promise<ApiResult<HostPluginCheckResult>> {
	const prepared = await prepare(db, storage, bundle, opts);
	return prepared.success ? { success: true, data: prepared.data.result } : prepared;
}

async function installHostPlugin(
	db: Kysely<Database>,
	storage: Storage | null,
	sandboxRunner: SandboxRunner | null,
	bundle: HostPluginBundle,
	opts: HostPluginOptions,
): Promise<ApiResult<HostPluginInstallResult>> {
	if (!sandboxRunner?.isAvailable()) {
		return failure("SANDBOX_NOT_AVAILABLE", "A sandbox runner is required for host plugins");
	}
	const prepared = await prepare(db, storage, bundle, opts);
	if (!prepared.success) return prepared;
	const { manifest, existing, adminCode, result } = prepared.data;
	const repo = new PluginStateRepository(db);
	opts.observePrevious?.(existing);
	const removeUnreferencedUpload = async () => {
		if (result.bundleStored || (await repo.get(manifest.id))?.version === manifest.version) return;
		await deleteStoredVersions(storage!, manifest.id, (version) => version === manifest.version);
	};

	if (existing?.version === manifest.version && result.bundleStored) {
		return {
			success: true,
			data: { ...result, changed: false, generation: String(await repo.getGeneration()) },
		};
	}

	if (!result.bundleStored) {
		await storeBundleInR2(
			storage!,
			manifest.id,
			manifest.version,
			{ manifest, backendCode: bundle.backendCode, adminCode },
			SOURCE,
		);
	}

	const written = existing
		? await repo.restoreIfVersion(existing.version, {
				...existing,
				version: manifest.version,
				...(result.changes.mcpToolsChanged
					? { mcpToolsEnabled: false, mcpToolsConsent: null }
					: {}),
			})
		: await repo.createActiveIfAbsent(manifest.id, manifest.version, SOURCE);
	if (!written) {
		await removeUnreferencedUpload();
		return failure("VERSION_CONFLICT", "The plugin changed while it was being installed", {
			installedVersion: (await repo.get(manifest.id))?.version ?? null,
		});
	}

	const synced = await syncDeclaredStorageIndexes(db, [manifest]);
	if (!synced.ok) {
		const reverted = existing
			? await repo.restoreIfVersion(manifest.version, existing)
			: await repo.delete(manifest.id, { version: manifest.version, source: SOURCE });
		if (reverted) {
			const previous = existing
				? (await loadBundleFromR2(storage!, manifest.id, existing.version, SOURCE))?.manifest
				: undefined;
			if (previous) await syncDeclaredStorageIndexes(db, [previous]);
			else if (!existing) await removeAllPluginIndexes(db, manifest.id);
			await removeUnreferencedUpload();
		}
		return failure("INDEX_SYNC_FAILED", "The plugin's storage indexes could not be built", {
			errors: synced.errors.map(({ collection, index, error }) => ({ collection, index, error })),
			reverted,
		});
	}
	return {
		success: true,
		data: {
			...result,
			changed: true,
			generation: String(repo.getLastWrittenGeneration() ?? (await repo.getGeneration())),
		},
	};
}

async function uninstallHostPlugin(
	db: Kysely<Database>,
	storage: Storage | null,
	pluginId: string,
	opts: {
		expectedVersion: string;
		deleteData?: boolean;
		beforeDelete?: () => Promise<void>;
	},
): Promise<ApiResult<HostPluginUninstallResult>> {
	const repo = new PluginStateRepository(db);
	const existing = await repo.get(pluginId);
	if (!existing || existing.source !== SOURCE) {
		return failure("NOT_FOUND", `No host plugin found: ${pluginId}`);
	}
	if (existing.version !== opts.expectedVersion) {
		return failure("VERSION_CONFLICT", "The installed plugin version is not the expected one", {
			installedVersion: existing.version,
		});
	}

	const conflict = async () =>
		failure("VERSION_CONFLICT", "The plugin changed while it was being uninstalled", {
			installedVersion: (await repo.get(pluginId))?.version ?? null,
		});
	// Deactivating the expected version claims the uninstall: nothing is destroyed until
	// the claimed row is deleted, so a concurrent upgrade wins without losing data.
	const claimed = await repo.restoreIfVersion(opts.expectedVersion, {
		...existing,
		status: "inactive",
	});
	if (!claimed) return conflict();
	await opts.beforeDelete?.();
	const deleted = await repo.delete(pluginId, {
		version: opts.expectedVersion,
		source: SOURCE,
		status: "inactive",
	});
	if (!deleted) return conflict();

	// Everything below runs only while no plugin row exists again for this ID.
	const reinstalled = db
		.selectFrom("_plugin_state")
		.select("plugin_id")
		.where("plugin_id", "=", pluginId);
	let dataDeleted = false;
	if (opts.deleteData) {
		await db
			.deleteFrom("_plugin_storage")
			.where("plugin_id", "=", pluginId)
			.where((eb) => eb.not(eb.exists(reinstalled)))
			.execute();
		if (!(await repo.get(pluginId))) {
			await new OptionsRepository(db).deleteByPrefix(`plugin:${pluginId}:`);
			dataDeleted = true;
		}
	}
	if (!(await repo.get(pluginId))) {
		try {
			await removeAllPluginIndexes(db, pluginId);
		} catch {
			// Nothing to drop
		}
	}
	// After the state row: a failed cleanup leaves inert bytes, never an active row without them.
	if (storage) {
		const current = (await repo.get(pluginId))?.version;
		await deleteStoredVersions(storage, pluginId, (version) => version !== current);
	}

	return {
		success: true,
		data: {
			pluginId,
			dataDeleted,
			generation: String(repo.getLastWrittenGeneration() ?? (await repo.getGeneration())),
		},
	};
}

async function deleteStoredVersions(
	storage: Storage,
	pluginId: string,
	matches: (version: string) => boolean,
): Promise<void> {
	const prefix = `${SOURCE}/${pluginId}/`;
	let cursor: string | undefined;
	do {
		const page = await storage.list({ prefix, cursor });
		for (const item of page.files) {
			const version = item.key.slice(prefix.length).split("/")[0];
			if (version && matches(version)) await storage.delete(item.key).catch(() => {});
		}
		cursor = page.nextCursor;
	} while (cursor);
}

async function guarded<T>(
	code: string,
	message: string,
	run: () => Promise<ApiResult<T>>,
): Promise<ApiResult<T>> {
	try {
		return await run();
	} catch (error) {
		console.error(`EmDash: ${message}:`, error);
		return failure(code, message);
	}
}

/** Validate a host plugin bundle against the current site state without writing anything. */
export function handleHostPluginCheck(
	db: Kysely<Database>,
	storage: Storage | null,
	bundle: HostPluginBundle,
	opts: HostPluginOptions,
): Promise<ApiResult<HostPluginCheckResult>> {
	return guarded("CHECK_FAILED", "Failed to check host plugin", () =>
		checkHostPlugin(db, storage, bundle, opts),
	);
}

/**
 * Install, upgrade or downgrade a host plugin to the bundle's version.
 *
 * Upgrading keeps the plugin's status and stored data. MCP tool consent is
 * cleared when the tool definitions change, as for catalog updates.
 */
export function handleHostPluginInstall(
	db: Kysely<Database>,
	storage: Storage | null,
	sandboxRunner: SandboxRunner | null,
	bundle: HostPluginBundle,
	opts: HostPluginOptions,
): Promise<ApiResult<HostPluginInstallResult>> {
	return guarded("INSTALL_FAILED", "Failed to install host plugin", () =>
		installHostPlugin(db, storage, sandboxRunner, bundle, opts),
	);
}

/**
 * Uninstall a host plugin. Its stored data is kept unless `deleteData` is set.
 * Every stored version of the bundle is removed after the state row.
 */
export function handleHostPluginUninstall(
	db: Kysely<Database>,
	storage: Storage | null,
	pluginId: string,
	opts: { expectedVersion: string; deleteData?: boolean; beforeDelete?: () => Promise<void> },
): Promise<ApiResult<HostPluginUninstallResult>> {
	return guarded("UNINSTALL_FAILED", "Failed to uninstall host plugin", () =>
		uninstallHostPlugin(db, storage, pluginId, opts),
	);
}
