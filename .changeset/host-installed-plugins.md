---
"emdash": minor
---

Adds `hostPlugins`, which lets a platform that hosts EmDash sites install, update, roll back and remove sandboxed plugins at runtime without rebuilding the site.

With `hostPlugins: true` and a `sandboxRunner`, server code can call `locals.emdash.installHostPlugin(bundle, expectedVersion)` with a plugin CLI build (`manifest.json` and `plugin.mjs` as `backendCode`). EmDash validates the manifest, stores the bundle in site storage, records the plugin state and loads it in the sandbox like a registry install. Other workers pick it up on their next plugin route, MCP or admin request. `checkHostPlugin()` reports the same validation and the capability, public-route and MCP tool changes without writing anything, and `uninstallHostPlugin()` removes the plugin while keeping its stored data unless `deleteData` is set.

Every write is conditional on the version the caller expects to be installed, and a version's bytes cannot change once stored. A bundle that fails to load, or whose storage indexes cannot be built, is rolled back to the previous version and its indexes (`PLUGIN_LOAD_FAILED`, `INDEX_SYNC_FAILED`). An uninstall that loses to a concurrent change destroys no data. Host plugins appear in the admin plugin list without update or uninstall actions.

Marketplace and registry sites also reload runtime-installed plugins before reading plugin MCP tools and the admin manifest, and a bundle whose manifest no longer validates now logs the validation issues instead of only reporting it as missing.
