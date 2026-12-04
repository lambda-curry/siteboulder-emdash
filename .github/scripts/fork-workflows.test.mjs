import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { audit, commands } from "./fork-workflows.mjs";

// zsh reserves `status`, so the printed cancel loop must not use it as a variable.
const STATUS_WORD = /\bstatus\b/;

const manifest = {
	workflows: {
		".github/workflows/ci.yml": { state: "active", reason: "tests" },
		".github/workflows/approval.yml": { state: "disabled", reason: "upstream governance" },
	},
};
const files = [".github/workflows/approval.yml", ".github/workflows/ci.yml"];

describe("audit", () => {
	it("is clean when files and live state match the manifest", () => {
		const live = [
			{ path: ".github/workflows/ci.yml", state: "active" },
			{ path: ".github/workflows/approval.yml", state: "disabled_manually" },
		];
		assert.deepEqual(audit({ manifest, files, live }), { errors: [], disable: [], enable: [] });
	});

	it("catches an upstream rename that re-enables a disabled workflow", () => {
		const renamed = [".github/workflows/ci.yml", ".github/workflows/maintainer-approval.yml"];
		const live = [
			{ path: ".github/workflows/ci.yml", state: "active" },
			{ path: ".github/workflows/maintainer-approval.yml", state: "active" },
		];
		const result = audit({ manifest, files: renamed, live });
		assert.deepEqual(result.disable, [".github/workflows/maintainer-approval.yml"]);
		assert.ok(
			result.errors.some((e) =>
				e.startsWith(".github/workflows/maintainer-approval.yml: workflow file"),
			),
		);
		assert.ok(result.errors.some((e) => e.startsWith(".github/workflows/approval.yml: listed")));
	});

	it("catches a new workflow file offline, before it reaches GitHub", () => {
		const result = audit({ manifest, files: [...files, ".github/workflows/new-bot.yml"] });
		assert.equal(result.errors.length, 1);
		assert.ok(
			result.errors[0].startsWith(
				".github/workflows/new-bot.yml: workflow file is not in the manifest",
			),
		);
	});

	it("reports live drift in both directions", () => {
		const live = [
			{ path: ".github/workflows/ci.yml", state: "disabled_manually" },
			{ path: ".github/workflows/approval.yml", state: "active" },
		];
		const result = audit({ manifest, files, live });
		assert.deepEqual(result.disable, [".github/workflows/approval.yml"]);
		assert.deepEqual(result.enable, [".github/workflows/ci.yml"]);
	});

	it("fails an active workflow GitHub knows that has no file, such as a dynamic one", () => {
		const live = [
			{ path: ".github/workflows/ci.yml", state: "active" },
			{ path: "dynamic/github-code-scanning/codeql", state: "active" },
		];
		const result = audit({ manifest, files, live });
		assert.deepEqual(result.disable, ["dynamic/github-code-scanning/codeql"]);
	});

	it("accepts a listed workflow GitHub has not registered yet", () => {
		const live = [{ path: ".github/workflows/ci.yml", state: "active" }];
		assert.deepEqual(audit({ manifest, files, live }).errors, []);
	});

	it("requires a reason for every entry", () => {
		const bad = { workflows: { ".github/workflows/ci.yml": { state: "active", reason: " " } } };
		const result = audit({ manifest: bad, files: [".github/workflows/ci.yml"] });
		assert.deepEqual(result.errors, [".github/workflows/ci.yml: reason is required"]);
	});
});

describe("commands", () => {
	it("cancels stray runs only of the workflows it disables", () => {
		const lines = commands("o/r", {
			disable: [".github/workflows/approval.yml"],
			enable: [".github/workflows/ci.yml"],
		});
		assert.equal(lines[0], "gh workflow disable approval.yml -R o/r");
		assert.ok(lines[1].startsWith("for wf in approval.yml; do"));
		// zsh reserves `status` (read-only), so a loop over it silently cancels nothing there.
		assert.ok(lines[1].includes("for st in queued in_progress; do"));
		assert.ok(!STATUS_WORD.test(lines[1].replace("--status", "")));
		assert.equal(lines[2], "gh workflow enable ci.yml -R o/r");
	});
});
