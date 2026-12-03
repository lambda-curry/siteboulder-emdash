// fork-workflows.mjs -- audits this fork's GitHub Actions workflows against
// .github/fork-workflows.json.
//
//   node .github/scripts/fork-workflows.mjs            files + live GitHub state (needs `gh` auth)
//   node .github/scripts/fork-workflows.mjs --offline  files only
//   node .github/scripts/fork-workflows.mjs --revert   print commands that re-enable every disabled workflow
//
// GitHub keys a workflow's enabled state to its file path, so a new or renamed
// upstream file registers as active the moment it reaches the default branch.
// The audit fails on any workflow file or active workflow the manifest does not
// list, and prints the `gh` commands that bring live state in line with it.

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const WORKFLOW_DIR = ".github/workflows";
const STATES = new Set(["active", "disabled"]);

export function audit({ manifest, files, live }) {
	const errors = [];
	const disable = [];
	const enable = [];
	const entries = manifest.workflows ?? {};

	for (const [path, entry] of Object.entries(entries)) {
		if (!STATES.has(entry?.state)) errors.push(`${path}: state must be "active" or "disabled"`);
		if (typeof entry?.reason !== "string" || entry.reason.trim() === "") {
			errors.push(`${path}: reason is required`);
		}
	}

	const fileSet = new Set(files);
	for (const path of files) {
		if (!entries[path]) {
			errors.push(
				`${path}: workflow file is not in the manifest (new or renamed upstream?). Add it with a state and reason.`,
			);
		}
	}
	for (const path of Object.keys(entries)) {
		if (!fileSet.has(path))
			errors.push(`${path}: listed in the manifest but the file does not exist`);
	}

	if (live) {
		for (const { path, state } of live) {
			const isActive = state === "active";
			const entry = entries[path];
			if (!entry) {
				if (isActive) {
					errors.push(`${path}: active on GitHub but not in the manifest`);
					disable.push(path);
				}
				continue;
			}
			if (entry.state === "disabled" && isActive) {
				errors.push(`${path}: active on GitHub but the manifest says disabled`);
				disable.push(path);
			} else if (entry.state === "active" && !isActive) {
				errors.push(`${path}: ${state} on GitHub but the manifest says active`);
				enable.push(path);
			}
		}
	}

	return { errors, disable, enable };
}

function workflowRef(path) {
	return path.startsWith(`${WORKFLOW_DIR}/`) ? basename(path) : path;
}

export function commands(repo, { disable, enable }) {
	const lines = disable.map((path) => `gh workflow disable ${workflowRef(path)} -R ${repo}`);
	if (disable.length > 0) {
		lines.push(
			`for wf in ${disable.map(workflowRef).join(" ")}; do for status in queued in_progress; do ` +
				`gh run list -R ${repo} --workflow "$wf" --status "$status" --json databaseId --jq '.[].databaseId' | xargs -r -n1 gh run cancel -R ${repo}; ` +
				"done; done",
		);
	}
	for (const path of enable) lines.push(`gh workflow enable ${workflowRef(path)} -R ${repo}`);
	return lines;
}

function workflowFiles() {
	return readdirSync(join(ROOT, WORKFLOW_DIR))
		.filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
		.map((name) => `${WORKFLOW_DIR}/${name}`)
		.toSorted();
}

function liveWorkflows(repo) {
	const out = execFileSync(
		"gh",
		[
			"api",
			`repos/${repo}/actions/workflows`,
			"--paginate",
			"--jq",
			".workflows[] | [.path, .state] | @tsv",
		],
		{ encoding: "utf8" },
	);
	return out
		.split("\n")
		.filter(Boolean)
		.map((line) => {
			const [path, state] = line.split("\t");
			return { path, state };
		});
}

function main(argv) {
	const manifest = JSON.parse(readFileSync(join(ROOT, ".github/fork-workflows.json"), "utf8"));
	const repo = manifest.repository;

	if (argv.includes("--revert")) {
		const disabled = Object.entries(manifest.workflows)
			.filter(([, entry]) => entry.state === "disabled")
			.map(([path]) => path);
		console.log(commands(repo, { disable: [], enable: disabled }).join("\n"));
		return 0;
	}

	const offline = argv.includes("--offline");
	const files = workflowFiles();
	const live = offline ? undefined : liveWorkflows(repo);
	if (live && live.length === 0) {
		console.error(`No workflows returned for ${repo}; refusing to report a clean audit.`);
		return 1;
	}
	const result = audit({ manifest, files, live });

	const active = Object.values(manifest.workflows).filter(
		(entry) => entry.state === "active",
	).length;
	console.log(
		`${files.length} workflow files, ${Object.keys(manifest.workflows).length} manifest entries (${active} active)` +
			(live ? `, ${live.length} workflows on ${repo}` : " (offline: live state not checked)"),
	);
	if (result.errors.length === 0) {
		console.log("Workflow audit clean.");
		return 0;
	}
	for (const error of result.errors) console.error(`::error::${error}`);
	const fix = commands(repo, result);
	if (fix.length > 0) {
		console.error("\nAfter review, bring GitHub in line with the manifest:\n");
		console.error(fix.join("\n"));
	}
	return 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	process.exitCode = main(process.argv.slice(2));
}
