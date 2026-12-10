// @vitest-environment jsdom

import { runInThisContext } from "node:vm";

import * as React from "react";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InlinePortableTextEditor } from "../../../src/components/InlinePortableTextEditor.js";
import { renderToolbar } from "../../../src/visual-editing/toolbar.js";
import { EDITORIAL_TOOLBAR_LABELS } from "../../utils/toolbar-labels.js";

const LABELS = {
	publish: "Publish",
	publishing: "Publishing…",
	sessionExpired: "Session expired",
	refreshPage: "Refresh page",
	publishFailed: "Publish failed",
	editMode: "Edit",
	openInAdmin: "Open in admin",
	hideToolbar: "Hide toolbar",
	draft: "Draft",
	published: "Published",
	unpublishedChanges: "Unpublished changes",
	unsaved: "Unsaved",
	saving: "Saving…",
	saved: "Saved",
	saveFailed: "Save failed",
	image: "Image",
	noImageSelected: "No image selected",
	altText: "Alt text",
	altTextPlaceholder: "Describe the image",
	replaceImage: "Replace",
	uploadImage: "Upload",
	removeImage: "Remove",
	mediaLibrary: "Media Library",
	back: "Back",
	loading: "Loading…",
	noImagesFound: "No images found",
	mediaLoadFailed: "Failed to load media",
	uploadingFile: "Uploading {filename}…",
	...EDITORIAL_TOOLBAR_LABELS,
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("toolbar managedHost, _rev propagation, and editorialComments disablement", () => {
	let root: Root | null = null;

	let store = new Map<string, string>();
	beforeEach(() => {
		document.body.innerHTML = "";
		store = new Map<string, string>();
		const memStorage = {
			getItem: (k: string) => store.get(k) ?? null,
			setItem: (k: string, v: string) => {
				store.set(k, String(v));
			},
			removeItem: (k: string) => {
				store.delete(k);
			},
			clear: () => store.clear(),
		};
		Object.defineProperty(globalThis, "localStorage", { value: memStorage, configurable: true });
		Object.defineProperty(globalThis, "IS_REACT_ACT_ENVIRONMENT", {
			value: true,
			configurable: true,
		});
	});

	afterEach(() => {
		if (root) {
			act(() => root!.unmount());
			root = null;
		}
		vi.restoreAllMocks();
	});

	function mountManagedToolbar(bodyHtml: string) {
		const html = renderToolbar({
			editMode: true,
			isPreview: false,
			labels: LABELS,
			hidden: true,
			editorialComments: false,
			managedHost: true,
		});
		const wrapper = document.createElement("div");
		wrapper.innerHTML = bodyHtml + html;
		const scripts = Array.from(wrapper.querySelectorAll("script"), (s) => s.textContent ?? "");
		for (const s of wrapper.querySelectorAll("script")) s.remove();
		document.body.replaceChildren(...wrapper.childNodes);
		for (const scriptText of scripts) runInThisContext(scriptText);
	}

	it("keeps hidden toolbar active despite dismissed flag, omits image upload, sends _rev, and skips editorial comments", async () => {
		localStorage.setItem("emdash-toolbar-dismissed", "1");
		const calls: Array<{ url: string; method: string; body?: string }> = [];

		vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
			const method = init?.method ?? "GET";
			calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
			if (url.endsWith("/_emdash/api/manifest")) {
				return jsonResponse({
					success: true,
					data: {
						collections: {
							post: { fields: { title: { kind: "string" }, hero: { kind: "image" } } },
						},
					},
				});
			}
			if (method === "GET" && url.includes("/_emdash/api/content/post/p1")) {
				return jsonResponse({
					success: true,
					data: { item: { id: "p1", data: { hero: null } }, _rev: "1:t1" },
				});
			}
			if (method === "PUT" && url.includes("/_emdash/api/content/post/p1")) {
				return jsonResponse(
					{ error: { code: "EXISTING_EDITORIAL_DRAFT", message: "Has independent draft" } },
					409,
				);
			}
			return jsonResponse({ success: true, data: {} });
		});

		const saveEvents: Array<Record<string, unknown>> = [];
		document.addEventListener("emdash:save", (e) => {
			saveEvents.push((e as CustomEvent).detail as Record<string, unknown>);
		});
		let commentStartFired = 0;
		document.addEventListener("emdash:editorial-comments-start", () => {
			commentStartFired++;
		});

		const titleRef = JSON.stringify({ collection: "post", id: "p1", field: "title" });
		const heroRef = JSON.stringify({ collection: "post", id: "p1", field: "hero" });
		mountManagedToolbar(`
			<h1 id="t" data-emdash-ref='${titleRef}' data-emdash-rev="1:t0">Old Title</h1>
			<div id="h" data-emdash-ref='${heroRef}' data-emdash-rev="1:t0"><img src="/hero.jpg" alt="" /></div>
		`);

		// Toolbar stayed mounted even though dismissed flag was set, and editorial comments stayed off
		expect(document.getElementById("emdash-toolbar")?.hasAttribute("hidden")).toBe(true);
		expect(commentStartFired).toBe(0);

		// Wait for manifest preload
		await vi.waitFor(() =>
			expect(calls.some((c) => c.url.endsWith("/_emdash/api/manifest"))).toBe(true),
		);

		// Inline text edit sends _rev and emits rich error detail on 409
		const h1 = document.getElementById("t")!;
		act(() => {
			h1.dispatchEvent(new MouseEvent("click", { bubbles: true }));
		});
		await vi.waitFor(() => expect(h1.hasAttribute("data-emdash-editing")).toBe(true));
		h1.textContent = "Edited Title";
		act(() => {
			h1.dispatchEvent(new FocusEvent("blur"));
		});
		await vi.waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));

		const putCall = calls.find((c) => c.method === "PUT")!;
		expect(JSON.parse(putCall.body!)).toEqual({ data: { title: "Edited Title" }, _rev: "1:t0" });
		await vi.waitFor(() =>
			expect(
				saveEvents.some(
					(d) =>
						d.state === "error" &&
						d.status === 409 &&
						d.code === "EXISTING_EDITORIAL_DRAFT" &&
						d.message === "Has independent draft",
				),
			).toBe(true),
		);

		// Image popover omits upload input under managedHost: true and does NOT clobber render-bound _rev on GET
		act(() => {
			document.getElementById("h")!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
		});
		await vi.waitFor(() => expect(document.querySelector(".emdash-img-popover")).not.toBeNull());
		expect(document.querySelector("#emdash-img-upload")).toBeNull();
		expect(document.querySelector('[data-action="browse"]')).not.toBeNull();
		expect(document.getElementById("t")?.getAttribute("data-emdash-rev")).toBe("1:t0");
	});

	it("threads rev and disables editorial comments in InlinePortableTextEditor", async () => {
		let editorialReadyCount = 0;
		document.addEventListener("emdash:editorial-ready", () => {
			editorialReadyCount++;
		});
		const host = document.createElement("div");
		document.body.appendChild(host);
		root = createRoot(host);
		await act(async () => {
			root!.render(
				React.createElement(InlinePortableTextEditor, {
					value: [{ _type: "block", _key: "b1", children: [{ _type: "span", text: "Hello" }] }],
					collection: "post",
					entryId: "p1",
					field: "body",
					rev: "2:t2",
					disableEditorialComments: true,
				}),
			);
		});
		expect(editorialReadyCount).toBe(0);
	});
});
