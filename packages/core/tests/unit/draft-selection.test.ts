import { LiveEntryNotFoundError } from "astro/content/runtime";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("astro:content", async () => {
	const { emdashLoader } = await import("../../src/loader.js");
	const loader = emdashLoader();
	return {
		getLiveCollection: (_name: string, filter: never) => loader.loadCollection!({ filter }),
		getLiveEntry: async (
			_name: string,
			filter: Parameters<NonNullable<typeof loader.loadEntry>>[0]["filter"],
		) => {
			const result = await loader.loadEntry!({ filter });
			if (result === undefined) {
				return {
					entry: undefined,
					error: new LiveEntryNotFoundError(filter.type, filter.id),
				};
			}
			if ("error" in result) return { entry: undefined, error: result.error };
			return { entry: result, error: undefined, cacheHint: result.cacheHint };
		},
	};
});

import { encodeRev } from "../../src/api/rev.js";
import { ContentRepository } from "../../src/database/repositories/content.js";
import { RelationRepository } from "../../src/database/repositories/relation.js";
import { RevisionRepository } from "../../src/database/repositories/revision.js";
import { TaxonomyRepository } from "../../src/database/repositories/taxonomy.js";
import { resetTaxonomyNamesCache } from "../../src/loader.js";
import { getMenu } from "../../src/menus/index.js";
import { __setObjectCacheBackendForTests, cachedQuery } from "../../src/object-cache/index.js";
import { createObjectCache as createMemoryObjectCache } from "../../src/object-cache/memory.js";
import {
	getEditMeta,
	getEmDashCollection,
	getEmDashEntry,
	getEmDashReferences,
} from "../../src/query.js";
import {
	ENTRY_REV,
	runWithContext,
	type DraftSelectionMap,
	type EmDashRequestContext,
} from "../../src/request-context.js";
import { SchemaRegistry } from "../../src/schema/registry.js";
import { createPostFixture } from "../utils/fixtures.js";
import {
	setupForDialectWithCollections,
	teardownForDialect,
	type DialectTestContext,
} from "../utils/test-db.js";

describe("selective draftSelection rendering", () => {
	let ctx: DialectTestContext;
	let contentRepo: ContentRepository;
	let revisionRepo: RevisionRepository;

	beforeEach(async () => {
		ctx = await setupForDialectWithCollections("sqlite");
		contentRepo = new ContentRepository(ctx.db);
		revisionRepo = new RevisionRepository(ctx.db);
		await ctx.db
			.updateTable("_emdash_taxonomy_def_groups")
			.set({ collections: JSON.stringify(["post"]) })
			.where("name", "in", ["category", "tag"])
			.execute();
		resetTaxonomyNamesCache();
		__setObjectCacheBackendForTests(null);
	});

	afterEach(async () => {
		__setObjectCacheBackendForTests(null);
		await teardownForDialect(ctx);
	});

	async function publishedWithDraft(
		slug: string,
		liveTitle: string,
		draftTitle: string,
		draftSlug?: string,
	) {
		const created = await contentRepo.create(
			createPostFixture({ slug, data: { title: liveTitle } }),
		);
		const published = await contentRepo.publish("post", created.id);
		const revision = await revisionRepo.create({
			collection: "post",
			entryId: published.id,
			data: { title: draftTitle, ...(draftSlug ? { _slug: draftSlug } : {}) },
		});
		await contentRepo.setDraftRevision("post", published.id, revision.id);
		const updated = (await contentRepo.findById("post", published.id))!;
		return { item: updated, rev: encodeRev(updated), revisionId: revision.id };
	}

	async function createUnpublishedDraft(slug: string, title: string) {
		const created = await contentRepo.create(
			createPostFixture({ slug, data: { title }, status: "draft" }),
		);
		return { item: created, rev: encodeRev(created), revisionId: null };
	}

	function selectionMap(
		entries: Array<{ collection: string; id: string; liveRevisionId: string | null }>,
	): DraftSelectionMap {
		const outer = new Map<string, Map<string, string | null>>();
		for (const e of entries) {
			const inner = outer.get(e.collection) ?? new Map<string, string | null>();
			inner.set(e.id, e.liveRevisionId);
			outer.set(e.collection, inner);
		}
		return outer;
	}

	function runSelected<T>(
		draftSelection: EmDashRequestContext["draftSelection"],
		editMode: boolean,
		fn: () => Promise<T>,
	) {
		return runWithContext(
			{
				editMode,
				draftSelection,
				managedVisualEditing: true,
				db: ctx.db,
			},
			fn,
		);
	}

	it("merges only included drafts alongside published content and preserves Browse/Edit parity", async () => {
		const includedPublished = await publishedWithDraft("pub-included", "Live 1", "Draft 1");
		await publishedWithDraft("pub-excluded", "Live 2", "Editorial Draft 2");
		const includedNewDraft = await createUnpublishedDraft("new-included", "New Included Draft");
		const unrelatedNewDraft = await createUnpublishedDraft("new-excluded", "Editorial Only Draft");

		const sel = selectionMap([
			{
				collection: "post",
				id: includedPublished.item.id,
				liveRevisionId: includedPublished.item.liveRevisionId ?? null,
			},
			{
				collection: "post",
				id: includedNewDraft.item.id,
				liveRevisionId: null,
			},
		]);

		const browse = await runSelected(sel, false, async () => ({
			list: await getEmDashCollection("post"),
			incPub: await getEmDashEntry("post", "pub-included"),
			excPub: await getEmDashEntry("post", "pub-excluded"),
			incNew: await getEmDashEntry("post", "new-included"),
			excNewBySlug: await getEmDashEntry("post", "new-excluded"),
			excNewById: await getEmDashEntry("post", unrelatedNewDraft.item.id),
		}));

		const edit = await runSelected(sel, true, async () => ({
			list: await getEmDashCollection("post"),
			incPub: await getEmDashEntry("post", "pub-included"),
			excPub: await getEmDashEntry("post", "pub-excluded"),
			incNew: await getEmDashEntry("post", "new-included"),
			excNewBySlug: await getEmDashEntry("post", "new-excluded"),
			excNewById: await getEmDashEntry("post", unrelatedNewDraft.item.id),
		}));

		const titlesOf = (entries: Array<{ id: string; data: unknown }>) =>
			Object.fromEntries(entries.map((e) => [e.id, (e.data as { title?: unknown }).title]));

		const expectedList = {
			"pub-included": "Draft 1",
			"pub-excluded": "Live 2",
			"new-included": "New Included Draft",
		};
		expect(titlesOf(browse.list.entries)).toEqual(expectedList);
		expect(titlesOf(edit.list.entries)).toEqual(expectedList);

		// Included published entry gets staged content + isPreview=true; unselected gets published + isPreview=false
		expect(browse.incPub.entry?.data).toMatchObject({ title: "Draft 1" });
		expect(browse.incPub.isPreview).toBe(true);
		const browseExcEntry = browse.excPub.entry;
		if (!browseExcEntry) throw new Error("Expected browse.excPub.entry");
		expect(browseExcEntry.data).toMatchObject({ title: "Live 2" });
		expect(browse.excPub.isPreview).toBe(false);
		expect("draftRevisionId" in browseExcEntry.data).toBe(false);

		// Unrelated editorial draft is invisible even by ULID in BOTH Browse and Edit modes
		expect(browse.incNew.entry?.data).toMatchObject({ title: "New Included Draft" });
		expect(edit.incNew.entry?.data).toMatchObject({ title: "New Included Draft" });
		expect(browse.excNewBySlug.entry).toBeNull();
		expect(edit.excNewBySlug.entry).toBeNull();
		expect(browse.excNewById.entry).toBeNull();
		expect(edit.excNewById.entry).toBeNull();

		// Edit mode attaches `data-emdash-rev` on selected and unselected published entries alike
		expect(edit.incPub.entry?.edit.title["data-emdash-rev"]).toBe(includedPublished.rev);
		const editExcEntry = edit.excPub.entry;
		if (!editExcEntry) throw new Error("Expected edit.excPub.entry");
		expect(editExcEntry.edit.title["data-emdash-rev"]).toBeTruthy();
		expect("draftRevisionId" in editExcEntry.data).toBe(false);
	});

	it("renders empty draftSelection as published-only even in editMode and preserves SQL pagination", async () => {
		await publishedWithDraft("p1", "Live One", "Hidden Draft One");
		await createUnpublishedDraft("d1", "Hidden Excluded Draft");
		await publishedWithDraft("p2", "Live Two", "Hidden Draft Two");

		const emptyInEdit = await runSelected(selectionMap([]), true, async () => ({
			page1: await getEmDashCollection("post", { limit: 1, orderBy: { slug: "asc" } }),
			entry: await getEmDashEntry("post", "p1"),
			draftOnly: await getEmDashEntry("post", "d1"),
		}));
		expect(emptyInEdit.entry.entry?.data).toMatchObject({ title: "Live One" });
		expect(emptyInEdit.entry.isPreview).toBe(false);
		expect(emptyInEdit.draftOnly.entry).toBeNull();
		expect(emptyInEdit.page1.entries.map((e) => e.id)).toEqual(["p1"]);
		expect(emptyInEdit.page1.hasMore).toBe(true);
		expect(emptyInEdit.page1.nextCursor).toBeTruthy();

		const page2 = await runSelected(selectionMap([]), false, () =>
			getEmDashCollection("post", {
				limit: 1,
				cursor: emptyInEdit.page1.nextCursor,
				orderBy: { slug: "asc" },
			}),
		);
		expect(page2.entries.map((e) => e.id)).toEqual(["p2"]);
		expect(page2.hasMore).toBe(false);
	});

	it("widens taxonomy pivot listing selectively without exposing unrelated drafts", async () => {
		const taxId = "tax_news_0";
		await ctx.db
			.insertInto("taxonomies" as never)
			.values({
				id: taxId,
				name: "category",
				slug: "news",
				label: "News",
				translation_group: taxId,
			} as never)
			.execute();
		const includedNew = await createUnpublishedDraft("tagged-draft", "Included News Draft");
		const unrelatedNew = await createUnpublishedDraft("secret-draft", "Secret Editorial Draft");
		const pub = await publishedWithDraft("pub-news", "Pub News", "Unincluded Draft");
		await new TaxonomyRepository(ctx.db).attachToEntry("post", includedNew.item.id, taxId);
		await new TaxonomyRepository(ctx.db).attachToEntry("post", unrelatedNew.item.id, taxId);
		await new TaxonomyRepository(ctx.db).attachToEntry("post", pub.item.id, taxId);

		const sel = selectionMap([
			{ collection: "post", id: includedNew.item.id, liveRevisionId: null },
		]);
		const res = await runSelected(sel, true, () =>
			getEmDashCollection("post", { where: { category: "news" } }),
		);
		expect(
			Object.fromEntries(res.entries.map((e) => [e.id, (e.data as { title: string }).title])),
		).toEqual({
			"pub-news": "Pub News",
			"tagged-draft": "Included News Draft",
		});
	});

	it("renders follow-up edits in the current shared draft and excludes subsequent unrelated drafts after independent publish", async () => {
		const selected = await publishedWithDraft("old-sel", "Live Sel", "Draft Sel v1", "new-sel");
		await publishedWithDraft("old-unsel", "Live Unsel", "Draft Unsel", "new-unsel");
		const newDraft = await createUnpublishedDraft("brand-new", "Brand New v1");

		const sel = selectionMap([
			{
				collection: "post",
				id: selected.item.id,
				liveRevisionId: selected.item.liveRevisionId ?? null,
			},
			{
				collection: "post",
				id: newDraft.item.id,
				liveRevisionId: null,
			},
		]);

		const initial = await runSelected(sel, false, async () => ({
			selNew: await getEmDashEntry("post", "new-sel"),
			unselNew: await getEmDashEntry("post", "new-unsel"),
		}));
		expect(initial.selNew.entry?.data).toMatchObject({ slug: "new-sel", title: "Draft Sel v1" });
		expect(initial.selNew.isPreview).toBe(true);
		expect(initial.unselNew.entry).toBeNull();

		// Follow-up Admin edit on both entries advances _rev/draftRevisionId while preserving liveRevisionId
		const nextRev = await revisionRepo.create({
			collection: "post",
			entryId: selected.item.id,
			data: { title: "Draft Sel v2 (Admin)", _slug: "new-sel-v2" },
		});
		await contentRepo.setDraftRevision("post", selected.item.id, nextRev.id);
		await contentRepo.update("post", newDraft.item.id, { data: { title: "Brand New v2 (Admin)" } });

		const afterFollowUp = await runSelected(sel, false, async () => ({
			list: await getEmDashCollection("post"),
			selByStagedSlug: await getEmDashEntry("post", "new-sel-v2"),
			brandNew: await getEmDashEntry("post", "brand-new"),
		}));
		expect(afterFollowUp.selByStagedSlug.entry?.data).toMatchObject({
			title: "Draft Sel v2 (Admin)",
		});
		expect(afterFollowUp.brandNew.entry?.data).toMatchObject({ title: "Brand New v2 (Admin)" });
		expect(
			Object.fromEntries(
				afterFollowUp.list.entries.map((e) => [e.id, (e.data as { title: string }).title]),
			),
		).toEqual({
			"new-sel-v2": "Draft Sel v2 (Admin)",
			"old-unsel": "Live Unsel",
			"brand-new": "Brand New v2 (Admin)",
		});

		// Independent native publish clears draft & advances liveRevisionId; a later new draft on that entry stays excluded!
		await contentRepo.publish("post", selected.item.id);
		const unrelatedLaterDraft = await revisionRepo.create({
			collection: "post",
			entryId: selected.item.id,
			data: { title: "Subsequent Unrelated Editorial Draft" },
		});
		await contentRepo.setDraftRevision("post", selected.item.id, unrelatedLaterDraft.id);

		const afterPublishAndNewDraft = await runSelected(sel, true, async () => ({
			list: await getEmDashCollection("post"),
			byNewSlug: await getEmDashEntry("post", "new-sel-v2"),
		}));
		expect(afterPublishAndNewDraft.byNewSlug.entry?.data).toMatchObject({
			title: "Draft Sel v2 (Admin)",
		});
		expect(afterPublishAndNewDraft.byNewSlug.isPreview).toBe(false);
		expect(
			Object.fromEntries(
				afterPublishAndNewDraft.list.entries.map((e) => [
					e.id,
					(e.data as { title: string }).title,
				]),
			),
		).toEqual({
			"new-sel-v2": "Draft Sel v2 (Admin)",
			"old-unsel": "Live Unsel",
			"brand-new": "Brand New v2 (Admin)",
		});
	});

	it("isolates staged references and referenced target drafts under selective mode", async () => {
		const registry = new SchemaRegistry(ctx.db);
		await registry.createCollection({ slug: "pages", label: "Pages", labelSingular: "Page" });
		await registry.createField("pages", { slug: "title", label: "Title", type: "string" });
		await new RelationRepository(ctx.db).create({
			slug: "post_pages",
			parentCollection: "post",
			childCollection: "pages",
			parentLabel: "Posts",
			childLabel: "Pages",
		});
		await registry.createField("post", {
			slug: "pages",
			label: "Pages",
			type: "reference",
			validation: { relation: "post_pages", relationSide: "parent", targetCollection: "pages" },
		});

		const livePage = await contentRepo.publish(
			"pages",
			(await contentRepo.create({ type: "pages", slug: "live-page", data: { title: "Live Page" } }))
				.id,
		);
		const updatedPageRev = await revisionRepo.create({
			collection: "pages",
			entryId: livePage.id,
			data: { title: "Draft Page Included" },
		});
		await contentRepo.setDraftRevision("pages", livePage.id, updatedPageRev.id);
		const updatedPage = (await contentRepo.findById("pages", livePage.id))!;

		const secretDraftPage = await contentRepo.create({
			type: "pages",
			slug: "secret-page",
			data: { title: "Secret Unselected Page" },
			status: "draft",
		});

		const pubPost = await publishedWithDraft("pub-post", "Pub Post", "Ignored Parent Draft");
		await new RelationRepository(ctx.db).addReference(
			"post_pages",
			pubPost.item.translationGroup!,
			livePage.translationGroup!,
		);
		await new RelationRepository(ctx.db).addReference(
			"post_pages",
			pubPost.item.translationGroup!,
			secretDraftPage.translationGroup!,
		);

		// Only the target `updatedPage` is included; the parent `pubPost` and `secretDraftPage` are NOT included.
		const sel = selectionMap([
			{
				collection: "pages",
				id: updatedPage.id,
				liveRevisionId: updatedPage.liveRevisionId ?? null,
			},
		]);

		const res = await runSelected(sel, true, async () => ({
			entryRes: await getEmDashEntry("post", "pub-post", { references: { pages: true } }),
			refsRes: await getEmDashReferences("post", "pub-post", "pages"),
		}));

		const selectedEntry = res.entryRes.entry;
		if (!selectedEntry) throw new Error("Expected res.entryRes.entry");
		expect((selectedEntry.data as { title: string }).title).toBe("Pub Post");
		expect(
			selectedEntry.references?.pages.entries.map((e) => (e.data as { title: string }).title),
		).toEqual(["Draft Page Included"]);
		expect(res.refsRes.entries.map((e) => (e.data as { title: string }).title)).toEqual([
			"Draft Page Included",
		]);
	});

	it("attaches _rev on Portable Text edit metadata and bypasses object cache", async () => {
		const registry = new SchemaRegistry(ctx.db);
		await registry.createField("post", { slug: "body", label: "Body", type: "portableText" });
		const created = await contentRepo.create(
			createPostFixture({
				slug: "pt-post",
				data: {
					title: "PT Title",
					body: [{ _type: "block", _key: "k1", children: [{ _type: "span", text: "Hello" }] }],
				},
			}),
		);
		const pub = await contentRepo.publish("post", created.id);
		const rev = encodeRev(pub);

		__setObjectCacheBackendForTests(createMemoryObjectCache({}));
		let loads = 0;
		// Seed object cache without draftSelection
		await runWithContext({ editMode: false, db: ctx.db }, () =>
			cachedQuery({
				namespace: "content",
				key: "k",
				load: async () => ({ ok: true, value: ++loads }),
				cacheable: (r) => r.ok,
			}),
		);
		const bypassed = await runSelected(selectionMap([]), false, () =>
			cachedQuery({
				namespace: "content",
				key: "k",
				load: async () => ({ ok: true, value: ++loads }),
				cacheable: (r) => r.ok,
			}),
		);
		expect(loads).toBe(2);
		expect(bypassed.ok && bypassed.value).toBe(2);

		const entryRes = await runSelected(selectionMap([]), true, () =>
			getEmDashEntry("post", "pt-post"),
		);
		const ptEntry = entryRes.entry;
		if (!ptEntry) throw new Error("Expected pt-post entry");
		const meta = getEditMeta((ptEntry.data as { body?: unknown }).body);
		expect(meta).toEqual({
			collection: "post",
			id: pub.id,
			field: "body",
			rev,
		});
	});

	it("enforces draftSelection in menu resolution across Browse and Edit modes while preserving legacy editMode fallback", async () => {
		const pubEntry = await publishedWithDraft("pub-menu", "Live Menu", "Draft Menu");
		const includedNew = await createUnpublishedDraft("inc-menu-draft", "Included Draft Link");
		const excludedNew = await createUnpublishedDraft("exc-menu-draft", "Excluded Editorial Link");
		const staleNew = await createUnpublishedDraft("stale-menu-draft", "Stale Lifecycle Draft");
		// Simulate an unexpected live_revision_id change on staleNew using a real revision row
		const staleRev = await revisionRepo.create({
			collection: "post",
			entryId: staleNew.item.id,
			data: { title: "Stale Lifecycle Draft" },
		});
		await ctx.db
			.updateTable("ec_post" as never)
			.set({ live_revision_id: staleRev.id } as never)
			.where("id" as never, "=", staleNew.item.id as never)
			.execute();

		await ctx.db
			.insertInto("_emdash_menus")
			.values({ id: "menu-1", name: "primary", label: "Primary" })
			.execute();
		await ctx.db
			.insertInto("_emdash_menu_items")
			.values([
				{
					id: "mi-pub",
					menu_id: "menu-1",
					sort_order: 0,
					type: "collection",
					reference_collection: "post",
					reference_id: pubEntry.item.translationGroup!,
					label: "Published Item",
				},
				{
					id: "mi-inc",
					menu_id: "menu-1",
					sort_order: 1,
					type: "collection",
					reference_collection: "post",
					reference_id: includedNew.item.translationGroup!,
					label: "Included Draft Item",
				},
				{
					id: "mi-exc",
					menu_id: "menu-1",
					sort_order: 2,
					type: "collection",
					reference_collection: "post",
					reference_id: excludedNew.item.translationGroup!,
					label: "Excluded Draft Item",
				},
				{
					id: "mi-stale",
					menu_id: "menu-1",
					sort_order: 3,
					type: "collection",
					reference_collection: "post",
					reference_id: staleNew.item.translationGroup!,
					label: "Stale Draft Item",
				},
			])
			.execute();

		const sel = selectionMap([
			{ collection: "post", id: includedNew.item.id, liveRevisionId: null },
			{ collection: "post", id: staleNew.item.id, liveRevisionId: null },
		]);

		const browseMenu = await runSelected(sel, false, () => getMenu("primary"));
		const editMenu = await runSelected(sel, true, () => getMenu("primary"));

		expect(browseMenu?.items.map((i) => ({ label: i.label, url: i.url }))).toEqual([
			{ label: "Published Item", url: "/post/pub-menu" },
			{ label: "Included Draft Item", url: "/post/inc-menu-draft" },
		]);
		expect(editMenu?.items.map((i) => ({ label: i.label, url: i.url }))).toEqual([
			{ label: "Published Item", url: "/post/pub-menu" },
			{ label: "Included Draft Item", url: "/post/inc-menu-draft" },
		]);

		// Without draftSelection, native editMode resolves all non-deleted entries
		const legacyEditMenu = await runSelected(undefined, true, () => getMenu("primary"));
		expect(legacyEditMenu?.items.map((i) => i.label)).toEqual([
			"Published Item",
			"Included Draft Item",
			"Excluded Draft Item",
			"Stale Draft Item",
		]);
	});

	it("prefers a selected draft staged slug over an unselected published row and over a selected row whose draft moved away", async () => {
		const registry = new SchemaRegistry(ctx.db);
		await new RelationRepository(ctx.db).create({
			slug: "related_posts",
			parentCollection: "post",
			childCollection: "post",
			parentLabel: "Related",
			childLabel: "Posts",
		});
		await registry.createField("post", {
			slug: "related_posts",
			label: "Related posts",
			type: "reference",
			validation: { relation: "related_posts", relationSide: "parent", targetCollection: "post" },
		});

		const selectedA = await publishedWithDraft("slug-a", "Live A", "Draft A at B", "slug-b");
		const unselectedB = await publishedWithDraft("slug-b", "Live B", "Unselected Draft B");
		const selectedA2 = await publishedWithDraft("slug-a2", "Live A2", "Draft A2 at B2", "slug-b2");
		const selectedB2 = await publishedWithDraft("slug-b2", "Live B2", "Moved B2", "slug-b2-moved");
		const selectedB3 = await publishedWithDraft("slug-b3", "Live B3", "Stayed B3", "slug-b3");

		const relationRepo = new RelationRepository(ctx.db);
		await relationRepo.addReference(
			"related_posts",
			selectedA.item.translationGroup!,
			unselectedB.item.translationGroup!,
		);
		await relationRepo.addReference(
			"related_posts",
			selectedA2.item.translationGroup!,
			selectedB3.item.translationGroup!,
		);
		await relationRepo.addReference(
			"related_posts",
			selectedB2.item.translationGroup!,
			unselectedB.item.translationGroup!,
		);

		const sel = selectionMap([
			{
				collection: "post",
				id: selectedA.item.id,
				liveRevisionId: selectedA.item.liveRevisionId ?? null,
			},
			{
				collection: "post",
				id: selectedA2.item.id,
				liveRevisionId: selectedA2.item.liveRevisionId ?? null,
			},
			{
				collection: "post",
				id: selectedB2.item.id,
				liveRevisionId: selectedB2.item.liveRevisionId ?? null,
			},
			{
				collection: "post",
				id: selectedB3.item.id,
				liveRevisionId: selectedB3.item.liveRevisionId ?? null,
			},
		]);

		const res = await runSelected(sel, true, async () => ({
			bySlugB: await getEmDashEntry("post", "slug-b"),
			refsBySlugB: await getEmDashReferences("post", "slug-b", "related_posts"),
			bySlugB2: await getEmDashEntry("post", "slug-b2"),
			refsBySlugB2: await getEmDashReferences("post", "slug-b2", "related_posts"),
			bySlugB3: await getEmDashEntry("post", "slug-b3"),
		}));

		expect(res.bySlugB.entry?.data).toMatchObject({ id: selectedA.item.id, title: "Draft A at B" });
		expect(res.bySlugB.isPreview).toBe(true);
		expect(
			res.refsBySlugB.entries.map((e) => (e.data as { id?: string; title?: string }).title),
		).toEqual(["Live B"]);
		expect(res.bySlugB2.entry?.data).toMatchObject({
			id: selectedA2.item.id,
			title: "Draft A2 at B2",
		});
		expect(res.bySlugB2.isPreview).toBe(true);
		expect(
			res.refsBySlugB2.entries.map((e) => (e.data as { id?: string; title?: string }).title),
		).toEqual(["Stayed B3"]);
		expect(res.bySlugB3.entry?.data).toMatchObject({ id: selectedB3.item.id, title: "Stayed B3" });
	});

	it("preserves the first read _rev when another draft write advances draft_revision_id before the revision read", async () => {
		const pub = await publishedWithDraft("race-post", "Live Race", "Draft 1");
		const { emdashLoader } = await import("../../src/loader.js");
		const astroContent = await import("astro:content");
		const origGetLiveEntry = astroContent.getLiveEntry;

		let raceTriggered = false;
		const spy = vi
			.spyOn(astroContent, "getLiveEntry")
			.mockImplementation(async (name: string, filter: Record<string, unknown>) => {
				if (!raceTriggered && filter?.revisionId === pub.revisionId) {
					raceTriggered = true;
					const rev2 = await revisionRepo.create({
						collection: "post",
						entryId: pub.item.id,
						data: { title: "Draft 2" },
					});
					await contentRepo.setDraftRevision("post", pub.item.id, rev2.id);
				}
				return origGetLiveEntry(name as never, filter as never);
			});

		try {
			const res = await runWithContext({ editMode: true, db: ctx.db }, async () => {
				const entryRes = await getEmDashEntry("post", pub.item.id);
				const staleRevEntry = await emdashLoader().loadEntry!({
					filter: { type: "post", id: pub.item.id, revisionId: pub.revisionId } as never,
				});
				return { staleRevEntry, entryRes };
			});

			expect(raceTriggered).toBe(true);
			const updated = (await contentRepo.findById("post", pub.item.id))!;
			const rev2 = encodeRev(updated);
			expect(rev2).not.toBe(pub.rev);

			expect(res.entryRes.entry?.data).toMatchObject({ title: "Draft 1" });
			expect(res.entryRes.entry?.edit.title["data-emdash-rev"]).toBe(pub.rev);
			expect(
				Object.getOwnPropertyDescriptor(
					(res.staleRevEntry as { data: Record<string, unknown> }).data,
					ENTRY_REV,
				),
			).toBeUndefined();
		} finally {
			spy.mockRestore();
		}
	});
});
