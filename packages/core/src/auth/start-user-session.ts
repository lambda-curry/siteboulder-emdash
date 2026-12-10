import type { AstroCookies } from "astro";
import type { Kysely } from "kysely";

import type { Database } from "../database/types.js";

export interface ManagedVisitorSessionOptions {
	cookies: AstroCookies;
	cookieName: string;
	oldSessionId?: string | null;
	persistSession: (sessionId: string, userId: string) => Promise<void>;
	revokeSession: (sessionId: string) => Promise<void>;
	maxAgeSeconds?: number;
}

const DEFAULT_VISITOR_SESSION_MAX_AGE = 604_800; // 7 days

/**
 * Sign a user in on the request's session, under a new session id.
 *
 * In managed visitor-auth mode (`visitorSession`), both old-session tombstone
 * revocation and new-session durable persistence are awaited BEFORE setting
 * the host-only cookie directly via `cookies.set()`, leaving `AstroSession`
 * untouched so `finalize()` cannot fail into an error page.
 *
 * In standard EmDash passkey mode, `session.regenerate()` issues a new id and
 * removes the old one from the store.
 */
export async function startUserSession(
	db: Kysely<Database>,
	session:
		| { regenerate(): Promise<void>; set(key: "user", value: { id: string }): void }
		| undefined,
	userId: string,
	visitorSession?: ManagedVisitorSessionOptions,
): Promise<void> {
	if (visitorSession) {
		const newSessionId = crypto.randomUUID();
		if (visitorSession.oldSessionId && visitorSession.oldSessionId !== newSessionId) {
			await visitorSession.revokeSession(visitorSession.oldSessionId);
		}
		await visitorSession.persistSession(newSessionId, userId);
		await db
			.updateTable("users")
			.set({ last_login_at: new Date().toISOString() })
			.where("id", "=", userId)
			.execute();
		visitorSession.cookies.set(visitorSession.cookieName, newSessionId, {
			httpOnly: true,
			secure: true,
			sameSite: "lax",
			path: "/",
			maxAge: visitorSession.maxAgeSeconds ?? DEFAULT_VISITOR_SESSION_MAX_AGE,
		});
		return;
	}

	if (!session) {
		throw new Error("Session is unavailable");
	}
	await db
		.updateTable("users")
		.set({ last_login_at: new Date().toISOString() })
		.where("id", "=", userId)
		.execute();
	await session.regenerate();
	session.set("user", { id: userId });
}
