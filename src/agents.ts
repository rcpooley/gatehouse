// Connected agents: who each acts for, its name, and what it may do.

import { sha256 } from "./adapter.ts";
import { type PgPool, type Queryable, transaction } from "./db.ts";
import { type ClientDetails, keepDocument } from "./documents.ts";
import { GatehouseError } from "./errors.ts";

export interface Agent<Access = unknown> {
	id: string;
	/** The app's id for the person this agent acts for. */
	userId: string;
	name: string;
	/** What the agent may do, as the app's `parseAccess` returned it. */
	access: Access;
	/** The app that signed in, as it describes itself (e.g. "Claude Code"). Not verified. */
	clientName: string | null;
	createdAt: Date;
	lastUsedAt: Date | null;
}

export const NAME_MAX = 80;
export const MAX_AGENTS = 50;

const COLS =
	"a.id, a.user_id, a.name, a.access, a.client_name, a.created_at, a.last_used_at";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface Row<Access> {
	id: string;
	user_id: string;
	name: string;
	access: Access;
	client_name: string | null;
	created_at: Date;
	last_used_at: Date | null;
}

const toAgent = <Access>(r: Row<Access>): Agent<Access> => ({
	id: r.id,
	userId: r.user_id,
	name: r.name,
	access: r.access,
	clientName: r.client_name,
	createdAt: r.created_at,
	lastUsedAt: r.last_used_at,
});

export function cleanName(v: unknown): string {
	const name = typeof v === "string" ? v.trim() : "";
	if (
		!name ||
		name.length > NAME_MAX ||
		name.includes("\0") ||
		!name.isWellFormed()
	) {
		throw new GatehouseError(
			400,
			"bad_name",
			`Give the agent a name of 1 to ${NAME_MAX} characters.`,
		);
	}
	return name;
}

export function createAgents<Access>(
	db: PgPool,
	parse: (input: unknown, userId: string) => Promise<Access>,
) {
	const list = async (userId: string): Promise<Agent<Access>[]> => {
		const { rows } = await db.query(
			`SELECT ${COLS} FROM gatehouse_agents a WHERE a.user_id = $1 AND a.connected_at IS NOT NULL ORDER BY a.created_at DESC, a.id`,
			[userId],
		);
		return rows.map(toAgent<Access>);
	};

	const get = async (
		userId: string,
		id: string,
	): Promise<Agent<Access> | null> => {
		if (!UUID.test(id)) return null;
		const { rows } = await db.query(
			`SELECT ${COLS} FROM gatehouse_agents a WHERE a.user_id = $1 AND a.id = $2 AND a.connected_at IS NOT NULL`,
			[userId, id],
		);
		return rows[0] ? toAgent<Access>(rows[0]) : null;
	};

	return {
		/** A person's connected agents, newest first. */
		list,
		/** One of a person's agents, or null. */
		get,

		/** Rename an agent or change what it may do, from its next request on. Null if it isn't theirs. */
		async update(
			userId: string,
			id: string,
			change: { name?: unknown; access?: unknown },
		): Promise<Agent<Access> | null> {
			const name = change.name === undefined ? null : cleanName(change.name);
			const access =
				change.access === undefined
					? null
					: JSON.stringify(await parse(change.access, userId));
			if (!UUID.test(id)) return null;
			await db.query(
				`UPDATE gatehouse_agents SET name = coalesce($3, name), access = coalesce($4::jsonb, access)
          WHERE user_id = $1 AND id = $2`,
				[userId, id, name, access],
			);
			return get(userId, id);
		},

		/** Disconnect an agent: its tokens stop working at once. False if it isn't theirs. */
		async disconnect(userId: string, id: string): Promise<boolean> {
			if (!UUID.test(id)) return false;
			const { rowCount } = await db.query(
				"DELETE FROM gatehouse_agents WHERE user_id = $1 AND id = $2",
				[userId, id],
			);
			return !!rowCount;
		},

		/** Disconnect every agent a person has. Call it when their account is deleted. */
		async disconnectAll(userId: string): Promise<number> {
			const { rowCount } = await db.query(
				"DELETE FROM gatehouse_agents WHERE user_id = $1",
				[userId],
			);
			return rowCount ?? 0;
		},
	};
}

/**
 * Record an approval. The agent stays out of lists until its client has collected a token.
 * A request is answered once: a second answer, even at the same moment, is refused.
 */
export async function createAgent(
	db: PgPool,
	a: {
		requestId: string;
		userId: string;
		name: string;
		access: unknown;
		clientId: string;
		clientName: string | null;
		client: ClientDetails;
	},
): Promise<string> {
	return transaction(db, async (c) => {
		// Undone with the rest of the transaction if the approval is refused below.
		if (!(await claimRequest(c, a.requestId))) throw answered();
		// One approval at a time per person, so two can't both be the last one allowed.
		await c.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
			`gatehouse:agents:${a.userId}`,
		]);
		const { rows: n } = await c.query(
			"SELECT count(*)::int AS n FROM gatehouse_agents WHERE user_id = $1",
			[a.userId],
		);
		if (n[0].n >= MAX_AGENTS) {
			throw new GatehouseError(
				409,
				"too_many_agents",
				`You already have ${MAX_AGENTS} agents. Disconnect one first.`,
			);
		}
		const { rows } = await c.query(
			`INSERT INTO gatehouse_agents (user_id, name, access, client_id, client_name) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			[a.userId, a.name, JSON.stringify(a.access), a.clientId, a.clientName],
		);
		// Someone approved this client, so keep its registration: it will use the same id next time.
		await c.query(
			"UPDATE gatehouse_oauth SET expires_at = NULL WHERE kind = 'Client' AND id = $1",
			[a.clientId],
		);
		await keepDocument(c, a.clientId, a.client);
		return rows[0].id;
	});
}

/** True for the first answer to a waiting sign-in only. */
export async function claimRequest(
	db: Queryable,
	requestId: string,
): Promise<boolean> {
	const { rowCount } = await db.query(
		"UPDATE gatehouse_oauth SET consumed_at = now() WHERE kind = 'Interaction' AND id = $1 AND consumed_at IS NULL",
		[sha256(requestId)],
	);
	return !!rowCount;
}

export const answered = () =>
	new GatehouseError(
		409,
		"answered",
		"This sign-in was already answered. Start again from your agent.",
	);

/** The agent a bearer token belongs to, with its permissions as they are now. */
export async function agentForToken<Access>(
	db: Queryable,
	token: string,
	resource: string,
): Promise<Agent<Access> | null> {
	const { rows } = await db.query(
		`SELECT ${COLS}, a.last_used_at IS NULL OR a.last_used_at < now() - interval '1 minute' AS stale
       FROM gatehouse_oauth o JOIN gatehouse_agents a ON a.id = o.agent_id
      WHERE o.kind = 'AccessToken' AND o.id = $1 AND o.expires_at > now() AND o.payload->>'aud' = $2`,
		[sha256(token), resource],
	);
	const row = rows[0];
	if (!row) return null;
	if (row.stale) {
		// Bookkeeping: a failure here must not refuse a valid request.
		await db
			.query("UPDATE gatehouse_agents SET last_used_at = now() WHERE id = $1", [
				row.id,
			])
			.catch(() => {});
	}
	return toAgent<Access>(row);
}

/** Delete what has expired, approvals nobody collected, and agents whose sign-in has lapsed. */
export async function cleanup(db: Queryable): Promise<void> {
	await db.query("DELETE FROM gatehouse_oauth WHERE expires_at < now()");
	// Replaced refresh tokens are kept a while, so that using one is noticed.
	await db.query(
		"DELETE FROM gatehouse_oauth WHERE kind = 'RefreshToken' AND consumed_at < now() - interval '30 days'",
	);
	await db.query(
		"DELETE FROM gatehouse_agents WHERE connected_at IS NULL AND created_at < now() - interval '1 hour'",
	);
	await db.query(
		`DELETE FROM gatehouse_agents a WHERE a.connected_at < now() - interval '1 hour' AND NOT EXISTS (
       SELECT 1 FROM gatehouse_oauth o WHERE o.agent_id = a.id AND o.kind = 'RefreshToken'
          AND (o.consumed_at IS NULL OR o.consumed_at > now() - interval '1 hour'))`,
	);
}
