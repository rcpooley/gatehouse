// oidc-provider's storage, in gatehouse_oauth.
//
// - Tokens, codes and session ids are secrets: only their SHA-256 is stored. The payload repeats the
//   id as `jti`, so that is dropped on write and put back from the value the caller presented.
// - Every credential belongs to an agent (the Grant's id is the agent's id), so deleting the agent
//   deletes them all, and destroying the Grant deletes the agent.
import { createHash } from "node:crypto";
import { type Adapter, type AdapterPayload, errors } from "oidc-provider";
import type { PgPool } from "./db.ts";

/** A client nobody has approved is forgotten after this long: anyone can register one. */
const UNUSED_CLIENT = "1 day";

/**
 * How long a refresh token still works after it was replaced. Sessions on one machine share a
 * sign-in and may refresh at the same moment, and a response can be lost on the way. Past this,
 * using a replaced token means someone may have stolen it, and the agent is disconnected.
 */
export const REFRESH_GRACE_SECONDS = 30;

export const sha256 = (s: string) =>
	createHash("sha256").update(s).digest("hex");

const NOT_SECRET = new Set(["Client", "Grant"]);

export function createAdapter(db: PgPool) {
	return class PostgresAdapter implements Adapter {
		kind: string;
		constructor(kind: string) {
			this.kind = kind;
		}

		key(id: string): string {
			return NOT_SECRET.has(this.kind) ? id : sha256(id);
		}

		async upsert(id: string, payload: AdapterPayload, expiresIn?: number) {
			const { jti: _, ...rest } = payload;
			const stored = NOT_SECRET.has(this.kind) ? payload : rest;
			const agentId = this.kind === "Grant" ? id : (payload.grantId ?? null);
			try {
				await db.query(
					`INSERT INTO gatehouse_oauth (kind, id, agent_id, payload, expires_at)
           VALUES ($1, $2, $3, $4, CASE WHEN $1 = 'Client' THEN now() + $6::interval ELSE now() + make_interval(secs => $5) END)
           ON CONFLICT (kind, id) DO UPDATE SET payload = excluded.payload, expires_at = excluded.expires_at`,
					[
						this.kind,
						this.key(id),
						agentId,
						JSON.stringify(stored),
						expiresIn ?? null,
						UNUSED_CLIENT,
					],
				);
			} catch (e) {
				// The agent was disconnected while this request was running.
				if ((e as { code?: string }).code === "23503") {
					throw new errors.InvalidGrant("the agent was disconnected");
				}
				throw e;
			}
			// The client has its token: the agent is connected, and shows up in lists from here on.
			if (this.kind === "AccessToken") {
				await db.query(
					"UPDATE gatehouse_agents SET connected_at = now() WHERE id = $1 AND connected_at IS NULL",
					[agentId],
				);
			}
		}

		async find(id: string): Promise<AdapterPayload | undefined> {
			const { rows } = await db.query(
				`SELECT payload, extract(epoch FROM consumed_at)::int AS consumed,
                consumed_at > now() - make_interval(secs => $3) AS in_grace
           FROM gatehouse_oauth WHERE kind = $1 AND id = $2 AND (expires_at IS NULL OR expires_at > now())`,
				[this.kind, this.key(id), REFRESH_GRACE_SECONDS],
			);
			const row = rows[0];
			if (!row) return undefined;
			const payload: AdapterPayload = { ...row.payload };
			if (!NOT_SECRET.has(this.kind)) payload.jti = id;
			const used =
				row.consumed !== null &&
				!(this.kind === "RefreshToken" && row.in_grace);
			if (used) payload.consumed = row.consumed;
			return payload;
		}

		async consume(id: string) {
			const { rowCount } = await db.query(
				"UPDATE gatehouse_oauth SET consumed_at = now() WHERE kind = $1 AND id = $2 AND consumed_at IS NULL",
				[this.kind, this.key(id)],
			);
			// Two requests raced for one code: oidc-provider checks before it consumes, so decide here.
			// For a refresh token this is a use within the grace period, which is allowed.
			if (!rowCount && this.kind !== "RefreshToken") {
				throw new errors.InvalidGrant("already used");
			}
		}

		async destroy(id: string) {
			if (this.kind === "Grant") {
				await db.query("DELETE FROM gatehouse_agents WHERE id = $1", [id]);
			} else {
				await db.query(
					"DELETE FROM gatehouse_oauth WHERE kind = $1 AND id = $2",
					[this.kind, this.key(id)],
				);
			}
		}

		async revokeByGrantId(grantId: string) {
			await db.query(
				"DELETE FROM gatehouse_oauth WHERE kind = $1 AND agent_id = $2",
				[this.kind, grantId],
			);
		}

		// Features Gatehouse doesn't turn on: sessions looked up by uid, and the device flow.
		async findByUid() {
			return undefined;
		}
		async findByUserCode() {
			return undefined;
		}
	};
}
