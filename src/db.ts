// The app's Postgres pool, as much of it as Gatehouse needs, and Gatehouse's own tables.
import { createHash } from "node:crypto";

export interface Queryable {
	query(
		text: string,
		values?: unknown[],
		// biome-ignore lint/suspicious/noExplicitAny: rows are typed where they are read
	): Promise<{ rows: any[]; rowCount: number | null }>;
}

/** A `pg.Pool`, or anything shaped like one. */
export interface PgPool extends Queryable {
	connect(): Promise<Queryable & { release(destroy?: boolean): void }>;
}

export async function transaction<T>(
	db: PgPool,
	fn: (c: Queryable) => Promise<T>,
): Promise<T> {
	const c = await db.connect();
	let broken = false;
	try {
		await c.query("BEGIN");
		const out = await fn(c);
		await c.query("COMMIT");
		return out;
	} catch (e) {
		await c.query("ROLLBACK").catch(() => {
			broken = true;
		});
		throw e;
	} finally {
		c.release(broken);
	}
}

/**
 * Forward only, and never edited once released: add a new one instead.
 *
 * gatehouse_agents is the centre. Credentials point at an agent, so another kind (a long-lived key)
 * can be added later without changing this table or what apps see.
 *
 * gatehouse_oauth holds oidc-provider's records. `id` is the SHA-256 of any id that is a secret
 * (src/adapter.ts). A Grant's id is its agent's id.
 */
const MIGRATIONS: { version: number; name: string; sql: string }[] = [
	{
		version: 1,
		name: "init",
		sql: `
CREATE TABLE gatehouse_agents (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      text NOT NULL,
  name         text NOT NULL,
  access       jsonb NOT NULL,
  client_id    text,
  client_name  text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  connected_at timestamptz,
  last_used_at timestamptz
);
CREATE INDEX gatehouse_agents_user_idx ON gatehouse_agents (user_id);

CREATE TABLE gatehouse_oauth (
  kind        text NOT NULL,
  id          text NOT NULL,
  agent_id    uuid REFERENCES gatehouse_agents (id) ON DELETE CASCADE,
  payload     jsonb NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  consumed_at timestamptz,
  expires_at  timestamptz,
  PRIMARY KEY (kind, id)
);
CREATE INDEX gatehouse_oauth_agent_idx ON gatehouse_oauth (agent_id);
CREATE INDEX gatehouse_oauth_expires_idx ON gatehouse_oauth (expires_at);
`,
	},
];

const checksum = (sql: string) =>
	createHash("sha256").update(sql).digest("hex");

/** Apply pending migrations under a database-wide lock. Refuses a changed migration or a newer database. */
export async function migrate(db: PgPool): Promise<void> {
	await transaction(db, async (c) => {
		await c.query(
			"SELECT pg_advisory_xact_lock(hashtext('gatehouse:migrations'))",
		);
		await c.query(`CREATE TABLE IF NOT EXISTS gatehouse_migrations (
      version    int PRIMARY KEY,
      name       text NOT NULL,
      checksum   text NOT NULL,
      applied_at timestamptz NOT NULL DEFAULT now())`);
		const { rows } = await c.query(
			"SELECT version, checksum FROM gatehouse_migrations",
		);
		const applied = new Map<number, string>(
			rows.map((r) => [r.version, r.checksum]),
		);
		const latest = Math.max(...MIGRATIONS.map((m) => m.version));
		const newest = Math.max(0, ...applied.keys());
		if (newest > latest) {
			throw new Error(
				`gatehouse: the database is at migration ${newest}, newer than this version knows (${latest}). Upgrade the package.`,
			);
		}
		for (const m of MIGRATIONS) {
			const sum = checksum(m.sql);
			const had = applied.get(m.version);
			if (had === undefined) {
				await c.query(m.sql);
				await c.query(
					"INSERT INTO gatehouse_migrations (version, name, checksum) VALUES ($1, $2, $3)",
					[m.version, m.name, sum],
				);
			} else if (had !== sum) {
				throw new Error(
					`gatehouse: migration ${m.version} (${m.name}) changed after it was applied`,
				);
			}
		}
	});
}
