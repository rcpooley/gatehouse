import assert from "node:assert/strict";
import { after, afterEach, before, describe, test } from "node:test";
import { cleanup, MAX_AGENTS } from "../src/agents.ts";
import { createGatehouse } from "../src/index.ts";
import {
	Browser,
	Client,
	type Json,
	LOOPBACK,
	resetDb,
	startApp,
	type TestApp,
	whoami,
} from "./helpers.ts";

let app: TestApp;
before(async () => {
	app = await startApp();
});
afterEach(() => {
	assert.deepEqual(app.errors.splice(0), [], "unexpected server errors");
});
after(() => app.close());

const connect = async (user: string, redirect?: string) => {
	const client = new Client(app.origin, redirect);
	const tokens = await client.connect(new Browser(app.origin, user));
	return { client, tokens };
};

describe("discovery", () => {
	test("a request without a token is told where to sign in", async () => {
		const res = await fetch(`${app.origin}/whoami`);
		assert.equal(res.status, 401);
		const url = /resource_metadata="([^"]+)"/.exec(
			res.headers.get("www-authenticate") ?? "",
		)?.[1];
		const meta: Json = await (await fetch(url ?? "")).json();
		assert.equal(meta.resource, `${app.origin}/mcp`);
		assert.deepEqual(meta.authorization_servers, [app.origin]);
	});

	test("the server metadata names only what is offered", async () => {
		const res = await fetch(
			`${app.origin}/.well-known/oauth-authorization-server`,
			{ headers: { "x-forwarded-host": "evil.example" } },
		);
		const meta: Json = await res.json();
		assert.equal(meta.issuer, app.origin);
		assert.equal(meta.authorization_endpoint, `${app.origin}/oauth/authorize`);
		assert.equal(meta.token_endpoint, `${app.origin}/oauth/token`);
		assert.equal(meta.registration_endpoint, `${app.origin}/oauth/register`);
		assert.equal(meta.revocation_endpoint, `${app.origin}/oauth/revoke`);
		assert.equal(meta.client_id_metadata_document_supported, true);
		assert.deepEqual(meta.code_challenge_methods_supported, ["S256"]);
		assert.deepEqual(meta.token_endpoint_auth_methods_supported, ["none"]);
		assert.equal(meta.userinfo_endpoint, undefined);
	});

	test("other probes get a 404, not the app's page", async () => {
		for (const path of [
			"/.well-known/openid-configuration",
			"/.well-known/oauth-authorization-server/mcp",
			"/oauth/nothing",
		]) {
			assert.equal((await fetch(app.origin + path)).status, 404, path);
		}
		assert.equal((await fetch(`${app.origin}/anything`)).status, 200);
	});
});

describe("signing in", () => {
	for (const redirect of [LOOPBACK, "https://client.example/callback"]) {
		test(`${redirect}: approve, use and refresh`, async () => {
			const { client, tokens } = await connect("alice", redirect);
			assert.equal(tokens.expires_in, 3600);
			const me = await whoami(app.origin, tokens.access_token);
			assert.equal(me.status, 200);
			assert.equal(me.body.userId, "alice");
			assert.equal(me.body.name, "My agent");
			assert.equal(me.body.clientName, "Test Agent");
			assert.deepEqual(me.body.access, { may: ["read"] });

			const next = await client.refresh(tokens.refresh_token);
			assert.equal(next.status, 200);
			assert.notEqual(next.body.refresh_token, tokens.refresh_token);
			const again = await whoami(app.origin, next.body.access_token);
			assert.equal(again.body.id, me.body.id);
		});

		test(`${redirect}: every sign-in asks, and makes its own agent for whoever is signed in`, async () => {
			const browser = new Browser(app.origin, "alice");
			const client = new Client(app.origin, redirect);
			const first = await client.connect(browser);
			const second = await client.connect(browser);
			browser.signIn("bob");
			const third = await client.connect(browser);
			const ids = new Set<string>();
			const users = [];
			for (const t of [first, second, third]) {
				const { body } = await whoami(app.origin, t.access_token);
				ids.add(body.id);
				users.push(body.userId);
			}
			assert.deepEqual(users, ["alice", "alice", "bob"]);
			assert.equal(ids.size, 3);
		});
	}

	test("a client may listen on another port than it registered", async () => {
		const client = new Client(app.origin);
		await client.register();
		client.redirectUri = "http://localhost:52345/callback";
		assert.ok(
			(await client.connect(new Browser(app.origin, "alice"))).access_token,
		);
	});

	test("the resource may be written as the origin, or left out", async () => {
		for (const resource of [
			app.origin,
			`${app.origin}/`,
			`${app.origin}/mcp/`,
		]) {
			const client = new Client(app.origin);
			await client.register();
			const browser = new Browser(app.origin, "alice");
			const page = await client.open(browser, { resource });
			const { body } = await client.token({
				grant_type: "authorization_code",
				code: await client.approve(browser, page),
				code_verifier: client.verifier,
				redirect_uri: client.redirectUri,
				resource,
			});
			assert.equal((await whoami(app.origin, body.access_token)).status, 200);
		}
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "alice");
		const url = new URL(client.authorizeUrl());
		url.searchParams.delete("resource");
		const page = new URL(
			(await browser.fetch(url.href)).headers.get("location") ?? "",
			app.origin,
		).pathname;
		const { body } = await client.token({
			grant_type: "authorization_code",
			code: await client.approve(browser, page),
			code_verifier: client.verifier,
			redirect_uri: client.redirectUri,
		});
		assert.equal((await whoami(app.origin, body.access_token)).status, 200);
	});

	test("another app's resource is refused", async () => {
		const client = new Client(app.origin);
		await client.register();
		const res = await new Browser(app.origin, "alice").fetch(
			client.authorizeUrl({ resource: "https://other.example/mcp" }),
		);
		const back = new URL(res.headers.get("location") ?? "");
		assert.equal(back.searchParams.get("error"), "invalid_target");
	});

	test("whatever scopes a client asks for, then and when refreshing, don't matter", async () => {
		const client = new Client(app.origin);
		await client.register({ scope: "openid offline_access admin" });
		const browser = new Browser(app.origin, "alice");
		const page = await client.open(browser, {
			scope: "openid offline_access admin",
			prompt: "none",
		});
		const { body } = await client.exchange(await client.approve(browser, page));
		assert.equal(body.scope, "agent");
		const next = await client.refresh(body.refresh_token, {
			scope: "openid offline_access admin",
		});
		assert.equal(next.status, 200);
	});

	test("PKCE is required and checked", async () => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "alice");
		const url = new URL(client.authorizeUrl());
		url.searchParams.delete("code_challenge");
		url.searchParams.delete("code_challenge_method");
		const res = await browser.fetch(url.href);
		assert.equal(
			new URL(res.headers.get("location") ?? "").searchParams.get("error"),
			"invalid_request",
		);
		const code = await client.approve(browser, await client.open(browser));
		client.verifier = "x".repeat(43);
		assert.equal((await client.exchange(code)).body.error, "invalid_grant");
	});

	test("a redirect address the client didn't register is never used", async () => {
		const client = new Client(app.origin, "https://client.example/callback");
		await client.register();
		client.redirectUri = "https://evil.example/callback";
		const res = await new Browser(app.origin, "alice").fetch(
			client.authorizeUrl(),
		);
		assert.equal(res.status, 400);
		assert.equal(res.headers.get("location"), null);
		assert.match(await res.text(), /Couldn't connect to Test App/);
	});

	test("a registration can't ask for more than a public client", async () => {
		const client = new Client(app.origin);
		const body = await client.register({
			token_endpoint_auth_method: "client_secret_basic",
			grant_types: ["client_credentials"],
			logo_uri: "https://evil.example/logo.png",
		});
		assert.equal(body.token_endpoint_auth_method, "none");
		assert.equal(body.client_secret, undefined);
		assert.equal(body.logo_uri, undefined);
		assert.deepEqual(body.grant_types, ["authorization_code", "refresh_token"]);
	});

	test("denying tells the client", async () => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "denier");
		const page = await client.open(browser);
		const { redirect }: Json = await (
			await browser.post(`${page}/deny`)
		).json();
		const back = await client.finish(browser, redirect);
		assert.equal(back.searchParams.get("error"), "access_denied");
		assert.equal(back.searchParams.get("state"), "some-state");
		assert.deepEqual(await app.gatehouse.agents.list("denier"), []);
	});
});

describe("the approval API", () => {
	const start = async (user?: string, redirect?: string) => {
		const client = new Client(app.origin, redirect);
		await client.register();
		const browser = new Browser(app.origin, user);
		return { client, browser, page: await client.open(browser) };
	};
	const code = async (res: Response) => [
		res.status,
		((await res.json()) as Json).code,
	];
	const body = { name: "A", access: { may: [] } };

	test("says who is asking and where the sign-in goes", async () => {
		const a = await start("alice");
		const res = await a.browser.fetch(`${a.page}/request`);
		assert.deepEqual(await res.json(), {
			client: { name: "Test Agent", host: null },
			redirect: { host: "localhost:1111", local: true },
		});
		const b = await start("alice", "https://client.example/callback");
		const remote: Json = await (
			await b.browser.fetch(`${b.page}/request`)
		).json();
		assert.deepEqual(remote.redirect, { host: "client.example", local: false });
	});

	test("needs the app's own login", async () => {
		const { browser, page } = await start();
		assert.deepEqual(await code(await browser.fetch(`${page}/request`)), [
			401,
			"not_signed_in",
		]);
		assert.deepEqual(await code(await browser.post(`${page}/approve`, body)), [
			401,
			"not_signed_in",
		]);
		browser.signIn("alice");
		assert.equal((await browser.post(`${page}/approve`, body)).status, 200);
	});

	test("refuses an agent's token, even next to a login", async () => {
		const { browser, page } = await start("alice");
		const { tokens } = await connect("alice");
		const res = await browser.post(`${page}/approve`, body, {
			authorization: `Bearer ${tokens.access_token}`,
		});
		assert.deepEqual(await code(res), [401, "not_signed_in"]);
	});

	test("refuses another site, and the page can't be framed", async () => {
		const { browser, page } = await start("alice");
		const origin = { origin: "https://evil.example" };
		assert.deepEqual(
			await code(await browser.post(`${page}/approve`, body, origin)),
			[403, "cross_origin"],
		);
		assert.deepEqual(
			await code(await browser.post(`${page}/deny`, {}, origin)),
			[403, "cross_origin"],
		);
		const html = await browser.fetch(page);
		assert.equal(html.headers.get("x-frame-options"), "DENY");
		assert.match(await html.text(), /the app's page/);
	});

	test("works only in the browser that started it", async () => {
		const { page } = await start("alice");
		const other = new Browser(app.origin, "bob");
		assert.deepEqual(await code(await other.fetch(`${page}/request`)), [
			404,
			"expired",
		]);
		assert.deepEqual(await code(await other.post(`${page}/approve`, body)), [
			404,
			"expired",
		]);
	});

	test("checks the name, and lets the app check the permissions", async () => {
		const { browser, page } = await start("alice");
		const noName = await browser.post(`${page}/approve`, {
			...body,
			name: " ",
		});
		assert.deepEqual(await code(noName), [400, "bad_name"]);
		const bad = await browser.post(`${page}/approve`, { name: "A" });
		assert.equal(bad.status, 422); // thrown by parseAccess, answered by the app
	});

	test("answering twice makes one agent", async () => {
		const { browser, page, client } = await start("twice");
		await browser.post(`${page}/approve`, body);
		await client.exchange(await client.approve(browser, page, body));
		const { rows } = await app.pool.query(
			"SELECT count(*)::int AS n FROM gatehouse_agents WHERE user_id = 'twice'",
		);
		assert.equal(rows[0].n, 1);
	});

	test("stops at the limit of agents", async () => {
		await app.pool.query(
			`INSERT INTO gatehouse_agents (user_id, name, access, connected_at)
			 SELECT 'full', 'a', '{}', now() FROM generate_series(1, $1)`,
			[MAX_AGENTS],
		);
		const { browser, page } = await start("full");
		assert.deepEqual(await code(await browser.post(`${page}/approve`, body)), [
			409,
			"too_many_agents",
		]);
	});
});

describe("tokens", () => {
	test("are never stored, nor are codes", async () => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "alice");
		const page = await client.open(browser);
		const code = await client.approve(browser, page);
		const { body: t1 } = await client.exchange(code);
		const { body: t2 } = await client.refresh(t1.refresh_token);
		const { rows } = await app.pool.query(
			"SELECT (SELECT json_agg(o) FROM gatehouse_oauth o)::text || (SELECT json_agg(a) FROM gatehouse_agents a)::text AS dump",
		);
		const dump: string = rows[0].dump;
		for (const secret of [
			code,
			t1.access_token,
			t1.refresh_token,
			t2.access_token,
			t2.refresh_token,
		]) {
			assert.equal(dump.includes(secret), false);
		}
	});

	test("a code works once, even in a race", async () => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "racer");
		const code = await client.approve(browser, await client.open(browser));
		const results = await Promise.all(
			Array.from({ length: 5 }, () => client.exchange(code)),
		);
		assert.ok(results.filter((r) => r.status === 200).length <= 1);
		// Using a code again means it may have leaked: the agent is gone.
		assert.equal((await client.exchange(code)).body.error, "invalid_grant");
		assert.deepEqual(await app.gatehouse.agents.list("racer"), []);
	});

	test("a replaced refresh token works for a moment, for sessions sharing it", async () => {
		const { client, tokens } = await connect("alice");
		const results = await Promise.all([
			client.refresh(tokens.refresh_token),
			client.refresh(tokens.refresh_token),
		]);
		for (const r of results) {
			assert.equal(r.status, 200);
			assert.equal((await client.refresh(r.body.refresh_token)).status, 200);
		}
	});

	test("after that, using it disconnects the agent", async () => {
		const { client, tokens } = await connect("thief");
		const next = await client.refresh(tokens.refresh_token);
		await app.pool.query(
			"UPDATE gatehouse_oauth SET consumed_at = now() - interval '1 minute' WHERE consumed_at IS NOT NULL",
		);
		assert.equal(
			(await client.refresh(tokens.refresh_token)).body.error,
			"invalid_grant",
		);
		assert.equal(
			(await client.refresh(next.body.refresh_token)).body.error,
			"invalid_grant",
		);
		assert.equal(
			(await whoami(app.origin, next.body.access_token)).status,
			401,
		);
		assert.deepEqual(await app.gatehouse.agents.list("thief"), []);
	});

	test("a refresh token lasts 90 days from its last use", async () => {
		const { client, tokens } = await connect("lasting");
		const days = async () => {
			const { rows } = await app.pool.query(
				`SELECT round(extract(epoch FROM o.expires_at - now()) / 86400)::int AS days
				   FROM gatehouse_oauth o JOIN gatehouse_agents a ON a.id = o.agent_id
				  WHERE o.kind = 'RefreshToken' AND o.consumed_at IS NULL AND a.user_id = 'lasting'`,
			);
			return rows.map((r) => r.days);
		};
		assert.deepEqual(await days(), [90]);
		await app.pool.query(
			"UPDATE gatehouse_oauth SET expires_at = expires_at - interval '60 days', payload = jsonb_set(payload, '{exp}', to_jsonb((payload->>'exp')::bigint - 60 * 86400)) WHERE kind = 'RefreshToken'",
		);
		assert.deepEqual(await days(), [30]);
		assert.equal((await client.refresh(tokens.refresh_token)).status, 200);
		assert.deepEqual(await days(), [90]);
	});

	test("an expired access token is refused, and can be refreshed", async () => {
		const { client, tokens } = await connect("alice");
		await app.pool.query(
			"UPDATE gatehouse_oauth SET expires_at = now() WHERE kind = 'AccessToken'",
		);
		const res = await fetch(`${app.origin}/whoami`, {
			headers: { authorization: `Bearer ${tokens.access_token}` },
		});
		assert.equal(res.status, 401);
		assert.match(res.headers.get("www-authenticate") ?? "", /invalid_token/);
		assert.equal((await client.refresh(tokens.refresh_token)).status, 200);
	});

	test("a refresh token is not an access token, and belongs to its client", async () => {
		const { tokens } = await connect("alice");
		assert.equal((await whoami(app.origin, tokens.refresh_token)).status, 401);
		const other = new Client(app.origin);
		await other.register();
		assert.equal(
			(await other.refresh(tokens.refresh_token)).body.error,
			"invalid_grant",
		);
	});

	test("another client can't sign an agent out", async () => {
		const { tokens } = await connect("alice");
		const other = new Client(app.origin);
		await other.register();
		await fetch(`${app.origin}/oauth/revoke`, {
			method: "POST",
			body: new URLSearchParams({
				client_id: other.id,
				token: tokens.access_token,
			}),
		});
		assert.equal((await whoami(app.origin, tokens.access_token)).status, 200);
	});

	for (const kind of ["access_token", "refresh_token"]) {
		test(`signing out with the ${kind} disconnects the agent`, async () => {
			const { client, tokens } = await connect(`leaver-${kind}`);
			const res = await fetch(`${app.origin}/oauth/revoke`, {
				method: "POST",
				body: new URLSearchParams({
					client_id: client.id,
					token: tokens[kind],
				}),
			});
			assert.equal(res.status, 200);
			assert.equal((await whoami(app.origin, tokens.access_token)).status, 401);
			assert.deepEqual(await app.gatehouse.agents.list(`leaver-${kind}`), []);
		});
	}
});

describe("agents", () => {
	test("show up once connected, and only to their person", async () => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "carol");
		const code = await client.approve(browser, await client.open(browser));
		assert.deepEqual(await app.gatehouse.agents.list("carol"), []);
		const { body } = await client.exchange(code);
		const [agent] = await app.gatehouse.agents.list("carol");
		assert.ok(agent);
		assert.equal(agent.lastUsedAt, null);
		await whoami(app.origin, body.access_token);
		assert.ok((await app.gatehouse.agents.get("carol", agent.id))?.lastUsedAt);

		assert.equal(await app.gatehouse.agents.get("dave", agent.id), null);
		assert.equal(
			await app.gatehouse.agents.update("dave", agent.id, { name: "x" }),
			null,
		);
		assert.equal(
			await app.gatehouse.agents.disconnect("dave", agent.id),
			false,
		);
		assert.equal(await app.gatehouse.agents.get("carol", "not-an-id"), null);
	});

	test("edits and disconnects apply to the next request", async () => {
		const { client, tokens } = await connect("erin");
		const [agent] = await app.gatehouse.agents.list("erin");
		assert.ok(agent);
		await app.gatehouse.agents.update("erin", agent.id, {
			access: { may: ["send"] },
		});
		await app.gatehouse.agents.update("erin", agent.id, { name: " Renamed " });
		const { body } = await whoami(app.origin, tokens.access_token);
		assert.deepEqual(body.access, { may: ["send"] });
		assert.equal(body.name, "Renamed");
		await assert.rejects(
			app.gatehouse.agents.update("erin", agent.id, { name: "" }),
			{ code: "bad_name" },
		);
		await assert.rejects(
			app.gatehouse.agents.update("erin", agent.id, { access: {} }),
			{ status: 422 },
		);

		assert.equal(await app.gatehouse.agents.disconnect("erin", agent.id), true);
		assert.equal((await whoami(app.origin, tokens.access_token)).status, 401);
		assert.equal(
			(await client.refresh(tokens.refresh_token)).body.error,
			"invalid_grant",
		);
	});

	test("disconnectAll is per person", async () => {
		await connect("frank");
		await connect("frank");
		const { tokens } = await connect("grace");
		assert.equal(await app.gatehouse.agents.disconnectAll("frank"), 2);
		assert.equal((await whoami(app.origin, tokens.access_token)).status, 200);
	});
});

test("cleanup removes what is finished and keeps what is in use", async () => {
	const kept = await connect("keeper");
	const lapsed = await connect("lapsed");
	const abandoned = new Client(app.origin);
	await abandoned.register();
	const browser = new Browser(app.origin, "abandoned");
	await abandoned.approve(browser, await abandoned.open(browser));
	const unused = new Client(app.origin);
	await unused.register();

	await app.pool.query(
		"UPDATE gatehouse_agents SET created_at = now() - interval '91 days', connected_at = connected_at - interval '91 days'",
	);
	await app.pool.query(
		"UPDATE gatehouse_oauth SET expires_at = now() - interval '1 second' WHERE agent_id = (SELECT id FROM gatehouse_agents WHERE user_id = 'lapsed') AND kind <> 'Grant'",
	);
	await app.pool.query(
		"UPDATE gatehouse_oauth SET expires_at = expires_at - interval '2 days' WHERE kind = 'Client'",
	);
	await cleanup(app.pool);

	const { rows } = await app.pool.query(
		"SELECT user_id FROM gatehouse_agents WHERE user_id IN ('keeper', 'lapsed', 'abandoned')",
	);
	assert.deepEqual(rows, [{ user_id: "keeper" }]);
	assert.equal(
		(await kept.client.refresh(kept.tokens.refresh_token)).status,
		200,
	);
	const clients = await app.pool.query(
		"SELECT id FROM gatehouse_oauth WHERE kind = 'Client' AND id = ANY($1)",
		[[kept.client.id, lapsed.client.id, unused.id]],
	);
	// Approved clients stay: they keep using the same id.
	assert.equal(clients.rowCount, 2);
});

test("sign-in routes are rate limited, the app's are not", async () => {
	await app.close();
	app = await startApp({ rateLimit: 2 });
	const get = (path: string) => fetch(app.origin + path);
	await get("/oauth/authorize");
	await get("/oauth/authorize");
	const res = await get("/oauth/authorize");
	assert.equal(res.status, 429);
	assert.ok(Number(res.headers.get("retry-after")) > 0);
	assert.equal((await get("/anything")).status, 200);
});

describe("starting up", () => {
	const options = () => ({
		db: app.pool,
		publicUrl: app.origin,
		name: "T",
		secret: "s".repeat(32),
		currentUser: () => null,
		parseAccess: (x: unknown) => x,
	});

	test("two processes can migrate at once", async () => {
		await resetDb(app.pool);
		const all = await Promise.all([
			createGatehouse(options()),
			createGatehouse(options()),
		]);
		for (const g of all) g.close();
	});

	test("refuses a changed migration, a newer database and bad options", async () => {
		await assert.rejects(
			createGatehouse({ ...options(), publicUrl: `${app.origin}/app` }),
			/must be an origin/,
		);
		await assert.rejects(
			createGatehouse({ ...options(), secret: "short" }),
			/32 characters/,
		);
		await app.pool.query(
			"INSERT INTO gatehouse_migrations VALUES (99, 'future', 'x')",
		);
		await assert.rejects(createGatehouse(options()), /newer than this version/);
		await app.pool.query("DELETE FROM gatehouse_migrations WHERE version = 99");
		await app.pool.query("UPDATE gatehouse_migrations SET checksum = 'x'");
		await assert.rejects(
			createGatehouse(options()),
			/changed after it was applied/,
		);
	});
});
