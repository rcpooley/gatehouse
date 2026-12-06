// Clients nobody vouches for: what they say about themselves, and who may answer their sign-ins.
import assert from "node:assert/strict";
import { after, afterEach, before, describe, mock, test } from "node:test";
import { gzipSync } from "node:zlib";
import { addressKey } from "../src/rateLimit.ts";
import {
	Browser,
	Client,
	type Json,
	LOOPBACK,
	startApp,
	type TestApp,
	whoami,
} from "./helpers.ts";

let app: TestApp;
before(async () => {
	app = await startApp();
});
afterEach(() => {
	mock.restoreAll();
	mock.timers.reset();
	assert.deepEqual(app.errors.splice(0), [], "unexpected server errors");
});
after(() => app.close());

const body = { name: "A", access: { may: [] } };
const code = async (res: Response) => [
	res.status,
	((await res.json()) as Json).code,
];
const agentsOf = async (user: string) => {
	const { rows } = await app.pool.query(
		"SELECT id FROM gatehouse_agents WHERE user_id = $1",
		[user],
	);
	return rows.length;
};

/** Stand in for public sites. Everything on another https address is answered by `site`. */
function publicSite(site: (url: string) => Response | Promise<Response>) {
	const real = globalThis.fetch;
	const asked: string[] = [];
	mock.method(
		globalThis,
		"fetch",
		(input: string | URL, init?: RequestInit) => {
			const url = String(input);
			if (!url.startsWith("https://")) return real(input, init);
			asked.push(url);
			return Promise.resolve(site(url));
		},
	);
	return asked;
}

const documentClient = (id: string) => {
	const client = new Client(app.origin);
	client.id = id;
	return client;
};

describe("a client described by a document", () => {
	const describeItself = (url: string, extra: object = {}) =>
		Response.json({
			client_id: url,
			client_name: "Documented",
			redirect_uris: [LOOPBACK],
			...extra,
		});

	test("connects, and the approval names its site", async () => {
		publicSite((url) =>
			describeItself(url, {
				application_type: "web",
				grant_types: ["authorization_code"],
				token_endpoint_auth_method: "private_key_jwt",
				jwks_uri: "https://one.example/keys",
			}),
		);
		const client = documentClient("https://one.example/client.json");
		const browser = new Browser(app.origin, "doc");
		const page = await client.open(browser);
		const asking: Json = await (await browser.fetch(`${page}/request`)).json();
		assert.deepEqual(asking.client, {
			name: "Documented",
			host: "one.example",
		});
		const { body: tokens } = await client.exchange(
			await client.approve(browser, page),
		);
		assert.equal((await client.refresh(tokens.refresh_token)).status, 200);
	});

	test("can't make the app fetch anything else", async () => {
		const asked = publicSite((url) =>
			describeItself(url, {
				sector_identifier_uri: "https://two.example/big",
				jwks_uri: "https://two.example/keys",
				logo_uri: "https://two.example/logo",
			}),
		);
		const client = documentClient("https://two.example/client.json");
		await client.open(new Browser(app.origin, "doc"));
		assert.deepEqual(asked, ["https://two.example/client.json"]);
	});

	test("is cut off when its document is too large, packed or not", async () => {
		let sent = 0;
		const chunk = new Uint8Array(16 * 1024).fill(32);
		publicSite(
			() =>
				new Response(
					new ReadableStream({
						pull(c) {
							sent += chunk.length;
							if (sent > 10_000_000) c.close();
							else c.enqueue(chunk);
						},
					}),
				),
		);
		const res = await new Browser(app.origin, "doc").fetch(
			documentClient("https://endless.example/client.json").authorizeUrl(),
		);
		assert.equal(res.status, 400);
		assert.ok(sent < 200_000, `read ${sent} bytes`);

		mock.restoreAll();
		const packed = gzipSync(Buffer.alloc(5_000_000, 32));
		assert.ok(packed.length < 64 * 1024);
		publicSite(
			() =>
				new Response(
					new Blob([packed])
						.stream()
						.pipeThrough(new DecompressionStream("gzip")),
				),
		);
		const bomb = await new Browser(app.origin, "doc").fetch(
			documentClient("https://packed.example/client.json").authorizeUrl(),
		);
		assert.equal(bomb.status, 400);
	});

	test("stays signed in while its site is down, until the document is withdrawn", async () => {
		let status = 200;
		publicSite((url) =>
			status === 200 ? describeItself(url) : new Response("", { status }),
		);
		const id = "https://flaky.example/client.json";
		const client = documentClient(id);
		const first = await client.connect(new Browser(app.origin, "doc"));
		// Past what the library remembers by itself.
		const later = (minutes: number) => {
			mock.timers.reset();
			mock.timers.enable({
				apis: ["Date"],
				now: Date.now() + minutes * 60_000,
			});
		};
		status = 503;
		later(2);
		const second = await client.refresh(first.refresh_token);
		assert.equal(second.status, 200);
		status = 404;
		later(4);
		const third = await client.refresh(second.body.refresh_token);
		assert.equal(third.body.error, "invalid_client");
	});

	test("nobody approved isn't remembered, and the approval says to try again", async () => {
		let up = true;
		publicSite((url) =>
			up ? describeItself(url) : new Response("", { status: 503 }),
		);
		const client = documentClient("https://new.example/client.json");
		const browser = new Browser(app.origin, "doc");
		const page = await client.open(browser);
		up = false;
		mock.timers.enable({ apis: ["Date"], now: Date.now() + 120_000 });
		assert.deepEqual(await code(await browser.fetch(`${page}/request`)), [
			502,
			"client_unavailable",
		]);
		up = true;
		assert.equal((await browser.fetch(`${page}/request`)).status, 200);
	});
});

describe("a sign-in is answered once", () => {
	const start = async (user: string) => {
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, user);
		return { client, browser, page: await client.open(browser) };
	};

	test("a second person in the browser can't see, continue or deny it", async () => {
		const { client, browser, page } = await start("ann");
		const { redirect }: Json = await (
			await browser.post(`${page}/approve`, body)
		).json();
		browser.signIn("ben");
		for (const res of [
			await browser.fetch(`${page}/request`),
			await browser.post(`${page}/approve`, body),
			await browser.post(`${page}/deny`),
		]) {
			assert.deepEqual(await code(res), [409, "answered"]);
		}
		assert.equal(await agentsOf("ben"), 0);
		// Ann's own approval is untouched.
		const back = await client.finish(browser, redirect);
		const { body: tokens } = await client.exchange(
			back.searchParams.get("code") ?? "",
		);
		const me = await whoami(app.origin, tokens.access_token);
		assert.equal(me.body.userId, "ann");
	});

	test("denying your own approval takes it back", async () => {
		const { client, browser, page } = await start("cat");
		await browser.post(`${page}/approve`, body);
		const { redirect }: Json = await (
			await browser.post(`${page}/deny`)
		).json();
		const back = await client.finish(browser, redirect);
		assert.equal(back.searchParams.get("error"), "access_denied");
		assert.equal(back.searchParams.get("code"), null);
		assert.equal(await agentsOf("cat"), 0);
	});

	test("a denied sign-in can't be approved", async () => {
		const { browser, page } = await start("dan");
		await browser.post(`${page}/deny`);
		assert.deepEqual(await code(await browser.post(`${page}/approve`, body)), [
			409,
			"answered",
		]);
		assert.equal(await agentsOf("dan"), 0);
	});

	test("answers at the same moment make one agent at most", async () => {
		const { browser, page } = await start("eve");
		const all = await Promise.all(
			Array.from({ length: 4 }, () => browser.post(`${page}/approve`, body)),
		);
		assert.ok(all.some((r) => r.status === 200));
		assert.ok(all.every((r) => r.status === 200 || r.status === 409));
		assert.equal(await agentsOf("eve"), 1);
	});

	test("a refused approval can be corrected", async () => {
		const { browser, page } = await start("fay");
		await browser.post(`${page}/approve`, { ...body, name: "" });
		await app.pool.query(
			"INSERT INTO gatehouse_agents (user_id, name, access, connected_at) SELECT 'fay', 'a', '{}', now() FROM generate_series(1, 50)",
		);
		assert.deepEqual(await code(await browser.post(`${page}/approve`, body)), [
			409,
			"too_many_agents",
		]);
		await app.gatehouse.agents.disconnectAll("fay");
		assert.equal((await browser.post(`${page}/approve`, body)).status, 200);
	});
});

describe("what a client may register", () => {
	const register = (b: unknown) =>
		fetch(`${app.origin}/oauth/register`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(b),
		});

	test("an app's own scheme is shown as that, not as the host it names", async () => {
		for (const uri of ["evil://claude.ai/callback", "evil://localhost/cb"]) {
			const client = new Client(app.origin, uri);
			await client.register();
			assert.ok(client.id, uri);
			const browser = new Browser(app.origin, "gus");
			const page = await client.open(browser);
			const asking: Json = await (
				await browser.fetch(`${page}/request`)
			).json();
			assert.deepEqual(asking.redirect, { host: "evil:", local: false });
		}
	});

	test("a short list of addresses", async () => {
		const many = Array.from({ length: 11 }, (_, i) => `${LOOPBACK}/${i}`);
		const long = [`${LOOPBACK}/${"x".repeat(2000)}`];
		for (const redirect_uris of [many, long, [1], "x", undefined]) {
			assert.equal((await register({ redirect_uris })).status, 400);
		}
		assert.equal(
			(await register({ redirect_uris: many.slice(0, 10) })).status,
			201,
		);
	});

	test("characters Postgres can't store are dropped or refused", async () => {
		const named: Json = await (
			await register({
				client_name: `a\0b${"x".repeat(97)}😀`,
				redirect_uris: [LOOPBACK],
			})
		).json();
		assert.equal(named.client_name, `ab${"x".repeat(97)}�`);
		assert.equal(
			(await register({ redirect_uris: [`${LOOPBACK}\0`] })).status,
			400,
		);
		const client = new Client(app.origin);
		await client.register();
		const browser = new Browser(app.origin, "hal");
		assert.equal(
			(await browser.fetch(client.authorizeUrl({ state: "\0" }))).status,
			400,
		);
		assert.equal((await client.refresh("\0")).status, 400);
		const page = await client.open(browser);
		assert.deepEqual(
			await code(
				await browser.post(`${page}/approve`, { ...body, name: "a\0" }),
			),
			[400, "bad_name"],
		);
	});

	test("from a web page too", async () => {
		const pre = await fetch(`${app.origin}/oauth/register`, {
			method: "OPTIONS",
			headers: {
				origin: "https://client.example",
				"access-control-request-method": "POST",
				"access-control-request-headers": "content-type",
			},
		});
		assert.equal(pre.status, 204);
		assert.equal(pre.headers.get("access-control-allow-origin"), "*");
		const res = await register({ redirect_uris: [LOOPBACK] });
		assert.equal(res.headers.get("access-control-allow-origin"), "*");
	});
});

test("registering has a lower limit, and an IPv6 network counts as one address", async () => {
	assert.equal(addressKey("10.0.0.1"), "10.0.0.1");
	assert.equal(addressKey("::ffff:10.0.0.1"), "::ffff:10.0.0.1");
	assert.equal(addressKey("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2");
	assert.equal(addressKey("2001:db8:1:2::9"), "2001:db8:1:2");
	assert.equal(addressKey("2001:db8::1"), "2001:db8:0:0");

	await app.close();
	app = await startApp({ rateLimit: 12 });
	const statuses = [];
	for (let i = 0; i < 3; i++) {
		const res = await fetch(`${app.origin}/oauth/register`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ redirect_uris: [LOOPBACK] }),
		});
		statuses.push(res.status);
	}
	assert.deepEqual(statuses, [201, 201, 429]);
	assert.notEqual((await fetch(`${app.origin}/oauth/authorize`)).status, 429);
});
