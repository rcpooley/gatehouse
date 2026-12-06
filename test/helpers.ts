// A small app using Gatehouse on a real database, and a browser and a client to drive it.
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import express, { type Express, type Request } from "express";
import pg from "pg";
import { createGatehouse, type Gatehouse } from "../src/index.ts";

export const DATABASE_URL =
	process.env.TEST_DATABASE_URL ??
	"postgres://gatehouse_test@127.0.0.1:5432/gatehouse_test";

export interface Access {
	may: string[];
}

export async function resetDb(pool: pg.Pool) {
	if (!new URL(DATABASE_URL).pathname.endsWith("_test")) {
		throw new Error("refusing to wipe a database not named *_test");
	}
	await pool.query(
		"DROP TABLE IF EXISTS gatehouse_oauth, gatehouse_agents, gatehouse_migrations CASCADE",
	);
}

export interface TestApp {
	origin: string;
	pool: pg.Pool;
	gatehouse: Gatehouse<Access>;
	errors: unknown[];
	close(): Promise<void>;
}

/** The app's login is a `user` cookie. */
const signedIn = (req: Request) =>
	/(?:^|; )user=([^;]+)/.exec(req.headers.cookie ?? "")?.[1] ?? null;

export async function startApp(
	o: {
		rateLimit?: number;
		mount?: (app: Express, g: Gatehouse<Access>) => void;
	} = {},
): Promise<TestApp> {
	const pool = new pg.Pool({ connectionString: DATABASE_URL });
	await resetDb(pool);
	const app = express();
	const server = createServer(app);
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
	const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
	const errors: unknown[] = [];
	const gatehouse = await createGatehouse<Access>({
		db: pool,
		publicUrl: origin,
		name: "Test App",
		secret: "test-secret-test-secret-test-secret",
		currentUser: signedIn,
		parseAccess: (input) => {
			const may = (input as Access | undefined)?.may;
			if (!Array.isArray(may)) {
				throw Object.assign(new Error("bad access"), { status: 422 });
			}
			return { may: may.map(String) };
		},
		rateLimit: o.rateLimit ?? 10_000,
		onError: (e) => errors.push(e),
	});
	app.use(gatehouse.router);
	o.mount?.(app, gatehouse);
	app.get("/whoami", gatehouse.requireAgent, (req, res) => {
		res.json(gatehouse.agentOf(req));
	});
	app.use((_req, res) => {
		res.type("html").send("<p>the app's page</p>");
	});
	return {
		origin,
		pool,
		gatehouse,
		errors,
		async close() {
			gatehouse.close();
			server.closeAllConnections();
			await new Promise((r) => server.close(r));
			await pool.end();
		},
	};
}

/** Cookies by path, the way a browser keeps them: the approval depends on them. */
export class Browser {
	cookies = new Map<string, { value: string; path: string }>();
	origin: string;
	constructor(origin: string, user?: string) {
		this.origin = origin;
		if (user) this.signIn(user);
	}
	signIn(user: string) {
		this.cookies.set("user", { value: user, path: "/" });
	}
	async fetch(url: string, init: RequestInit = {}): Promise<Response> {
		const u = new URL(url, this.origin);
		const cookie = [...this.cookies]
			.filter(([, c]) => u.pathname.startsWith(c.path))
			.map(([k, c]) => `${k.split("|")[0]}=${c.value}`)
			.join("; ");
		const res = await fetch(u, {
			...init,
			redirect: "manual",
			headers: { cookie, ...(init.headers as Record<string, string>) },
		});
		for (const line of res.headers.getSetCookie()) {
			const [pair = "", ...attrs] = line.split(/;\s*/);
			const at = pair.indexOf("=");
			const path =
				attrs.find((a) => /^path=/i.test(a))?.slice("path=".length) ?? "/";
			const key = `${pair.slice(0, at)}|${path}`;
			const value = pair.slice(at + 1);
			if (value) this.cookies.set(key, { value, path });
			else this.cookies.delete(key);
		}
		return res;
	}
	post(url: string, body: unknown = {}, headers: Record<string, string> = {}) {
		return this.fetch(url, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				origin: this.origin,
				...headers,
			},
			body: JSON.stringify(body),
		});
	}
}

export const LOOPBACK = "http://localhost:1111/callback";

// biome-ignore lint/suspicious/noExplicitAny: test responses
export type Json = any;

export class Client {
	origin: string;
	id = "";
	redirectUri: string;
	verifier = randomBytes(32).toString("base64url");
	constructor(origin: string, redirectUri = LOOPBACK) {
		this.origin = origin;
		this.redirectUri = redirectUri;
	}

	async register(extra: object = {}): Promise<Json> {
		const res = await fetch(`${this.origin}/oauth/register`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				client_name: "Test Agent",
				redirect_uris: [this.redirectUri],
				...extra,
			}),
		});
		const body: Json = await res.json();
		this.id = body.client_id;
		return body;
	}

	authorizeUrl(extra: Record<string, string> = {}): string {
		return `${this.origin}/oauth/authorize?${new URLSearchParams({
			client_id: this.id,
			redirect_uri: this.redirectUri,
			response_type: "code",
			code_challenge: createHash("sha256")
				.update(this.verifier)
				.digest("base64url"),
			code_challenge_method: "S256",
			state: "some-state",
			resource: `${this.origin}/mcp`,
			...extra,
		})}`;
	}

	/** Open the sign-in link. Returns the app's approval page, e.g. `/connect/abc`. */
	async open(
		browser: Browser,
		extra?: Record<string, string>,
	): Promise<string> {
		const res = await browser.fetch(this.authorizeUrl(extra));
		const to = res.headers.get("location") ?? "";
		const path = new URL(to, this.origin).pathname;
		if (!path.startsWith("/connect/")) {
			throw new Error(
				`no approval page: ${res.status} ${to} ${await res.text()}`,
			);
		}
		return path;
	}

	/** Follow the approval back to the client's callback. */
	async finish(browser: Browser, redirect: string): Promise<URL> {
		const res = await browser.fetch(redirect);
		return new URL(res.headers.get("location") ?? "");
	}

	async approve(
		browser: Browser,
		page: string,
		body: unknown = { name: "My agent", access: { may: ["read"] } },
	): Promise<string> {
		const res = await browser.post(`${page}/approve`, body);
		const { redirect }: Json = await res.json();
		const back = await this.finish(browser, redirect);
		const code = back.searchParams.get("code");
		if (!code) throw new Error(`no code: ${back}`);
		return code;
	}

	async token(
		params: Record<string, string>,
	): Promise<{ status: number; body: Json }> {
		const res = await fetch(`${this.origin}/oauth/token`, {
			method: "POST",
			body: new URLSearchParams({ client_id: this.id, ...params }),
		});
		return { status: res.status, body: await res.json() };
	}
	exchange(code: string) {
		return this.token({
			grant_type: "authorization_code",
			code,
			code_verifier: this.verifier,
			redirect_uri: this.redirectUri,
			resource: `${this.origin}/mcp`,
		});
	}
	refresh(token: string, extra: Record<string, string> = {}) {
		return this.token({
			grant_type: "refresh_token",
			refresh_token: token,
			...extra,
		});
	}

	/** The whole sign-in. */
	async connect(browser: Browser, body?: unknown): Promise<Json> {
		if (!this.id) await this.register();
		const page = await this.open(browser);
		const code = await this.approve(browser, page, body);
		const { status, body: tokens } = await this.exchange(code);
		if (status !== 200) throw new Error(JSON.stringify(tokens));
		return tokens;
	}
}

export async function whoami(
	origin: string,
	token: string,
): Promise<{ status: number; body: Json }> {
	const res = await fetch(`${origin}/whoami`, {
		headers: { authorization: `Bearer ${token}` },
	});
	return { status: res.status, body: await res.json() };
}
