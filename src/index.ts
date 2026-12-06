import type { Request, RequestHandler, Router } from "express";
import { type Agent, agentForToken, cleanup, createAgents } from "./agents.ts";
import { migrate, type PgPool } from "./db.ts";
import { createProvider } from "./provider.ts";
import { createRouter } from "./router.ts";

export type { Agent } from "./agents.ts";
export type { PgPool } from "./db.ts";
export { GatehouseError } from "./errors.ts";
export type { ConnectRequest } from "./router.ts";

export interface GatehouseOptions<Access> {
	/** The app's `pg` pool. Gatehouse keeps its tables there, named `gatehouse_*`. */
	db: PgPool;
	/** The app's public origin, e.g. `https://app.example.com`. The MCP endpoint is `/mcp` on it. */
	publicUrl: string;
	/** The app's name, shown to people and clients. */
	name: string;
	/** At least 32 characters. Signs the cookies that tie an approval to a browser. */
	secret: string;
	/** Who is signed in to the app in this browser: your id for them, or null. Look at your own session cookie only. */
	currentUser: (req: Request) => string | null | Promise<string | null>;
	/**
	 * Check the permissions a person chose and return them in the form to store (JSON). Throw what
	 * your own routes throw for bad input: it reaches your Express error handler.
	 */
	parseAccess: (input: unknown, userId: string) => Access | Promise<Access>;
	/** Requests a minute allowed from one address (`req.ip`) to the sign-in routes. Default 60. A sixth of that for registering clients. */
	rateLimit?: number;
	/** Where unexpected errors go. Default `console.error`. */
	onError?: (error: unknown) => void;
}

export interface Gatehouse<Access> {
	/** Discovery, the OAuth endpoints and the approval API. Mount at the root, before any catch-all. */
	router: Router;
	/** Lets a request through only with a connected agent's token. */
	requireAgent: RequestHandler;
	/** The agent making this request. Only after `requireAgent`. */
	agentOf(req: Request): Agent<Access>;
	/** The connected agents, for the app's own pages. */
	agents: ReturnType<typeof createAgents<Access>>;
	/** Stop the hourly cleanup. The pool stays open: it is the app's. */
	close(): void;
}

const CLEANUP_EVERY = 60 * 60 * 1000;

/** Set up Gatehouse: applies its migrations, then returns the pieces to mount. */
export async function createGatehouse<Access>(
	options: GatehouseOptions<Access>,
): Promise<Gatehouse<Access>> {
	const { db, name, secret } = options;
	const url = new URL(options.publicUrl);
	if (url.pathname !== "/" || url.search || url.hash) {
		throw new Error(
			"gatehouse: publicUrl must be an origin, like https://app.example.com",
		);
	}
	if (secret.length < 32) {
		throw new Error("gatehouse: secret must be at least 32 characters");
	}
	const origin = url.origin;
	const resource = `${origin}/mcp`;
	const onError =
		options.onError ?? ((e: unknown) => console.error("gatehouse:", e));
	const parse = async (input: unknown, userId: string) =>
		options.parseAccess(input, userId);

	await migrate(db);

	const provider = createProvider({
		db,
		origin,
		resource,
		name,
		secret,
		onError,
	});
	const agents = createAgents<Access>(db, parse);
	const router = createRouter<Access>({
		db,
		provider,
		origin,
		resource,
		name,
		perMinute: options.rateLimit ?? 60,
		currentUser: async (req) => options.currentUser(req),
		parse,
		disconnect: agents.disconnect,
	});

	const callers = new WeakMap<object, Agent<Access>>();
	const metadata = `${origin}/.well-known/oauth-protected-resource/mcp`;
	const requireAgent: RequestHandler = async (req, res, next) => {
		const token = /^Bearer +(\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
		const agent = token
			? await agentForToken<Access>(db, token, resource)
			: null;
		if (agent) {
			callers.set(req, agent);
			return next();
		}
		// The header is how an MCP client finds out where to sign in.
		res
			.status(401)
			.set(
				"www-authenticate",
				`Bearer ${token ? 'error="invalid_token", ' : ""}resource_metadata="${metadata}"`,
			)
			.set("access-control-expose-headers", "WWW-Authenticate")
			.json({
				error: token
					? "This sign-in is no longer valid. Connect the agent again."
					: `Connect this agent to ${name} first.`,
				code: "unauthorized",
			});
	};

	const tidy = () => cleanup(db).catch(onError);
	await tidy(); // an app that restarts often would otherwise never get to it
	const timer = setInterval(tidy, CLEANUP_EVERY);
	timer.unref();

	return {
		router,
		requireAgent,
		agentOf(req) {
			const agent = callers.get(req);
			if (!agent)
				throw new Error("gatehouse: agentOf needs requireAgent first");
			return agent;
		},
		agents,
		close: () => clearInterval(timer),
	};
}
