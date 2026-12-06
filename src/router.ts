// The HTTP side: discovery, the OAuth endpoints, and the API the app's approval page calls.
import express, {
	type ErrorRequestHandler,
	type Request,
	type Response,
	Router,
} from "express";
import type Provider from "oidc-provider";
import { errors } from "oidc-provider";
import { cleanName, createAgent } from "./agents.ts";
import type { PgPool } from "./db.ts";
import { GatehouseError } from "./errors.ts";
import { SCOPE, SESSION_COOKIE } from "./provider.ts";
import { rateLimit } from "./rateLimit.ts";

const CLIENT_NAME_MAX = 100;
const AUTHORIZE_PARAMS = [
	"client_id",
	"redirect_uri",
	"response_type",
	"code_challenge",
	"code_challenge_method",
	"state",
];
const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** What the approval page shows. Everything about the client is its own claim, except the hosts. */
export interface ConnectRequest {
	client: {
		/** What the client calls itself. Anyone can claim any name. */
		name: string | null;
		/** The site that publishes the client's details, when it has one. */
		host: string | null;
	};
	/** Where the sign-in goes after approval. `local` means a program on this person's computer. */
	redirect: { host: string; local: boolean };
}

export function createRouter<Access>(o: {
	db: PgPool;
	provider: Provider;
	origin: string;
	resource: string;
	name: string;
	perMinute: number;
	currentUser: (req: Request) => Promise<string | null>;
	parse: (input: unknown, userId: string) => Promise<Access>;
}): Router {
	const { provider, origin, resource } = o;
	const router = Router();
	const limit = rateLimit(o.perMinute);
	const oidc = provider.callback();
	const url = new URL(origin);

	// Clients name the app they want a token for in slightly different ways.
	const sameResource = new Set([
		origin,
		`${origin}/`,
		resource,
		`${resource}/`,
	]);
	const cleanResource = (v: unknown) =>
		typeof v === "string" && sameResource.has(v) ? resource : v;

	const toProvider = (req: Request, res: Response) => {
		// Build URLs from publicUrl, whatever Host the request or a proxy claimed.
		req.headers.host = url.host;
		req.headers["x-forwarded-host"] = url.host;
		req.headers["x-forwarded-proto"] = url.protocol.slice(0, -1);
		// Forget who approved last time: see src/provider.ts.
		if (req.headers.cookie) {
			req.headers.cookie = req.headers.cookie
				.split(/;\s*/)
				.filter((c) => !c.startsWith(SESSION_COOKIE))
				.join("; ");
		}
		void oidc(req, res);
	};

	// ---- discovery ----

	router.get(
		[
			"/.well-known/oauth-protected-resource",
			"/.well-known/oauth-protected-resource/mcp",
		],
		(_req, res) => {
			res.set("access-control-allow-origin", "*").json({
				resource,
				authorization_servers: [origin],
				scopes_supported: [SCOPE],
				bearer_methods_supported: ["header"],
				resource_name: o.name,
			});
		},
	);
	router.get("/.well-known/oauth-authorization-server", toProvider);

	// ---- OAuth ----

	router.use("/oauth", limit);

	router.get("/oauth/authorize", (req, res) => {
		const from = new URL(req.originalUrl, origin).searchParams;
		const to = new URLSearchParams({ scope: SCOPE });
		for (const name of AUTHORIZE_PARAMS) {
			for (const v of from.getAll(name)) to.append(name, v);
		}
		for (const v of from.getAll("resource")) {
			to.append("resource", String(cleanResource(v)));
		}
		req.url = `/oauth/authorize?${to}`;
		req.originalUrl = req.url;
		toProvider(req, res);
	});
	router.get("/oauth/authorize/:id", toProvider);

	// Take only what is needed from a registration. Every client is public and uses the same flow.
	router.post(
		"/oauth/register",
		express.json({ limit: "16kb" }),
		(req, res) => {
			const body = req.body ?? {};
			const name =
				typeof body.client_name === "string"
					? body.client_name.trim().slice(0, CLIENT_NAME_MAX)
					: "";
			req.body = {
				redirect_uris: body.redirect_uris,
				// Said here too: the library makes a secret from the request alone, before its defaults.
				token_endpoint_auth_method: "none",
				...(name ? { client_name: name } : {}),
			};
			toProvider(req, res);
		},
	);

	router.post(
		["/oauth/token", "/oauth/revoke"],
		express.urlencoded({ extended: false, limit: "16kb" }),
		(req, res) => {
			if (req.body) {
				// Some clients repeat the scope they first asked for, which isn't the one they got.
				const { scope: _, ...body } = req.body;
				if (body.resource) body.resource = cleanResource(body.resource);
				req.body = body;
			}
			toProvider(req, res);
		},
	);
	router.options(
		["/oauth/token", "/oauth/revoke", "/oauth/register"],
		toProvider,
	);

	// Clients probe other addresses too. A clear 404 keeps an app's catch-all page from answering.
	router.use((req, res, next) => {
		if (!/^\/(oauth\/|\.well-known\/(oauth|openid)-)/.test(req.path)) {
			return next();
		}
		res.status(404).json({ error: "Not found", code: "not_found" });
	});

	// ---- approval ----

	const refuse = (status: number, code: string, message: string): never => {
		throw new GatehouseError(status, code, message);
	};

	/** The waiting request, for the browser that started it. */
	const waiting = async (req: Request, res: Response) => {
		const details = await provider.interactionDetails(req, res).catch((e) => {
			if (e instanceof errors.SessionNotFound) return null;
			throw e;
		});
		if (!details || details.uid !== req.params.id) {
			return refuse(
				404,
				"expired",
				"This sign-in has expired. Start again from your agent.",
			);
		}
		const clientId = String(details.params.client_id);
		const client = await provider.Client.find(clientId);
		if (!client) {
			return refuse(
				404,
				"expired",
				"This sign-in has expired. Start again from your agent.",
			);
		}
		return {
			details,
			clientId,
			clientName: client.clientName?.slice(0, CLIENT_NAME_MAX) ?? null,
		};
	};

	/** The person at the browser, from the app's own login. Never an agent. */
	const person = async (req: Request): Promise<string> => {
		const id = req.headers.authorization ? null : await o.currentUser(req);
		return id ?? refuse(401, "not_signed_in", "Sign in first.");
	};

	const sameOrigin = (req: Request) => {
		if (
			req.headers.origin !== origin &&
			req.headers["sec-fetch-site"] !== "same-origin"
		) {
			refuse(403, "cross_origin", "This request came from another site.");
		}
	};

	// The app serves the page itself. Another site must not be able to put it in a frame.
	router.use("/connect/:id", (_req, res, next) => {
		res.set({ "x-frame-options": "DENY", "referrer-policy": "no-referrer" });
		next();
	});
	router.use("/connect/:id/:action", limit, (_req, res, next) => {
		res.set("cache-control", "no-store");
		next();
	});

	router.get("/connect/:id/request", async (req, res) => {
		await person(req);
		const { details, clientId, clientName } = await waiting(req, res);
		const to = new URL(String(details.params.redirect_uri));
		const out: ConnectRequest = {
			client: {
				name: clientName,
				host: clientId.startsWith("https://") ? new URL(clientId).host : null,
			},
			redirect: {
				host: to.host || to.protocol,
				local: LOCAL.has(to.hostname),
			},
		};
		res.json(out);
	});

	router.post(
		"/connect/:id/approve",
		express.json({ limit: "256kb" }),
		async (req, res) => {
			sameOrigin(req);
			const userId = await person(req);
			const { details, clientId, clientName } = await waiting(req, res);
			if (details.result) {
				res.json({ redirect: details.returnTo }); // answered already (a double click)
				return;
			}
			const name = cleanName(req.body?.name);
			const access = await o.parse(req.body?.access, userId);
			const agentId = await createAgent(o.db, {
				userId,
				name,
				access,
				clientId,
				clientName,
			});
			const grant = new provider.Grant({ accountId: userId, clientId });
			grant.jti = agentId;
			grant.addResourceScope(resource, SCOPE);
			await grant.save();
			const redirect = await provider.interactionResult(
				req,
				res,
				{ login: { accountId: userId }, consent: { grantId: agentId } },
				{ mergeWithLastSubmission: false },
			);
			res.json({ redirect });
		},
	);

	router.post("/connect/:id/deny", async (req, res) => {
		sameOrigin(req);
		await person(req);
		const { details } = await waiting(req, res);
		if (details.result) {
			res.json({ redirect: details.returnTo });
			return;
		}
		const redirect = await provider.interactionResult(
			req,
			res,
			{ error: "access_denied", error_description: "The request was denied" },
			{ mergeWithLastSubmission: false },
		);
		res.json({ redirect });
	});

	// Gatehouse's own refusals. Anything else (say, from parseAccess) goes to the app's error handler.
	const onError: ErrorRequestHandler = (e, _req, res, next) => {
		if (!(e instanceof GatehouseError) || res.headersSent) return next(e);
		res.status(e.status).json({ error: e.message, code: e.code });
	};
	router.use(onError);
	return router;
}
