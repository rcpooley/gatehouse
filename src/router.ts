// The HTTP side: discovery, the OAuth endpoints, and the API the app's approval page calls.
import express, {
	type ErrorRequestHandler,
	type Request,
	type Response,
	Router,
} from "express";
import type Provider from "oidc-provider";
import { errors } from "oidc-provider";
import {
	answered,
	claimRequest,
	cleanName,
	createAgent,
	type createAgents,
} from "./agents.ts";
import type { PgPool } from "./db.ts";
import { CLIENT_NAME_MAX, cleanText, clientDetails } from "./documents.ts";
import { GatehouseError } from "./errors.ts";
import { SCOPE, SESSION_COOKIE } from "./provider.ts";
import { rateLimit } from "./rateLimit.ts";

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
	disconnect: ReturnType<typeof createAgents<Access>>["disconnect"];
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

	// Postgres can't store this character, and nothing valid has it.
	const badCharacters = (res: Response, values: Iterable<unknown>) => {
		if (![...values].some((v) => String(v).includes("\0"))) return false;
		res.status(400).json({
			error: "invalid_request",
			error_description: "The request has invalid characters",
		});
		return true;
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
		if (badCharacters(res, from.values())) return;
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
	// Anyone can register, and it is stored for a day, so it has a lower limit of its own.
	router.options("/oauth/register", (_req, res) => {
		res
			.set({
				"access-control-allow-origin": "*",
				"access-control-allow-methods": "POST",
				"access-control-allow-headers": "content-type",
			})
			.status(204)
			.end();
	});
	router.post(
		"/oauth/register",
		rateLimit(Math.ceil(o.perMinute / 6)),
		express.json({ limit: "16kb" }),
		(req, res) => {
			res.set("access-control-allow-origin", "*");
			req.body = clientDetails(req.body);
			toProvider(req, res);
		},
	);

	router.post(
		["/oauth/token", "/oauth/revoke"],
		express.urlencoded({ extended: false, limit: "16kb" }),
		(req, res) => {
			if (req.body) {
				if (badCharacters(res, Object.values(req.body))) return;
				// Some clients repeat the scope they first asked for, which isn't the one they got.
				const { scope: _, ...body } = req.body;
				if (body.resource) body.resource = cleanResource(body.resource);
				req.body = body;
			}
			toProvider(req, res);
		},
	);
	router.options(["/oauth/token", "/oauth/revoke"], toProvider);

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

	const expired = () =>
		refuse(
			404,
			"expired",
			"This sign-in has expired. Start again from your agent.",
		);

	/** The waiting request, for the browser that started it. */
	const waiting = async (req: Request, res: Response) => {
		const details = await provider.interactionDetails(req, res).catch((e) => {
			if (e instanceof errors.SessionNotFound) return null;
			throw e;
		});
		if (!details || details.uid !== req.params.id) return expired();
		const clientId = String(details.params.client_id);
		const client = await provider.Client.find(clientId).catch((e) => {
			if (!(e instanceof errors.OIDCProviderError)) throw e;
			return refuse(
				502,
				"client_unavailable",
				"This agent's details can't be read right now. Try again in a moment.",
			);
		});
		if (!client) return expired();
		return {
			details,
			clientId,
			client: clientDetails({
				client_name: client.clientName,
				redirect_uris: client.redirectUris,
			}),
			clientName: cleanText(client.clientName ?? "", CLIENT_NAME_MAX) || null,
			/** Who approved it already, if anyone did. */
			approvedBy: details.result?.login?.accountId,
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
		const userId = await person(req);
		const { details, clientId, clientName, approvedBy } = await waiting(
			req,
			res,
		);
		if (details.result && approvedBy !== userId) throw answered();
		const to = new URL(String(details.params.redirect_uri));
		const web = to.protocol === "https:" || to.protocol === "http:";
		const out: ConnectRequest = {
			client: {
				name: clientName,
				host: clientId.startsWith("https://") ? new URL(clientId).host : null,
			},
			redirect: {
				// An app's own scheme (cursor://…) goes to that app, whatever host the address names.
				host: web ? to.host : to.protocol,
				local: web && LOCAL.has(to.hostname),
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
			const { details, clientId, clientName, client, approvedBy } =
				await waiting(req, res);
			if (details.result) {
				// Only the person who approved may carry on with it (a second click, a lost response).
				if (approvedBy !== userId) throw answered();
				res.json({ redirect: details.returnTo });
				return;
			}
			const name = cleanName(req.body?.name);
			const access = await o.parse(req.body?.access, userId);
			const agentId = await createAgent(o.db, {
				requestId: details.uid,
				userId,
				name,
				access,
				clientId,
				clientName,
				client,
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
		const userId = await person(req);
		const { details, approvedBy } = await waiting(req, res);
		if (details.result && approvedBy) {
			// Changing your mind takes the approval back. Someone else's isn't yours to answer.
			if (approvedBy !== userId) throw answered();
			await o.disconnect(userId, String(details.result.consent?.grantId));
		} else if (!details.result && !(await claimRequest(o.db, details.uid))) {
			throw answered(); // being approved at this moment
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
