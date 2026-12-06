// The OAuth server itself: oidc-provider, configured for agents connecting to one app.
//
// Out of the box the library is an OpenID provider that remembers who signed in. Here the app's own
// login decides that, every time, so three settings matter and belong together:
// - `policy` asks for a sign-in on every request
// - `loadExistingGrant` uses only the approval that was just given
// - the router removes the library's session cookie from requests (src/router.ts)
// Without them, a second person in the same browser can be connected to the first person's account.
import { createHash, generateKeyPairSync } from "node:crypto";
import Provider, {
	type Configuration,
	errors,
	interactionPolicy,
	type JWK,
} from "oidc-provider";
import { createAdapter } from "./adapter.ts";
import type { PgPool } from "./db.ts";

/** OAuth scopes aren't used for permissions (the app's `access` is), but a token needs one. */
export const SCOPE = "agent";

export const SESSION_COOKIE = "gatehouse_session";

const HOUR = 3600;
const DAY = 24 * HOUR;
const ACCESS_TOKEN_TTL = HOUR;
const REFRESH_TOKEN_TTL = 90 * DAY;

function policy() {
	const p = interactionPolicy.base();
	p.get("login")?.checks.add(
		new interactionPolicy.Check(
			"always_ask",
			"the app decides who is signed in",
			(ctx) => !ctx.oidc.result?.login,
		),
	);
	return p;
}

/** oidc-provider needs a signing key to start. Nothing Gatehouse issues is signed with it. */
function unusedSigningKey(): JWK {
	const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
	return { ...privateKey.export({ format: "jwk" }), use: "sig" } as JWK;
}

const escapeHtml = (s: string) =>
	s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function createProvider(o: {
	db: PgPool;
	origin: string;
	resource: string;
	name: string;
	secret: string;
	onError: (error: unknown) => void;
}): Provider {
	const config: Configuration = {
		adapter: createAdapter(o.db),
		jwks: { keys: [unusedSigningKey()] },
		scopes: [],
		responseTypes: ["code"],
		clientAuthMethods: ["none"],
		clientDefaults: {
			// Agents on someone's computer: they can't keep a secret, and listen on a different port each
			// time, which is only allowed for native clients.
			application_type: "native",
			token_endpoint_auth_method: "none",
			grant_types: ["authorization_code", "refresh_token"],
			response_types: ["code"],
		},
		routes: {
			authorization: "/oauth/authorize",
			token: "/oauth/token",
			registration: "/oauth/register",
			revocation: "/oauth/revoke",
			jwks: "/oauth/jwks",
		},
		cookies: {
			names: {
				session: SESSION_COOKIE,
				interaction: "gatehouse_connect",
				resume: "gatehouse_resume",
			},
			keys: [
				createHash("sha256")
					.update(`gatehouse:cookies:${o.secret}`)
					.digest("hex"),
			],
		},
		features: {
			devInteractions: { enabled: false },
			userinfo: { enabled: false },
			rpInitiatedLogout: { enabled: false },
			pushedAuthorizationRequests: { enabled: false },
			dPoP: { enabled: false },
			registration: {
				enabled: true,
				issueRegistrationAccessToken: false,
			},
			revocation: {
				enabled: true,
				// A client may hand back only its own tokens.
				allowedPolicy: (_ctx, client, token) =>
					token.clientId === client.clientId,
			},
			// Experimental in oidc-provider: `ack` accepts this draft, and the dependency is pinned to a
			// minor version because a minor may change it.
			clientIdMetadataDocument: { enabled: true, ack: "draft-03" },
			resourceIndicators: {
				enabled: true,
				defaultResource: () => o.resource,
				useGrantedResource: () => true,
				getResourceServerInfo: (_ctx, resource) => {
					if (resource !== o.resource) throw new errors.InvalidTarget();
					return {
						scope: SCOPE,
						audience: o.resource,
						accessTokenFormat: "opaque",
						accessTokenTTL: ACCESS_TOKEN_TTL,
					};
				},
			},
		},
		interactions: {
			policy: policy(),
			url: (_ctx, interaction) => `/connect/${interaction.uid}`,
		},
		loadExistingGrant: async (ctx) => {
			const id = ctx.oidc.result?.consent?.grantId;
			return id ? ctx.oidc.provider.Grant.find(id) : undefined;
		},
		findAccount: (_ctx, id) => ({
			accountId: id,
			claims: () => ({ sub: id }),
		}),
		issueRefreshToken: () => true,
		expiresWithSession: () => false,
		rotateRefreshToken: true,
		// Signing out from the client disconnects the agent, whichever token it hands back.
		revokeGrantPolicy: () => true,
		ttl: {
			AccessToken: ACCESS_TOKEN_TTL,
			AuthorizationCode: 5 * 60,
			RefreshToken: REFRESH_TOKEN_TTL,
			// The agent's lifetime is its refresh token's, not this.
			Grant: 100 * 365 * DAY,
			Interaction: HOUR,
			Session: 10 * 60,
			IdToken: HOUR,
		},
		clientBasedCORS: () => true,
		// The library checks where a client's metadata document is hosted through this dispatcher, and
		// only warns if it couldn't set that up. Refuse instead, so nobody can make the app fetch from
		// its own network.
		fetch: (url, options) => {
			if (!(options as { dispatcher?: unknown }).dispatcher) {
				throw new Error("gatehouse: refusing an unprotected outgoing request");
			}
			return globalThis.fetch(url, options);
		},
		renderError: (ctx, out) => {
			ctx.type = "html";
			ctx.body = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Couldn't connect</title><body style="font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem"><h1 style="font-size:1.25rem">Couldn't connect to ${escapeHtml(o.name)}</h1><p>Start again from your agent.</p><p style="color:#666">${escapeHtml(String(out.error_description ?? out.error))}</p></body></html>`;
		},
	};
	const provider = new Provider(o.origin, config);
	// Cookies and URLs follow the headers the router sets from publicUrl.
	provider.proxy = true;
	provider.on("server_error", (_ctx, error) => o.onError(error));
	return provider;
}
