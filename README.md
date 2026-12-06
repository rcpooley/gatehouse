# Gatehouse

Lets AI agents connect to your app. Add your app's MCP address to Claude Code, Codex, claude.ai or any
other MCP client, and it opens your app in the browser, where you choose what the agent may do.

Gatehouse is a library, not a service. It runs inside your Express app and keeps its tables in your
Postgres database. It gives you:

- **The OAuth server MCP clients expect**: discovery, client registration, PKCE, short-lived access
  tokens and rotating refresh tokens. The protocol itself is [`oidc-provider`](https://github.com/panva/node-oidc-provider),
  configured for this one job.
- **Agents as records**: each sign-in is an agent with a name, a person it acts for, and permissions you
  define. Edit or disconnect one and it applies to its next request.
- **One check for requests**: `requireAgent`.

What it does **not** do: log people in, draw pages, or decide what a permission means. Your app already
has a login, and you build the approval page and the list of agents in your own UI.

```sh
npm install @rcpooley/gatehouse
```

Node 22.18 or newer, Express 5, Postgres 13 or newer.

## Setup

```ts
import { createGatehouse } from "@rcpooley/gatehouse";

const gatehouse = await createGatehouse({
	db: pool, // your pg.Pool
	publicUrl: "https://app.example.com",
	name: "Example",
	secret: process.env.APP_SECRET, // at least 32 characters
	currentUser: (req) => sessionFrom(req)?.userId ?? null,
	parseAccess: (input) => Access.parse(input),
});

app.set("trust proxy", 1); // if a proxy is in front: rate limits go by req.ip
app.use(gatehouse.router); // at the root, before any catch-all route

app.post("/mcp", gatehouse.requireAgent, (req, res) => {
	const agent = gatehouse.agentOf(req); // { id, userId, name, access, clientName, … }
	// … your MCP server
});
```

`createGatehouse` applies its migrations (`gatehouse_*` tables) and starts an hourly cleanup. Every option
is described in [`src/index.ts`](src/index.ts).

- **`currentUser`** must look at your own login cookie and nothing else. It decides whose account an agent
  is connected to.
- **`parseAccess`** checks the permissions a person picked and returns what to store, as JSON. Throw what
  your routes throw for bad input: it goes to your Express error handler.
- The MCP endpoint is `/mcp` on `publicUrl`. `requireAgent` works on any other route too.

## The approval page

A sign-in sends the browser to `/connect/<id>` on your app, which you serve. The page calls three routes
under its own address:

| Request                      |                                                                         |
| ---------------------------- | ----------------------------------------------------------------------- |
| `GET /connect/<id>/request`  | What is asking: `{ client: { name, host }, redirect: { host, local } }` |
| `POST /connect/<id>/approve` | `{ name, access }`. Returns `{ redirect }`                              |
| `POST /connect/<id>/deny`    | Returns `{ redirect }`                                                  |

After approving or denying, set `location.href = redirect`. Errors are `{ error, code }`:

- `not_signed_in` (401): send the person to your login and back to this page.
- `expired` (404): the sign-in is over an hour old, or was started in another browser.
- `answered` (409): someone already approved or denied it. Start again from the agent.
- `client_unavailable` (502): the site with the client's details can't be read. Trying again may work.
- `bad_name` (400) and `too_many_agents` (409): show `error`, and let them try again.

Show where the sign-in goes. `client.name` is whatever the client calls itself, so the person needs
`redirect` to judge it: `local` means a program on their own computer, and otherwise `host` is the site
that will get access, or an app's own scheme, such as `cursor:`. `client.host` is the site that publishes the client's details, if there is one.

## The agents page

```ts
await gatehouse.agents.list(userId);
await gatehouse.agents.get(userId, id);
await gatehouse.agents.update(userId, id, { name, access }); // null if it isn't theirs
await gatehouse.agents.disconnect(userId, id); // false if it isn't theirs
await gatehouse.agents.disconnectAll(userId); // when an account is deleted
```

Call these from routes only your signed-in people can reach. If agents can reach them too, an agent could
raise its own permissions.

## Rules it keeps

- Every sign-in asks, is answered once, and makes a new agent.
- An access token lasts an hour. A refresh token lasts 90 days from its last use and is replaced each time.
- A replaced refresh token still works for 30 seconds. After that, using it disconnects the agent, since
  it may have been stolen.
- Only hashes of tokens are stored.
- Agents can't approve agents.
- A person can have 50 agents. One address can make 60 sign-in requests a minute (`rateLimit`, counted per
  process), and register 10 clients.

How it works inside: [docs/design.md](docs/design.md).

## Development

```sh
npm install
npm run check   # types, lint and tests
```

Tests need Postgres and wipe the `gatehouse_*` tables in `TEST_DATABASE_URL`, by default
`postgres://gatehouse_test@127.0.0.1:5432/gatehouse_test`.

To release: change the version in `package.json` and push a matching tag (`v0.2.0`).
