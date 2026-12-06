# Design

## Pieces

| File               |                                                                         |
| ------------------ | ----------------------------------------------------------------------- |
| `src/index.ts`     | `createGatehouse`, options, `requireAgent`                              |
| `src/router.ts`    | Every HTTP route. Cleans up requests before the OAuth library sees them |
| `src/provider.ts`  | The configuration of `oidc-provider`                                    |
| `src/adapter.ts`   | The library's storage, in Postgres                                      |
| `src/agents.ts`    | Agents: list, edit, disconnect, look up by token, cleanup               |
| `src/documents.ts` | What is taken from a client's description of itself, and fetching it    |
| `src/db.ts`        | Tables and migrations                                                   |

## Agents and credentials

An **agent** (`gatehouse_agents`) is the record apps work with: a person, a name and permissions. A
credential is only a way to prove which agent is calling. OAuth is the one kind today, in
`gatehouse_oauth`. Another kind, such as a long-lived key, would be another table pointing at agents and
another lookup in `requireAgent`, with no change for apps.

`gatehouse_oauth` holds the library's records by kind. The library's _Grant_ (one person's approval of one
client) has the agent's id as its own, and every code and token carries that id in `agent_id`. So:

- Disconnecting deletes the agent row, and the foreign key deletes the rest.
- When the library revokes a grant, because a token was reused or the client signed out, the adapter
  deletes the agent.
- A token request that is running while its agent is disconnected fails on the foreign key, which becomes
  `invalid_grant`.

The agent is created when the person approves and hidden until its client collects a token
(`connected_at`), so an abandoned sign-in never shows up. Cleanup removes it after an hour.

Permissions are the app's own JSON, read with the agent on every request. OAuth scopes aren't used for
them, because they are fixed when a token is issued. Every token has the same scope, `agent`, and the
scopes a client asks for are ignored.

## A sign-in

1. A request to `/mcp` without a token gets a 401 that names the protected-resource metadata, which names
   this app as the authorization server.
2. The client identifies itself, either by registering (`/oauth/register`) or with a URL that serves its
   details (a client ID metadata document).
3. It opens `/oauth/authorize` in the browser. The library stores the request and redirects to
   `/connect/<id>`, with a signed cookie for that path.
4. The app's page reads the request and posts the approval. The cookie proves it is the browser that
   started it, and `currentUser` says who is approving.
5. The browser goes back through `/oauth/authorize/<id>` to the client with a code, which it exchanges for
   tokens with its PKCE verifier.

## Who is signed in

By default the library remembers who approved last and skips questions it has an answer to. With the app's
own login next to it, that goes wrong: after one person approves, a second person in the same browser can
get connected to the first one's account without being asked. Three settings prevent it and belong
together: a login check that always asks, `loadExistingGrant` that accepts only the approval just given,
and removing the library's session cookie from requests. The tests for this run with both a loopback and an
`https` client, because the library treats them differently.

A request is also answered once. Creating the agent marks the request answered in the same transaction, so
two answers at the same moment can't both count. After an approval, only the person who gave it can
continue or take it back, which disconnects the agent.

## Clients

Anyone can introduce a client, so nothing it says is trusted and little of it is used: a name and up to 10
redirect addresses, whether it registers or publishes a metadata document.

- **Registrations** are stored, so they have a lower rate limit. An unused one is deleted after a day. One
  that someone approved is kept, because the client reuses its id.
- **Documents** are fetched when anyone names their URL, without signing in. Gatehouse reads at most 64 KB,
  counted after decompression, and never fetches what a document points to. The library drops connections
  to private addresses before sending a request, and if it can't set that up, the fetch is refused.
- **An approved client's last good document is kept** and used while its site can't be reached. Otherwise
  an outage there would stop every one of its agents from refreshing. A 404 or 410 means the client was
  withdrawn, and ends that.
- **An invalid sign-in request redirects to the client's own registered address with an error**, as OAuth
  says to. Since anyone can register an address, a link to the app can be made to lead elsewhere. No code
  or token goes with it.

## Refresh tokens

A refresh token is replaced on each use, and using an old one is the sign of a stolen copy. But sessions on
one computer share a stored sign-in and can refresh at the same moment, and a response can be lost. So a
replaced token keeps working for 30 seconds (`REFRESH_GRACE_SECONDS`), each use giving a new one. The cost
is that a thief who uses a copy within those 30 seconds isn't noticed by this check.

## Smaller choices

- **Clients are public and "native".** None can keep a secret. Native is what allows a different loopback
  port on each sign-in.
- **The resource** a client asks for may be the origin or `/mcp`, with or without a trailing slash. All
  mean `/mcp`.
- **URLs come from `publicUrl`**, never from the request's `Host` or forwarding headers.
- **Request bodies are parsed before the library sees them**, to trim them. It logs one warning about that
  per process.
- **Codes are consumed atomically** in the adapter: the library checks and then consumes, so two requests
  could both pass.
