# Gatehouse

A published library (`@rcpooley/gatehouse`). Usage: `README.md`. How it works and why:
`docs/design.md`. Read that before touching `src/provider.ts`, `src/adapter.ts` or `src/router.ts`.

- `npm run check` must pass before a commit.
- This repo is public. No secrets, private hostnames or personal details, in commits either.
- The exports of `src/index.ts`, the `/connect/<id>/…` routes and the database tables are what apps
  depend on. Migrations in `src/db.ts` are never edited once released.
- Upgrading `oidc-provider`: read its changelog. Client ID metadata documents are experimental there, so
  the version is pinned to a minor.
