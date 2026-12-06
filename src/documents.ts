// Client ID metadata documents: a client whose id is an https URL describes itself at that address.
// Anyone can name any URL, so a document is read with a size limit and only the fields a registration
// may have are used. The last good copy is kept for clients someone approved, so that their site
// being down for a moment doesn't sign every agent out.
import type { PgPool, Queryable } from "./db.ts";

const MAX_BYTES = 64 * 1024;
const KIND = "Document";

export const CLIENT_NAME_MAX = 100;
const MAX_REDIRECTS = 10;
const MAX_REDIRECT_CHARS = 2000;

/** What Gatehouse takes from a client's description of itself, however it arrives. */
export interface ClientDetails {
	client_name?: string;
	redirect_uris?: unknown[];
	token_endpoint_auth_method: "none";
}

export function clientDetails(body: unknown): ClientDetails {
	const given = (body ?? {}) as Record<string, unknown>;
	const name =
		typeof given.client_name === "string"
			? cleanText(given.client_name, CLIENT_NAME_MAX)
			: "";
	// Anything but a short list of addresses is left out, which the library then refuses.
	const uris = Array.isArray(given.redirect_uris) ? given.redirect_uris : [];
	const fits =
		uris.length <= MAX_REDIRECTS &&
		uris.every((u) => typeof u === "string" && !u.includes("\0")) &&
		uris.join("").length <= MAX_REDIRECT_CHARS;
	return {
		...(name ? { client_name: name } : {}),
		...(fits ? { redirect_uris: uris.map((u) => u.toWellFormed()) } : {}),
		// Said here too: the library makes a secret from the request alone, before its defaults.
		token_endpoint_auth_method: "none",
	};
}

/** Text Postgres can store, cut to length without leaving half a character. */
export function cleanText(s: string, max: number): string {
	return s.replaceAll("\0", "").trim().slice(0, max).toWellFormed();
}

async function readLimited(res: Response): Promise<string> {
	const chunks: Uint8Array[] = [];
	let size = 0;
	// Counted after decompression. Leaving the loop cancels the rest.
	for await (const chunk of res.body ?? []) {
		size += chunk.length;
		if (size > MAX_BYTES) throw new Error("client metadata is too large");
		chunks.push(chunk);
	}
	return Buffer.concat(chunks).toString("utf8");
}

/** The `fetch` oidc-provider uses. Documents are all it fetches. */
export function documentFetch(db: PgPool) {
	return async (
		input: string | URL | Request,
		options?: RequestInit,
	): Promise<Response> => {
		const id = String(input);
		// The library refuses private addresses through this dispatcher, but only warns if it couldn't
		// set that up. Refuse instead, so nobody can make the app fetch from its own network.
		if (!(options as { dispatcher?: unknown } | undefined)?.dispatcher) {
			throw new Error("gatehouse: refusing an unprotected outgoing request");
		}
		try {
			const res = await globalThis.fetch(input, options);
			if (res.status === 404 || res.status === 410) {
				await res.body?.cancel();
				return new Response(null, { status: res.status }); // withdrawn: no longer a client
			}
			if (res.status !== 200) {
				await res.body?.cancel();
				throw new Error(`client metadata answered ${res.status}`);
			}
			const body = JSON.parse(await readLimited(res));
			const document = { client_id: body?.client_id, ...clientDetails(body) };
			if (document.client_id === id) {
				await db.query(
					"UPDATE gatehouse_oauth SET payload = $3 WHERE kind = $1 AND id = $2 AND payload <> $3::jsonb",
					[KIND, id, JSON.stringify(document)],
				);
			}
			const headers = new Headers();
			for (const h of ["cache-control", "expires"]) {
				const v = res.headers.get(h);
				if (v) headers.set(h, v);
			}
			return Response.json(document, { headers });
		} catch (e) {
			const { rows } = await db.query(
				"SELECT payload FROM gatehouse_oauth WHERE kind = $1 AND id = $2",
				[KIND, id],
			);
			if (!rows[0]) throw e;
			return Response.json(rows[0].payload);
		}
	};
}

/** Remember an approved client's document. */
export async function keepDocument(
	db: Queryable,
	id: string,
	details: ClientDetails,
): Promise<void> {
	if (!id.startsWith("https://")) return;
	await db.query(
		"INSERT INTO gatehouse_oauth (kind, id, payload) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
		[KIND, id, JSON.stringify({ client_id: id, ...details })],
	);
}
