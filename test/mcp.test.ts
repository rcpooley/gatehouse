// The official MCP client against a real MCP server behind requireAgent, with nothing but its URL.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
	Client as McpClient,
	type OAuthClientProvider,
	StreamableHTTPClientTransport,
	UnauthorizedError,
} from "@modelcontextprotocol/client";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import type { Express } from "express";
import type { Gatehouse } from "../src/index.ts";
import {
	type Access,
	Browser,
	Client,
	type Json,
	LOOPBACK,
	startApp,
} from "./helpers.ts";

function mountMcp(app: Express, gatehouse: Gatehouse<Access>) {
	app.post("/mcp", gatehouse.requireAgent, (req, res) => {
		const agent = gatehouse.agentOf(req);
		const handler = createMcpHandler(
			() => {
				const server = new McpServer({ name: "test", version: "1" });
				server.registerTool("whoami", { description: "Who am I?" }, () => ({
					content: [{ type: "text", text: `${agent.userId}/${agent.name}` }],
				}));
				return server;
			},
			{ legacy: "stateless", responseMode: "json" },
		);
		return toNodeHandler(handler)(req, res);
	});
}

test("the official MCP client connects, and refreshes by itself", async () => {
	const app = await startApp({ mount: mountMcp });
	const saved: Json = {};
	const provider: OAuthClientProvider = {
		redirectUrl: LOOPBACK,
		clientMetadata: { client_name: "Official", redirect_uris: [LOOPBACK] },
		clientInformation: () => saved.client,
		saveClientInformation: (v) => {
			saved.client = v;
		},
		tokens: () => saved.tokens,
		saveTokens: (v) => {
			saved.tokens = v;
		},
		redirectToAuthorization: (url) => {
			saved.url = url;
		},
		saveCodeVerifier: (v) => {
			saved.verifier = v;
		},
		codeVerifier: () => saved.verifier,
	};
	const transport = () =>
		new StreamableHTTPClientTransport(new URL(`${app.origin}/mcp`), {
			authProvider: provider,
		});
	try {
		const first = transport();
		await assert.rejects(
			new McpClient({ name: "t", version: "1" }).connect(first),
			UnauthorizedError,
		);

		const browser = new Browser(app.origin, "alice");
		const opened = await browser.fetch(saved.url.href);
		const page = new URL(opened.headers.get("location") ?? "", app.origin);
		const helper = new Client(app.origin);
		const approved = await browser.post(`${page.pathname}/approve`, {
			name: "Official agent",
			access: { may: [] },
		});
		const { redirect }: Json = await approved.json();
		const back = await helper.finish(browser, redirect);
		await first.finishAuth(back.searchParams);

		const client = new McpClient({ name: "t", version: "1" });
		await client.connect(transport());
		const call = async () =>
			((await client.callTool({ name: "whoami" })) as Json).content[0].text;
		assert.equal(await call(), "alice/Official agent");

		const before = saved.tokens.access_token;
		await app.pool.query(
			"UPDATE gatehouse_oauth SET expires_at = now() WHERE kind = 'AccessToken'",
		);
		assert.equal(await call(), "alice/Official agent");
		assert.notEqual(saved.tokens.access_token, before);
		await client.close();
		assert.deepEqual(app.errors, []);
	} finally {
		await app.close();
	}
});
