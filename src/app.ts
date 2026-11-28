/*
 * Copyright (c) 2026 Joe Abley
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* HTTP routing, rate limiting and the request body limit. */

import { VERSION, handleRpc } from "./mcp.ts";
import type { Transport } from "./query.ts";

export interface Env {
	/* A Workers rate limiting binding; absent in tests and wrangler dev. */
	LIMITER?: { limit(o: { key: string }): Promise<{ success: boolean }> };
}

const MAX_BODY = 65536;

const ABOUT = `korimako ${VERSION}

A remote MCP server that makes DNS queries for agents that cannot send
DNS packets themselves. Add this URL, with /mcp on the end, to your MCP
client as a remote server:

    POST /mcp    MCP Streamable HTTP, stateless, no authentication

It offers one tool, dns_query. Queries are rate limited per client
address. Nothing about the queries is logged or kept.

Source, licence and the AI-assistance disclosure:
https://github.com/strandkip/korimako
`;

function json(body: unknown, status = 200, extra: HeadersInit = {}):
    Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json", ...extra },
	});
}

function rpcError(status: number, code: number, message: string,
    extra: HeadersInit = {}): Response {
	return json({ jsonrpc: "2.0", id: null, error: { code, message } },
	    status, extra);
}

export async function handleRequest(req: Request, env: Env,
    t: Transport): Promise<Response> {
	const url = new URL(req.url);
	if (url.pathname === "/" || url.pathname === "") {
		if (req.method !== "GET" && req.method !== "HEAD")
			return new Response("method not allowed\n", { status: 405,
			    headers: { allow: "GET, HEAD" } });
		return new Response(req.method === "HEAD" ? null : ABOUT, {
			headers: { "content-type": "text/plain; charset=utf-8" },
		});
	}
	if (url.pathname !== "/mcp")
		return new Response("not found\n", { status: 404 });
	if (req.method !== "POST")
		return new Response("method not allowed\n", { status: 405,
		    headers: { allow: "POST" } });

	if (env.LIMITER) {
		const key = req.headers.get("cf-connecting-ip") ?? "unknown";
		const { success } = await env.LIMITER.limit({ key });
		if (!success)
			return rpcError(429, -32000,
			    "rate limit exceeded; try again in a minute",
			    { "retry-after": "60" });
	}

	const ct = (req.headers.get("content-type") ?? "").toLowerCase();
	if (!ct.startsWith("application/json"))
		return rpcError(415, -32700, "send application/json");
	const len = Number(req.headers.get("content-length") ?? "0");
	if (len > MAX_BODY)
		return rpcError(413, -32600, "request too large");
	const text = await req.text();
	if (text.length > MAX_BODY)
		return rpcError(413, -32600, "request too large");
	let body: unknown;
	try {
		body = JSON.parse(text);
	} catch {
		return rpcError(400, -32700, "parse error");
	}
	const out = await handleRpc(t, body);
	if (out === null)
		return new Response(null, { status: 202 });
	return json(out);
}
