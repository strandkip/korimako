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

interface RateLimit {
	limit(o: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
	/* Workers rate limiting bindings; absent in tests and wrangler dev. */
	LIMITER?: RateLimit;
	AUDIT_LIMITER?: RateLimit;
	/* The service-wide audit counter, a Durable Object (counter.ts). */
	AUDITS?: {
		idFromName(name: string): unknown;
		get(id: unknown): { admit(limit: number): Promise<boolean> };
	};
}

/* Audits for the whole service, per hour. */
export const AUDITS_PER_HOUR = 500;

const MAX_BODY = 65536;

const ABOUT = `korimako ${VERSION}

A remote MCP server that makes DNS queries for agents that cannot send
DNS packets themselves. Add this URL, with /mcp on the end, to your MCP
client as a remote server:

    POST /mcp    MCP Streamable HTTP, stateless, no authentication

It offers two tools: dns_query, which makes one query, and dns_audit,
which audits a delegation chain from the root down. Both are rate
limited per client address, and audits also for the whole service.
Nothing about the queries is logged or kept.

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

	const key = req.headers.get("cf-connecting-ip") ?? "unknown";
	if (env.LIMITER) {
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
	/*
	 * Each audit is admitted on its own: at most one per request, so a
	 * batch cannot multiply the subrequests, then the per-client and
	 * service-wide limits.
	 */
	let audits = 0;
	const admitAudit = async (): Promise<string | null> => {
		if (++audits > 1)
			return "only one dns_audit per request";
		if (env.AUDIT_LIMITER &&
		    !(await env.AUDIT_LIMITER.limit({ key })).success)
			return "audit rate limit exceeded: 6 a minute per client " +
			    "address; try again in a minute";
		if (env.AUDITS && !(await env.AUDITS.get(env.AUDITS.idFromName(
		    "global")).admit(AUDITS_PER_HOUR)))
			return `the service-wide limit of ${AUDITS_PER_HOUR} ` +
			    `audits an hour is reached; try again later`;
		return null;
	};
	const cf = (req as { cf?: { colo?: unknown } }).cf;
	const out = await handleRpc(t, body, { admitAudit,
	    colo: typeof cf?.colo === "string" ? cf.colo : undefined });
	if (out === null)
		return new Response(null, { status: 202 });
	return json(out);
}
