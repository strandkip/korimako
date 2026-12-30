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
 *
 * Where any part of this software is not protected by copyright, the
 * author claims no rights in it, and anyone may use, copy, modify and
 * distribute it for any purpose without restriction. The disclaimer
 * above applies to it too.
 */

/* HTTP routing, rate limiting and the request body limit. */

import { AUDITS_PER_HOUR, AUDITS_PER_MINUTE, BATCH_MAX, MANY,
    TRANSFERS_PER_HOUR, TRANSFERS_PER_MINUTE } from "./limits.ts";
import type { Grant } from "./allowance.ts";
import { clientKey } from "./client.ts";
import type { Registries } from "./iana.ts";
import { VERSION, handleRpc } from "./mcp.ts";
import { aboutHtml, aboutText, wantsHtml } from "./page.ts";
import type { Transport } from "./query.ts";

interface RateLimit {
	/* delta is what the call counts as; 1 if it is left out. */
	limit(o: { key: string; delta?: number }):
	    Promise<{ success: boolean }>;
}

export interface Env {
	/* Workers rate limiting bindings; absent in tests and wrangler dev. */
	LIMITER?: RateLimit;
	AUDIT_LIMITER?: RateLimit;
	TRANSFER_LIMITER?: RateLimit;
	/*
	 * The service-wide counters of audits and of transfers, two objects
	 * of one Durable Object class (counter.ts).
	 */
	AUDITS?: {
		idFromName(name: string): unknown;
		get(id: unknown): { admit(limit: number): Promise<boolean> };
	};
	/*
	 * The counter of dns_query_many's questions, another. Without it
	 * every list is refused.
	 */
	QUESTIONS?: {
		idFromName(name: string): unknown;
		get(id: unknown): {
			take(client: string, want: number, perMinute: number,
			    perHour: number): Promise<Grant>;
			giveBack(taken: number, client: string, n: number):
			    Promise<void>;
		};
	};
	/* IANA's registries and the trust anchors, fetched daily and kept. */
	REGISTRIES?: {
		idFromName(name: string): unknown;
		get(id: unknown): { current(): Promise<Registries> };
	};
}

export { AUDITS_PER_HOUR };

const MAX_BODY = 65536;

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
		/*
		 * People with browsers get a page; programs get text. The
		 * answer depends on Accept, so caches must keep both.
		 */
		const html = wantsHtml(req.headers.get("accept"));
		const body = html ? aboutHtml(VERSION, url.host) :
		    aboutText(VERSION);
		const headers: Record<string, string> = {
			"content-type": html ? "text/html; charset=utf-8" :
			    "text/plain; charset=utf-8",
			"vary": "Accept",
			"cache-control": "public, max-age=300",
		};
		if (html)
			headers["content-security-policy"] = "default-src 'none'; " +
			    "img-src 'self'; style-src 'unsafe-inline'; " +
			    "font-src 'self'; base-uri 'none'; form-action 'none'; " +
			    "frame-ancestors 'none'";
		return new Response(req.method === "HEAD" ? null : body,
		    { headers });
	}
	if (url.pathname !== "/mcp")
		return new Response("not found\n", { status: 404 });
	if (req.method !== "POST")
		return new Response("method not allowed\n", { status: 405,
		    headers: { allow: "POST" } });

	const key = clientKey(req.headers.get("cf-connecting-ip"));
	const limited = async (delta: number): Promise<Response | null> => {
		if (!env.LIMITER ||
		    (await env.LIMITER.limit({ key, delta })).success)
			return null;
		return rpcError(429, -32000,
		    "rate limit exceeded; try again in a minute",
		    { "retry-after": "60" });
	};
	const refused = await limited(1);
	if (refused !== null)
		return refused;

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
	 * A batch counts as its messages, not as one request, or it would
	 * be a way round the limit. The first was counted above, before
	 * the body was read.
	 */
	if (Array.isArray(body) && body.length > 1) {
		if (body.length > BATCH_MAX)
			return rpcError(400, -32600,
			    `at most ${BATCH_MAX} messages in a batch`);
		const over = await limited(body.length - 1);
		if (over !== null)
			return over;
	}
	/*
	 * Each audit is admitted on its own: at most one per request, so a
	 * batch cannot multiply the subrequests, then the per-client and
	 * service-wide limits. A transfer is admitted the same way. A list of
	 * questions counts as one of these too, and is then charged by the
	 * question.
	 */
	let large = 0;
	const ONE = "only one dns_audit, dns_query_many or dns_transfer per " +
	    "request";
	const admitAudit = async (): Promise<string | null> => {
		if (++large > 1)
			return ONE;
		if (env.AUDIT_LIMITER &&
		    !(await env.AUDIT_LIMITER.limit({ key })).success)
			return "audit rate limit exceeded: " +
			    `${AUDITS_PER_MINUTE} a minute per client address; ` +
			    "try again in a minute";
		if (env.AUDITS && !(await env.AUDITS.get(env.AUDITS.idFromName(
		    "global")).admit(AUDITS_PER_HOUR)))
			return `the service-wide limit of ${AUDITS_PER_HOUR} ` +
			    `audits an hour is reached; try again later`;
		return null;
	};
	const admitTransfer = async (): Promise<string | null> => {
		if (++large > 1)
			return ONE;
		if (env.TRANSFER_LIMITER &&
		    !(await env.TRANSFER_LIMITER.limit({ key })).success)
			return "transfer rate limit exceeded: " +
			    `${TRANSFERS_PER_MINUTE} a minute per client address; ` +
			    "try again in a minute";
		if (env.AUDITS && !(await env.AUDITS.get(env.AUDITS.idFromName(
		    "transfers")).admit(TRANSFERS_PER_HOUR)))
			return `the service-wide limit of ${TRANSFERS_PER_HOUR} ` +
			    "transfers an hour is reached; try again later";
		return null;
	};
	const counter = env.QUESTIONS?.get(env.QUESTIONS.idFromName("global"));
	const admitMany = async (want: number): Promise<Grant | string> => {
		if (++large > 1)
			return ONE;
		/* Without its counter the limit cannot be kept: refuse. */
		const no = "the rate limit cannot be checked just now; try " +
		    "again in a minute";
		if (counter === undefined)
			return no;
		try {
			return await counter.take(key, want, MANY.perMinute,
			    MANY.perHour);
		} catch {
			return no;
		}
	};
	const giveBack = async (taken: number, n: number): Promise<void> => {
		/* Failing to give back only leaves the client with less. */
		await counter?.giveBack(taken, key, n).catch(() => {});
	};
	const registries = async (): Promise<Registries | undefined> => {
		try {
			return await env.REGISTRIES?.get(
			    env.REGISTRIES.idFromName("iana")).current();
		} catch {
			return undefined;	/* the compiled copy will do */
		}
	};
	const cf = (req as { cf?: { colo?: unknown } }).cf;
	const out = await handleRpc(t, body, { admitAudit, admitMany, giveBack,
	    admitTransfer, registries,
	    colo: typeof cf?.colo === "string" ? cf.colo : undefined });
	if (out === null)
		return new Response(null, { status: 202 });
	return json(out);
}
