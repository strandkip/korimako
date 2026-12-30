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

/*
 * The MCP endpoint and the query path, end to end, with a stand-in for
 * the network that answers like a resolver would.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { handleRequest } from "../src/app.ts";
import { PROTOCOL_VERSIONS, handleRpc } from "../src/mcp.ts";
import type { Transport } from "../src/query.ts";
import { decodeMessage } from "../src/wire.ts";

interface Sent { how: "doh" | "tcp" | "tls"; to: string; port?: number;
    query: Uint8Array }

/* Answers every A query with 192.0.2.1, and records what it was sent. */
function fake(opts: { fail?: string; addr?: string;
    answer?: Uint8Array } = {}) {
	const sent: Sent[] = [];
	const answer = (q: Uint8Array): Uint8Array => {
		if (opts.answer)
			return opts.answer;
		let p = 12;
		while (q[p] !== 0)
			p += q[p] + 1;
		p += 5;
		const qtype = (q[p - 4] << 8) | q[p - 3];
		const head = Uint8Array.from(q.subarray(0, p));
		head[2] |= 0x80;		/* QR */
		head[3] |= 0xa0;		/* RA AD */
		const an = qtype === 1 ? Uint8Array.from([0xc0, 0x0c, 0, 1, 0,
		    1, 0, 0, 0x0e, 0x10, 0, 4, ...(opts.addr ?? "192.0.2.1")
		    .split(".").map(Number)]) : new Uint8Array(0);
		head[7] = an.length ? 1 : 0;
		if (!an.length)
			head[3] |= 3;		/* NXDOMAIN, say */
		const opt = q.subarray(p);
		const out = new Uint8Array(head.length + an.length + opt.length);
		out.set(head);
		out.set(an, head.length);
		out.set(opt, head.length + an.length);
		return out;
	};
	let clock = 1764345600000;
	const t: Transport = {
		async doh(url, query) {
			sent.push({ how: "doh", to: url, query });
			if (opts.fail) {
				const e = new Error(opts.fail);
				e.name = "NetError";
				throw e;
			}
			clock += 7;
			return answer(query);
		},
		async tcp(address, port, query) {
			sent.push({ how: "tcp", to: address, port, query });
			clock += 11;
			return answer(query);
		},
		async tls(host, port, query) {
			sent.push({ how: "tls", to: host, port, query });
			clock += 13;
			return answer(query);
		},
		random16: () => 0xbeef,
		now: () => clock,
	};
	return { t, sent };
}

async function rpc(t: Transport, body: unknown, headers: HeadersInit = {}) {
	return handleRequest(new Request("https://korimako.test/mcp", {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify(body),
	}), {}, t);
}

async function call(t: Transport, args: unknown) {
	const res = await rpc(t, { jsonrpc: "2.0", id: 1,
	    method: "tools/call", params: { name: "dns_query",
	    arguments: args } });
	assert.equal(res.status, 200);
	const j = await res.json() as { result: { isError: boolean;
	    content: { type: string; text: string }[] } };
	return { isError: j.result.isError, text: j.result.content[0].text };
}

test("initialize negotiates the protocol version", async () => {
	const { t } = fake();
	for (const [asked, got] of [["2025-06-18", "2025-06-18"],
	    ["2099-01-01", PROTOCOL_VERSIONS[0]]]) {
		const res = await rpc(t, { jsonrpc: "2.0", id: 1,
		    method: "initialize", params: { protocolVersion: asked,
		    capabilities: {}, clientInfo: { name: "t", version: "1" } } });
		const j = await res.json() as { result: { protocolVersion: string;
		    capabilities: { tools: object }; serverInfo: { name: string } } };
		assert.equal(j.result.protocolVersion, got);
		assert.ok(j.result.capabilities.tools);
		assert.equal(j.result.serverInfo.name, "korimako");
	}
});

test("notifications get 202 and no body", async () => {
	const { t } = fake();
	const res = await rpc(t, { jsonrpc: "2.0",
	    method: "notifications/initialized" });
	assert.equal(res.status, 202);
	assert.equal(await res.text(), "");
});

test("tools/list offers the four tools", async () => {
	const { t } = fake();
	const res = await rpc(t, { jsonrpc: "2.0", id: "x",
	    method: "tools/list" });
	const j = await res.json() as { id: string; result: { tools:
	    { name: string; annotations: { readOnlyHint: boolean } }[] } };
	assert.equal(j.id, "x");
	assert.deepEqual(j.result.tools.map((x) => x.name),
	    ["dns_query", "dns_query_many", "dns_audit", "dns_transfer"]);
	assert.ok(j.result.tools.every((x) => x.annotations.readOnlyHint));
});

test("a default query goes to Cloudflare over DoH with ID 0", async () => {
	const { t, sent } = fake();
	const r = await call(t, { name: "example.com" });
	assert.equal(r.isError, false);
	assert.equal(sent.length, 1);
	assert.equal(sent[0].how, "doh");
	assert.equal(sent[0].to, "https://cloudflare-dns.com/dns-query");
	assert.equal(sent[0].query[0] | sent[0].query[1], 0);
	assert.match(r.text, /status: NOERROR, id: 0/);
	assert.match(r.text, /flags: qr rd ra ad;/);
	assert.match(r.text, /^example\.com\.\s+3600\s+IN\s+A\s+192\.0\.2\.1$/m);
	assert.match(r.text, /; EDNS: version: 0, flags:; udp: 1232/);
	assert.match(r.text, /Query time: 7 msec/);
	assert.doesNotMatch(r.text, /WARNING/);
});

test("the DNSSEC, CD, RD and NSID options set the right bits", async () => {
	const { t, sent } = fake();
	await call(t, { name: "example.com", type: "TXT", dnssec: true,
	    cd: true, rd: false, nsid: true });
	const q = sent[0].query;
	assert.equal(q[2] & 0x01, 0, "RD clear");
	assert.equal(q[3] & 0x30, 0x30, "AD and CD set");
	const opt = q.subarray(q.length - 15);
	assert.deepEqual(Array.from(opt.subarray(0, 3)), [0, 0, 41]);
	assert.equal(opt[7] & 0x80, 0x80, "DO set");
	assert.deepEqual(Array.from(opt.subarray(11)), [0, 3, 0, 0]);
});

test("without EDNS there is no OPT record", async () => {
	const { t, sent } = fake();
	const r = await call(t, { name: "example.com", edns: false });
	assert.equal(r.isError, false);
	assert.equal(sent[0].query[11], 0, "ARCOUNT 0");
	assert.doesNotMatch(r.text, /OPT PSEUDOSECTION/);
});

test("a server by name is found over DoH, then asked over TCP", async () => {
	const { t, sent } = fake({ addr: "198.51.100.53" });
	const r = await call(t, { name: "example.com", type: "SOA",
	    server: "ns1.example.net" });
	assert.equal(r.isError, false, r.text);
	assert.deepEqual(sent.map((s) => s.how), ["doh", "tcp"]);
	assert.equal(sent[1].to, "198.51.100.53");
	assert.equal(sent[1].port, 53);
	assert.equal((sent[1].query[0] << 8) | sent[1].query[1], 0xbeef);
	assert.match(r.text, /SERVER: 198\.51\.100\.53#53 \(ns1\.example\.net\.\) over TCP/);
	assert.match(r.text, /status: NXDOMAIN/);
});

test("server addresses are used as they are", async () => {
	const { t, sent } = fake();
	await call(t, { name: "example.com", server: "[2001:db8::53]",
	    port: 5353 });
	assert.deepEqual(sent.map((s) => [s.how, s.to, s.port]),
	    [["tcp", "2001:db8::53", 5353]]);
});

test("DoT goes to port 853 with the name for the certificate", async () => {
	const { t, sent } = fake();
	const r = await call(t, { name: "example.com", server: "dns.quad9.net",
	    transport: "tls" });
	assert.equal(r.isError, false, r.text);
	assert.deepEqual(sent.map((s) => [s.how, s.to, s.port]),
	    [["tls", "dns.quad9.net", 853]]);
	assert.equal((sent[0].query[0] << 8) | sent[0].query[1], 0xbeef);
	assert.match(r.text, /SERVER: dns\.quad9\.net\.#853 over TLS/);
	const ip = fake();
	const r2 = await call(ip.t, { name: "example.com", server: "9.9.9.9",
	    transport: "TLS", port: 8853 });
	assert.deepEqual(ip.sent.map((s) => [s.how, s.to, s.port]),
	    [["tls", "9.9.9.9", 8853]]);
	assert.match(r2.text, /SERVER: 9\.9\.9\.9#8853 over TLS/);
});

test("DoH goes to any https URL, with ID 0", async () => {
	for (const [server, url] of [
		["https://dns.example/dns-query", "https://dns.example/dns-query"],
		["https://dns.example:443/q?x=1#f", "https://dns.example/q?x=1"],
		["dns.example", "https://dns.example/dns-query"],
		["2001:db8::53", "https://[2001:db8::53]/dns-query"],
	]) {
		const { t, sent } = fake();
		const r = await call(t, { name: "example.com", server,
		    transport: "https" });
		assert.equal(r.isError, false, r.text);
		assert.deepEqual(sent.map((s) => [s.how, s.to]), [["doh", url]]);
		assert.equal(sent[0].query[0] | sent[0].query[1], 0);
		assert.match(r.text, new RegExp(`SERVER: ${url.replace(
		    /[.?[\]]/g, "\\$&")} over DoH`));
	}
});

test("bad arguments are tool errors, not protocol errors", async () => {
	const { t, sent } = fake();
	for (const [args, re] of [
		[{}, /name is required/],
		[{ name: "a..b" }, /empty label/],
		[{ name: "x", type: "BOGUS" }, /unknown type/],
		[{ name: "x", type: "AXFR" }, /zone transfers/],
		[{ name: "x", class: "XX" }, /unknown class/],
		[{ name: "x", resolver: "nope" }, /unknown resolver/],
		[{ name: "x", resolver: "google", server: "192.0.2.1" },
		    /not both/],
		[{ name: "x", port: 53 }, /only applies with server/],
		[{ name: "x", server: "192.0.2.1", port: 25 }, /port must be 53/],
		[{ name: "x", server: "192.0.2.1", port: 853 }, /port must be 53/],
		[{ name: "x", server: "a.example", transport: "tls", port: 53 },
		    /port must be 853/],
		[{ name: "x", transport: "tls" }, /only applies with server/],
		[{ name: "x", server: "a.example", transport: "udp" },
		    /transport must be/],
		[{ name: "x", server: "http://a.example/dns-query",
		    transport: "https" }, /must be https/],
		[{ name: "x", server: "https://a.example:8443/dns-query",
		    transport: "https" }, /port 443/],
		[{ name: "x", server: "https://u:p@a.example/dns-query",
		    transport: "https" }, /credentials/],
		[{ name: "x", server: "a.example", transport: "https", port: 1053 },
		    /does not apply to https/],
		[{ name: "x", dnssec: "yes" }, /true or false/],
		[{ name: "x", edns: false, dnssec: true }, /need EDNS/],
		[{ name: "x", bogus: 1 }, /unknown argument bogus/],
		[{ name: "x", format: "yaml" }, /format must be/],
	] as [unknown, RegExp][]) {
		const r = await call(t, args);
		assert.equal(r.isError, true, JSON.stringify(args));
		assert.match(r.text, re, JSON.stringify(args));
	}
	assert.equal(sent.length, 0);
});

test("a host and port is a DoH server, not a URL scheme", async () => {
	const { t, sent } = fake();
	const r = await call(t, { name: "example.com",
	    server: "dns.example:443", transport: "https" });
	assert.equal(r.isError, false, r.text);
	assert.equal(sent[0].to, "https://dns.example/dns-query");
	const bad = await call(t, { name: "example.com",
	    server: "dns.example:8443", transport: "https" });
	assert.equal(bad.isError, true);
	assert.match(bad.text, /port 443/);
});

test("an audit's arguments are checked before an admission is spent",
    async () => {
	const { t, sent } = fake();
	let admitted = 0;
	const ctx = { admitAudit: async () => { admitted++; return null; } };
	for (const args of [{ name: "example.com", max_queries: 1e9 },
	    { name: "example.com", type: "AXFR" },
	    { name: "example.com", families: ["ipv5"] },
	    { name: "example.com", time_limit_ms: -1 },
	    { name: "example.com", thorough: "yes" }]) {
		const j = await handleRpc(t, { jsonrpc: "2.0", id: 1,
		    method: "tools/call", params: { name: "dns_audit",
		    arguments: args } }, ctx) as { result: { isError: boolean } };
		assert.equal(j.result.isError, true, JSON.stringify(args));
	}
	assert.equal(admitted, 0);
	assert.equal(sent.length, 0);
});

test("network failures come back as tool errors", async () => {
	const { t } = fake({ fail: "DoH server answered HTTP 403" });
	const r = await call(t, { name: "example.com" });
	assert.equal(r.isError, true);
	assert.match(r.text, /HTTP 403/);
});

test("json format gives mnemonics and fields", async () => {
	const { t } = fake();
	const r = await call(t, { name: "example.com", format: "json",
	    resolver: "quad9" });
	const j = JSON.parse(r.text);
	assert.equal(j.server.url, "https://dns.quad9.net/dns-query");
	assert.equal(j.header.rcode, "NOERROR");
	assert.deepEqual(j.header.flags, ["qr", "rd", "ra", "ad"]);
	assert.deepEqual(j.answer[0], { name: "example.com.", ttl: 3600,
	    class: "IN", type: "A", rdata: "192.0.2.1",
	    fields: { address: "192.0.2.1" } });
	assert.equal(j.edns.udp, 1232);
});

test("wire format gives the messages exactly as they crossed the network",
    async () => {
	const octets = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));
	for (const [where, how] of [[{}, "doh"], [{ server: "192.0.2.53" },
	    "tcp"], [{ server: "192.0.2.53", transport: "tls" }, "tls"]] as
	    [object, string][]) {
		const { t, sent } = fake();
		const r = await call(t, { name: "example.com", dnssec: true,
		    format: "wire", ...where });
		assert.equal(r.isError, false, r.text);
		const j = JSON.parse(r.text);
		assert.equal(sent[0].how, how);
		assert.deepEqual(octets(j.wire.query), sent[0].query);
		const response = octets(j.wire.response);
		assert.equal(j.size, response.length);
		const m = decodeMessage(response);
		assert.equal(m.header.id, how === "doh" ? 0 : 0xbeef);
		assert.equal(m.answer[0].rdata, "192.0.2.1");
		assert.equal(j.query.name, "example.com.");
		assert.equal(j.answer, undefined);
		assert.equal(j.warnings, undefined);
	}
});

test("wire format keeps every octet, and still warns", async () => {
	/* Another ID, no question, and octets after the message. */
	const odd = Uint8Array.from([0x12, 0x34, 0x80, 0, 0, 0, 0, 0, 0, 0,
	    0, 0, 0xff, 0xfe, 0]);
	const { t } = fake({ answer: odd });
	const j = JSON.parse((await call(t, { name: "example.com",
	    server: "192.0.2.53", format: "wire" })).text);
	assert.deepEqual(Uint8Array.from(Buffer.from(j.wire.response,
	    "base64")), odd);
	assert.match(j.warnings.join("\n"), /response ID 4660 does not match/);

	/* The largest message there is. */
	const big = new Uint8Array(65535);
	big[2] = 0x80;
	const r = await call(fake({ answer: big }).t, { name: "example.com",
	    format: "wire" });
	assert.equal(JSON.parse(r.text).size, 65535);
	assert.equal(Buffer.from(JSON.parse(r.text).wire.response,
	    "base64").length, 65535);
});

test("wire format does not hand back what is not DNS", async () => {
	const { t } = fake({ answer: new TextEncoder().encode(
	    "SSH-2.0-OpenSSH_10.3 secret banner") });
	const r = await call(t, { name: "example.com", server: "192.0.2.53",
	    port: 2222, format: "wire" });
	assert.equal(r.isError, true);
	assert.match(r.text, /could not parse the response/);
	assert.doesNotMatch(r.text, /banner|U1NI/);
});

test("HTTP: wrong method, path, type and body are refused", async () => {
	const { t } = fake();
	const get = await handleRequest(new Request("https://k.test/mcp"),
	    {}, t);
	assert.equal(get.status, 405);
	assert.equal(get.headers.get("allow"), "POST");
	const nf = await handleRequest(new Request("https://k.test/x"), {}, t);
	assert.equal(nf.status, 404);
	const about = await handleRequest(new Request("https://k.test/"),
	    {}, t);
	assert.match(await about.text(), /dns_query/);
	const ct = await handleRequest(new Request("https://k.test/mcp", {
	    method: "POST", headers: { "content-type": "text/plain" },
	    body: "{}" }), {}, t);
	assert.equal(ct.status, 415);
	const bad = await handleRequest(new Request("https://k.test/mcp", {
	    method: "POST", headers: { "content-type": "application/json" },
	    body: "{" }), {}, t);
	assert.equal(bad.status, 400);
	const big = await rpc(t, { jsonrpc: "2.0", id: 1, method: "ping",
	    params: { pad: "x".repeat(70000) } });
	assert.equal(big.status, 413);
	const unk = await rpc(t, { jsonrpc: "2.0", id: 1, method: "nope" });
	assert.equal(((await unk.json()) as { error: { code: number } })
	    .error.code, -32601);
});

test("the front page is text for programs and HTML for browsers",
    async () => {
	const { t } = fake();
	const get = (accept?: string) => handleRequest(new Request(
	    "https://korimako.test/", accept === undefined ? {} :
	    { headers: { accept } }), {}, t);
	for (const accept of [undefined, "*/*", "text/plain",
	    "text/markdown, text/html;q=0.9", "text/html, text/plain"]) {
		const r = await get(accept);
		assert.match(r.headers.get("content-type") ?? "", /^text\/plain/,
		    String(accept));
		assert.equal(r.headers.get("vary"), "Accept");
		const body = await r.text();
		assert.match(body, /POST \/mcp/);
		assert.match(body, /120 requests a minute; 6 audits a minute/);
		assert.match(body, /500 audits an hour/);
		assert.match(body, /400 dns_query_many questions a minute/);
		assert.match(body, /20000\s+dns_query_many questions an hour/);
		assert.match(body, /github\.com\/strandkip\/korimako\/issues/);
		assert.match(body, /jabley@strandkip\.nl/);
		assert.match(body, /19\) is implemented under the free licence in\nVerisign's published terms:\nhttps:\/\/datatracker\.ietf\.org\/ipr\/7392\//);
		assert.match(body, /korimako \(this one\)/);
		assert.doesNotMatch(body, /whēkau \(this one\)/);
		assert.ok(body.indexOf("  korimako (this one)") <
		    body.indexOf("  whēkau:"));
		assert.match(body, /whēkau: the IETF and IANA, for agents.*\n    https:\/\/whekau\.mcp\.strandkip\.nl\/mcp/);
		assert.match(body, /tīeke: DNS mailing lists, for agents\n    https:\/\/tieke\.mcp\.strandkip\.nl\/mcp/);
	}
	const browser = "text/html,application/xhtml+xml,application/xml;" +
	    "q=0.9,*/*;q=0.8";
	const r = await get(browser);
	assert.match(r.headers.get("content-type") ?? "", /^text\/html/);
	assert.equal(r.headers.get("vary"), "Accept");
	assert.match(r.headers.get("content-security-policy") ?? "",
	    /default-src 'none'/);
	const html = await r.text();
	assert.match(html, /<code class="endpoint">https:\/\/korimako\.test\/mcp</);
	assert.match(html, /src="\/strandkip\.svg"/);
	assert.match(html, /href="mailto:jabley@strandkip\.nl"/);
	assert.match(html, /korimako\/issues">issue</);
	assert.match(html, /ietf\.org\/ipr\/7392\/">Verisign's published terms</);
	assert.match(html, /<strong>korimako<\/strong> \(this one\)/);
	assert.match(html, /<a href="https:\/\/whekau\.mcp\.strandkip\.nl\/">whēkau<\/a>: the IETF and IANA, for agents<\/li>/);
	assert.match(html, /<a href="https:\/\/tieke\.mcp\.strandkip\.nl\/">tīeke<\/a>: DNS mailing lists, for agents<\/li>/);
	assert.doesNotMatch(html, /href="https:\/\/korimako\.|<strong>whēkau/);
	assert.doesNotMatch(html, /<script|https?:\/\/fonts\./);
	const head = await handleRequest(new Request("https://korimako.test/",
	    { method: "HEAD", headers: { accept: browser } }), {}, t);
	assert.match(head.headers.get("content-type") ?? "", /^text\/html/);
	assert.equal(await head.text(), "");
});

test("batches get one response per request", async () => {
	const { t } = fake();
	const res = await rpc(t, [
		{ jsonrpc: "2.0", id: 1, method: "ping" },
		{ jsonrpc: "2.0", method: "notifications/initialized" },
		{ jsonrpc: "2.0", id: 2, method: "ping" },
	]);
	const j = await res.json() as { id: number }[];
	assert.deepEqual(j.map((x) => x.id), [1, 2]);
});

test("every message in a batch counts against the rate limit", async () => {
	/* Counts as Workers' own limiter does: allowed while below. */
	const limiter = (limit: number) => {
		const l = { used: 0, async limit(o: { key: string;
		    delta?: number }) {
			if (l.used >= limit)
				return { success: false };
			l.used += o.delta ?? 1;
			return { success: true };
		} };
		return l;
	};
	const { t, sent } = fake();
	const post = (n: number, LIMITER: ReturnType<typeof limiter>) =>
	    handleRequest(new Request("https://k.test/mcp", { method: "POST",
	    headers: { "content-type": "application/json" },
	    body: JSON.stringify(Array.from({ length: n }, (_, id) =>
	    ({ jsonrpc: "2.0", id, method: "tools/call", params: {
	    name: "dns_query", arguments: { name: "example.com" } } }))) }),
	    { LIMITER }, t);

	const l = limiter(120);
	assert.equal((await post(1, l)).status, 200);
	assert.equal(l.used, 1);
	assert.equal((await post(20, l)).status, 200);
	assert.equal(l.used, 21);

	/* An empty batch is an error, and counts as one request. */
	const empty = await post(0, l);
	assert.equal(((await empty.json()) as { error: { code: number } })
	    .error.code, -32600);
	assert.equal(l.used, 22);

	/* Too long a batch is refused whole, and makes no queries. */
	const before = sent.length;
	const l21 = limiter(120);
	const long = await post(21, l21);
	/* It still counts as one request, counted before it was read. */
	assert.equal(l21.used, 1);
	assert.equal(long.status, 400);
	assert.match(await long.text(), /at most 20 messages in a batch/);

	/* So is one whose client has nothing left after its first. */
	const spent = await post(2, limiter(1));
	assert.equal(spent.status, 429);
	assert.equal(spent.headers.get("retry-after"), "60");
	assert.equal(sent.length, before);
});

test("the rate limiter is asked per client address", async () => {
	const { t } = fake();
	const keys: string[] = [];
	const env = { LIMITER: { async limit(o: { key: string }) {
		keys.push(o.key);
		return { success: keys.length < 2 };
	} } };
	const req = () => new Request("https://k.test/mcp", { method: "POST",
	    headers: { "content-type": "application/json",
	    "cf-connecting-ip": "192.0.2.9" },
	    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) });
	assert.equal((await handleRequest(req(), env, t)).status, 200);
	const second = await handleRequest(req(), env, t);
	assert.equal(second.status, 429);
	assert.equal(second.headers.get("retry-after"), "60");
	assert.deepEqual(keys, ["192.0.2.9", "192.0.2.9"]);
});
