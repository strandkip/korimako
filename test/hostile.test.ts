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
 * Answers built to come to far more than they are: what a message may
 * expand to, what one answer may show, and what an audit keeps.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Env, handleRequest } from "../src/app.ts";
import { auditText, compact, runAudit } from "../src/audit.ts";
import { clientKey } from "../src/client.ts";
import { TypeMap } from "../src/dnssec.ts";
import { ANSWER_CHARS, MANY } from "../src/limits.ts";
import { answered, manyArgs, renderMany, runMany } from "../src/many.ts";
import { digText } from "../src/present.ts";
import { type QueryResult, type Transport, runQuery, toJSON } from
    "../src/query.ts";
import { runTransfer, transferArgs } from "../src/transfer.ts";
import { DnsParseError, DnsSizeError, MAX_EXPANDED, decodeMessage } from
    "../src/wire.ts";
import { type Server, T, Zone, rd, world } from "./world.ts";

const u16 = (n: number) => [n >> 8, n & 0xff];
/* 255 octets, of which each is four characters when written out. */
const LONG = [...[63, 63, 63, 61].flatMap((n) => [n,
    ...new Array(n).fill(0xff)]), 0];
/* 32 labels and ip6.arpa. */
const REVERSE = [...new Array(32).fill([1, 0x30]).flat(), 3, 0x69, 0x70,
    0x36, 4, 0x61, 0x72, 0x70, 0x61, 0];

/* One question, at offset 12, and as many of the records as fit. */
function full(question: number[], type: number, rdata: number[],
    records = Infinity): Uint8Array {
	const rr = [0xc0, 12, ...u16(type), 0, 1, 0, 0, 1, 44,
	    ...u16(rdata.length), ...rdata];
	const head = [...question, 0, 1, 0, 1];
	const n = Math.min(records, Math.floor((65535 - 12 - head.length) /
	    rr.length));
	const out = new Uint8Array(12 + head.length + n * rr.length);
	out.set([0, 0, 0x84, 0, 0, 1, ...u16(n), 0, 0, 0, 0, ...head]);
	for (let i = 0; i < n; i++)
		out.set(rr, 12 + head.length + i * rr.length);
	return out;
}

const answering = (raw: Uint8Array): Transport => ({
	doh: async () => raw,
	tcp: () => assert.fail("no TCP"),
	tls: () => assert.fail("no TLS"),
	random16: () => 0,
	now: () => 0,
});

/* All 65,536 types. */
const EVERY = Array.from({ length: 256 }, (_, w) => [w, 32,
    ...new Array(32).fill(0xff)]).flat();

test("a message that comes to too much is refused, soon", () => {
	/* Each name is a pointer to the one before, 8,000 deep. */
	const hops = new Uint8Array(12 + 5 + 16000 + 12 * 4000);
	hops.set([0, 0, 0x84, 0, 0, 0, ...u16(4000), 0, 0, 0, 0]);
	/* The first record's RDATA holds the chain; the rest use its end. */
	let p = 12;
	hops.set([0, 0xff, 1, 0, 1, 0, 0, 0, 0, ...u16(16001), 0], p);
	p += 12;
	for (let i = 0; i < 8000; i++, p += 2)
		hops.set(u16(0xc000 | (i === 0 ? p - 1 : p - 2)), p);
	const end = p - 2;
	for (let i = 0; i < 3999; i++, p += 12)
		hops.set([...u16(0xc000 | end), 0xff, 1, 0, 1, 0, 0, 0, 0, 0, 0],
		    p);
	const questions = new Uint8Array(12 + 259 + 10000 * 6);
	questions.set([0, 0, 0x84, 0, ...u16(10001), 0, 0, 0, 0, 0, 0,
	    ...LONG, 0, 1, 0, 1]);
	for (let i = 0; i < 10000; i++)
		questions.set([0xc0, 12, 0, 1, 0, 1], 12 + 259 + i * 6);

	for (const [what, raw] of Object.entries({
		names: full(LONG, 14, [0xc0, 12, 0xc0, 12]),
		types: full([0], 47, [0, ...EVERY]),
		hops, questions,
	})) {
		const start = performance.now();
		assert.throws(() => decodeMessage(raw), DnsSizeError, what);
		assert.ok(performance.now() - start < 1000, what);
	}
	assert.ok(new DnsSizeError("x") instanceof DnsParseError);
});

test("the fullest of real messages still fits", () => {
	/* CNAMEs from ip6.arpa to ip6.arpa, each name two pointers. */
	const m = decodeMessage(full(REVERSE, 5, [0xc0, 12]));
	assert.ok(m.answer.length > 4600);
	assert.equal(m.answer[4000].rdata, m.answer[0].name);
	assert.ok(m.expanded < MAX_EXPANDED);
	/* And one record with every type there is. */
	const n = decodeMessage(full([0], 47, [0, ...EVERY], 1)).answer[0];
	assert.equal((n.fields?.types as string[]).length, 65536);
	assert.equal(n.malformed, undefined);
});

test("a dns_query answer stops, and says so", async () => {
	const raw = full(LONG, 1, [192, 0, 2, 1], 2000);
	const r: QueryResult = await runQuery(answering(raw),
	    { name: "example" });
	assert.equal(r.message.answer.length, 2000);
	const text = digText(r);
	assert.ok(text.length < ANSWER_CHARS + 2000);
	assert.match(text, /ANSWER: 2000,/);
	const shown = text.match(/\t?192\.0\.2\.1$/gm)?.length ?? 0;
	assert.ok(shown > 200 && shown < 300);
	assert.ok(text.includes(`;; WARNING: ${2000 - shown} questions, ` +
	    "options or records left out"), text.slice(-400));
	const j = toJSON(r) as { answer: unknown[]; warnings: string[] };
	assert.ok(JSON.stringify(j).length < ANSWER_CHARS + 2000);
	assert.match(j.warnings.at(-1) as string,
	    new RegExp(`^${2000 - j.answer.length} .* format wire`));
	/* Nothing is said of an answer that fits. */
	const small = await runQuery(answering(full(LONG, 1, [192, 0, 2, 1],
	    100)), { name: "example" });
	assert.doesNotMatch(digText(small), /left out/);
	assert.equal((toJSON(small) as { answer: unknown[] }).answer.length,
	    100);
});

test("a list keeps what it will show, not the messages", async () => {
	const raw = full(LONG, 1, [192, 0, 2, 1], 2000);
	for (const format of ["text", "json"] as const) {
		const r = await runMany(answering(raw), manyArgs({ names:
		    Array.from({ length: 50 }, (_, i) => `n${i}.example`) }),
		    format);
		assert.equal(r.answers.length, 50);
		assert.ok(JSON.stringify(r).length < 50 * 1000);
		const text = renderMany(r);
		assert.ok(text.includes(`over ${MANY.answerChars} characters, ` +
		    "too long for a list; ask for it with dns_query"));
	}
});

test("an answer too long for a list is not written out whole", async () => {
	const r = await runQuery(answering(full(LONG, 1, [192, 0, 2, 1],
	    2000)), { name: "example" });
	let read = 0;
	for (const rr of r.message.answer) {
		const { rdata } = rr;
		Object.defineProperty(rr, "rdata", { get: () => {
			read++;
			return rdata;
		} });
	}
	for (const format of ["text", "json"] as const) {
		read = 0;
		assert.match(answered({ name: "example.", type: "A" }, r, format)
		    .shown, /too long for a list/);
		assert.ok(read > 0 && read < 20, `${format}: ${read}`);
	}
});

test("a type map gives the types it holds, without writing them out",
    () => {
	const m = new TypeMap(Uint8Array.from([0, 6, 0x62, 1, 0, 8, 0, 3,
	    1, 1, 0x40]));
	assert.deepEqual(m.first(99), [1, 2, 6, 15, 28, 46, 47, 257]);
	assert.deepEqual(m.first(2), [1, 2]);
	for (const t of m.first(99))
		assert.ok(m.has(t), String(t));
	for (const t of [0, 3, 14, 48, 256, 258, 65281, 65535])
		assert.ok(!m.has(t), String(t));
	const all = new TypeMap(Uint8Array.from(EVERY));
	assert.ok(all.has(0) && all.has(65535));
	assert.equal(all.first(200).length, 200);
	/* Cut short, it holds what is there. */
	assert.deepEqual(new TypeMap(Uint8Array.of(0, 6, 0x40)).first(9), [1]);
	assert.ok(!new TypeMap(Uint8Array.of(0, 6, 0x40)).has(15));
	assert.deepEqual(new TypeMap(new Uint8Array(0)).first(9), []);
});

type Row = [string, number, number, Uint8Array];

/* An audit of www.test., where test. has a great many servers. */
async function audited(o: { servers: number; each: number;
    limits?: object; mangle?: Server["mangle"] }) {
	const addr = (i: number, k: number) => `198.${18 + i}.0.${k + 1}`;
	const list: Row[] = [], glue: Row[] = [];
	const servers: { [a: string]: Server } = {};
	for (let i = 0; i < o.servers; i++) {
		list.push(["test.", T.NS, 3600, rd.NS(`ns${i}.test.`)]);
		for (let k = 0; k < o.each; k++)
			glue.push([`ns${i}.test.`, T.A, 3600, rd.A(addr(i, k))]);
	}
	const root = new Zone({ apex: ".", records: [
		[".", T.SOA, 86400, rd.SOA("root-ns.example.", 1)],
		[".", T.NS, 86400, rd.NS("root-ns.example.")],
		["root-ns.example.", T.A, 86400, rd.A("192.0.2.1")],
		...list, ...glue] });
	const zone = new Zone({ apex: "test.", records: [
		["test.", T.SOA, 3600, rd.SOA("ns0.test.", 7)],
		["www.test.", T.A, 300, rd.A("203.0.113.1")],
		...list, ...glue] });
	for (const [, , , a] of glue)
		servers[a.join(".")] = { zones: [zone], mangle: o.mangle };
	servers["192.0.2.1"] = { zones: [root] };
	const w = world(servers, [root, zone]);
	const r = await runAudit(w.t, { name: "www.test", max_queries: 1000 },
	    { hints: [{ name: "root-ns.example.", addresses: ["192.0.2.1"] }],
	    limits: o.limits });
	return { r, sent: w.sent, codes: r.findings.map((f) => f.code) };
}

test("an audit takes so many of a zone's servers and no more", async () => {
	for (const [o, words] of [
		[{ servers: 100, each: 1 }, "more than 40 names"],
		[{ servers: 2, each: 200 }, "more than 80 addresses"],
	] as const) {
		const { r, sent, codes } = await audited(o);
		const f = r.findings.find((x) => x.code === "too-many-servers");
		assert.ok(f?.message.includes(words), JSON.stringify(f));
		const z = r.zones[1] as { servers: { addresses: unknown[] }[] };
		assert.ok(z.servers.length <= 40);
		assert.ok(z.servers.flatMap((s) => s.addresses).length <= 80);
		assert.ok(new Set(sent.map((s) => s.to)).size <= 82);
		assert.ok(r.queries.length < 700, String(r.queries.length));
		/* What was left out is not called a fault. */
		for (const c of ["glue-missing", "parent-child-ns-differ",
		    "ns-no-address", "glue-child-differ"])
			assert.ok(!codes.includes(c), c);
		for (const x of r.findings)
			assert.ok(x.message.length < 4100);
	}
	/* The root's numbers are well within it. */
	const { codes } = await audited({ servers: 13, each: 2 });
	assert.ok(!codes.includes("too-many-servers"));
});

test("an audit stops when its responses come to too much", async () => {
	/* Every answer padded with records for a long name, all different. */
	let n = 0;
	const { r } = await audited({ servers: 8, each: 1, mangle: (raw) => {
		const extra = [...LONG, 0, 1, 0, 1, 0, 0, 0, ++n, 0, 4, 1, 2, 3, 4];
		const out = Uint8Array.from([...raw, ...new Array(100)
		    .fill(extra).flat()]);
		const ar = (raw[10] << 8 | raw[11]) + 100;
		out.set(u16(ar), 10);
		return out;
	}, limits: { octets: 1000000, evidenceChars: 300000 } });
	const f = r.findings.find((x) => x.code === "budget-exhausted");
	assert.match(f?.message ?? "", /queries skipped \(size of the responses\)/);
	const got = r.queries.filter((q) => q.response !== undefined).length;
	assert.ok(got > 5 && got < 20, String(got));
	/* The evidence shows what fits, and counts the rest. */
	const shown = Object.keys(r.responses).length;
	assert.ok(JSON.stringify(r.responses).length < 310000);
	assert.ok((r.responses_left_out ?? 0) > 0);
	assert.ok(auditText(r).includes(`; ${r.responses_left_out} more ` +
	    "responses left out"));
	const c = compact(r);
	assert.equal(c.omitted?.responses, shown + (r.responses_left_out ?? 0));
	assert.equal(c.responses_left_out, undefined);
});

test("a transfer keeps so many Extended DNS Errors", async () => {
	/* A message with 5,000 of them, and the SOA it needs. */
	const soa = [0, 0, 6, 0, 1, 0, 0, 0, 1, 0, 22, 0, 0,
	    ...new Array(20).fill(1)];
	const raw = Uint8Array.from([0, 0, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 1,
	    0, 0, 252, 0, 1, ...soa, ...soa, 0, 0, 41, 4, 208, 0, 0, 0, 0,
	    ...u16(30000), ...new Array(5000).fill([0, 15, 0, 2, 0, 1])
	    .flat()]);
	const r = await runTransfer({ ...answering(raw),
	    async *tcpMessages() { yield raw; } }, transferArgs({ zone: ".",
	    server: "192.0.2.1" }));
	assert.equal(r.outcome, "complete");
	assert.equal(r.ede.length, 20);
});

test("an IPv6 client is counted by its /64", async () => {
	for (const [a, k] of [["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
	    ["2001:DB8:1:2::9", "2001:db8:1:2::/64"],
	    ["2001:0db8:0001:0002::9", "2001:db8:1:2::/64"],
	    ["2001:db8::1", "2001:db8:0:0::/64"], ["::1", "0:0:0:0::/64"],
	    ["2001:db8:1:2::", "2001:db8:1:2::/64"],
	    ["2001:db8:1:2::192.0.2.1", "2001:db8:1:2::/64"],
	    ["2001:db8:1:2:3:4:192.0.2.1", "2001:db8:1:2::/64"],
	    ["::ffff:192.0.2.1", "192.0.2.1"], ["192.0.2.1", "192.0.2.1"],
	    [null, "unknown"]] as const)
		assert.equal(clientKey(a), k);
	const seen: string[] = [];
	const limit = async (o: { key: string }) => {
		seen.push(o.key);
		return { success: true };
	};
	const env: Env = { LIMITER: { limit }, TRANSFER_LIMITER: { limit } };
	for (const ip of ["2001:db8:1:2::1", "2001:db8:1:2:ffff::1"])
		await handleRequest(new Request("https://k.test/mcp", {
		    method: "POST", headers: { "cf-connecting-ip": ip,
		    "content-type": "application/json" }, body: JSON.stringify({
		    jsonrpc: "2.0", id: 1, method: "tools/call", params: {
		    name: "dns_transfer", arguments: { zone: "example",
		    server: "192.0.2.1" } } }) }), env, { ...answering(
		    new Uint8Array(0)), async *tcpMessages() {} });
	assert.deepEqual(seen, new Array(4).fill("2001:db8:1:2::/64"));
});
