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
 * dns_transfer: zones from a stand-in server that signs with Node.js's
 * own HMAC, and transfers recorded from BIND, which signs with its own.
 */

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { type Env, handleRequest } from "../src/app.ts";
import { Frames } from "../src/frames.ts";
import { TRANSFER, TRANSFERS_PER_HOUR, TRANSFERS_PER_MINUTE } from
    "../src/limits.ts";
import type { Transport } from "../src/query.ts";
import { nameWire } from "../src/rdata.ts";
import { runTransfer, transferArgs } from "../src/transfer.ts";
import { readTsig } from "../src/tsig.ts";
import { DnsInputError, DnsParseError, parseName } from "../src/wire.ts";

const T0 = Date.UTC(2026, 11, 28, 21, 0, 0);
const ID = 0x1234;
const SECRET = "c2VjcmV0IGZvciB0aGUgdGVzdHM=";
const KEY = { key_name: "Transfer.Key", secret: SECRET };

const u16 = (v: number) => [v >> 8, v & 255];
const name = (s: string) => [...nameWire(parseName(s), false)];
const time = (s: number) => [...u16(Math.floor(s / 2 ** 32)),
    ...u16(Math.floor(s / 65536) & 0xffff), ...u16(s & 0xffff)];

function rr(owner: string, type: number, rdata: number[], klass = 1):
    number[] {
	return [...name(owner), ...u16(type), ...u16(klass), 0, 0, 1, 44,
	    ...u16(rdata.length), ...rdata];
}

const soa = (serial = 5, owner = "example.") => rr(owner, 6, [
    ...name("ns.example."), ...name("host.example."), 0, 0, ...u16(serial),
    ...new Array(16).fill(1)]);
const a = (owner: string) => rr(owner, 1, [192, 0, 2, 1]);
const QUESTION = [...name("example."), 0, 252, 0, 1];

function message(rrs: number[][], o: { rcode?: number; id?: number;
    flags?: number; question?: number[]; ar?: number[][] } = {}):
    Uint8Array {
	const q = o.question ?? QUESTION, ar = o.ar ?? [];
	return Uint8Array.from([...u16(o.id ?? ID), o.flags ?? 0x84,
	    o.rcode ?? 0, 0, q.length ? 1 : 0, ...u16(rrs.length), 0, 0,
	    ...u16(ar.length), ...q, ...rrs.flat(), ...ar.flat()]);
}

interface Signing {
	/* Which messages to sign; all of them by default. */
	sign?: (i: number) => boolean;
	at?: (i: number) => number;
	error?: number;
	other?: number[];
	length?: number;
	key?: string;
}

/* Signs the messages of an answer as RFC 8945 section 5.3.1 says. */
function signed(msgs: Uint8Array[], query: Uint8Array, s: Signing):
    Uint8Array[] {
	let prior = readTsig(query)?.mac ?? new Uint8Array(0);
	let since: Uint8Array[] = [];
	let first = true;
	return msgs.map((m, i) => {
		since.push(m);
		if (s.sign && !s.sign(i))
			return m;
		const at = s.at?.(i) ?? T0 / 1000;
		const timers = [...time(at), ...u16(300)];
		const owner = name(s.key ?? "transfer.key.");
		const other = s.other ?? [];
		const alg = name("hmac-sha256.");
		const h = createHmac("sha256", Buffer.from(SECRET, "base64"))
		    .update(Uint8Array.from([...u16(prior.length), ...prior]));
		for (const x of since)
			h.update(x);
		h.update(Uint8Array.from(first ? [...owner, 0, 255, 0, 0, 0, 0,
		    ...alg, ...timers, ...u16(s.error ?? 0), 0, other.length,
		    ...other] : timers));
		const mac = h.digest().subarray(0, s.length ?? 32);
		first = false;
		prior = mac;
		since = [];
		const rdata = [...alg, ...timers, ...u16(mac.length), ...mac,
		    m[0], m[1], ...u16(s.error ?? 0), 0, other.length, ...other];
		const out = Uint8Array.from([...m, ...owner, 0, 250, 0, 255, 0,
		    0, 0, 0, ...u16(rdata.length), ...rdata]);
		out[11]++;
		return out;
	});
}

interface Server {
	msgs: Uint8Array[];
	signing?: Signing;
	/* Changes the messages on their way. */
	spoil?: (msgs: Uint8Array[]) => void;
	/* Milliseconds that each message takes. */
	ms?: number;
	fail?: string;
}

function serve(s: Server) {
	let clock = T0;
	const sent: { address: string; port: number; query: Uint8Array }[] = [];
	const state = { given: 0, closed: false };
	const t: Transport = {
		doh: async (_url, q) => Uint8Array.from([...q.subarray(0, 2),
		    0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
		    ...q.subarray(12, q.length - 11), 0xc0, 12, 0, 1, 0, 1, 0, 0,
		    1, 44, 0, 4, 192, 0, 2, 53]),
		tcp: () => assert.fail("no single query"),
		tls: () => assert.fail("no TLS"),
		async *tcpMessages(address, port, query) {
			sent.push({ address, port, query });
			if (s.fail)
				throw Object.assign(new Error(s.fail),
				    { name: "NetError" });
			const out = s.signing ? signed(s.msgs, query, s.signing) :
			    s.msgs.map((m) => m.slice());
			s.spoil?.(out);
			try {
				for (const m of out) {
					clock += s.ms ?? 0;
					state.given++;
					yield m;
				}
			} finally {
				state.closed = true;
			}
		},
		random16: () => ID,
		now: () => clock,
	};
	return { t, sent, state };
}

async function call(t: Transport, args: object, env: Env = {}) {
	const res = await handleRequest(new Request("https://k.test/mcp", {
		method: "POST", headers: { "content-type": "application/json",
		    "cf-connecting-ip": "192.0.2.9" },
		body: JSON.stringify({ jsonrpc: "2.0", id: 1,
		    method: "tools/call", params: { name: "dns_transfer",
		    arguments: { zone: "example", server: "192.0.2.53",
		    ...args } } }) }), env, t);
	const j = await res.json() as { result: { isError: boolean;
	    content: { text: string }[] } };
	return { error: j.result.isError, text: j.result.content[0].text };
}

const ZONE = [message([soa(), a("a.example.")]), message([a("b.example."),
    a("c.example.")], { question: [] }), message([soa()])];

test("a zone comes back as a master file under a summary", async () => {
	const { t, sent, state } = serve({ msgs: [...ZONE, message([])] });
	const r = await call(t, {});
	assert.equal(r.error, false, r.text);
	assert.match(r.text, /^;; transfer complete$/m);
	assert.match(r.text, /^;; serial 5; 5 records, .*; 3 messages, /m);
	assert.match(r.text, /^;; types: 3 A, 2 SOA$/m);
	assert.match(r.text, /^;; TSIG: not used$/m);
	assert.match(r.text, /^b\.example\. +300 +IN +A +192\.0\.2\.1$/m);
	assert.doesNotMatch(r.text, /WARNING|more:|INCOMPLETE/);
	assert.equal(r.text.split("\n").filter((l) => /^[^;]/.test(l)).length, 5);
	/* It stops at the closing SOA, and hangs up. */
	assert.deepEqual(state, { given: 3, closed: true });
	/* AXFR, every flag clear, an OPT record. */
	const q = sent[0].query;
	assert.deepEqual([...q.subarray(0, 12)], [0x12, 0x34, 0, 0, 0, 1, 0, 0,
	    0, 0, 0, 1]);
	assert.deepEqual([...q.subarray(12, 12 + QUESTION.length)], QUESTION);
	assert.deepEqual([sent[0].address, sent[0].port], ["192.0.2.53", 53]);
});

test("the server may be a name, the port another, and EDNS left out",
    async () => {
	const { t, sent } = serve({ msgs: ZONE });
	const r = await call(t, { server: "ns.example", port: 5353,
	    edns: false });
	assert.match(r.text, /^;; SERVER: 192\.0\.2\.53#5353 \(ns\.example\.\) over TCP$/m);
	assert.equal(sent[0].port, 5353);
	assert.equal(sent[0].query.length, 12 + QUESTION.length);
});

test("types, offset and max_chars choose what is shown", async () => {
	const msgs = [message([soa(), ...Array.from({ length: 10 }, (_, i) =>
	    a(`n${i}.example.`)), soa()])];
	const args = { types: ["a"], max_chars: 120, format: "json" };
	const seen: string[] = [];
	let offset = 0;
	for (;;) {
		const j = JSON.parse((await call(serve({ msgs }).t, { ...args,
		    offset })).text);
		assert.equal(j.status.outcome, "complete");
		assert.equal(j.status.records, 12);
		assert.equal(j.status.matched, 10);
		assert.equal(j.status.shown, j.records.length);
		seen.push(...j.records.map((x: { name: string }) => x.name));
		if (j.status.next_offset === undefined)
			break;
		assert.equal(j.status.next_offset, seen.length);
		offset = j.status.next_offset;
	}
	assert.deepEqual(seen, Array.from({ length: 10 },
	    (_, i) => `n${i}.example.`));
	/* A record longer than max_chars is shown all the same. */
	const one = JSON.parse((await call(serve({ msgs }).t, { ...args,
	    max_chars: 1 })).text);
	assert.equal(one.status.next_offset, 1);
	const text = (await call(serve({ msgs }).t, { max_chars: 180 })).text;
	assert.match(text, /^;; showing 2 records from offset 0, of 12$/m);
	assert.match(text, /^;; more: call again with offset 2, .* no longer 5, start from 0$/m);
});

test("a refusal is an answer, with its reasons", async () => {
	/* EDE 18 with a line break in its text. */
	const ede = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 9, 0, 15, 0, 5, 0, 18,
	    ...new TextEncoder().encode("a\nb")];
	const r = await call(serve({ msgs: [message([], { rcode: 5,
	    ar: [ede] })] }).t, {});
	assert.equal(r.error, false);
	assert.match(r.text, /^;; NO TRANSFER: the server answered REFUSED$/m);
	assert.match(r.text, /^;; EDE 18 \(Prohibited\): a b$/m);
	assert.doesNotMatch(r.text, /WARNING/);
});

test("transfers that go wrong say so, with what arrived", async () => {
	const start = message([soa(), a("a.example.")]);
	for (const [s, why] of [
		[{ msgs: [] }, /NO TRANSFER: .* without answering/],
		[{ msgs: [start] }, /INCOMPLETE TRANSFER: .* before the closing SOA/],
		[{ msgs: [start, message([], { rcode: 2 })] },
		    /INCOMPLETE TRANSFER: the server broke off with SERVFAIL/],
		[{ msgs: [message([])] }, /NOERROR, but with no records/],
		[{ msgs: [message([a("a.example."), soa()])] },
		    /does not begin with the zone's SOA/],
		[{ msgs: [message([soa(5, "other."), soa(5, "other.")])] },
		    /does not begin with the zone's SOA/],
		[{ msgs: [message([soa(), soa()], { id: 1 })] },
		    /not an answer to this query/],
		[{ msgs: [message([soa(), soa()], { flags: 4 })] },
		    /not an answer to this query/],
		[{ msgs: [message([soa(), soa()], { question:
		    [...name("other."), 0, 252, 0, 1] })] }, /question .* not the one/],
		[{ msgs: [message([soa(), soa()], { flags: 0x86 })] },
		    /truncated/],
		[{ msgs: [start, Uint8Array.of(1, 2, 3)] },
		    /INCOMPLETE TRANSFER: could not parse message 2/],
		[{ msgs: [], fail: "TCP failed" }, /NO TRANSFER: TCP failed/],
	] as [Server, RegExp][]) {
		const r = await call(serve(s).t, {});
		assert.equal(r.error, true, r.text);
		assert.match(r.text, why);
	}
});

test("oddities in a zone are warnings", async () => {
	const r = await call(serve({ msgs: [message([soa(5), a("a.other."),
	    a("notexample."), a("EXAMPLE."), rr("x.example.", 16, [1, 65], 3),
	    soa(6), a("late.example.")], { flags: 0x80, question: [] })] }).t,
	    {});
	assert.equal(r.error, false);
	assert.match(r.text, /WARNING: the closing SOA is not the same/);
	assert.match(r.text, /WARNING: 2 records outside the zone/);
	assert.match(r.text, /WARNING: 1 record is not of class IN/);
	assert.match(r.text, /WARNING: there are records after the closing SOA/);
	assert.match(r.text, /WARNING: .* no question/);
	assert.match(r.text, /WARNING: .* AA set/);
	assert.doesNotMatch(r.text, /late\.example/);
});

test("a transfer stops at the limits on time and size", async () => {
	const many = [ZONE[0], ...new Array(400).fill(ZONE[1])];
	const slow = serve({ msgs: many, ms: 1000 });
	const r = await call(slow.t, {});
	assert.equal(r.error, false);
	assert.match(r.text, /INCOMPLETE TRANSFER: the transfer took longer than 25 s/);
	assert.deepEqual(slow.state, { given: 26, closed: true });

	const fat = message([rr("t.example.", 10, new Array(60000).fill(0))]);
	const big = serve({ msgs: [ZONE[0], ...new Array(400).fill(fat)] });
	const b = await runTransfer(big.t, transferArgs({ zone: "example",
	    server: "192.0.2.53" }));
	assert.equal(b.outcome, "stopped");
	assert.ok(b.octets > TRANSFER.octets &&
	    b.octets < TRANSFER.octets + 65536, String(b.octets));
	assert.ok(big.state.closed);
});

test("bad arguments are refused before anything is sent or admitted",
    async () => {
	const { t, sent } = serve({ msgs: ZONE });
	let admitted = 0;
	const env: Env = { TRANSFER_LIMITER: { limit: async () => {
		admitted++;
		return { success: true };
	} } };
	for (const [args, why] of [
		[{ zone: undefined }, /zone and server are both required/],
		[{ server: "" }, /server must be a string, not empty/],
		[{ zone: "a..b" }, /empty label/],
		[{ port: 25 }, /port must be 53, or from 1024/],
		[{ secret: SECRET }, /needs both key_name and secret/],
		[{ key_name: "k" }, /needs both key_name and secret/],
		[{ algorithm: "hmac-sha256" }, /only applies with/],
		[{ ...KEY, algorithm: "hmac-md5" }, /must be one of hmac-sha1, /],
		[{ ...KEY, algorithm: "constructor" }, /must be one of/],
		[{ ...KEY, secret: "not*base64" }, /not valid base64/],
		[{ ...KEY, secret: "====" }, /secret is/],
		[{ types: [] }, /types must be a list/],
		[{ types: ["NOPE"] }, /unknown type NOPE/],
		[{ offset: -1 }, /offset must be/],
		[{ max_chars: 1e9 }, /max_chars must be/],
		[{ edns: "no" }, /edns must be/],
		[{ format: "dig" }, /text or json/],
		[{ serial: 1 }, /unknown argument serial/],
	] as [object, RegExp][]) {
		const r = await call(t, args, env);
		assert.equal(r.error, true, JSON.stringify(args));
		assert.match(r.text, why);
		assert.doesNotMatch(r.text, /not\*base64/);
	}
	assert.deepEqual([sent.length, admitted], [0, 0]);
});

test("transfers are limited by client and for the whole service",
    async () => {
	const { t, sent } = serve({ msgs: ZONE });
	const asked: unknown[] = [];
	const env = (client: boolean, service: boolean): Env => ({
		TRANSFER_LIMITER: { limit: async (o) => {
			asked.push(o.key);
			return { success: client };
		} },
		AUDITS: { idFromName: (x) => x, get: (id) => ({
			admit: async (n) => {
				asked.push(id, n);
				return service;
			} }) },
	});
	const c = await call(t, {}, env(false, true));
	assert.ok(c.error);
	assert.match(c.text, new RegExp(`${TRANSFERS_PER_MINUTE} a minute`));
	const s = await call(t, {}, env(true, false));
	assert.ok(s.error);
	assert.match(s.text, new RegExp(`${TRANSFERS_PER_HOUR} transfers an hour`));
	assert.equal(sent.length, 0);
	assert.equal((await call(t, {}, env(true, true))).error, false);
	assert.deepEqual(asked, ["192.0.2.9", "192.0.2.9", "transfers",
	    TRANSFERS_PER_HOUR, "192.0.2.9", "transfers", TRANSFERS_PER_HOUR]);
});

test("one transfer per request", async () => {
	const { t, sent } = serve({ msgs: ZONE });
	const m = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name:
	    "dns_transfer", arguments: { zone: "example", server: "192.0.2.53" } } };
	const res = await handleRequest(new Request("https://k.test/mcp", {
		method: "POST", headers: { "content-type": "application/json" },
		body: JSON.stringify([m, m]) }), {}, t);
	const j = await res.json() as { result: { isError: boolean } }[];
	assert.deepEqual(j.map((x) => x.result.isError), [false, true]);
	assert.equal(sent.length, 1);
});

test("a signed transfer is checked from end to end", async () => {
	for (const signing of [{}, { sign: (i: number) => i !== 1 },
	    { length: 16 }] as Signing[]) {
		const { t, sent } = serve({ msgs: ZONE, signing });
		const r = await call(t, KEY);
		assert.equal(r.error, false, r.text);
		assert.match(r.text, /^;; transfer complete$/m);
		assert.match(r.text, /^;; TSIG: verified with key Transfer\.Key\. \(hmac-sha256\)$/m);
		assert.equal(r.text.split("\n").filter((l) => /^[^;]/.test(l))
		    .length, 5);
		const g = readTsig(sent[0].query);
		assert.equal(g?.time, T0 / 1000);
		assert.doesNotMatch(r.text, new RegExp(SECRET));
	}
	/* 99 unsigned messages in a row are allowed, and 100 are not. */
	for (const [n, ok] of [[99, true], [100, false]] as const) {
		const msgs = [ZONE[0], ...new Array(n).fill(ZONE[1]), ZONE[2]];
		const r = await call(serve({ msgs, signing: { sign: (i) => i === 0 ||
		    i === n + 1 } }).t, KEY);
		assert.equal(r.error, !ok, r.text.slice(0, 300));
		if (!ok)
			assert.match(r.text, /more than 99 messages in a row/);
	}
});

test("nothing is shown that a signature does not cover", async () => {
	const flip = (i: number) => (m: Uint8Array[]) => {
		m[i][m[i].indexOf(98, 12)] ^= 1;	/* b.example to c.example */
	};
	for (const [s, why, records] of [
		[{ msgs: ZONE }, /TSIG: the first message is not signed/, 0],
		[{ msgs: ZONE, signing: { sign: (i) => i > 0 } },
		    /TSIG: the first message is not signed/, 0],
		[{ msgs: ZONE, signing: { sign: (i) => i < 2 } },
		    /TSIG: the last message is not signed/, 4],
		[{ msgs: ZONE, signing: {}, spoil: flip(1) },
		    /TSIG: the MAC is wrong/, 2],
		/* The bad one is unsigned, and the next signature tells. */
		[{ msgs: ZONE, signing: { sign: (i) => i !== 1 },
		    spoil: flip(1) }, /TSIG: the MAC is wrong/, 2],
		[{ msgs: ZONE, signing: {}, spoil: (m) => m.splice(1, 1) },
		    /TSIG: the MAC is wrong/, 2],
		[{ msgs: ZONE, signing: { key: "other.key." } },
		    /signed with another key, other\.key\./, 0],
		[{ msgs: ZONE, signing: { length: 15 } }, /MAC is 15 octets/, 0],
		[{ msgs: ZONE, signing: { at: () => T0 / 1000 - 301 } },
		    /more than 300 s from our clock/, 0],
		[{ msgs: ZONE, signing: { at: (i) => T0 / 1000 - i } },
		    /signed before the message ahead of it/, 2],
	] as [Server, RegExp, number][]) {
		const r = await call(serve(s).t, KEY);
		assert.equal(r.error, true, r.text);
		assert.match(r.text, why);
		assert.equal(r.text.split("\n").filter((l) => /^[^;]/.test(l))
		    .length, records, r.text);
		assert.doesNotMatch(r.text, /transfer complete/);
	}
});

test("TSIG errors are named", async () => {
	for (const [other, says] of [
		[time(T0 / 1000 + 900), "2026-12-28T21:15:00.000Z"],
		/* More than a Date can hold. */
		[new Array(6).fill(255), "281474976710655 s since 1970"],
	] as [number[], string][]) {
		const r = await call(serve({ msgs: [message([], { rcode: 9 })],
		    signing: { error: 18, other } }).t, KEY);
		assert.equal(r.error, false);
		assert.ok(r.text.includes("answered NOTAUTH (TSIG BADTIME, the " +
		    `server's clock says ${says})\n`), r.text);
	}
	const plain = await call(serve({ msgs: [message([], { rcode: 5 })] }).t,
	    KEY);
	assert.match(plain.text, /REFUSED, in a message that is not signed$/m);
	assert.match(plain.text, /TSIG: NOT verified/);
});

test("a TSIG record must be the last, of class ANY and TTL 0", () => {
	const [m] = signed([message([])], message([]), {});
	assert.equal(readTsig(m)?.mac.length, 32);
	assert.equal(readTsig(message([])), null);
	/* A forwarder's message ID gives way to the one that was signed. */
	const forwarded = m.slice();
	forwarded[0] ^= 0xff;
	assert.deepEqual(readTsig(forwarded)?.bare, message([]));
	const at = message([]).length + name("transfer.key.").length;
	for (const spoil of [(b: Uint8Array) => { b[at + 3] = 1; },
	    (b: Uint8Array) => { b[at + 7] = 1; },
	    (b: Uint8Array) => { b[11] = 0; b[9] = 1; }]) {
		const b = m.slice();
		spoil(b);
		assert.throws(() => readTsig(b), DnsParseError);
	}
	assert.throws(() => readTsig(Uint8Array.from([...m, 0])), DnsParseError);
	const two = Uint8Array.from([...m, ...m.subarray(message([]).length)]);
	two[11] = 2;
	assert.throws(() => readTsig(two), DnsParseError);
});

test("frames come out whole however the stream is cut", () => {
	const stream = Uint8Array.from([0, 3, 1, 2, 3, 0, 0, 0, 1, 9]);
	for (let n = 1; n <= stream.length; n++) {
		const f = new Frames();
		const out: number[][] = [];
		for (let i = 0; i < stream.length; i += n) {
			f.push(stream.subarray(i, i + n));
			for (let m = f.next(); m !== undefined; m = f.next())
				out.push([...m]);
		}
		assert.deepEqual(out, [[1, 2, 3], [], [9]]);
	}
});

const bind = JSON.parse(readFileSync(new URL("tsig-bind.json",
    import.meta.url), "utf8")) as { secret: string; cases: {
	key_name: string; algorithm: string; id: number; now: number;
	query: string; answers: string[]; outcome: string }[] };
const bytes = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

type Case = (typeof bind.cases)[number];

function replay(c: Case, answers: Uint8Array[]) {
	const sent: Uint8Array[] = [];
	const t = { ...serve({ msgs: [] }).t, random16: () => c.id,
	    now: () => c.now, async *tcpMessages(_a: string, _p: number,
	    q: Uint8Array) {
		sent.push(q);
		yield* answers;
	} };
	return { sent, result: runTransfer(t, transferArgs({
	    zone: "keyed.example", server: "192.0.2.53", key_name: c.key_name,
	    algorithm: c.algorithm, secret: bind.secret })) };
}

test("BIND's signatures verify, and BIND took ours", async () => {
	for (const c of bind.cases) {
		const { sent, result } = replay(c, c.answers.map(bytes));
		const r = await result;
		assert.equal(Buffer.from(sent[0]).toString("hex"), c.query);
		if (c.key_name === "nokey") {
			assert.equal(r.outcome, "refused");
			assert.equal(r.verified, false);
			assert.equal(r.tsigError, "BADKEY");
			continue;
		}
		assert.deepEqual([r.outcome, r.verified, r.records, r.warnings],
		    ["complete", true, 9, []], c.key_name);
	}
});

test("no damage to a signed transfer gets past the signature", async () => {
	const c = bind.cases[1];
	const good = (await replay(c, c.answers.map(bytes)).result).shown;
	let seed = Number(process.env.KORIMAKO_SEED ?? 0x74736967) >>> 0 || 1;
	const rand = (n: number) => {
		seed ^= seed << 13;
		seed >>>= 0;
		seed ^= seed >>> 17;
		seed ^= seed << 5;
		seed >>>= 0;
		return seed % n;
	};
	const rounds = Math.ceil(Number(process.env.KORIMAKO_FUZZ ?? 20000) / 10);
	for (let i = 0; i < rounds; i++) {
		const was = seed;
		let b = bytes(c.answers[0]);
		for (let n = 1 + rand(3); n > 0; n--)
			if (rand(4) === 0)
				b = b.slice(0, rand(b.length + 1));
			else if (b.length > 0)
				b[rand(b.length)] = rand(256);
		const r = await replay(c, [b]).result;
		if (r.shown.length > 0)
			assert.deepEqual(r.shown, good, `KORIMAKO_SEED=${was}`);
	}
});

test("a secret never appears in an error", () => {
	for (const secret of ["c2VjcmV0*", "c2VjcmV0c2VjcmV0c"])
		assert.throws(() => transferArgs({ zone: "a", server: "b",
		    key_name: "k", secret }), (e) => e instanceof DnsInputError &&
		    !e.message.includes(secret));
});
