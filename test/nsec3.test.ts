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
 * NSEC3 denial proofs, RFC 5155 section 8 with erratum 3441: first
 * against responses from real TLDs, then against small chains made
 * here, each broken in one way that a validator must notice.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { typeNumber } from "../src/constants.ts";
import {
	type Denial, type DenialKind, type NSEC3, lowerName, nsec3Hash,
	parseNSEC3, proveNSEC3,
} from "../src/dnssec.ts";
import { base32hex } from "../src/rdata.ts";
import { parseName } from "../src/wire.ts";
import { bitmap } from "./world.ts";

const T = { A: 1, NS: 2, SOA: 6, CNAME: 5, TXT: 16, DNAME: 39, DS: 43,
    RRSIG: 46, DNSKEY: 48, NSEC3PARAM: 51 };

function unb32(s: string): number[] {
	const A = "0123456789abcdefghijklmnopqrstuv";
	let bits = 0, val = 0;
	const out: number[] = [];
	for (const ch of s.toLowerCase()) {
		val = (val << 5) | A.indexOf(ch);
		bits += 5;
		if (bits >= 8) {
			out.push((val >> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return out;
}

function nsec3(owner: string, flags: number, iterations: number,
    salt: number[], next: number[], types: number[], alg = 1): NSEC3 {
	const w = Uint8Array.from([alg, flags, iterations >> 8,
	    iterations & 0xff, salt.length, ...salt, next.length, ...next,
	    ...bitmap(types)]);
	const n = parseNSEC3(lowerName(parseName(owner)), w);
	assert.ok(n);
	return n;
}

/* An NSEC3 record in presentation format, as dns_query shows it. */
function fromText(line: string): NSEC3 {
	const f = line.trim().split(/\s+/);
	assert.equal(f[3], "NSEC3");
	const salt = f[7] === "-" ? [] : (f[7].match(/../g) as string[])
	    .map((x) => parseInt(x, 16));
	return nsec3(f[0], Number(f[5]), Number(f[6]), salt, unb32(f[8]),
	    f.slice(9).map((t) => typeNumber(t) as number), Number(f[4]));
}

interface Real { zone: string; qname: string; qtype: number;
    kind: DenialKind; server: string; recs: NSEC3[] }

function realResponses(): Real[] {
	const text = readFileSync(new URL("nsec3-real.txt", import.meta.url),
	    "utf8");
	const out: Real[] = [];
	for (const line of text.split("\n")) {
		if (line.startsWith("#") || line.trim() === "")
			continue;
		const f = line.split(/\s+/);
		if (f[0] === "zone")
			out.push({ zone: f[1], qname: f[3],
			    qtype: typeNumber(f[4]) as number,
			    kind: f[5] as DenialKind, server: f[6], recs: [] });
		else
			out[out.length - 1].recs.push(fromText(line));
	}
	return out;
}

const name = (s: string) => lowerName(parseName(s));

const prove = (recs: NSEC3[], zone: string, q: string, qtype: number,
    kind: DenialKind, labels = 0): Promise<Denial> =>
    proveNSEC3(recs, name(zone), name(q), qtype, kind, labels);

const roles = (d: Denial) => d.steps.map((s) => `${s.role} ${s.relation}` +
    `${s.ok ? "" : " (fails)"}`);

/* Opt-out at these TLDs, as served on 28 November 2026. */
const OPT_OUT = new Set(["com.", "org.", "de.", "fr.", "uk."]);

test("real TLD denials hold, and say what proves what", async () => {
	const all = realResponses();
	assert.equal(all.length, 8);
	for (const r of all) {
		const d = await prove(r.recs, r.zone, r.qname, r.qtype, r.kind);
		assert.ok(d.ok, `${r.qname} ${r.kind}: ${d.ok ? "" : d.why}`);
		assert.equal(d.optOut === true, OPT_OUT.has(r.zone), r.zone);
		if (r.kind === "nxdomain") {
			assert.deepEqual(roles(d), ["closest encloser matches",
			    "next closer covers", "wildcard covers"], r.zone);
			/* The TLD's apex is the closest encloser. */
			assert.equal(d.steps[0].nsec3?.types.has(T.SOA), true);
		} else
			assert.deepEqual(roles(d), ["closest encloser matches",
			    "next closer covers"], r.zone);
		assert.equal(d.ignored, undefined);
	}
});

test("a real denial checked against a different name fails", async () => {
	const com = realResponses()[0];
	const d = await prove(com.recs, "com.", "some-other-name-xyz.com.",
	    T.A, "nxdomain");
	assert.equal(d.ok, false);
});

test("real .cz denial carries its salt into the hash", async () => {
	const cz = realResponses().find((r) => r.zone === "cz.") as Real;
	const d = await prove(cz.recs, "cz.", cz.qname, T.A, "nxdomain");
	assert.ok(d.ok);
	assert.equal(d.params?.salt.length, 8);
	const h = await nsec3Hash(name("cz."), Uint8Array.from([0xd3, 0x76,
	    0x67, 0x69, 0x7e, 0x8a, 0x19, 0x70]), 0);
	assert.equal(base32hex(h).toLowerCase(),
	    "vv0lpjtqlrfj60kh7llmeaf0ddmvklep");
});

/*
 * A chain for zone ex. made here: names and their types, hashed with
 * the given parameters. Unsigned delegations are left out under
 * opt-out, as a signer would.
 */
async function chain(names: [string, number[]][], o: { optOut?: boolean;
    iterations?: number; salt?: number[] } = {}): Promise<NSEC3[]> {
	const salt = o.salt ?? [], it = o.iterations ?? 0;
	const items: { h: Uint8Array; types: number[] }[] = [];
	for (const [n, types] of names) {
		if (o.optOut && types.includes(T.NS) && !types.includes(T.DS) &&
		    !types.includes(T.SOA))
			continue;
		items.push({ h: await nsec3Hash(name(n), Uint8Array.from(salt),
		    it), types });
	}
	items.sort((a, b) => Buffer.compare(a.h, b.h));
	return items.map((x, i) => nsec3(`${base32hex(x.h)}.ex.`,
	    o.optOut ? 1 : 0, it, salt, [...items[(i + 1) % items.length].h],
	    x.types));
}

const ZONE: [string, number[]][] = [
	["ex.", [T.NS, T.SOA, T.RRSIG, T.DNSKEY, T.NSEC3PARAM]],
	["www.ex.", [T.A, T.RRSIG]],
	["a.b.ex.", [T.TXT, T.RRSIG]],		/* b.ex. is empty */
	["*.w.ex.", [T.A, T.RRSIG]],
	["w.ex.", [T.TXT, T.RRSIG]],
	["sub.ex.", [T.NS, T.DS, T.RRSIG]],
	["bare.ex.", [T.NS]],
	["dn.ex.", [T.DNAME, T.RRSIG]],
];

/* Only the records a server would send: those that match or cover. */
async function pick(recs: NSEC3[], names: string[]): Promise<NSEC3[]> {
	const out = new Set<NSEC3>();
	for (const n of names) {
		const h = await nsec3Hash(name(n), recs[0].salt,
		    recs[0].iterations);
		const hit = recs.find((r) => Buffer.compare(r.hash, h) === 0) ??
		    recs.filter((r) => Buffer.compare(r.hash, h) < 0).pop() ??
		    recs[recs.length - 1];
		out.add(hit);
	}
	return [...out];
}

test("NXDOMAIN: closest encloser, next closer, wildcard", async () => {
	const c = await chain([...ZONE, ["c.ex.", [T.A]], ["x.c.ex.", [T.A]]]);
	const recs = await pick(c, ["c.ex.", "y.c.ex.", "*.c.ex."]);
	const d = await prove(recs, "ex.", "z.y.c.ex.", T.A, "nxdomain");
	assert.ok(d.ok, d.ok ? "" : d.why);
	assert.deepEqual(d.steps.map((s) => [s.role, s.relation,
	    s.name.map((l) => new TextDecoder().decode(l)).join(".")]), [
		["closest encloser", "matches", "c.ex"],
		["next closer", "covers", "y.c.ex"],
		["wildcard", "covers", "*.c.ex"],
	]);
	/* Without the wildcard's cover it must fail. */
	const wc = (await pick(c, ["*.c.ex."]))[0];
	const less = recs.filter((r) => r !== wc);
	if (less.length < recs.length)
		assert.equal((await prove(less, "ex.", "z.y.c.ex.", T.A,
		    "nxdomain")).ok, false);
});

test("NXDOMAIN fails when an NSEC3 matches the name", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["www.ex.", "ex.", "*.ex."]);
	const d = await prove(recs, "ex.", "www.ex.", T.A, "nxdomain");
	assert.equal(d.ok, false);
	assert.match(d.ok ? "" : d.why, /matches the name/);
});

test("NXDOMAIN fails where the wildcard exists", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["w.ex.", "q.w.ex.", "*.w.ex."]);
	const d = await prove(recs, "ex.", "q.w.ex.", T.A, "nxdomain");
	assert.equal(d.ok, false);
	assert.match(d.ok ? "" : d.why, /should have come from it/);
});

test("a closest encloser at a delegation is no proof", async () => {
	const c = await chain(ZONE);
	/* Names below bare.ex. belong to the child; RFC 5155 8.3. */
	const recs = await pick(c, ["bare.ex.", "x.bare.ex.", "*.bare.ex."]);
	const d = await prove(recs, "ex.", "x.bare.ex.", T.A, "nxdomain");
	assert.equal(d.ok, false);
	assert.match(d.ok ? "" : d.why, /delegation/);
	assert.deepEqual(roles(d), ["closest encloser matches (fails)"]);
});

test("a closest encloser with DNAME is no proof", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["dn.ex.", "x.dn.ex.", "*.dn.ex."]);
	const d = await prove(recs, "ex.", "x.dn.ex.", T.A, "nxdomain");
	assert.equal(d.ok, false);
	assert.match(d.ok ? "" : d.why, /DNAME/);
});

test("NODATA by matching NSEC3, and its failure", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["www.ex."]);
	const ok = await prove(recs, "ex.", "www.ex.", T.TXT, "nodata");
	assert.ok(ok.ok);
	assert.deepEqual(roles(ok), ["qname matches"]);
	const bad = await prove(recs, "ex.", "www.ex.", T.A, "nodata");
	assert.equal(bad.ok, false);
	assert.deepEqual(roles(bad), ["qname matches (fails)"]);
});

test("NODATA at an empty non-terminal matches its NSEC3", async () => {
	const c = await chain([...ZONE, ["b.ex.", []]]);
	const recs = await pick(c, ["b.ex."]);
	const d = await prove(recs, "ex.", "b.ex.", T.A, "nodata");
	assert.ok(d.ok, d.ok ? "" : d.why);
});

test("wildcard NODATA needs the wildcard's NSEC3", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["w.ex.", "q.w.ex.", "*.w.ex."]);
	const d = await prove(recs, "ex.", "q.w.ex.", T.TXT, "nodata");
	assert.ok(d.ok, d.ok ? "" : d.why);
	assert.deepEqual(roles(d), ["closest encloser matches",
	    "next closer covers", "wildcard matches"]);
	const a = await prove(recs, "ex.", "q.w.ex.", T.A, "nodata");
	assert.equal(a.ok, false);
});

test("a wildcard answer needs the next closer name covered", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["q.w.ex."]);
	/* RRSIG labels 2: the wildcard was *.w.ex. */
	const d = await prove(recs, "ex.", "q.w.ex.", T.A, "wildcard", 2);
	assert.ok(d.ok);
	assert.deepEqual(roles(d), ["next closer covers"]);
	/* A record matching the next closer means the name exists. */
	const m = await pick(c, ["w.ex."]);
	const e = await prove(m, "ex.", "w.ex.", T.A, "wildcard", 1);
	assert.equal(e.ok, false);
});

test("an unsigned delegation: matching NSEC3, or opt-out", async () => {
	const plain = await chain(ZONE);
	const d = await prove(await pick(plain, ["bare.ex."]), "ex.",
	    "bare.ex.", T.DS, "nods");
	assert.ok(d.ok);
	assert.deepEqual(roles(d), ["delegation matches"]);
	/* A signed delegation's NSEC3 shows DS. */
	const s = await prove(await pick(plain, ["sub.ex."]), "ex.", "sub.ex.",
	    T.DS, "nods");
	assert.equal(s.ok, false);

	const oo = await chain(ZONE, { optOut: true });
	const o = await prove(await pick(oo, ["ex.", "bare.ex."]), "ex.",
	    "bare.ex.", T.DS, "nods");
	assert.ok(o.ok, o.ok ? "" : o.why);
	assert.equal(o.optOut, true);
	assert.deepEqual(roles(o), ["closest encloser matches",
	    "next closer covers"]);
	/* Without opt-out, a covering NSEC3 says there is no delegation. */
	const no = await prove(await pick(plain, ["ex.", "nothere.ex."]),
	    "ex.", "nothere.ex.", T.DS, "nods");
	assert.equal(no.ok, false);
});

test("NODATA under an opt-out span holds, as erratum 3441 says", async () => {
	/* x.bare.ex. is an empty non-terminal below an unsigned cut. */
	const oo = await chain([["ex.", [T.NS, T.SOA]], ["y.x.ex.",
	    [T.NS]]], { optOut: true });
	const d = await prove(await pick(oo, ["ex.", "x.ex."]), "ex.",
	    "x.ex.", T.DS, "nodata");
	assert.ok(d.ok, d.ok ? "" : d.why);
	assert.equal(d.optOut, true);
});

test("records RFC 5155 says to ignore are left out and listed", async () => {
	const c = await chain(ZONE);
	const recs = await pick(c, ["www.ex."]);
	const odd = recs.map((r) => ({ ...r, flags: 2 }));
	const d = await prove(odd, "ex.", "www.ex.", T.TXT, "nodata");
	assert.equal(d.ok, false);
	assert.match(d.ignored?.[0] ?? "", /flags 2/);
	const alg = recs.map((r) => ({ ...r, algorithm: 2 }));
	const e = await prove(alg, "ex.", "www.ex.", T.TXT, "nodata");
	assert.match(e.ignored?.[0] ?? "", /hash algorithm 2/);
	const deep = recs.map((r) => ({ ...r, owner: [r.owner[0],
	    ...name("www.ex.")] }));
	const f = await prove(deep, "ex.", "www.ex.", T.TXT, "nodata");
	assert.match(f.ignored?.[0] ?? "", /directly below/);
});

test("NSEC3 records with different parameters are no proof", async () => {
	const a = await chain(ZONE);
	const b = await chain(ZONE, { salt: [1, 2] });
	const d = await prove([...await pick(a, ["c.ex."]),
	    ...await pick(b, ["ex."])], "ex.", "c.ex.", T.A, "nxdomain");
	assert.equal(d.ok, false);
	assert.match(d.ok ? "" : d.why, /different parameters/);
});
