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
 * Merkle tree ladders and the hash under them. The tests of whole zones
 * signed with algorithm 19 are in audit.test.ts, and need a Node.js with
 * ML-DSA; these do not.
 *
 * mtl.json was made with pycryptodome 4.8.1's cSHAKE128, from the draft's
 * text and not from our code: 14 messages under rungs 0 to 7, 8 to 11 and
 * 12 and 13, as in the figure in its section 1.3.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { cshake128 } from "../src/cshake.ts";
import { Ladders, parseMTL, pathFits, rungHash, rungOf } from "../src/mtl.ts";
import { KeyCache, MAX_HASHED, laddersIn } from "../src/dnssec.ts";
import { type Record, hex } from "../src/wire.ts";

const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) =>
    parseInt(x, 16));
const f = JSON.parse(readFileSync(new URL("mtl.json", import.meta.url),
    "utf8")) as { ladder: string; paths: string[] };
const ladder = unhex(f.ladder);
const paths = f.paths.map(unhex);
const message = (i: number) => new TextEncoder().encode(`message ${i} `
    .repeat(1 + 40 * i));
/* A full signature, but for one by ML-DSA. */
const full = (p: Uint8Array) => Uint8Array.from([...p, ...ladder, 0, 0, 0, 3,
    1, 2, 3]);

test("cSHAKE128 is NIST's", () => {
	/* cSHAKE_samples.pdf, samples 1 and 2. */
	assert.equal(hex(cshake128([Uint8Array.of(0, 1, 2, 3)],
	    "Email Signature", 32)).toLowerCase(),
	    "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5");
	assert.equal(hex(cshake128([Uint8Array.from({ length: 200 }, (_, i) =>
	    i)], "Email Signature", 32)).toLowerCase(),
	    "c5221d50e4f822d96a2e8881a961420f294b7b24fe3d2094baed2c6524cc166b");
	/* Either side of a block, from pycryptodome; and in parts. */
	const long = Uint8Array.from({ length: 1000 }, (_, i) => i % 251);
	for (const [n, want] of [[0, "22af17860970726b"],
	    [167, "f2a29163afab3724"], [168, "cc9a1f149c20626b"],
	    [169, "49b87e541325edd2"], [1000, "748a22a333230d2c"]] as const)
		for (const at of [0, 5, 100])
			assert.equal(hex(cshake128([long.subarray(0, Math.min(at, n)),
			    long.subarray(Math.min(at, n), n)], "Email Signature", 8))
			    .toLowerCase(), want);
	assert.throws(() => cshake128([], "", 16), RangeError);
	assert.throws(() => cshake128([], "x".repeat(32), 16), RangeError);
});

test("every leaf's path leads to its rung, and no other", () => {
	const all = new Ladders(() => [paths[3], full(paths[13])]);
	paths.forEach((p, i) => {
		const { path, ladder: none } = parseMTL(p)!;
		assert.equal(none, null);
		assert.equal(path.leaf, BigInt(i));
		assert.ok(pathFits(path));
		const [l] = all.with(path);
		assert.equal(hex(l.signed), hex(ladder));
		assert.deepEqual([...l.signature], [1, 2, 3]);
		const rung = hex(rungOf(l, path)!);
		assert.equal(hex(rungHash(path, message(i))), rung);
		assert.notEqual(hex(rungHash(path, message(i + 1))), rung);
		if (path.siblings.length > 0) {
			path.siblings[0] = path.siblings[0].map((b) => b ^ 1);
			assert.notEqual(hex(rungHash(path, message(i))), rung);
		}
	});
});

test("a path that cannot lead to its rung is not hashed", () => {
	const at = (p: Uint8Array, i: number, v: number) => {
		const q = p.slice();
		q[i] = v;
		return parseMTL(q)!.path;
	};
	/* The leaf, and either end of the rung. */
	assert.ok(pathFits(at(paths[9], 57, 10)));
	assert.ok(!pathFits(at(paths[9], 57, 12)));
	assert.ok(!pathFits(at(paths[9], 65, 0)));
	assert.ok(!pathFits(at(paths[9], 73, 15)));
	/* The last leaf there can be, under the only rung of 64 siblings. */
	const top = new Uint8Array(76 + 64 * 16);
	top.fill(0xff, 50, 58);
	top.fill(0xff, 66, 74);
	top[75] = 64;
	const { path } = parseMTL(top)!;
	assert.ok(pathFits(path));
	assert.equal(rungHash(path, message(1)).length, 16);
});

test("ladders are found by their series and their rungs", () => {
	const { path } = parseMTL(paths[0])!;
	const other = full(paths[0]);
	other[2] ^= 1;			/* the path's series, not the ladder's */
	assert.equal(new Ladders(() => [other]).with(path).length, 1);
	assert.equal(new Ladders(() => [other]).with(parseMTL(other)!.path)
	    .length, 0);
	assert.equal(new Ladders(() => [paths[0], new Uint8Array(3)])
	    .with(path).length, 0);
	assert.equal(new Ladders(() => [full(paths[0])]).with({ ...path,
	    right: 3n }).length, 0);
});

test("a response's ladders are those in its RRSIGs by algorithm 19", () => {
	const rrsig = (algorithm: number, type = 46) => ({ type, wire:
	    Uint8Array.from([0, 1, algorithm, 1, ...new Uint8Array(14), 0,
	    ...full(paths[0])]) }) as unknown as Record;
	const { path } = parseMTL(paths[7])!;
	const found = (...rrs: Record[]) => laddersIn(rrs).with(path).length;
	assert.equal(found(rrsig(19)), 1);
	assert.equal(found(rrsig(18), rrsig(19), rrsig(19)), 2);
	assert.equal(found(rrsig(18), rrsig(19, 48),
	    { type: 46 } as unknown as Record), 0);
	assert.equal(laddersIn([]).whole, true);
	assert.equal(laddersIn([], false).whole, false);
});

test("a malformed signature is refused, whatever its octets", () => {
	const good = full(paths[5]), n = paths[5].length;
	assert.ok(parseMTL(good)?.ladder);
	for (let i = 0; i < good.length; i++)
		if (i !== n)
			assert.equal(parseMTL(good.subarray(0, i)), null, `${i}`);
	assert.equal(parseMTL(Uint8Array.from([...good, 0])), null);
	/* Flags of either part, no rungs, and more siblings than can be. */
	for (const [at, v] of [[0, 1], [1, 1], [n, 1], [n + 1, 1], [n + 35, 0],
	    [74, 1], [75, 65]]) {
		const bad = good.slice();
		bad[at] = v;
		assert.equal(parseMTL(bad), null, `${at}`);
	}
	/* Anything at all is parsed or refused, and never throws. */
	for (let i = 0; i < 20000; i++) {
		const bad = good.slice(0, i % 2 ? good.length :
		    Math.floor(Math.random() * good.length));
		for (let j = 0; j < 3 && bad.length > 0; j++)
			bad[Math.floor(Math.random() * bad.length)] =
			    Math.floor(Math.random() * 256);
		const s = parseMTL(bad);
		if (s !== null && pathFits(s.path))
			new Ladders(() => [bad]).with(s.path);
	}
});

test("an audit hashes only so much", () => {
	const c = new KeyCache();
	assert.ok(c.mayHash(MAX_HASHED));
	assert.ok(!c.mayHash(1));
});
