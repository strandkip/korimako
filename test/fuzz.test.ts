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
 * A mutation fuzzer for the decoder. It takes the fixture messages,
 * damages them at random, and checks that decoding either succeeds or
 * fails with DnsParseError: never another exception, never a hang.
 * KORIMAKO_FUZZ sets the number of rounds (default 20000) and
 * KORIMAKO_SEED the seed, so a failure can be repeated.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ednsOption } from "../src/query.ts";
import { DnsParseError, decodeMessage } from "../src/wire.ts";

const fixtures = JSON.parse(readFileSync(
    new URL("fixtures.json", import.meta.url), "utf8"));
const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [],
    (x: string) => parseInt(x, 16));
const corpus: Uint8Array[] = [
	...fixtures.records.map((f: { hex: string }) => bytes(f.hex)),
	bytes(fixtures.message.hex),
];

const rounds = Number(process.env.KORIMAKO_FUZZ ?? 20000);
let seed = Number(process.env.KORIMAKO_SEED ?? 0x6b6f7269) >>> 0 || 1;

/* xorshift32: small, and the same everywhere. */
function rand(n: number): number {
	seed ^= seed << 13;
	seed >>>= 0;
	seed ^= seed >>> 17;
	seed ^= seed << 5;
	seed >>>= 0;
	return seed % n;
}

function mutate(src: Uint8Array): Uint8Array {
	let b = Uint8Array.from(src);
	const n = 1 + rand(4);
	for (let i = 0; i < n; i++) {
		switch (rand(6)) {
		case 0:		/* flip a byte */
			if (b.length)
				b[rand(b.length)] = rand(256);
			break;
		case 1:		/* truncate */
			b = b.slice(0, rand(b.length + 1));
			break;
		case 2:		/* plant a compression pointer */
			if (b.length > 1) {
				const p = rand(b.length - 1);
				const t = rand(b.length);
				b[p] = 0xc0 | (t >> 8);
				b[p + 1] = t & 0xff;
			}
			break;
		case 3: {	/* insert junk */
			const p = rand(b.length + 1);
			const junk = Uint8Array.from({ length: 1 + rand(8) },
			    () => rand(256));
			const c = new Uint8Array(b.length + junk.length);
			c.set(b.subarray(0, p));
			c.set(junk, p);
			c.set(b.subarray(p), p + junk.length);
			b = c;
			break;
		}
		case 4:		/* change a count in the header */
			if (b.length >= 12)
				b[4 + rand(8)] = rand(256);
			break;
		case 5:		/* inflate a length octet */
			if (b.length)
				b[rand(b.length)] = 0x3f;
			break;
		}
	}
	return b;
}

test(`the decoder survives ${rounds} damaged messages`, () => {
	let ok = 0, refused = 0;
	for (let i = 0; i < rounds; i++) {
		const startSeed = seed;
		const m = mutate(corpus[rand(corpus.length)]);
		try {
			const d = decodeMessage(m);
			for (const o of d.edns?.options ?? [])
				ednsOption(o.code, o.data);
			JSON.stringify(d.answer);
			ok++;
		} catch (e) {
			if (!(e instanceof DnsParseError))
				assert.fail(`round ${i} (KORIMAKO_SEED=${startSeed}): ` +
				    `${e}\n${Buffer.from(m).toString("hex")}`);
			refused++;
		}
	}
	assert.equal(ok + refused, rounds);
	assert.ok(ok > 0 && refused > 0, `${ok} decoded, ${refused} refused`);
});

test("random bytes never get past DnsParseError", () => {
	for (let i = 0; i < rounds / 10; i++) {
		const m = Uint8Array.from({ length: rand(64) }, () => rand(256));
		try {
			decodeMessage(m);
		} catch (e) {
			assert.ok(e instanceof DnsParseError, String(e));
		}
	}
});
