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
 * A signer for MTL-ML-DSA-44, for the tests: appendix B of
 * draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07. It shares only its hash with
 * src/mtl.ts, and test/mtl.json holds that to another implementation.
 */

import { cshake128 } from "../src/cshake.ts";

const u16 = (n: number) => [n >> 8, n & 0xff];
const u64 = (n: number) => [0, 0, 0, 0, n >>> 24, (n >> 16) & 0xff,
    (n >> 8) & 0xff, n & 0xff];

/* A full signature of each message, all under one ladder. */
export async function signLadder(messages: Uint8Array[], priv: CryptoKey):
    Promise<Uint8Array[]> {
	const sid = [...crypto.getRandomValues(new Uint8Array(32))];
	const random = messages.map(() =>
	    [...crypto.getRandomValues(new Uint8Array(16))]);
	const hash = (s: string, ...parts: number[][]) => [...cshake128(
	    [Uint8Array.from([...sid, ...parts.flat()])], s, 16)];
	/* The node over size leaves from the one at left. */
	const node = (left: number, size: number): number[] => size === 1 ?
	    hash("MTLLEAF", random[left], u64(left), [0], [...messages[left]]) :
	    hash("MTLINT", u64(left), u64(left + size - 1),
	    node(left, size / 2), node(left + size / 2, size / 2));
	const rungs: [number, number][] = [];
	for (let at = 0; at < messages.length;) {
		const size = 2 ** Math.floor(Math.log2(messages.length - at));
		rungs.push([at, size]);
		at += size;
	}
	const ladder = [0, 0, ...sid, ...u16(rungs.length),
	    ...rungs.flatMap(([at, size]) => [...u64(at),
	    ...u64(at + size - 1), ...node(at, size)])];
	const signature = new Uint8Array(await crypto.subtle.sign(
	    { name: "ML-DSA-44" }, priv, Uint8Array.from(ladder)));
	return messages.map((_, i) => {
		const [at, size] = rungs.find(([a, s]) => i < a + s)!;
		const path: number[] = [];
		for (let n = 1; n < size; n *= 2) {
			const mine = Math.floor(i / n);
			path.push(...node((mine % 2 ? mine - 1 : mine + 1) * n, n));
		}
		return Uint8Array.from([0, 0, ...sid, ...random[i], ...u64(i),
		    ...u64(at), ...u64(at + size - 1), ...u16(path.length / 16),
		    ...path, ...ladder, 0, 0, ...u16(signature.length),
		    ...signature]);
	});
}

/* A full signature without its ladder. */
export function condensed(s: Uint8Array): Uint8Array {
	return s.subarray(0, 76 + 16 * (s[74] << 8 | s[75]));
}
