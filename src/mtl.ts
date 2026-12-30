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
 * Merkle tree ladders, as MTL-ML-DSA-44 (algorithm 19) uses them:
 * draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07.
 *
 * A signer hashes many RRsets into a few trees and signs their roots, the
 * rungs of a ladder, once. An RRSIG holds the path from its RRset's leaf
 * to a rung, and perhaps the signed ladder. A server may leave the ladder
 * out of all but the first RRSIG in a response that needs it, so a
 * signature can be checked only beside the others it came with.
 */

import { cshake128 } from "./cshake.ts";
import { hex } from "./wire.ts";

const HASH = 16;		/* octets of a node */

/* The path from a leaf to a rung (section 5.1.1). */
export interface Path {
	sid: Uint8Array;	/* which series of trees */
	randomizer: Uint8Array;
	leaf: bigint;
	left: bigint;		/* the rung's first and last leaves */
	right: bigint;
	siblings: Uint8Array[];
}

/* A signed ladder (section 5.1.2). */
export interface Ladder {
	sid: string;		/* in hexadecimal */
	rungs: Map<string, Uint8Array>;	/* by rungKey() */
	signed: Uint8Array;	/* what the signature is over */
	signature: Uint8Array;
}

const rungKey = (left: bigint, right: bigint) => `${left}-${right}`;

/* What an RRSIG's signature field holds, or null if it is malformed. */
export function parseMTL(s: Uint8Array):
    { path: Path; ladder: Ladder | null } | null {
	const d = new DataView(s.buffer, s.byteOffset, s.length);
	/* Flags must be zero, and so must whatever they may come to mean. */
	if (s.length < 76 || d.getUint16(0) !== 0)
		return null;
	const count = d.getUint16(74), end = 76 + HASH * count;
	/* Indexes have 64 bits, so no path is longer. */
	if (count > 64 || end > s.length)
		return null;
	const path: Path = { sid: s.subarray(2, 34),
	    randomizer: s.subarray(34, 50), leaf: d.getBigUint64(50),
	    left: d.getBigUint64(58), right: d.getBigUint64(66),
	    siblings: Array.from({ length: count }, (_, i) =>
	    s.subarray(76 + HASH * i, 76 + HASH * (i + 1))) };
	if (end === s.length)
		return { path, ladder: null };

	if (end + 36 > s.length || d.getUint16(end) !== 0)
		return null;
	const n = d.getUint16(end + 34), over = end + 36 + 32 * n;
	if (n === 0 || over + 4 > s.length ||
	    d.getUint32(over) !== s.length - over - 4)
		return null;
	const rungs = new Map<string, Uint8Array>();
	for (let p = end + 36; p < over; p += 32)
		rungs.set(rungKey(d.getBigUint64(p), d.getBigUint64(p + 8)),
		    s.subarray(p + 16, p + 32));
	return { path, ladder: { sid: hex(s.subarray(end + 2, end + 34)),
	    rungs, signed: s.subarray(end, over),
	    signature: s.subarray(over + 4) } };
}

function u64(n: bigint): Uint8Array {
	const b = new Uint8Array(8);
	new DataView(b.buffer).setBigUint64(0, n);
	return b;
}

/*
 * Does a path lead from its leaf to the rung it names? A rung is a
 * perfect binary tree, so the leaf and the number of siblings say which
 * leaves it covers, before anything is hashed.
 */
export function pathFits(p: Path): boolean {
	const n = BigInt(p.siblings.length);
	const left = p.leaf >> n << n;
	return p.left === left && p.right === left + (1n << n) - 1n;
}

/* The hash that a path gives its rung, from the data signed (5.2). */
export function rungHash(p: Path, data: Uint8Array): Uint8Array {
	/* The zero is the length of a context, of which there is none. */
	let h = cshake128([p.sid, p.randomizer, u64(p.leaf), Uint8Array.of(0),
	    data], "MTLLEAF", HASH);
	let left = p.leaf, width = 1n;
	for (const s of p.siblings) {
		const onRight = (left & width) !== 0n;
		if (onRight)
			left -= width;
		width *= 2n;
		h = cshake128([p.sid, u64(left), u64(left + width - 1n),
		    ...(onRight ? [s, h] : [h, s])], "MTLINT", HASH);
	}
	return h;
}

/* The signed ladders in one response. */
export class Ladders {
	/*
	 * Whether the response is as its zone's server sent it. A resolver
	 * that does not know the algorithm caches each RRset's RRSIGs apart,
	 * and so can part one from its ladder.
	 */
	readonly whole: boolean;
	private signatures: () => Uint8Array[];
	private list: Ladder[] | null = null;

	/* signatures gives those by algorithm 19, and is called if need be. */
	constructor(signatures: () => Uint8Array[], whole = true) {
		this.signatures = signatures;
		this.whole = whole;
	}

	/* Those with a path's rung in them. */
	with(p: Path): Ladder[] {
		this.list ??= this.signatures().map((s) => parseMTL(s)?.ladder)
		    .filter((l) => l !== null && l !== undefined);
		const sid = hex(p.sid);
		return this.list.filter((l) => l.sid === sid &&
		    rungOf(l, p) !== undefined);
	}
}

export function rungOf(l: Ladder, p: Path): Uint8Array | undefined {
	return l.rungs.get(rungKey(p.left, p.right));
}
