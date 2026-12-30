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
 * cSHAKE128 (NIST SP 800-185 section 3), on Keccak-f[1600] (FIPS 202).
 * MTL-ML-DSA-44 hashes with a customisation string, and WebCrypto's
 * cSHAKE128 takes none, on Workers and on Node.js alike.
 */

const RATE = 168;		/* octets absorbed between permutations */

/*
 * Each 64-bit lane is two 32-bit halves, the lower first, since BigInt is
 * far slower.
 */
const ROUNDS = new Int32Array(48);	/* the round constants, likewise */
const FROM = new Uint8Array(24);	/* rho and pi, as one walk: the lane */
const TURN = new Uint8Array(24);	/* that goes next, and how far it turns */

{
	/* FIPS 202 algorithm 5: the constants' bits, from a shift register. */
	let r = 1;
	for (let i = 0; i < 24; i++)
		for (let j = 0; j < 7; j++) {
			const at = (1 << j) - 1;
			if (r & 1)
				ROUNDS[2 * i + (at >> 5)] |= 1 << (at & 31);
			r = r & 0x80 ? ((r << 1) ^ 0x171) & 0xff : r << 1;
		}
	/* FIPS 202 algorithms 2 and 3. */
	let x = 1, y = 0;
	for (let t = 0; t < 24; t++) {
		TURN[t] = ((t + 1) * (t + 2) / 2) % 64;
		[x, y] = [y, (2 * x + 3 * y) % 5];
		FROM[t] = x + 5 * y;
	}
}

function permute(s: Int32Array): void {
	const c = new Int32Array(10);
	for (let round = 0; round < 48; round += 2) {
		/* Theta. */
		for (let i = 0; i < 10; i++)
			c[i] = s[i] ^ s[i + 10] ^ s[i + 20] ^ s[i + 30] ^ s[i + 40];
		for (let i = 0; i < 10; i += 2) {
			const p = i === 0 ? 8 : i - 2, n = i === 8 ? 0 : i + 2;
			const lo = c[p] ^ (c[n] << 1 | c[n + 1] >>> 31);
			const hi = c[p + 1] ^ (c[n + 1] << 1 | c[n] >>> 31);
			for (let j = i; j < 50; j += 10) {
				s[j] ^= lo;
				s[j + 1] ^= hi;
			}
		}
		/* Rho and pi. */
		let lo = s[2], hi = s[3];
		for (let t = 0; t < 24; t++) {
			const at = 2 * FROM[t], n = TURN[t] & 31;
			if (TURN[t] >= 32) {
				const swap = lo;
				lo = hi;
				hi = swap;
			}
			const a = n === 0 ? lo : lo << n | hi >>> (32 - n);
			const b = n === 0 ? hi : hi << n | lo >>> (32 - n);
			lo = s[at];
			hi = s[at + 1];
			s[at] = a;
			s[at + 1] = b;
		}
		/* Chi. */
		for (let y = 0; y < 50; y += 10)
			for (let i = y; i < y + 2; i++) {
				const c0 = s[i], c1 = s[i + 2], c2 = s[i + 4],
				    c3 = s[i + 6], c4 = s[i + 8];
				s[i] = c0 ^ (~c1 & c2);
				s[i + 2] = c1 ^ (~c2 & c3);
				s[i + 4] = c2 ^ (~c3 & c4);
				s[i + 6] = c3 ^ (~c4 & c0);
				s[i + 8] = c4 ^ (~c0 & c1);
			}
		/* Iota. */
		s[0] ^= ROUNDS[round];
		s[1] ^= ROUNDS[round + 1];
	}
}

/*
 * The first octets of cSHAKE128 of some data in parts, with no function
 * name. The customisation must be short, 1 to 31 octets, and so must the
 * output, at most RATE.
 */
export function cshake128(parts: Uint8Array[], custom: string,
    length: number): Uint8Array {
	const c = new TextEncoder().encode(custom);
	if (c.length < 1 || c.length > 31 || length > RATE)
		throw new RangeError("cSHAKE128 is not meant for that here");
	const s = new Int32Array(50);
	let at = 0;
	const absorb = (b: number) => {
		s[at >> 2] ^= b << 8 * (at & 3);
		if (++at === RATE) {
			permute(s);
			at = 0;
		}
	};
	/* bytepad(encode_string("") | encode_string(custom), RATE) */
	for (const b of [1, RATE, 1, 0, 1, 8 * c.length, ...c])
		absorb(b);
	permute(s);
	at = 0;
	for (const p of parts)
		for (let i = 0; i < p.length; i++)
			absorb(p[i]);
	/* cSHAKE's two zero bits, then the padding. */
	s[at >> 2] ^= 4 << 8 * (at & 3);
	s[(RATE - 1) >> 2] ^= 0x80 << 24;
	permute(s);
	return Uint8Array.from({ length }, (_, i) => s[i >> 2] >>> 8 * (i & 3));
}
