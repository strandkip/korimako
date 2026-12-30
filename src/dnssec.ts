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
 * DNSSEC arithmetic for dns_audit: canonical names and RRsets
 * (RFC 4034 section 6), key tags and DS digests (RFC 4034 sections 5
 * and 6), signature checks with WebCrypto, and NSEC (RFC 4035 section
 * 5.4) and NSEC3 (RFC 5155 section 8) denial proofs. Everything here
 * works on data that has already been decoded and bounds-checked by
 * wire.ts; nothing here touches the network.
 */

import { Ladders, type Ladder, parseMTL, pathFits, rungHash, rungOf } from
    "./mtl.ts";
import { base32hex, keyTag, nameWire } from "./rdata.ts";
import { type Record, hex } from "./wire.ts";

const subtle = crypto.subtle;

/* Names as lowercased labels, which is how everything here holds them. */
export type Name = Uint8Array[];

export function lowerName(n: Name): Name {
	return n.map((l) => {
		const c = Uint8Array.from(l);
		for (let i = 0; i < c.length; i++)
			if (c[i] >= 0x41 && c[i] <= 0x5a)
				c[i] += 32;
		return c;
	});
}

export function cmpBytes(a: Uint8Array, b: Uint8Array): number {
	const n = Math.min(a.length, b.length);
	for (let i = 0; i < n; i++)
		if (a[i] !== b[i])
			return a[i] - b[i];
	return a.length - b.length;
}

/* RFC 4034 section 6.1 canonical order. Both names must be lowercased. */
export function compareNames(a: Name, b: Name): number {
	for (let i = 1; i <= Math.min(a.length, b.length); i++) {
		const c = cmpBytes(a[a.length - i], b[b.length - i]);
		if (c !== 0)
			return c;
	}
	return a.length - b.length;
}

export function sameName(a: Name, b: Name): boolean {
	return compareNames(a, b) === 0;
}

/* Is a at or below b? */
export function isSubdomain(a: Name, b: Name): boolean {
	if (a.length < b.length)
		return false;
	for (let i = 1; i <= b.length; i++)
		if (cmpBytes(a[a.length - i], b[b.length - i]) !== 0)
			return false;
	return true;
}

export function ownerOf(rr: Record): Name {
	return lowerName(rr.owner ?? []);
}

export interface DNSKEY {
	flags: number;
	protocol: number;
	algorithm: number;
	key: Uint8Array;
	tag: number;
	rdata: Uint8Array;
}

export interface DS {
	keyTag: number;
	algorithm: number;
	digestType: number;
	digest: Uint8Array;
}

export interface RRSIG {
	typeCovered: number;
	algorithm: number;
	labels: number;
	originalTtl: number;
	expiration: number;
	inception: number;
	keyTag: number;
	signer: Name;
	signature: Uint8Array;
	head: Uint8Array;	/* the RDATA up to and including the signer */
}

export function parseDNSKEY(w: Uint8Array): DNSKEY | null {
	if (w.length < 5)
		return null;
	return { flags: (w[0] << 8) | w[1], protocol: w[2], algorithm: w[3],
	    key: w.subarray(4), tag: keyTag(w), rdata: w };
}

export function parseDS(w: Uint8Array): DS | null {
	if (w.length < 5)
		return null;
	return { keyTag: (w[0] << 8) | w[1], algorithm: w[2],
	    digestType: w[3], digest: w.subarray(4) };
}

const u32 = (w: Uint8Array, p: number) =>
    ((w[p] << 24) >>> 0) + (w[p + 1] << 16) + (w[p + 2] << 8) + w[p + 3];

/* RRSIG RDATA in canonical form, as Record.wire holds it. */
export function parseRRSIG(w: Uint8Array): RRSIG | null {
	if (w.length < 19)
		return null;
	const signer: Name = [];
	let p = 18;
	for (;;) {
		if (p >= w.length)
			return null;
		const len = w[p];
		if (len === 0)
			break;
		if (len > 63 || p + 1 + len > w.length)
			return null;
		signer.push(w.subarray(p + 1, p + 1 + len));
		p += 1 + len;
	}
	p++;
	return {
		typeCovered: (w[0] << 8) | w[1], algorithm: w[2], labels: w[3],
		originalTtl: u32(w, 4), expiration: u32(w, 8),
		inception: u32(w, 12), keyTag: (w[16] << 8) | w[17],
		signer: lowerName(signer), signature: w.subarray(p),
		head: Uint8Array.from([...w.subarray(0, 18),
		    ...nameWire(signer, true)]),
	};
}

function concat(parts: Uint8Array[]): Uint8Array {
	let n = 0;
	for (const p of parts)
		n += p.length;
	const out = new Uint8Array(n);
	n = 0;
	for (const p of parts) {
		out.set(p, n);
		n += p.length;
	}
	return out;
}

function toBuf(b: Uint8Array): ArrayBuffer {
	return b.slice().buffer as ArrayBuffer;
}

export async function sha(name: string, data: Uint8Array):
    Promise<Uint8Array> {
	return new Uint8Array(await subtle.digest(name, toBuf(data)));
}

const DIGEST_HASH: { [t: number]: string } = {
	1: "SHA-1", 2: "SHA-256", 4: "SHA-384",
};

/* Digest types this code can compute. */
export function digestSupported(t: number): boolean {
	return DIGEST_HASH[t] !== undefined;
}

/* RFC 4034 section 5.1.4: the digest a DS of this type would carry. */
export async function dsDigest(owner: Name, key: DNSKEY,
    digestType: number): Promise<Uint8Array | null> {
	const h = DIGEST_HASH[digestType];
	if (h === undefined)
		return null;
	return sha(h, concat([nameWire(owner, true), key.rdata]));
}

export async function dsMatches(owner: Name, ds: DS, key: DNSKEY):
    Promise<boolean> {
	if (ds.keyTag !== key.tag || ds.algorithm !== key.algorithm)
		return false;
	const d = await dsDigest(owner, key, ds.digestType);
	return d !== null && cmpBytes(d, ds.digest) === 0;
}

/* WebCrypto parameters for each DNSSEC algorithm. */
interface Algo {
	imp: SubtleCryptoImportKeyAlgorithm;
	ver: SubtleCryptoSignAlgorithm;
	rsa?: boolean;
	ec?: number;		/* the length of each coordinate */
	public?: number;	/* the length of a key imported as raw-public */
	mtl?: boolean;		/* signs ladders, not RRsets: see mtl.ts */
}

const ALGOS: { [a: number]: Algo } = {
	5: { imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" },
	    ver: { name: "RSASSA-PKCS1-v1_5" }, rsa: true },
	7: { imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" },
	    ver: { name: "RSASSA-PKCS1-v1_5" }, rsa: true },
	8: { imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
	    ver: { name: "RSASSA-PKCS1-v1_5" }, rsa: true },
	10: { imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" },
	    ver: { name: "RSASSA-PKCS1-v1_5" }, rsa: true },
	13: { imp: { name: "ECDSA", namedCurve: "P-256" },
	    ver: { name: "ECDSA", hash: "SHA-256" }, ec: 32 },
	14: { imp: { name: "ECDSA", namedCurve: "P-384" },
	    ver: { name: "ECDSA", hash: "SHA-384" }, ec: 48 },
	15: { imp: { name: "Ed25519" }, ver: { name: "Ed25519" } },
	16: { imp: { name: "Ed448" }, ver: { name: "Ed448" } },
	/* draft-westerbaan-dnssec-mldsa: pure ML-DSA, with no context. */
	18: { imp: { name: "ML-DSA-44" }, ver: { name: "ML-DSA-44" },
	    public: 1312 },
	/* draft-kaizer-dnsop-ml-dsa-mtl-dnssec: the same keys, for ladders. */
	19: { imp: { name: "ML-DSA-44" }, ver: { name: "ML-DSA-44" },
	    public: 1312, mtl: true },
};

function b64url(b: Uint8Array): string {
	let s = "";
	for (const c of b)
		s += String.fromCharCode(c);
	return btoa(s).replace(/\+/g, "-").replace(/\//g, "_")
	    .replace(/=+$/, "");
}

/* RFC 3110 section 2: the exponent and modulus of an RSA DNSKEY. */
export function rsaParts(key: Uint8Array):
    { e: Uint8Array; n: Uint8Array } | null {
	if (key.length < 3)
		return null;
	let elen = key[0], p = 1;
	if (elen === 0) {
		elen = (key[1] << 8) | key[2];
		p = 3;
	}
	if (elen === 0 || p + elen >= key.length)
		return null;
	return { e: key.subarray(p, p + elen), n: key.subarray(p + elen) };
}

/* The modulus length of an RSA key in bits, for reporting. */
export function rsaBits(key: Uint8Array): number | null {
	const r = rsaParts(key);
	if (r === null)
		return null;
	let i = 0;
	while (i < r.n.length && r.n[i] === 0)
		i++;
	if (i === r.n.length)
		return 0;
	return (r.n.length - i) * 8 - (Math.clz32(r.n[i]) - 24);
}

export type Verdict = "valid" | "invalid" | "unsupported";

/*
 * Imported keys, by algorithm and key bytes. An import that fails for
 * want of support is remembered as null.
 */
type Imported = CryptoKey | RSAKey | "malformed" | "unsupported";

/*
 * An RSA key with an exponent other than 3 and 65537, which are all that
 * Workers' WebCrypto promises: it refuses any past 2^32. 4294967297 is in
 * use, though: of some 110 zones tried on 30 December 2026, two had it,
 * and one of those was a TLD's own nic. zone. Checking a signature is one
 * modular exponentiation, and its numbers are public, so we do it.
 */
interface RSAKey {
	n: bigint;
	e: bigint;
	length: number;		/* of the modulus, in octets */
	hash: "SHA-1" | "SHA-256" | "SHA-512";
}

/* What a check may cost: 64 squarings of 4096 bits. */
const MAX_E = 8, MAX_N = 512;

/* RFC 8017 section 9.2, note 1: the DigestInfo before each hash. */
const DIGEST_INFO = {
	"SHA-1": "3021300906052b0e03021a05000414",
	"SHA-256": "3031300d060960864801650304020105000420",
	"SHA-512": "3051300d060960864801650304020305000440",
};

const toBig = (b: Uint8Array) => BigInt(`0x0${hex(b)}`);

function rsaKey(e: Uint8Array, n: Uint8Array, hash: RSAKey["hash"]):
    RSAKey | "malformed" | "unsupported" {
	const strip = (b: Uint8Array) => {
		const i = b.findIndex((x) => x !== 0);
		return i < 0 ? b.subarray(b.length) : b.subarray(i);
	};
	e = strip(e);
	n = strip(n);
	if (e.length > MAX_E || n.length > MAX_N)
		return "unsupported";
	const k = { n: toBig(n), e: toBig(e), length: n.length, hash };
	/*
	 * With an exponent of 1, anyone could sign. An even modulus is no
	 * product of two odd primes, and libraries refuse it.
	 */
	return k.e > 1n && k.n > k.e && (k.n & 1n) ? k : "malformed";
}

/* RFC 8017 section 8.2.2, RSASSA-PKCS1-v1_5. */
async function rsaVerify(k: RSAKey, signature: Uint8Array,
    data: Uint8Array): Promise<boolean> {
	const info = DIGEST_INFO[k.hash] + hex(await sha(k.hash, data));
	const pad = k.length - 3 - info.length / 2;
	const s = toBig(signature);
	if (signature.length !== k.length || s >= k.n || pad < 8)
		return false;
	let m = 1n, b = s;
	for (let e = k.e; e > 0n; e >>= 1n) {
		if (e & 1n)
			m = m * b % k.n;
		b = b * b % k.n;
	}
	return m === BigInt(`0x0001${"ff".repeat(pad)}00${info}`);
}

/*
 * What one audit may hash by our own cSHAKE128, in octets: about a second
 * and a half of a Worker's ten. A zone that uses algorithm 19 needs a
 * few KB of it for each response, but one could be built to need hundreds
 * of MB. After that, signatures by it are not checked.
 */
export const MAX_HASHED = 32 << 20;

export class KeyCache {
	private keys = new Map<string, Promise<Imported>>();
	/* Whether each ladder's signature holds, by the key it was tried with. */
	private ladders = new WeakMap<Ladder, Map<CryptoKey,
	    Promise<boolean>>>();
	private hashed = 0;

	/* Whether there is still leave to hash this many octets. */
	mayHash(octets: number): boolean {
		this.hashed += octets;
		return this.hashed <= MAX_HASHED;
	}

	ladderHolds(l: Ladder, k: CryptoKey): Promise<boolean> {
		let byKey = this.ladders.get(l);
		if (byKey === undefined)
			this.ladders.set(l, byKey = new Map());
		let p = byKey.get(k);
		if (p === undefined) {
			p = subtle.verify({ name: "ML-DSA-44" }, k,
			    toBuf(l.signature), toBuf(l.signed)).catch(() => false);
			byKey.set(k, p);
		}
		return p;
	}

	get(k: DNSKEY): Promise<Imported> {
		const id = `${k.algorithm}/${b64url(k.key)}`;
		let p = this.keys.get(id);
		if (p === undefined) {
			p = importKey(k).catch((e: unknown) =>
			    e instanceof Error && e.message.startsWith(
			    "malformed") ? "malformed" : "unsupported");
			this.keys.set(id, p);
		}
		return p;
	}

	/*
	 * Whether this runtime can check an algorithm at all, by importing a
	 * key of nothing but zeros. RSA and ECDSA it always can.
	 */
	async supports(algorithm: number): Promise<boolean> {
		const a = ALGOS[algorithm];
		if (a === undefined)
			return false;
		if (a.rsa || a.ec !== undefined)
			return true;
		const key = new Uint8Array(a.public ?? (algorithm === 16 ? 57 : 32));
		return await this.get({ flags: 0x0100, protocol: 3, algorithm, key,
		    tag: 0, rdata: key }) !== "unsupported";
	}
}

async function importKey(k: DNSKEY): Promise<Imported> {
	const a = ALGOS[k.algorithm];
	if (a === undefined)
		return "unsupported";
	if (a.rsa) {
		const r = rsaParts(k.key);
		if (r === null)
			throw new Error("malformed RSA key");
		if (![3n, 65537n].includes(toBig(r.e)))
			return rsaKey(r.e, r.n, (a.imp as { hash: RSAKey["hash"] })
			    .hash);
		return subtle.importKey("jwk", { kty: "RSA", n: b64url(r.n),
		    e: b64url(r.e), ext: true }, a.imp, false, ["verify"]);
	}
	if (a.ec !== undefined) {
		if (k.key.length !== 2 * a.ec)
			throw new Error("malformed ECDSA key");
		return subtle.importKey("raw", toBuf(Uint8Array.from([4,
		    ...k.key])), a.imp, false, ["verify"]);
	}
	if (a.public !== undefined) {
		if (k.key.length !== a.public)
			throw new Error("malformed key");
		/* The newer algorithms' name for raw, which the types lack. */
		return subtle.importKey("raw-public" as "raw", toBuf(k.key),
		    a.imp, false, ["verify"]);
	}
	return subtle.importKey("raw", toBuf(k.key), a.imp, false, ["verify"]);
}

/*
 * Might this code check signatures of this algorithm? Only an import
 * shows for sure: Cloudflare Workers has no Ed448, since its WebCrypto
 * is built on BoringSSL, though Node.js, where the tests run, has it.
 * ML-DSA-44 is the other way about: Workers has it, with the flag
 * webcrypto_modern_algorithms, and Node.js only from version 24.
 */
export function algorithmKnown(a: number): boolean {
	return ALGOS[a] !== undefined;
}

/*
 * RFC 4034 section 3.1.8.1 and 6.2: the octets an RRSIG signs. The
 * records must form one RRset; duplicates are dropped and the rest put
 * in canonical order. owner is the RRset's owner, lowercased.
 */
export function signedData(sig: RRSIG, owner: Name, type: number,
    klass: number, rdatas: Uint8Array[]): Uint8Array {
	let o = nameWire(owner, true);
	if (sig.labels < owner.length) {
		const keep = owner.slice(owner.length - sig.labels);
		o = nameWire([Uint8Array.of(0x2a), ...keep], true);
	}
	const sorted = [...rdatas].sort(cmpBytes).filter((r, i, a) =>
	    i === 0 || cmpBytes(r, a[i - 1]) !== 0);
	const parts: Uint8Array[] = [sig.head];
	for (const r of sorted) {
		parts.push(o);
		parts.push(Uint8Array.of(type >> 8, type & 0xff, klass >> 8,
		    klass & 0xff, sig.originalTtl >>> 24,
		    (sig.originalTtl >>> 16) & 0xff,
		    (sig.originalTtl >>> 8) & 0xff, sig.originalTtl & 0xff,
		    r.length >> 8, r.length & 0xff));
		parts.push(r);
	}
	return concat(parts);
}

/*
 * MTL-ML-DSA-44: the RRset hashes to a rung of a ladder that the key has
 * signed. The hashes are checked first, as the draft's appendix C has it.
 */
async function mtlVerify(cache: KeyCache, k: CryptoKey,
    signature: Uint8Array, data: Uint8Array, ladders: Ladders):
    Promise<Verdict> {
	const s = parseMTL(signature);
	if (s === null || !pathFits(s.path))
		return "invalid";
	const { path } = s;
	/* A full signature has to hold by its own ladder. */
	const from = s.ladder !== null ? [s.ladder] : ladders.with(path);
	if (from.length === 0)
		return ladders.whole ? "invalid" : "unsupported";
	/* cSHAKE128 absorbs 168 octets at a time: two such for each step. */
	if (!cache.mayHash(data.length + 336 * (1 + path.siblings.length)))
		return "unsupported";
	const h = rungHash(path, data);
	for (const l of from) {
		const rung = rungOf(l, path);
		if (rung !== undefined && cmpBytes(rung, h) === 0 &&
		    await cache.ladderHolds(l, k))
			return "valid";
	}
	return "invalid";
}

/* The ladders in a response's RRSIGs, of whichever RRset. */
export function laddersIn(records: Record[], whole = true): Ladders {
	return new Ladders(() => records.filter((r) => r.type === 46)
	    .map((r) => r.wire === undefined ? null : parseRRSIG(r.wire))
	    .filter((s) => s !== null && ALGOS[s.algorithm]?.mtl === true)
	    .map((s) => (s as RRSIG).signature), whole);
}

/* ladders are those of the response that sig came in, for algorithm 19. */
export async function verifySig(cache: KeyCache, key: DNSKEY,
    sig: RRSIG, data: Uint8Array, ladders = new Ladders(() => [])):
    Promise<Verdict> {
	const a = ALGOS[sig.algorithm];
	if (a === undefined || key.algorithm !== sig.algorithm)
		return "unsupported";
	const k = await cache.get(key);
	if (k === "malformed")
		return "invalid";
	if (k === "unsupported")
		return "unsupported";
	if ("n" in k)
		return await rsaVerify(k, sig.signature, data) ? "valid" :
		    "invalid";
	if (a.mtl)
		return await mtlVerify(cache, k, sig.signature, data, ladders);
	try {
		return await subtle.verify(a.ver, k, toBuf(sig.signature),
		    toBuf(data)) ? "valid" : "invalid";
	} catch {
		return "invalid";
	}
}

/*
 * RRSIG validity (RFC 4034 section 3.1.5), in RFC 1982 serial number
 * arithmetic on 32-bit seconds. Returns how many seconds are left, or
 * a negative number if the signature has expired, or null if it is not
 * yet valid.
 */
export function sigWindow(sig: RRSIG, nowMs: number): number | null {
	const now = Math.floor(nowMs / 1000) % 0x100000000;
	const since = (now - sig.inception + 0x100000000) % 0x100000000;
	const left = (sig.expiration - now + 0x100000000) % 0x100000000;
	if (since >= 0x80000000)
		return null;
	if (left >= 0x80000000)
		return left - 0x100000000;
	return left;
}

/* RFC 1982 comparison of two SOA serials. */
export function serialCompare(a: number, b: number): number {
	if (a === b)
		return 0;
	const d = (b - a + 0x100000000) % 0x100000000;
	return d < 0x80000000 ? -1 : 1;
}

/*
 * The types in an NSEC or NSEC3 bit map, from canonical RDATA. They are
 * read from its octets as they are asked for: written out, one map can
 * hold 65,536 of them.
 */
export class TypeMap {
	private readonly map: Uint8Array;

	constructor(map: Uint8Array) {
		this.map = map;
	}

	/* Each window: its number, and its octets. */
	private *windows(): Generator<[number, Uint8Array]> {
		const w = this.map;
		for (let p = 0; p + 2 <= w.length; p += 2 + w[p + 1])
			yield [w[p], w.subarray(p + 2, p + 2 + w[p + 1])];
	}

	has(type: number): boolean {
		const i = (type & 0xff) >> 3, bit = 0x80 >> (type & 7);
		for (const [win, bits] of this.windows())
			if (win === type >> 8 && i < bits.length &&
			    (bits[i] & bit) !== 0)
				return true;
		return false;
	}

	/* The first of them, at most max, in the map's order. */
	first(max: number): number[] {
		const types: number[] = [];
		for (const [win, bits] of this.windows())
			for (let i = 0; i < bits.length * 8; i++)
				if (bits[i >> 3] & (0x80 >> (i & 7))) {
					if (types.length === max)
						return types;
					types.push(win * 256 + i);
				}
		return types;
	}
}

export interface NSEC {
	owner: Name;
	next: Name;
	types: TypeMap;
}

export function parseNSEC(owner: Name, w: Uint8Array): NSEC | null {
	const next: Name = [];
	let p = 0;
	for (;;) {
		if (p >= w.length)
			return null;
		const len = w[p];
		if (len === 0)
			break;
		if (len > 63 || p + 1 + len > w.length)
			return null;
		next.push(w.subarray(p + 1, p + 1 + len));
		p += 1 + len;
	}
	return { owner, next: lowerName(next), types: new TypeMap(
	    w.subarray(p + 1)) };
}

export interface NSEC3 {
	owner: Name;
	hash: Uint8Array;	/* the owner's first label, decoded */
	algorithm: number;
	flags: number;
	iterations: number;
	salt: Uint8Array;
	next: Uint8Array;
	types: TypeMap;
}

function unbase32hex(s: string): Uint8Array | null {
	const A = "0123456789abcdefghijklmnopqrstuv";
	let bits = 0, val = 0;
	const out: number[] = [];
	for (const ch of s.toLowerCase()) {
		const v = A.indexOf(ch);
		if (v < 0)
			return null;
		val = (val << 5) | v;
		bits += 5;
		if (bits >= 8) {
			out.push((val >> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return Uint8Array.from(out);
}

export function parseNSEC3(owner: Name, w: Uint8Array): NSEC3 | null {
	if (owner.length < 1 || w.length < 5)
		return null;
	const hash = unbase32hex(new TextDecoder().decode(owner[0]));
	if (hash === null)
		return null;
	const saltLen = w[4];
	if (5 + saltLen + 1 > w.length)
		return null;
	const hashLen = w[5 + saltLen];
	const np = 6 + saltLen;
	if (np + hashLen > w.length)
		return null;
	return {
		owner, hash, algorithm: w[0], flags: w[1],
		iterations: (w[2] << 8) | w[3],
		salt: w.subarray(5, 5 + saltLen),
		next: w.subarray(np, np + hashLen),
		types: new TypeMap(w.subarray(np + hashLen)),
	};
}

/* More iterations than this and the hash is not worth the CPU time. */
export const MAX_NSEC3_ITERATIONS = 500;

/* RFC 5155 section 5. Only algorithm 1, SHA-1, is defined. */
export async function nsec3Hash(name: Name, salt: Uint8Array,
    iterations: number): Promise<Uint8Array> {
	let x = await sha("SHA-1", concat([nameWire(name, true), salt]));
	for (let i = 0; i < iterations; i++)
		x = await sha("SHA-1", concat([x, salt]));
	return x;
}

/* Does the NSEC cover (fall strictly between owner and next) name? */
export function nsecCovers(n: NSEC, name: Name): boolean {
	const lo = compareNames(n.owner, name) < 0;
	const wraps = compareNames(n.next, n.owner) <= 0;
	const hi = compareNames(name, n.next) < 0;
	return wraps ? lo : lo && hi;
}

function nsec3Covers(n: NSEC3, h: Uint8Array): boolean {
	const lo = cmpBytes(n.hash, h) < 0;
	const hi = cmpBytes(h, n.next) < 0;
	return cmpBytes(n.next, n.hash) <= 0 ? lo || hi : lo && hi;
}

function nsec3Matches(n: NSEC3, h: Uint8Array): boolean {
	return cmpBytes(n.hash, h) === 0;
}

/*
 * One step of a denial proof, kept so that dns_audit can say which
 * record proves what: the name the step is about, its NSEC3 hash, and
 * the NSEC or NSEC3 record that matches or covers it, if any.
 */
export interface Step {
	role: "qname" | "delegation" | "closest encloser" | "next closer" |
	    "wildcard";
	name: Name;
	hash?: Uint8Array;
	relation: "matches" | "covers" | "no match" | "not covered";
	nsec?: NSEC;
	nsec3?: NSEC3;
	/* What the step needs of the record, and whether it has it. */
	check?: string;
	ok: boolean;
}

interface Proof {
	steps: Step[];
	/* NSEC3 records left out, and why (RFC 5155 sections 8.1, 8.2). */
	ignored?: string[];
	/* The NSEC3 parameters the proof was worked with. */
	params?: { iterations: number; salt: Uint8Array };
}

/*
 * optOut marks a proof that rests on an opt-out NSEC3 covering the
 * next closer name. Such a proof holds, but RFC 5155 section 9.2 says
 * the answer is not authenticated: an unsigned delegation could be
 * there.
 */
export type Denial = Proof & ({ ok: true; how: string; optOut?: boolean } |
    { ok: false; why: string });

export type DenialKind = "nxdomain" | "nodata" | "nods" | "wildcard";

const TYPE_NS = 2, TYPE_SOA = 6, TYPE_CNAME = 5, TYPE_DNAME = 39,
    TYPE_DS = 43;

const WILD = Uint8Array.of(0x2a);

/* Neither qtype nor CNAME in the bit map: RFC 4035 3.1.3.1, 5155 8.5. */
function noType(types: TypeMap, qtype: number): boolean {
	return !types.has(qtype) && !types.has(TYPE_CNAME);
}

/* The parent's side of a zone cut: NS without SOA. */
function atCut(types: TypeMap): boolean {
	return types.has(TYPE_NS) && !types.has(TYPE_SOA);
}

/* NS without DS or SOA: an unsigned delegation (RFC 5155 section 8.9). */
function unsignedCut(types: TypeMap): boolean {
	return types.has(TYPE_NS) && !types.has(TYPE_DS) &&
	    !types.has(TYPE_SOA);
}

/* The labels an RRSIG counts for owner: not a leading asterisk. */
export function signedLabels(owner: Name): number {
	return owner.length > 0 && cmpBytes(owner[0], WILD) === 0 ?
	    owner.length - 1 : owner.length;
}

/*
 * Does the NSEC cover name, and may it speak for it? One at a zone cut
 * above the name, or at a DNAME above it, may not: what is below belongs
 * to another zone or another name (RFC 6840 section 4.1).
 */
function nsecDenies(n: NSEC, name: Name): boolean {
	return nsecCovers(n, name) && !(isSubdomain(name, n.owner) &&
	    (atCut(n.types) || n.types.has(TYPE_DNAME)));
}

/*
 * Does an NSEC that covers name show that it exists all the same, as an
 * empty non-terminal? It does if the next name is below it.
 */
function emptyNonTerminal(n: NSEC, name: Name): boolean {
	return isSubdomain(n.next, name);
}

/*
 * Does this set of NSEC records, all already checked to be validly
 * signed by the zone, prove what the response claims? kind is
 * "nxdomain", "nodata" (for qtype) or "nods" (an insecure delegation
 * at qname). zone is the apex of the zone that signed them.
 */
export function proveNSEC(nsecs: NSEC[], zone: Name, qname: Name,
    qtype: number, kind: "nxdomain" | "nodata" | "nods"): Denial {
	const steps: Step[] = [];
	const fail = (why: string): Denial => ({ ok: false, why, steps });
	const match = (role: Step["role"], name: Name, check?: string,
	    test?: (n: NSEC) => boolean) => {
		const n = nsecs.find((x) => sameName(x.owner, name));
		steps.push({ role, name, relation: n ? "matches" : "no match",
		    ...(n ? { nsec: n } : {}), ...(check ? { check } : {}),
		    ok: n !== undefined && (test === undefined || test(n)) });
		return n;
	};
	const cover = (role: Step["role"], name: Name) => {
		const n = nsecs.find((x) => nsecDenies(x, name));
		steps.push({ role, name, relation: n ? "covers" : "not covered",
		    ...(n ? { nsec: n } : {}), ok: n !== undefined });
		return n;
	};
	if (kind === "nods") {
		const m = match("delegation", qname, "NS without DS or SOA",
		    (n) => unsignedCut(n.types));
		if (m === undefined)
			return fail("no NSEC at the delegation");
		if (!unsignedCut(m.types))
			return fail("the NSEC at the delegation does not show NS " +
			    "without DS and SOA");
		return { ok: true, how: "NSEC at the delegation", steps };
	}
	if (kind === "nodata" && nsecs.some((x) => sameName(x.owner, qname))) {
		const m = match("qname", qname, "neither the type asked for " +
		    "nor CNAME", (n) => noType(n.types, qtype)) as NSEC;
		if (!noType(m.types, qtype))
			return fail("the NSEC for the name lists the type asked " +
			    "for, or CNAME");
		if (atCut(m.types) && qtype !== TYPE_DS) {
			steps[steps.length - 1].ok = false;
			return fail("the NSEC for the name is from the parent's " +
			    "side of a zone cut, so it speaks only for DS");
		}
		return { ok: true, how: "NSEC for the name", steps };
	}
	const c = cover("qname", qname);
	if (c === undefined)
		return fail(kind === "nodata" ? "no NSEC matches or covers " +
		    "the name" : "no NSEC covers the name");
	if (emptyNonTerminal(c, qname)) {
		if (kind === "nodata")
			return { ok: true, how: "NSEC showing that only names " +
			    "below the name exist", steps };
		steps[steps.length - 1].ok = false;
		return fail("the NSEC shows a name below the name, so the name " +
		    "exists");
	}
	const ce = closestEncloser(c, qname);
	if (!isSubdomain(ce, zone))
		return fail("the closest encloser is outside the zone");
	const wc = [WILD, ...ce];
	if (kind === "nodata") {
		/* The wildcard may be an empty non-terminal too. */
		const e = nsecs.find((x) => nsecDenies(x, wc));
		if (e !== undefined && emptyNonTerminal(e, wc)) {
			cover("wildcard", wc);
			return { ok: true, how: "NSEC showing that only names " +
			    "below the wildcard exist", steps };
		}
		/* Wildcard NODATA: RFC 4035 section 3.1.3.4. */
		const w = match("wildcard", wc, "neither the type asked for " +
		    "nor CNAME", (n) => noType(n.types, qtype));
		if (w === undefined || !noType(w.types, qtype))
			return fail("no wildcard NSEC shows the type is absent");
		return { ok: true, how: "NSEC for the wildcard", steps };
	}
	if (nsecs.some((n) => sameName(n.owner, wc))) {
		match("wildcard", wc);
		steps[steps.length - 1].ok = false;
		return fail("a wildcard exists at the closest encloser");
	}
	const w = cover("wildcard", wc);
	if (w === undefined)
		return fail("no NSEC covers the wildcard at the closest " +
		    "encloser");
	if (emptyNonTerminal(w, wc)) {
		steps[steps.length - 1].ok = false;
		return fail("a wildcard exists at the closest encloser");
	}
	return { ok: true, how: "NSEC covering the name and the wildcard",
	    steps };
}

/* The longest ancestor of qname shared with the NSEC's owner or next. */
function closestEncloser(n: NSEC, qname: Name): Name {
	const common = (a: Name) => {
		let i = 0;
		while (i < a.length && i < qname.length &&
		    cmpBytes(a[a.length - 1 - i], qname[qname.length - 1 - i])
		    === 0)
			i++;
		return i;
	};
	const k = Math.max(common(n.owner), common(n.next));
	return qname.slice(qname.length - k);
}

/*
 * The same with NSEC3, following RFC 5155 section 8 with errata 3441.
 * kind "wildcard" is a positive answer expanded from a wildcard whose
 * RRSIG has labels labels (section 8.8). The records must all be
 * validly signed by zone; those the RFC says to ignore are left out
 * and listed.
 */
export async function proveNSEC3(nsec3s: NSEC3[], zone: Name,
    qname: Name, qtype: number, kind: DenialKind, labels = 0):
    Promise<Denial> {
	const steps: Step[] = [];
	const ignored: string[] = [];
	const set: NSEC3[] = [];
	for (const n of nsec3s) {
		const h = base32hex(n.hash);
		if (n.algorithm !== 1)
			ignored.push(`${h}: hash algorithm ${n.algorithm} is ` +
			    `unknown (RFC 5155 section 8.1)`);
		else if (n.flags > 1)
			ignored.push(`${h}: flags ${n.flags} are neither 0 nor 1 ` +
			    `(RFC 5155 section 8.2)`);
		else if (n.owner.length !== zone.length + 1 ||
		    !isSubdomain(n.owner, zone))
			ignored.push(`${h}: the owner is not directly below the ` +
			    `zone apex (RFC 5155 section 3)`);
		else if (!set.some((x) => cmpBytes(x.hash, n.hash) === 0))
			set.push(n);
	}
	const extra = ignored.length > 0 ? { ignored } : {};
	if (set.length === 0)
		return { ok: false, why: "no NSEC3 records that a validator " +
		    "may use", steps, ...extra };
	const { salt, iterations } = set[0];
	const params = { iterations, salt };
	const fail = (why: string): Denial => ({ ok: false, why, steps,
	    params, ...extra });
	const good = (how: string, optOut = false): Denial => ({ ok: true,
	    how, ...(optOut ? { optOut } : {}), steps, params, ...extra });
	if (set.some((n) => n.iterations !== iterations ||
	    cmpBytes(n.salt, salt) !== 0))
		return fail("the NSEC3 records have different parameters " +
		    "(RFC 5155 section 8.2)");
	if (iterations > MAX_NSEC3_ITERATIONS)
		return fail(`${iterations} NSEC3 iterations is more than ` +
		    `this tool will compute`);
	const hash = (n: Name) => nsec3Hash(n, salt, iterations);
	const find = async (name: Name, covers: boolean) => {
		const h = await hash(name);
		return { h, n: set.find((x) => covers ? nsec3Covers(x, h) :
		    nsec3Matches(x, h)) };
	};
	const match = async (role: Step["role"], name: Name, check?: string,
	    test?: (n: NSEC3) => boolean) => {
		const { h, n } = await find(name, false);
		steps.push({ role, name, hash: h, relation: n ? "matches" :
		    "no match", ...(n ? { nsec3: n } : {}),
		    ...(check ? { check } : {}),
		    ok: n !== undefined && (test === undefined || test(n)) });
		return n;
	};
	const cover = async (role: Step["role"], name: Name) => {
		const { h, n } = await find(name, true);
		steps.push({ role, name, hash: h, relation: n ? "covers" :
		    "not covered", ...(n ? { nsec3: n } : {}),
		    ok: n !== undefined });
		return n;
	};

	if (kind === "wildcard") {
		/* Section 8.8: the next closer name must be covered. */
		const nc = qname.slice(qname.length - labels - 1);
		const c = await cover("next closer", nc);
		if (c === undefined)
			return fail("no NSEC3 covers the next closer name, so the " +
			    "name itself might exist");
		return good("NSEC3 covering the next closer name",
		    (c.flags & 1) === 1);
	}

	const h = await hash(qname);
	const exact = set.find((n) => nsec3Matches(n, h));
	if (exact !== undefined) {
		if (kind === "nxdomain") {
			await match("qname", qname);
			steps[steps.length - 1].ok = false;
			return fail("an NSEC3 matches the name, so it exists");
		}
		if (kind === "nods") {
			/* Section 8.9. */
			const m = await match("delegation", qname,
			    "NS without DS or SOA", (n) => unsignedCut(n.types)) as
			    NSEC3;
			if (!unsignedCut(m.types))
				return fail("the NSEC3 at the delegation does not " +
				    "show NS without DS and SOA");
			return good("NSEC3 matching the delegation");
		}
		/* Sections 8.5 and 8.6: neither qtype nor CNAME. */
		const m = await match("qname", qname, "neither the type asked " +
		    "for nor CNAME", (n) => noType(n.types, qtype)) as NSEC3;
		if (!noType(m.types, qtype))
			return fail("the NSEC3 for the name lists the type asked " +
			    "for, or CNAME");
		if (atCut(m.types) && qtype !== TYPE_DS) {
			steps[steps.length - 1].ok = false;
			return fail("the NSEC3 for the name is from the parent's " +
			    "side of a zone cut, so it speaks only for DS");
		}
		return good("NSEC3 matching the name");
	}

	/*
	 * Section 8.3, the closest (provable) encloser proof: the longest
	 * ancestor with a matching NSEC3, and an NSEC3 covering the name
	 * one label longer, the next closer name.
	 */
	let ce: Name | null = null, nc: Name | null = null;
	for (let i = 1; i <= qname.length - zone.length; i++) {
		const cand = qname.slice(i);
		const hc = await hash(cand);
		if (set.some((n) => nsec3Matches(n, hc))) {
			ce = cand;
			nc = qname.slice(i - 1);
			break;
		}
	}
	if (ce === null || nc === null) {
		steps.push({ role: "closest encloser", name: zone,
		    relation: "no match", ok: false });
		return fail("no NSEC3 matches the name or any of its " +
		    "ancestors in the zone, so there is no closest encloser");
	}
	/* The NSEC3 must be from the zone above any cut: section 8.3. */
	const e = await match("closest encloser", ce, "no DNAME, and no NS " +
	    "unless SOA", (n) => !n.types.has(TYPE_DNAME) &&
	    (!n.types.has(TYPE_NS) || n.types.has(TYPE_SOA))) as NSEC3;
	if (e.types.has(TYPE_DNAME))
		return fail("the NSEC3 for the closest encloser has DNAME, so " +
		    "names below it are not proven absent here");
	if (e.types.has(TYPE_NS) && !e.types.has(TYPE_SOA))
		return fail("the NSEC3 for the closest encloser is a " +
		    "delegation, so names below it belong to the child zone");
	const c = await cover("next closer", nc);
	if (c === undefined)
		return fail("no NSEC3 covers the next closer name");
	const optOut = (c.flags & 1) === 1;
	if (kind === "nods") {
		/* Section 8.9: the covering NSEC3 must be opt-out. */
		steps[steps.length - 1].check = "opt-out set";
		if (!optOut) {
			steps[steps.length - 1].ok = false;
			return fail("the NSEC3 covering the next closer name does " +
			    "not have opt-out set, so it proves there is no " +
			    "delegation at all");
		}
		return good("closest provable encloser proof, opt-out", true);
	}
	/* Erratum 3441: NODATA for a name under an opt-out span. */
	if (kind === "nodata" && optOut)
		return good("closest provable encloser proof, opt-out " +
		    "(RFC 5155 erratum 3441)", true);
	const wc = [WILD, ...ce];
	if (kind === "nodata") {
		/* Section 8.7: wildcard NODATA. */
		const w = await match("wildcard", wc, "neither the type asked " +
		    "for nor CNAME", (n) => noType(n.types, qtype));
		if (w === undefined)
			return fail("no NSEC3 matches the name or the wildcard at " +
			    "the closest encloser");
		if (!noType(w.types, qtype))
			return fail("the NSEC3 for the wildcard lists the type " +
			    "asked for, or CNAME");
		return good("closest encloser proof and NSEC3 matching the " +
		    "wildcard");
	}
	/* Section 8.4: NXDOMAIN also needs the wildcard covered. */
	const { n: wm } = await find(wc, false);
	if (wm !== undefined) {
		await match("wildcard", wc);
		steps[steps.length - 1].ok = false;
		return fail("an NSEC3 matches the wildcard at the closest " +
		    "encloser, so the answer should have come from it");
	}
	if (await cover("wildcard", wc) === undefined)
		return fail("no NSEC3 covers the wildcard at the closest " +
		    "encloser");
	return good("closest encloser proof and NSEC3 covering the wildcard",
	    optOut);
}

/*
 * A positive answer expanded from a wildcard (RRSIG labels fewer than
 * the owner's) needs proof that the name itself does not exist: RFC
 * 4035 section 5.3.4 and RFC 5155 section 8.8. labels is from an RRSIG
 * that verified, and says which wildcard it was: the one at the closest
 * encloser, or it does not apply to the name (RFC 4592 section 3.3.1).
 */
export async function proveWildcard(nsecs: NSEC[], nsec3s: NSEC3[],
    zone: Name, qname: Name, labels: number): Promise<Denial> {
	if (nsecs.length > 0) {
		const n = nsecs.find((x) => nsecDenies(x, qname));
		const steps: Step[] = [{ role: "qname", name: qname,
		    relation: n ? "covers" : "not covered",
		    ...(n ? { nsec: n } : {}), ok: n !== undefined }];
		if (n === undefined)
			return { ok: false, why: "no NSEC covers the name, so it " +
			    "might exist", steps };
		if (closestEncloser(n, qname).length !== labels) {
			steps[0].ok = false;
			return { ok: false, why: "the wildcard is not at the " +
			    "closest encloser, so it does not apply to the name",
			    steps };
		}
		return { ok: true, how: "NSEC covering the name", steps };
	}
	if (nsec3s.length > 0)
		return proveNSEC3(nsec3s, zone, qname, 0, "wildcard", labels);
	return { ok: false, why: "no proof that the name does not exist",
	    steps: [] };
}

export { base32hex };
