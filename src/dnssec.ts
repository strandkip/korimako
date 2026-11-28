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
 */


/*
 * DNSSEC arithmetic for dns_audit: canonical names and RRsets
 * (RFC 4034 section 6), key tags and DS digests (RFC 4034 sections 5
 * and 6), signature checks with WebCrypto, and NSEC (RFC 4035 section
 * 5.4) and NSEC3 (RFC 5155 section 8) denial proofs. Everything here
 * works on data that has already been decoded and bounds-checked by
 * wire.ts; nothing here touches the network.
 */

import { base32hex, keyTag, nameWire } from "./rdata.ts";
import type { Record } from "./wire.ts";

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

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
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
type Imported = CryptoKey | "malformed" | "unsupported";

export class KeyCache {
	private keys = new Map<string, Promise<Imported>>();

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
}

async function importKey(k: DNSKEY): Promise<Imported> {
	const a = ALGOS[k.algorithm];
	if (a === undefined)
		return "unsupported";
	if (a.rsa) {
		const r = rsaParts(k.key);
		if (r === null)
			throw new Error("malformed RSA key");
		return subtle.importKey("jwk", { kty: "RSA", n: b64url(r.n),
		    e: b64url(r.e), ext: true }, a.imp, false, ["verify"]);
	}
	if (a.ec !== undefined) {
		if (k.key.length !== 2 * a.ec)
			throw new Error("malformed ECDSA key");
		return subtle.importKey("raw", toBuf(Uint8Array.from([4,
		    ...k.key])), a.imp, false, ["verify"]);
	}
	return subtle.importKey("raw", toBuf(k.key), a.imp, false, ["verify"]);
}

/*
 * Might this code check signatures of this algorithm? Ed448 is missing
 * from some WebCrypto implementations, which only an import shows.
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

export async function verifySig(cache: KeyCache, key: DNSKEY,
    sig: RRSIG, data: Uint8Array): Promise<Verdict> {
	const a = ALGOS[sig.algorithm];
	if (a === undefined || key.algorithm !== sig.algorithm)
		return "unsupported";
	const k = await cache.get(key);
	if (k === "malformed")
		return "invalid";
	if (k === "unsupported")
		return "unsupported";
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

/* NSEC and NSEC3 type bit maps, from canonical RDATA. */
export function bitmapTypes(w: Uint8Array, start: number): Set<number> {
	const types = new Set<number>();
	let p = start;
	while (p + 2 <= w.length) {
		const win = w[p], len = w[p + 1];
		p += 2;
		for (let i = 0; i < len && p + i < w.length; i++)
			for (let bit = 0; bit < 8; bit++)
				if (w[p + i] & (0x80 >> bit))
					types.add(win * 256 + i * 8 + bit);
		p += len;
	}
	return types;
}

export interface NSEC {
	owner: Name;
	next: Name;
	types: Set<number>;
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
	return { owner, next: lowerName(next), types: bitmapTypes(w, p + 1) };
}

export interface NSEC3 {
	owner: Name;
	hash: Uint8Array;	/* the owner's first label, decoded */
	algorithm: number;
	flags: number;
	iterations: number;
	salt: Uint8Array;
	next: Uint8Array;
	types: Set<number>;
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
		types: bitmapTypes(w, np + hashLen),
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

export type Denial = { ok: true; how: string; optOut?: boolean } |
    { ok: false; why: string };

const TYPE_NS = 2, TYPE_SOA = 6, TYPE_CNAME = 5, TYPE_DS = 43;

/*
 * Does this set of NSEC records, all already checked to be validly
 * signed by the zone, prove what the response claims? kind is
 * "nxdomain", "nodata" (for qtype) or "nods" (an insecure delegation
 * at qname). zone is the apex of the zone that signed them.
 */
export function proveNSEC(nsecs: NSEC[], zone: Name, qname: Name,
    qtype: number, kind: "nxdomain" | "nodata" | "nods"): Denial {
	const match = nsecs.find((n) => sameName(n.owner, qname));
	if (kind === "nods") {
		if (match === undefined)
			return { ok: false, why: "no NSEC at the delegation" };
		if (!match.types.has(TYPE_NS) || match.types.has(TYPE_DS) ||
		    match.types.has(TYPE_SOA))
			return { ok: false, why: "the NSEC at the delegation " +
			    "does not show NS without DS and SOA" };
		return { ok: true, how: "NSEC at the delegation" };
	}
	if (kind === "nodata") {
		if (match !== undefined) {
			if (match.types.has(qtype) || match.types.has(TYPE_CNAME))
				return { ok: false, why: "the NSEC for the name " +
				    "lists the type asked for, or CNAME" };
			return { ok: true, how: "NSEC for the name" };
		}
		/* Wildcard NODATA: RFC 4035 section 3.1.3.4. */
		const cover = nsecs.find((n) => nsecCovers(n, qname));
		if (cover === undefined)
			return { ok: false, why: "no NSEC matches or covers " +
			    "the name" };
		const ce = closestEncloser(cover, qname);
		const wc = [Uint8Array.of(0x2a), ...ce];
		const w = nsecs.find((n) => sameName(n.owner, wc));
		if (w === undefined || w.types.has(qtype) ||
		    w.types.has(TYPE_CNAME))
			return { ok: false, why: "no wildcard NSEC shows the " +
			    "type is absent" };
		return { ok: true, how: "NSEC for the wildcard" };
	}
	const cover = nsecs.find((n) => nsecCovers(n, qname));
	if (cover === undefined)
		return { ok: false, why: "no NSEC covers the name" };
	const ce = closestEncloser(cover, qname);
	if (!isSubdomain(ce, zone))
		return { ok: false, why: "the closest encloser is outside " +
		    "the zone" };
	const wc = [Uint8Array.of(0x2a), ...ce];
	if (nsecs.some((n) => sameName(n.owner, wc)))
		return { ok: false, why: "a wildcard exists at the closest " +
		    "encloser" };
	if (!nsecs.some((n) => nsecCovers(n, wc)))
		return { ok: false, why: "no NSEC covers the wildcard at " +
		    "the closest encloser" };
	return { ok: true, how: "NSEC covering the name and the wildcard" };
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
 * The same with NSEC3 (RFC 5155 section 8). Hashing is asynchronous,
 * and the records must all share one set of parameters.
 */
export async function proveNSEC3(nsec3s: NSEC3[], zone: Name,
    qname: Name, qtype: number, kind: "nxdomain" | "nodata" | "nods"):
    Promise<Denial> {
	const set = nsec3s.filter((n) => n.algorithm === 1);
	if (set.length === 0)
		return { ok: false, why: "no NSEC3 records with hash " +
		    "algorithm 1" };
	const { salt, iterations } = set[0];
	if (set.some((n) => n.iterations !== iterations ||
	    cmpBytes(n.salt, salt) !== 0))
		return { ok: false, why: "NSEC3 records with different " +
		    "parameters" };
	if (iterations > MAX_NSEC3_ITERATIONS)
		return { ok: false, why: `${iterations} NSEC3 iterations ` +
		    `is more than this tool will compute` };
	const hash = (n: Name) => nsec3Hash(n, salt, iterations);

	const h = await hash(qname);
	const match = set.find((n) => nsec3Matches(n, h));
	if (kind === "nodata" && match !== undefined) {
		if (match.types.has(qtype) || match.types.has(TYPE_CNAME))
			return { ok: false, why: "the NSEC3 for the name " +
			    "lists the type asked for, or CNAME" };
		return { ok: true, how: "NSEC3 for the name" };
	}
	if (kind === "nods" && match !== undefined) {
		if (!match.types.has(TYPE_NS) || match.types.has(TYPE_DS) ||
		    match.types.has(TYPE_SOA))
			return { ok: false, why: "the NSEC3 at the delegation " +
			    "does not show NS without DS and SOA" };
		return { ok: true, how: "NSEC3 at the delegation" };
	}

	/* The closest encloser proof, RFC 5155 section 8.3. */
	let ce: Name | null = null, nextCloser: Name | null = null;
	for (let i = 1; i <= qname.length - zone.length; i++) {
		const cand = qname.slice(i);
		const hc = await hash(cand);
		if (set.some((n) => nsec3Matches(n, hc))) {
			ce = cand;
			nextCloser = qname.slice(i - 1);
			break;
		}
	}
	if (ce === null || nextCloser === null)
		return { ok: false, why: "no closest encloser proof" };
	const hn = await hash(nextCloser);
	const cover = set.find((n) => nsec3Covers(n, hn));
	if (cover === undefined)
		return { ok: false, why: "no NSEC3 covers the next closer name" };
	if (kind === "nods") {
		if ((cover.flags & 1) === 0)
			return { ok: false, why: "the NSEC3 covering the " +
			    "delegation does not have opt-out set" };
		return { ok: true, how: "NSEC3 opt-out", optOut: true };
	}
	const hw = await hash([Uint8Array.of(0x2a), ...ce]);
	if (kind === "nxdomain") {
		if (!set.some((n) => nsec3Covers(n, hw)))
			return { ok: false, why: "no NSEC3 covers the wildcard " +
			    "at the closest encloser" };
		return { ok: true, how: "NSEC3 closest encloser proof" };
	}
	/* NODATA for a wildcard, RFC 5155 section 8.7. */
	const w = set.find((n) => nsec3Matches(n, hw));
	if (w === undefined || w.types.has(qtype) || w.types.has(TYPE_CNAME))
		return { ok: false, why: "no NSEC3 shows the type is absent" };
	return { ok: true, how: "NSEC3 for the wildcard" };
}

/*
 * A positive answer expanded from a wildcard (RRSIG labels fewer than
 * the owner's) needs proof that the name itself does not exist: RFC
 * 4035 section 5.3.4 and RFC 5155 section 8.8.
 */
export async function proveWildcard(nsecs: NSEC[], nsec3s: NSEC3[],
    qname: Name, labels: number): Promise<Denial> {
	if (nsecs.some((n) => nsecCovers(n, qname)))
		return { ok: true, how: "NSEC covering the name" };
	if (nsec3s.length > 0) {
		const { salt, iterations } = nsec3s[0];
		if (iterations > MAX_NSEC3_ITERATIONS)
			return { ok: false, why: "too many NSEC3 iterations" };
		const nc = qname.slice(qname.length - labels - 1);
		const h = await nsec3Hash(nc, salt, iterations);
		if (nsec3s.some((n) => nsec3Covers(n, h)))
			return { ok: true, how: "NSEC3 covering the next " +
			    "closer name" };
	}
	return { ok: false, why: "no proof that the name does not exist" };
}

export { base32hex };
