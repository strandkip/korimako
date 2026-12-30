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
 * A small DNS world for the dns_audit tests: zones signed here and now
 * with WebCrypto, authoritative servers that answer from them, a
 * resolver, and a Transport that reaches them all. Each server can be
 * made to misbehave.
 */

import { condensed, signLadder } from "./ladders.ts";
import { addrBytes } from "../src/reach.ts";
import { nsec3Hash } from "../src/dnssec.ts";
import { base32hex, keyTag, nameWire } from "../src/rdata.ts";
import type { Transport } from "../src/query.ts";
import { decodeMessage, parseName } from "../src/wire.ts";

export const T = { A: 1, NS: 2, CNAME: 5, SOA: 6, TXT: 16, AAAA: 28,
    DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, NSEC3: 50, CDS: 59,
    CDNSKEY: 60 };

export interface RR { name: string; type: number; ttl: number;
    rdata: Uint8Array }

const lname = (s: string) => s.toLowerCase().replace(/\.?$/, ".")
    .replace(/^\.$/, ".");
const labels = (s: string) => parseName(s);
const wire = (s: string) => nameWire(labels(s), false);
const u16 = (v: number) => [v >> 8, v & 0xff];
const u32 = (v: number) => [v >>> 24, (v >>> 16) & 0xff, (v >>> 8) & 0xff,
    v & 0xff];

export const rd = {
	A: (a: string) => addrBytes(a),
	AAAA: (a: string) => addrBytes(a),
	NS: (t: string) => wire(t),
	CNAME: (t: string) => wire(t),
	TXT: (s: string) => Uint8Array.from([s.length,
	    ...new TextEncoder().encode(s)]),
	SOA: (mname: string, serial: number) => Uint8Array.from([
	    ...wire(mname), ...wire(`hostmaster.${mname}`), ...u32(serial),
	    ...u32(7200), ...u32(3600), ...u32(1209600), ...u32(300)]),
};

export function bitmap(types: number[]): number[] {
	const out: number[] = [];
	const sorted = [...new Set(types)].sort((a, b) => a - b);
	const wins = new Map<number, number[]>();
	for (const t of sorted)
		wins.set(t >> 8, [...(wins.get(t >> 8) ?? []), t & 0xff]);
	for (const [w, ts] of wins) {
		const len = (Math.max(...ts) >> 3) + 1;
		const bm = new Array(len).fill(0);
		for (const t of ts)
			bm[t >> 3] |= 0x80 >> (t & 7);
		out.push(w, len, ...bm);
	}
	return out;
}

export interface Key {
	flags: number;
	alg: number;
	priv: CryptoKey;
	rdata: Uint8Array;
	tag: number;
	/* Sign as this algorithm instead, for one that nothing can check. */
	signAs?: number;
}

const b64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+")
    .replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) =>
    c.charCodeAt(0));

export async function genKey(alg: number, flags = 257): Promise<Key> {
	let priv: CryptoKey, pub: Uint8Array;
	if (alg === 13) {
		const k = await crypto.subtle.generateKey({ name: "ECDSA",
		    namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
		priv = k.privateKey;
		pub = new Uint8Array(await crypto.subtle.exportKey("raw",
		    k.publicKey) as ArrayBuffer).subarray(1);
	} else if (alg === 15 || alg === 16) {
		const k = await crypto.subtle.generateKey({ name: alg === 15 ?
		    "Ed25519" : "Ed448" },
		    true, ["sign", "verify"]) as CryptoKeyPair;
		priv = k.privateKey;
		pub = new Uint8Array(await crypto.subtle.exportKey("raw",
		    k.publicKey) as ArrayBuffer);
	} else if (alg === 18 || alg === 19) {
		const k = await crypto.subtle.generateKey({ name: "ML-DSA-44" },
		    true, ["sign", "verify"]) as CryptoKeyPair;
		priv = k.privateKey;
		pub = new Uint8Array(await crypto.subtle.exportKey("raw-public" as
		    "raw", k.publicKey) as ArrayBuffer);
	} else {
		const hash = alg === 5 || alg === 7 ? "SHA-1" : alg === 10 ?
		    "SHA-512" : "SHA-256";
		const k = await crypto.subtle.generateKey({
		    name: "RSASSA-PKCS1-v1_5", modulusLength: 1024,
		    publicExponent: Uint8Array.of(1, 0, 1), hash }, true,
		    ["sign", "verify"]) as CryptoKeyPair;
		priv = k.privateKey;
		const j = await crypto.subtle.exportKey("jwk", k.publicKey) as
		    JsonWebKey;
		const e = b64u(j.e as string), n = b64u(j.n as string);
		pub = Uint8Array.from([e.length, ...e, ...n]);
	}
	const rdata = Uint8Array.from([...u16(flags), 3, alg, ...pub]);
	return { flags, alg, priv, rdata, tag: keyTag(rdata) };
}

function signParams(alg: number): SubtleCryptoSignAlgorithm {
	if (alg === 13)
		return { name: "ECDSA", hash: "SHA-256" };
	if (alg === 15)
		return { name: "Ed25519" };
	if (alg === 16)
		return { name: "Ed448" };
	if (alg === 18)
		return { name: "ML-DSA-44" };
	return { name: "RSASSA-PKCS1-v1_5" };
}

export async function dsFor(owner: string, k: Key, digest = 2):
    Promise<Uint8Array> {
	const h = digest === 1 ? "SHA-1" : digest === 4 ? "SHA-384" :
	    "SHA-256";
	const d = new Uint8Array(await crypto.subtle.digest(h, Uint8Array.from(
	    [...nameWire(labels(owner), true), ...k.rdata])));
	return Uint8Array.from([...u16(k.tag), k.alg, digest, ...d]);
}

function cmp(a: Uint8Array, b: Uint8Array): number {
	const n = Math.min(a.length, b.length);
	for (let i = 0; i < n; i++)
		if (a[i] !== b[i])
			return a[i] - b[i];
	return a.length - b.length;
}

function cmpNames(a: string, b: string): number {
	const x = labels(a.toLowerCase()), y = labels(b.toLowerCase());
	for (let i = 1; i <= Math.min(x.length, y.length); i++) {
		const c = cmp(x[x.length - i], y[y.length - i]);
		if (c !== 0)
			return c;
	}
	return x.length - y.length;
}

const under = (n: string, z: string) => z === "." || n === z ||
    n.endsWith("." + z);

/* An RRSIG's RDATA up to its signature, and what the signature is over. */
function toSign(k: Key, owner: string, type: number, rrs: RR[],
    signer: string, inception: number, expiration: number):
    { head: number[]; data: Uint8Array } {
	const ttl = rrs[0].ttl;
	const nl = labels(owner).length -
	    (owner.startsWith("*.") ? 1 : 0);
	const head = [...u16(type), k.alg, nl, ...u32(ttl), ...u32(expiration),
	    ...u32(inception), ...u16(k.tag), ...nameWire(labels(signer), true)];
	const sorted = rrs.map((r) => r.rdata).sort(cmp);
	const data: number[] = [...head];
	for (const r of sorted)
		data.push(...nameWire(labels(owner), true), ...u16(type), 0, 1,
		    ...u32(ttl), ...u16(r.length), ...r);
	return { head, data: Uint8Array.from(data) };
}

export async function sign(k: Key, owner: string, type: number,
    rrs: RR[], signer: string, inception: number, expiration: number):
    Promise<RR> {
	const { head, data } = toSign(k, owner, type, rrs, signer, inception,
	    expiration);
	const sig = new Uint8Array(await crypto.subtle.sign(signParams(
	    k.signAs ?? k.alg),
	    k.priv, data));
	return { name: owner, type: T.RRSIG, ttl: rrs[0].ttl,
	    rdata: Uint8Array.from([...head, ...sig]) };
}

export interface ZoneSpec {
	apex: string;
	records: [string, number, number, Uint8Array][];
	keys?: Key[];
	nsec3?: { iterations: number; salt: number[]; optOut?: boolean };
	inception?: number;
	expiration?: number;
	/* Sign with this key list instead, to break things. */
	signWith?: Key[];
	/*
	 * Which of the RRSIGs by algorithm 19 in a response keep their
	 * ladders: all, the first alone, the last alone, or none.
	 */
	ladders?: "all" | "first" | "last" | "none";
}

export class Zone {
	readonly apex: string;
	readonly rrsets = new Map<string, RR[]>();
	readonly sigs = new Map<string, RR[]>();
	readonly names: string[] = [];
	readonly cuts = new Set<string>();
	nsec3: { iterations: number; salt: Uint8Array; optOut: boolean } |
	    null = null;
	signed = false;
	readonly keys: Key[];
	readonly ladders: ZoneSpec["ladders"];

	constructor(spec: ZoneSpec) {
		this.ladders = spec.ladders ?? "all";
		this.apex = lname(spec.apex);
		this.keys = spec.keys ?? [];
		for (const [n, type, ttl, rdata] of spec.records)
			this.add({ name: lname(n), type, ttl, rdata });
		for (const k of this.keys)
			this.add({ name: this.apex, type: T.DNSKEY, ttl: 3600,
			    rdata: k.rdata });
		for (const n of this.namesOf())
			if (n !== this.apex && this.rrsets.has(`${n}/${T.NS}`))
				this.cuts.add(n);
		if (spec.nsec3)
			this.nsec3 = { iterations: spec.nsec3.iterations,
			    salt: Uint8Array.from(spec.nsec3.salt),
			    optOut: spec.nsec3.optOut ?? false };
	}

	add(rr: RR): void {
		const k = `${rr.name}/${rr.type}`;
		this.rrsets.set(k, [...(this.rrsets.get(k) ?? []), rr]);
	}

	namesOf(): string[] {
		return [...new Set([...this.rrsets.keys()].map((k) =>
		    k.slice(0, k.lastIndexOf("/"))))];
	}

	/* Below a cut, and not the cut itself: glue. */
	isGlue(n: string): boolean {
		return [...this.cuts].some((c) => n !== c && under(n, c));
	}

	async sign(spec: ZoneSpec): Promise<this> {
		if (this.keys.length === 0)
			return this;
		this.signed = true;
		const inc = spec.inception ?? Math.floor(Date.now() / 1000) - 86400;
		const exp = spec.expiration ?? inc + 30 * 86400;
		const auth = this.namesOf().filter((n) => !this.isGlue(n))
		    .sort(cmpNames);
		/* The denial chain. */
		if (this.nsec3 === null) {
			for (let i = 0; i < auth.length; i++) {
				const n = auth[i], next = auth[(i + 1) % auth.length];
				const types = [...this.rrsets.keys()].filter((k) =>
				    k.startsWith(n + "/")).map((k) => Number(k.slice(
				    k.lastIndexOf("/") + 1)));
				const ts = this.cuts.has(n) ? types.filter((t) =>
				    t === T.NS || t === T.DS) : types;
				this.add({ name: n, type: T.NSEC, ttl: 300,
				    rdata: Uint8Array.from([...wire(next),
				    ...bitmap([...ts, T.RRSIG, T.NSEC])]) });
			}
		} else {
			const { iterations, salt, optOut } = this.nsec3;
			const items: { h: Uint8Array; n: string; types: number[] }[] =
			    [];
			for (const n of auth) {
				if (optOut && this.cuts.has(n) &&
				    !this.rrsets.has(`${n}/${T.DS}`))
					continue;
				const types = [...this.rrsets.keys()].filter((k) =>
				    k.startsWith(n + "/")).map((k) => Number(k.slice(
				    k.lastIndexOf("/") + 1)));
				const ts = this.cuts.has(n) ? types.filter((t) =>
				    t === T.NS || t === T.DS) : types;
				items.push({ h: await nsec3Hash(labels(n), salt,
				    iterations), n, types: [...ts, ...(this.cuts.has(n) &&
				    !ts.includes(T.DS) ? [] : [T.RRSIG])] });
			}
			items.sort((a, b) => cmp(a.h, b.h));
			for (let i = 0; i < items.length; i++) {
				const next = items[(i + 1) % items.length].h;
				const owner = `${base32hex(items[i].h).toLowerCase()}.` +
				    (this.apex === "." ? "" : this.apex);
				this.add({ name: owner, type: T.NSEC3, ttl: 300,
				    rdata: Uint8Array.from([1, optOut ? 1 : 0,
				    ...u16(iterations), salt.length, ...salt, next.length,
				    ...next, ...bitmap(items[i].types)]) });
			}
			this.add({ name: this.apex, type: 51, ttl: 0,
			    rdata: Uint8Array.from([1, 0, ...u16(iterations),
			    salt.length, ...salt]) });
		}
		const ksk = this.keys.filter((k) => k.flags & 1);
		const zsk = this.keys.filter((k) => !(k.flags & 1));
		/* What each key of algorithm 19 signs, all at once. */
		const batches = new Map<Key, { k: string; n: string; ttl: number;
		    head: number[]; data: Uint8Array }[]>();
		for (const [k, rrs] of this.rrsets) {
			const [n, t] = [k.slice(0, k.lastIndexOf("/")),
			    Number(k.slice(k.lastIndexOf("/") + 1))];
			if (this.isGlue(n) || (this.cuts.has(n) && t === T.NS))
				continue;
			const by = spec.signWith ?? (t === T.DNSKEY ? (ksk.length ?
			    ksk : this.keys) : zsk.length ? zsk : this.keys);
			for (const key of by)
				if (key.alg === 19 && key.signAs === undefined)
					batches.set(key, [...(batches.get(key) ?? []),
					    { k, n, ttl: rrs[0].ttl, ...toSign(key, n, t, rrs,
					    this.apex, inc, exp) }]);
				else
					this.sigs.set(k, [...(this.sigs.get(k) ?? []),
					    await sign(key, n, t, rrs, this.apex, inc, exp)]);
		}
		for (const [key, all] of batches) {
			const sigs = await signLadder(all.map((x) => x.data), key.priv);
			all.forEach(({ k, n, ttl, head }, i) => this.sigs.set(k,
			    [...(this.sigs.get(k) ?? []), { name: n, type: T.RRSIG, ttl,
			    rdata: Uint8Array.from([...head, ...sigs[i]]) }]));
		}
		return this;
	}

	get(n: string, t: number): RR[] {
		return this.rrsets.get(`${n}/${t}`) ?? [];
	}

	withSigs(n: string, t: number, d: boolean): RR[] {
		return [...this.get(n, t), ...(d ? this.sigs.get(`${n}/${t}`) ??
		    [] : [])];
	}

	exists(n: string): boolean {
		return this.namesOf().some((x) => under(x, n));
	}

	/* The NSEC or NSEC3 records that cover or match a name. */
	async denial(n: string, d: boolean): Promise<RR[]> {
		if (!d || !this.signed)
			return [];
		if (this.nsec3 === null) {
			const chain = this.namesOf().filter((x) =>
			    this.rrsets.has(`${x}/${T.NSEC}`)).sort(cmpNames);
			const at = chain.filter((x) => cmpNames(x, n) <= 0).pop() ??
			    chain[chain.length - 1];
			return this.withSigs(at, T.NSEC, true);
		}
		const { salt, iterations } = this.nsec3;
		const h = await nsec3Hash(labels(n), salt, iterations);
		const all = this.namesOf().filter((x) =>
		    this.rrsets.has(`${x}/${T.NSEC3}`));
		const decode = (x: string) => {
			const A = "0123456789abcdefghijklmnopqrstuv";
			let bits = 0, val = 0;
			const out: number[] = [];
			for (const ch of x.split(".")[0]) {
				val = (val << 5) | A.indexOf(ch);
				bits += 5;
				if (bits >= 8) {
					out.push((val >> (bits - 8)) & 0xff);
					bits -= 8;
				}
			}
			return Uint8Array.from(out);
		};
		const sorted = all.sort((a, b) => cmp(decode(a), decode(b)));
		const at = sorted.filter((x) => cmp(decode(x), h) <= 0).pop() ??
		    sorted[sorted.length - 1];
		return this.withSigs(at, T.NSEC3, true);
	}
}

export interface Server {
	zones: Zone[];
	/* Rewrite the response, to misbehave. */
	mangle?: (resp: Uint8Array, qname: string, qtype: number) =>
	    Uint8Array;
	refuse?: boolean;
	silent?: boolean;
	/* Fail at once, as connect() does for addresses a Worker may not reach. */
	cancel?: boolean | string;
	nsid?: string;
}

function encodeRR(rr: RR): number[] {
	return [...wire(rr.name), ...u16(rr.type), 0, 1, ...u32(rr.ttl),
	    ...u16(rr.rdata.length), ...rr.rdata];
}

export function encodeResponse(q: { id: number; name: string;
    type: number }, o: { aa?: boolean; ra?: boolean; rcode?: number;
    answer?: RR[]; authority?: RR[]; additional?: RR[]; d?: boolean;
    nsid?: string }): Uint8Array {
	const an = o.answer ?? [], ns = o.authority ?? [],
	    ar = o.additional ?? [];
	const out = [...u16(q.id), 0x80 | (o.aa ? 4 : 0),
	    (o.ra ? 0x80 : 0) | (o.rcode ?? 0), ...u16(1), ...u16(an.length),
	    ...u16(ns.length), ...u16(ar.length + 1), ...wire(q.name),
	    ...u16(q.type), 0, 1];
	for (const rr of [...an, ...ns, ...ar])
		out.push(...encodeRR(rr));
	const nsid = o.nsid ? [...u16(3), ...u16(o.nsid.length),
	    ...new TextEncoder().encode(o.nsid)] : [];
	out.push(0, ...u16(41), ...u16(1232), 0, 0, ...u16(o.d ? 0x8000 : 0),
	    ...u16(nsid.length), ...nsid);
	return Uint8Array.from(out);
}

/* Take the ladders out of a response's RRSIGs, but for those to keep. */
function thin(rrs: RR[], keep: ZoneSpec["ladders"]): RR[] {
	const full = rrs.filter((r) => r.type === T.RRSIG && r.rdata[2] === 19);
	const kept = keep === "first" ? full[0] : keep === "last" ?
	    full[full.length - 1] : undefined;
	return keep === "all" ? rrs : rrs.map((r) => {
		if (!full.includes(r) || r === kept)
			return r;
		const at = 18 + nameWire(labels(decodeName(r.rdata.subarray(18))),
		    true).length;
		return { ...r, rdata: Uint8Array.from([...r.rdata.subarray(0, at),
		    ...condensed(r.rdata.subarray(at))]) };
	});
}

const encodeFull = encodeResponse;

/* Answer like an authoritative server for the zones it holds. */
export async function authoritative(zones: Zone[], q: { id: number;
    name: string; type: number; d: boolean }, nsid?: string):
    Promise<Uint8Array> {
	const n = lname(q.name);
	/* DS at an apex comes from the parent side (RFC 4035 3.1.4.1). */
	const z = zones.filter((x) => under(n, x.apex) && !(q.type === T.DS &&
	    x.apex === n && x.apex !== "."))
	    .sort((a, b) => b.apex.length - a.apex.length)[0];
	if (z === undefined)
		return encodeFull(q, { rcode: 5, d: q.d, nsid });
	const d = q.d;
	const encodeResponse: typeof encodeFull = (q, o) => {
		const an = o.answer ?? [];
		const all = thin([...an, ...(o.authority ?? [])], z.ladders);
		return encodeFull(q, { ...o, answer: all.slice(0, an.length),
		    authority: all.slice(an.length) });
	};
	const cut = [...z.cuts].filter((c) => under(n, c))
	    .sort((a, b) => b.length - a.length)[0];
	if (cut !== undefined && !(n === cut && q.type === T.DS)) {
		const authority = [...z.get(cut, T.NS)];
		if (z.signed && d) {
			if (z.get(cut, T.DS).length > 0)
				authority.push(...z.withSigs(cut, T.DS, true));
			else {
				authority.push(...await z.denial(cut, true));
				if (z.nsec3 !== null)
					authority.push(...await z.denial(cut.slice(
					    cut.indexOf(".") + 1) || ".", true));
			}
		}
		const additional = z.get(cut, T.NS).flatMap((ns) => {
			const t = decodeName(ns.rdata);
			return [...z.get(t, T.A), ...z.get(t, T.AAAA)];
		});
		return encodeResponse(q, { authority, additional, d, nsid });
	}
	const soa = z.withSigs(z.apex, T.SOA, d);
	const here = z.get(n, q.type);
	if (here.length > 0)
		return encodeResponse(q, { aa: true, answer: z.withSigs(n, q.type,
		    d), d, nsid });
	if (z.get(n, T.CNAME).length > 0)
		return encodeResponse(q, { aa: true, answer: z.withSigs(n,
		    T.CNAME, d), d, nsid });
	if (z.exists(n))
		return encodeResponse(q, { aa: true, authority: [...soa,
		    ...await z.denial(n, d)], d, nsid });
	/* NXDOMAIN: cover the name and the wildcard at the encloser. */
	let ce = n;
	while (ce !== z.apex && !z.exists(ce))
		ce = ce.slice(ce.indexOf(".") + 1) || ".";
	const nl = n.slice(0, -1).split(".");
	const nextCloser = nl.slice(nl.length - labels(ce).length - 1)
	    .join(".") + ".";
	const wild = ce === "." ? "*." : `*.${ce}`;
	const den = z.nsec3 === null ? [...await z.denial(n, d),
	    ...await z.denial(wild, d)] : [...await z.denial(ce, d),
	    ...await z.denial(nextCloser, d), ...await z.denial(wild, d)];
	const uniq = den.filter((x, i, a) => a.findIndex((y) =>
	    y.name === x.name && y.type === x.type && cmp(y.rdata, x.rdata) ===
	    0) === i);
	return encodeResponse(q, { aa: true, rcode: 3, authority: [...soa,
	    ...uniq], d, nsid });
}

function decodeName(w: Uint8Array): string {
	const out: string[] = [];
	let p = 0;
	while (w[p] !== 0) {
		out.push(new TextDecoder().decode(w.subarray(p + 1, p + 1 +
		    w[p])));
		p += w[p] + 1;
	}
	return out.length ? out.join(".").toLowerCase() + "." : ".";
}

export interface Sent { how: "tcp" | "doh"; to: string; name: string;
    type: number }

/* A Transport over a world of servers by address. */
export function world(servers: { [address: string]: Server },
    resolverZones: Zone[] = []): { t: Transport; sent: Sent[] } {
	const sent: Sent[] = [];
	let clock = Date.now();
	let id = 1;
	const parse = (q: Uint8Array) => {
		const m = decodeMessage(q);
		return { id: m.header.id, name: m.question[0].name,
		    type: m.question[0].type, d: m.edns?.do ?? false };
	};
	const t: Transport = {
		async doh(_url, query) {
			const q = parse(query);
			sent.push({ how: "doh", to: "resolver", name: q.name,
			    type: q.type });
			clock += 5;
			const r = await authoritative(resolverZones, q);
			r[2] &= ~4;
			r[3] |= 0x80;
			return r;
		},
		async tcp(address, _port, query) {
			const q = parse(query);
			sent.push({ how: "tcp", to: address, name: q.name,
			    type: q.type });
			const s = servers[address];
			if (s?.cancel) {
				const e = new Error(`TCP to ${address}:53 failed: ` +
				    (s.cancel === true ? "Stream was cancelled." :
				    s.cancel));
				e.name = "NetError";
				throw e;
			}
			clock += 3;
			if (s === undefined || s.silent) {
				const e = new Error(`no answer from ${address}`);
				e.name = "NetError";
				throw e;
			}
			if (s.refuse)
				return encodeResponse(q, { rcode: 5, d: q.d });
			let r = await authoritative(s.zones, q, s.nsid);
			if (s.mangle)
				r = s.mangle(r, lname(q.name), q.type);
			return r;
		},
		async tls() {
			throw new Error("no TLS here");
		},
		random16: () => (id++) & 0xffff,
		now: () => clock,
	};
	return { t, sent };
}
