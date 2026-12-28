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
 * TSIG (RFC 8945): signing one query, and checking the messages that
 * answer it, of which a zone transfer has many. The HMAC is WebCrypto's.
 * No message here ever contains the secret.
 */

import { nameWire } from "./rdata.ts";
import { DnsInputError, DnsParseError, Reader, nameText, parseName } from
    "./wire.ts";

/*
 * The algorithms of RFC 8945 section 6 that WebCrypto can do, with the
 * length of the hash's output. It has no MD5, which section 6 says MUST
 * NOT be used, and no SHA-224. The names for truncated MACs, such as
 * hmac-sha256-128, are left out: BIND 9.18 answers BADKEY to them, since
 * to its configuration they mean hmac-sha256 with a shorter MAC. Asking
 * with hmac-sha256 works for such a key.
 */
const ALGORITHMS: { [k: string]: { hash: string; length: number } } = {
	"hmac-sha1": { hash: "SHA-1", length: 20 },
	"hmac-sha256": { hash: "SHA-256", length: 32 },
	"hmac-sha384": { hash: "SHA-384", length: 48 },
	"hmac-sha512": { hash: "SHA-512", length: 64 },
};

export const TSIG_ALGORITHMS = Object.keys(ALGORITHMS);
export const DEFAULT_ALGORITHM = "hmac-sha256";

const TSIG = 250;
const CLASS_ANY = 255;
const FUDGE = 300;
/* Unsigned messages allowed between signed ones (section 5.3.1). */
const UNSIGNED_MAX = 99;

/* The TSIG error field's own meanings (RFC 8945 section 3). */
const ERRORS: { [k: number]: string } = {
	16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 22: "BADTRUNC",
};

export function tsigErrorName(n: number): string {
	return ERRORS[n] ?? `error ${n}`;
}

export interface TsigKey {
	name: Uint8Array[];
	algorithm: string;
	secret: Uint8Array;
}

/* A key from a tool's arguments. */
export function tsigKey(name: string, algorithm: string, secret: string):
    TsigKey {
	const a = algorithm.trim().toLowerCase().replace(/\.$/, "");
	if (!Object.hasOwn(ALGORITHMS, a))
		throw new DnsInputError("algorithm must be one of " +
		    TSIG_ALGORITHMS.join(", "));
	const s = secret.replace(/\s+/g, "");
	let bytes: Uint8Array;
	try {
		bytes = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
	} catch {
		throw new DnsInputError("secret is not valid base64");
	}
	if (bytes.length === 0)
		throw new DnsInputError("secret is empty");
	return { name: parseName(name), algorithm: a, secret: bytes };
}

const u16 = (v: number) => [(v >> 8) & 0xff, v & 0xff];
/* Time Signed is 48 bits, more than JavaScript's shifts can manage. */
const u48 = (v: number) => [...u16(Math.floor(v / 0x100000000)),
    ...u16(Math.floor(v / 0x10000) & 0xffff), ...u16(v & 0xffff)];

function join(parts: (Uint8Array | number[])[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		out.set(p, at);
		at += p.length;
	}
	return out;
}

async function hmac(key: TsigKey, data: Uint8Array): Promise<Uint8Array> {
	const k = await crypto.subtle.importKey("raw", key.secret as BufferSource,
	    { name: "HMAC", hash: ALGORITHMS[key.algorithm].hash }, false,
	    ["sign"]);
	return new Uint8Array(await crypto.subtle.sign("HMAC", k,
	    data as BufferSource));
}

/* The TSIG variables of section 4.3.3. */
function variables(key: TsigKey, time: number, fudge: number,
    error: number, other: Uint8Array): Uint8Array {
	return join([nameWire(key.name, true), u16(CLASS_ANY), [0, 0, 0, 0],
	    nameWire(parseName(key.algorithm), true), u48(time), u16(fudge),
	    u16(error), u16(other.length), other]);
}

/* The query with a TSIG record added, and that record's MAC. */
export async function signQuery(query: Uint8Array, key: TsigKey,
    nowMs: number): Promise<{ message: Uint8Array; mac: Uint8Array }> {
	const time = Math.floor(nowMs / 1000);
	const none = new Uint8Array(0);
	const mac = await hmac(key, join([query, variables(key, time, FUDGE, 0,
	    none)]));
	const rdata = join([nameWire(parseName(key.algorithm), true), u48(time),
	    u16(FUDGE), u16(mac.length), mac, query.subarray(0, 2), u16(0),
	    u16(0)]);
	const message = join([query, nameWire(key.name, true), u16(TSIG),
	    u16(CLASS_ANY), [0, 0, 0, 0], u16(rdata.length), rdata]);
	const n = ((message[10] << 8) | message[11]) + 1;
	message.set(u16(n), 10);
	return { message, mac };
}

export interface TsigRecord {
	name: string;
	algorithm: string;
	time: number;
	fudge: number;
	mac: Uint8Array;
	error: number;
	other: Uint8Array;
	/* The message as it was before the record was added. */
	bare: Uint8Array;
}

/*
 * The TSIG record at the end of a message, or null if it has none. One
 * anywhere else, or more than one, is an error (section 5.2).
 */
export function readTsig(msg: Uint8Array): TsigRecord | null {
	const r = new Reader(msg);
	r.bytes(4);
	const counts = [r.u16(), r.u16(), r.u16(), r.u16()];
	for (let i = 0; i < counts[0]; i++) {
		r.name();
		r.bytes(4);
	}
	const total = counts[1] + counts[2] + counts[3];
	for (let i = 0; i < total; i++) {
		const start = r.pos;
		const name = r.name();
		const type = r.u16();
		const klass = r.u16();
		const ttl = r.u32();
		const len = r.u16();
		if (type !== TSIG) {
			r.bytes(len);
			continue;
		}
		if (i !== total - 1 || counts[3] === 0)
			throw new DnsParseError("a TSIG record that is not the " +
			    "last record of the message");
		if (klass !== CLASS_ANY || ttl !== 0)
			throw new DnsParseError("a TSIG record whose class is not " +
			    "ANY or whose TTL is not 0");
		r.need(len);
		const d = new Reader(msg, r.pos, r.pos + len);
		const algorithm = nameText(d.name()).toLowerCase();
		const time = d.u16() * 0x100000000 + d.u32();
		const fudge = d.u16();
		const mac = d.bytes(d.u16()).slice();
		const id = d.bytes(2);
		const error = d.u16();
		const other = d.bytes(d.u16()).slice();
		if (d.left() > 0 || d.end !== msg.length)
			throw new DnsParseError("data after the TSIG record");
		const bare = msg.slice(0, start);
		bare.set(id, 0);
		bare.set(u16(counts[3] - 1), 10);
		return { name: nameText(name).toLowerCase(), algorithm, time,
		    fudge, mac, error, other, bare };
	}
	return null;
}

export type Checked =
	/* The MAC is right, and covers every message since the last. */
	{ state: "verified"; tsig: TsigRecord } |
	/* No TSIG record, or one with no MAC, as BADKEY and BADSIG have. */
	{ state: "unsigned"; tsig: TsigRecord | null } |
	{ state: "bad"; why: string };

/* Checks the messages that answer one signed query, in order. */
export class TsigVerifier {
	private readonly key: TsigKey;
	private prior: Uint8Array;
	private waiting: Uint8Array[] = [];
	private first = true;
	private lastTime = 0;

	constructor(key: TsigKey, requestMac: Uint8Array) {
		this.key = key;
		this.prior = requestMac;
	}

	async check(msg: Uint8Array, nowMs: number): Promise<Checked> {
		const { key } = this;
		const g = readTsig(msg);
		if (g === null || g.mac.length === 0) {
			this.waiting.push(msg);
			return !this.first && this.waiting.length > UNSIGNED_MAX ?
			    { state: "bad", why: `more than ${UNSIGNED_MAX} ` +
			    "messages in a row are not signed" } :
			    { state: "unsigned", tsig: g };
		}
		const bad = (why: string): Checked => ({ state: "bad", why });
		if (g.name !== nameText(key.name).toLowerCase())
			return bad(`signed with another key, ${g.name}`);
		if (g.algorithm !== `${key.algorithm}.`)
			return bad(`signed with another algorithm, ${g.algorithm}`);
		const { length } = ALGORITHMS[key.algorithm];
		/* Truncation, as far as section 5.2.2.1 allows it. */
		if (g.mac.length > length ||
		    g.mac.length < Math.max(10, length / 2))
			return bad(`the MAC is ${g.mac.length} octets long`);
		const want = await hmac(key, join([u16(this.prior.length),
		    this.prior, ...this.waiting, g.bare, this.first ?
		    variables(key, g.time, g.fudge, g.error, g.other) :
		    [...u48(g.time), ...u16(g.fudge)]]));
		let diff = 0;
		for (let i = 0; i < g.mac.length; i++)
			diff |= g.mac[i] ^ want[i];
		if (diff !== 0)
			return bad("the MAC is wrong");
		/*
		 * A BADTIME answer repeats the query's own time, so this check
		 * does not stop it from being read. The fudge is the signer's,
		 * as section 5.2.3 has it. A large one does not let an old
		 * answer be replayed: the MAC covers our query's own MAC.
		 */
		const now = Math.floor(nowMs / 1000);
		if (Math.abs(now - g.time) > g.fudge)
			return bad(`it was signed at ${g.time}, which is more than ` +
			    `${g.fudge} s from our clock, ${now}`);
		if (g.time < this.lastTime)
			return bad("it was signed before the message ahead of it");
		this.lastTime = g.time;
		this.first = false;
		this.prior = g.mac;
		this.waiting = [];
		return { state: "verified", tsig: g };
	}
}
