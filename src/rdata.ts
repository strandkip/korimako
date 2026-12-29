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
 * RDATA in presentation format, the way dig shows it, along with the
 * same values as separate fields for the types where that helps. Types
 * not handled here are shown in the RFC 3597 generic form.
 */

import { SVC_PARAMS, typeName } from "./constants.ts";
import {
	DnsParseError, Reader, type Shared, genericRdata, hex, nameText,
} from "./wire.ts";

export interface Decoded {
	text: string;
	fields?: { [k: string]: unknown };
}

type Fields = { [k: string]: unknown };

export function base64(b: Uint8Array): string {
	let s = "";
	for (const c of b)
		s += String.fromCharCode(c);
	return btoa(s);
}

const B32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

/* RFC 4648 base32hex without padding, as RFC 5155 presents it. */
export function base32hex(b: Uint8Array): string {
	let s = "", acc = 0, bits = 0;
	for (const c of b) {
		acc = (acc << 8) | c;
		bits += 8;
		while (bits >= 5) {
			s += B32HEX[(acc >>> (bits - 5)) & 31];
			bits -= 5;
		}
		acc &= (1 << bits) - 1;
	}
	if (bits > 0)
		s += B32HEX[(acc << (5 - bits)) & 31];
	return s;
}

/* A <character-string>, quoted and escaped. */
export function quote(b: Uint8Array): string {
	let s = '"';
	for (const c of b) {
		if (c === 0x22 || c === 0x5c)
			s += "\\" + String.fromCharCode(c);
		else if (c < 0x20 || c > 0x7e)
			s += "\\" + c.toString().padStart(3, "0");
		else
			s += String.fromCharCode(c);
	}
	return s + '"';
}

/* Bytes as a JavaScript string, for fields; undecodable octets as U+FFFD. */
function utf8(b: Uint8Array): string {
	return new TextDecoder().decode(b);
}

function charString(r: Reader): Uint8Array {
	return r.bytes(r.u8());
}

export function ipv4(b: Uint8Array): string {
	return Array.from(b).join(".");
}

/* RFC 5952. */
export function ipv6(b: Uint8Array): string {
	/* IPv4-mapped addresses keep the dotted quad (section 5). */
	if (b.subarray(0, 10).every((x) => x === 0) && b[10] === 0xff &&
	    b[11] === 0xff)
		return "::ffff:" + ipv4(b.subarray(12));
	const g: number[] = [];
	for (let i = 0; i < 16; i += 2)
		g.push((b[i] << 8) | b[i + 1]);
	let best = -1, bestLen = 0;
	for (let i = 0; i < 8;) {
		if (g[i] !== 0) {
			i++;
			continue;
		}
		let j = i;
		while (j < 8 && g[j] === 0)
			j++;
		if (j - i > bestLen && j - i >= 2) {
			best = i;
			bestLen = j - i;
		}
		i = j;
	}
	const h = (a: number[]) => a.map((x) => x.toString(16)).join(":");
	if (best < 0)
		return h(g);
	return h(g.slice(0, best)) + "::" + h(g.slice(best + bestLen));
}

/* The type bit maps of NSEC, NSEC3 and CSYNC (RFC 4034 section 4.1.2). */
function typeBitmap(r: Reader): number[] {
	const types: number[] = [];
	let last = -1;
	while (r.left() > 0) {
		const win = r.u8();
		const len = r.u8();
		if (win <= last)
			throw new DnsParseError("type bit map windows out of order");
		if (len < 1 || len > 32)
			throw new DnsParseError(
			    `type bit map window length ${len}`);
		last = win;
		const bm = r.bytes(len);
		for (let i = 0; i < len; i++)
			for (let bit = 0; bit < 8; bit++)
				if (bm[i] & (0x80 >> bit)) {
					/* About what its mnemonic takes. */
					r.shared.charge(8);
					types.push(win * 256 + i * 8 + bit);
				}
	}
	return types;
}

/* RRSIG times as YYYYMMDDHHmmSS, UTC. */
export function sigTime(t: number): string {
	const d = new Date(t * 1000);
	const p = (n: number, w = 2) => n.toString().padStart(w, "0");
	return p(d.getUTCFullYear(), 4) + p(d.getUTCMonth() + 1) +
	    p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) +
	    p(d.getUTCSeconds());
}

/* RFC 4034 appendix B, including the special case for algorithm 1. */
export function keyTag(rdata: Uint8Array): number {
	if (rdata.length >= 4 && rdata[3] === 1) {
		const n = rdata.length;
		return n >= 7 ? (rdata[n - 3] << 8) | rdata[n - 2] : 0;
	}
	let ac = 0;
	for (let i = 0; i < rdata.length; i++)
		ac += i & 1 ? rdata[i] : rdata[i] << 8;
	ac += (ac >>> 16) & 0xffff;
	return ac & 0xffff;
}

/* RFC 1876 sizes and precisions: a mantissa and a power of ten, in cm. */
function locSize(v: number): string {
	const m = v >> 4, e = v & 0x0f;
	if (m > 9 || e > 9)
		throw new DnsParseError(`bad LOC size 0x${v.toString(16)}`);
	const cm = m * 10 ** e;
	return cm % 100 === 0 ? `${cm / 100}m` : `${(cm / 100).toFixed(2)}m`;
}

function locAngle(v: number, pos: string, neg: string): string {
	let x = v - 2 ** 31;
	const h = x < 0 ? neg : pos;
	x = Math.abs(x);
	const deg = Math.floor(x / 3600000);
	const min = Math.floor((x % 3600000) / 60000);
	const sec = ((x % 60000) / 1000).toFixed(3);
	return `${deg} ${min} ${sec} ${h}`;
}

function svcValue(b: Uint8Array, list: boolean): string {
	let s = "";
	for (const c of b) {
		if (list && c === 0x2c)
			s += "\\\\,";
		else if (list && c === 0x5c)
			s += "\\\\\\\\";
		else if (c === 0x22 || c === 0x5c)
			s += "\\" + String.fromCharCode(c);
		else if (c < 0x20 || c > 0x7e)
			s += "\\" + c.toString().padStart(3, "0");
		else
			s += String.fromCharCode(c);
	}
	return s;
}

function svcParams(r: Reader): { text: string[]; params: Fields[] } {
	const text: string[] = [], params: Fields[] = [];
	let last = -1;
	while (r.left() > 0) {
		const key = r.u16();
		const len = r.u16();
		if (key <= last)
			throw new DnsParseError("SvcParamKeys out of order");
		last = key;
		const v = new Reader(r.bytes(len));
		const kn = SVC_PARAMS[key] ?? `key${key}`;
		let t: string, value: unknown;
		switch (key) {
		case 0: {
			const keys: string[] = [];
			while (v.left() > 0) {
				const k = v.u16();
				keys.push(SVC_PARAMS[k] ?? `key${k}`);
			}
			t = `${kn}=${keys.join(",")}`;
			value = keys;
			break;
		}
		case 1: {
			const ids: Uint8Array[] = [];
			while (v.left() > 0)
				ids.push(charString(v));
			if (ids.length === 0)
				throw new DnsParseError("empty alpn");
			t = `${kn}="${ids.map((x) => svcValue(x, true)).join(",")}"`;
			value = ids.map(utf8);
			break;
		}
		case 2:
		case 8:
			if (len !== 0)
				throw new DnsParseError(`${kn} with a value`);
			t = kn;
			value = true;
			break;
		case 3:
			if (len !== 2)
				throw new DnsParseError(`port of length ${len}`);
			value = v.u16();
			t = `${kn}=${value}`;
			break;
		case 4:
		case 6: {
			const w = key === 4 ? 4 : 16;
			if (len === 0 || len % w !== 0)
				throw new DnsParseError(`${kn} of length ${len}`);
			const a: string[] = [];
			while (v.left() > 0)
				a.push(w === 4 ? ipv4(v.bytes(4)) : ipv6(v.bytes(16)));
			t = `${kn}=${a.join(",")}`;
			value = a;
			break;
		}
		case 5:
			value = base64(v.rest());
			t = `${kn}=${value}`;
			break;
		default: {
			const b = v.rest();
			value = key === 7 ? utf8(b) : hex(b);
			t = `${kn}="${svcValue(b, false)}"`;
		}
		}
		text.push(t);
		params.push({ key: kn, value });
	}
	return { text, params };
}

export function decodeRdata(buf: Uint8Array, off: number, len: number,
    type: number, klass: number, shared?: Shared): Decoded {
	const r = new Reader(buf, off, off + len, shared);
	const d = decode(r, type, klass);
	if (d === null)
		return { text: genericRdata(buf.subarray(off, off + len)) };
	if (r.left() > 0)
		throw new DnsParseError(
		    `${r.left()} octets left over in ${typeName(type)} RDATA`);
	return d;
}

function decode(r: Reader, type: number, klass: number): Decoded | null {
	const name = () => nameText(r.name());
	switch (type) {
	case 1:		/* A */
		if (klass !== 1 || r.left() !== 4)
			return null;
		{
			const address = ipv4(r.bytes(4));
			return { text: address, fields: { address } };
		}
	case 28:	/* AAAA */
		if (r.left() !== 16)
			throw new DnsParseError(`AAAA of length ${r.left()}`);
		{
			const address = ipv6(r.bytes(16));
			return { text: address, fields: { address } };
		}
	case 2: case 3: case 4: case 5: case 7: case 8: case 9:
	case 12: case 39: {
		const target = name();
		return { text: target, fields: { target } };
	}
	case 15: case 18: case 21: case 36: {
		const preference = r.u16();
		const exchange = name();
		return {
			text: `${preference} ${exchange}`,
			fields: { preference, exchange },
		};
	}
	case 6: {
		const mname = name(), rname = name();
		const serial = r.u32(), refresh = r.u32(), retry = r.u32();
		const expire = r.u32(), minimum = r.u32();
		return {
			text: `${mname} ${rname} ${serial} ${refresh} ${retry} ` +
			    `${expire} ${minimum}`,
			fields: { mname, rname, serial, refresh, retry, expire,
			    minimum },
		};
	}
	case 16: case 99: {
		const strings: Uint8Array[] = [];
		while (r.left() > 0)
			strings.push(charString(r));
		if (strings.length === 0)
			throw new DnsParseError("TXT with no strings");
		return {
			text: strings.map(quote).join(" "),
			fields: { strings: strings.map(utf8) },
		};
	}
	case 13: {
		const cpu = charString(r), os = charString(r);
		return {
			text: `${quote(cpu)} ${quote(os)}`,
			fields: { cpu: utf8(cpu), os: utf8(os) },
		};
	}
	case 14: case 17: {
		const a = name(), b = name();
		return { text: `${a} ${b}`, fields: { first: a, second: b } };
	}
	case 33: {
		const priority = r.u16(), weight = r.u16(), port = r.u16();
		const target = name();
		return {
			text: `${priority} ${weight} ${port} ${target}`,
			fields: { priority, weight, port, target },
		};
	}
	case 35: {
		const order = r.u16(), preference = r.u16();
		const flags = charString(r), services = charString(r);
		const regexp = charString(r);
		const replacement = name();
		return {
			text: `${order} ${preference} ${quote(flags)} ` +
			    `${quote(services)} ${quote(regexp)} ${replacement}`,
			fields: { order, preference, flags: utf8(flags),
			    services: utf8(services), regexp: utf8(regexp),
			    replacement },
		};
	}
	case 29: {
		const version = r.u8();
		if (version !== 0)
			return null;
		const size = locSize(r.u8()), hp = locSize(r.u8());
		const vp = locSize(r.u8());
		const lat = locAngle(r.u32(), "N", "S");
		const lon = locAngle(r.u32(), "E", "W");
		const alt = ((r.u32() - 10000000) / 100).toFixed(2) + "m";
		return {
			text: `${lat} ${lon} ${alt} ${size} ${hp} ${vp}`,
			fields: { latitude: lat, longitude: lon, altitude: alt,
			    size, horizontal_precision: hp,
			    vertical_precision: vp },
		};
	}
	case 257: {
		const flags = r.u8();
		const tagLen = r.u8();
		if (tagLen === 0)
			throw new DnsParseError("CAA with an empty tag");
		const tag = r.bytes(tagLen), value = r.rest();
		/* RFC 8659 section 4.1: letters and digits alone. */
		if (!/^[A-Za-z0-9]+$/.test(utf8(tag)))
			throw new DnsParseError("CAA with a tag that is not letters " +
			    "and digits");
		return {
			text: `${flags} ${utf8(tag)} ${quote(value)}`,
			fields: { flags, tag: utf8(tag), value: utf8(value) },
		};
	}
	case 43: case 59: case 32768: case 32769: {
		const key_tag = r.u16(), algorithm = r.u8();
		const digest_type = r.u8(), digest = hex(r.rest());
		return {
			text: `${key_tag} ${algorithm} ${digest_type} ${digest}`,
			fields: { key_tag, algorithm, digest_type, digest },
		};
	}
	case 25: case 48: case 60: {
		const all = r.buf.subarray(r.pos, r.end);
		const flags = r.u16(), protocol = r.u8(), algorithm = r.u8();
		const public_key = base64(r.rest());
		const f: Fields = { flags, protocol, algorithm,
		    key_tag: keyTag(all), public_key };
		if (type !== 25) {
			f.zone_key = (flags & 0x0100) !== 0;
			f.secure_entry_point = (flags & 0x0001) !== 0;
			f.revoked = (flags & 0x0080) !== 0;
		}
		return {
			text: `${flags} ${protocol} ${algorithm} ${public_key}`,
			fields: f,
		};
	}
	case 24: case 46: {
		const covered = typeName(r.u16()), algorithm = r.u8();
		const labels = r.u8(), original_ttl = r.u32();
		const expiration = r.u32(), inception = r.u32();
		const key_tag = r.u16(), signer = name();
		const signature = base64(r.rest());
		return {
			text: `${covered} ${algorithm} ${labels} ${original_ttl} ` +
			    `${sigTime(expiration)} ${sigTime(inception)} ` +
			    `${key_tag} ${signer} ${signature}`,
			fields: { type_covered: covered, algorithm, labels,
			    original_ttl,
			    expiration: new Date(expiration * 1000).toISOString(),
			    inception: new Date(inception * 1000).toISOString(),
			    key_tag, signer, signature },
		};
	}
	case 47: {
		const next = name();
		const types = typeBitmap(r).map(typeName);
		return {
			text: [next, ...types].join(" "),
			fields: { next, types },
		};
	}
	case 50: case 51: {
		const algorithm = r.u8(), flags = r.u8(), iterations = r.u16();
		const s = r.bytes(r.u8());
		const salt = s.length ? hex(s) : "-";
		if (type === 51)
			return {
				text: `${algorithm} ${flags} ${iterations} ${salt}`,
				fields: { algorithm, flags, iterations, salt },
			};
		const next = base32hex(r.bytes(r.u8()));
		const types = typeBitmap(r).map(typeName);
		return {
			text: [algorithm, flags, iterations, salt, next,
			    ...types].join(" "),
			fields: { algorithm, flags, opt_out: (flags & 1) !== 0,
			    iterations, salt, next, types },
		};
	}
	case 52: case 53: {
		const usage = r.u8(), selector = r.u8(), matching_type = r.u8();
		const data = hex(r.rest());
		return {
			text: `${usage} ${selector} ${matching_type} ${data}`,
			fields: { usage, selector, matching_type, data },
		};
	}
	case 44: {
		const algorithm = r.u8(), fp_type = r.u8();
		const fingerprint = hex(r.rest());
		return {
			text: `${algorithm} ${fp_type} ${fingerprint}`,
			fields: { algorithm, fp_type, fingerprint },
		};
	}
	case 37: {
		const cert_type = r.u16(), key_tag = r.u16();
		const algorithm = r.u8(), certificate = base64(r.rest());
		return {
			text: `${cert_type} ${key_tag} ${algorithm} ${certificate}`,
			fields: { cert_type, key_tag, algorithm, certificate },
		};
	}
	case 49: case 61: {
		const data = base64(r.rest());
		return { text: data, fields: { data } };
	}
	case 62: {
		const serial = r.u32(), flags = r.u16();
		const types = typeBitmap(r).map(typeName);
		return {
			text: [serial, flags, ...types].join(" "),
			fields: { serial, flags, types },
		};
	}
	case 63: {
		const serial = r.u32(), scheme = r.u8(), hash_algorithm = r.u8();
		const digest = hex(r.rest());
		return {
			text: `${serial} ${scheme} ${hash_algorithm} ${digest}`,
			fields: { serial, scheme, hash_algorithm, digest },
		};
	}
	case 66: {
		const rrtype = typeName(r.u16()), scheme = r.u8();
		const port = r.u16(), target = name();
		return {
			text: `${rrtype} ${scheme} ${port} ${target}`,
			fields: { rrtype, scheme, port, target },
		};
	}
	case 256: {
		const priority = r.u16(), weight = r.u16();
		const target = r.rest();
		return {
			text: `${priority} ${weight} ${quote(target)}`,
			fields: { priority, weight, target: utf8(target) },
		};
	}
	case 64: case 65: {
		const priority = r.u16(), target = name();
		const { text, params } = svcParams(r);
		return {
			text: [priority, target, ...text].join(" "),
			fields: { priority, target, params },
		};
	}
	}
	return null;
}

/* A name in uncompressed wire format, lowercased if asked. */
export function nameWire(labels: Uint8Array[], lower: boolean): Uint8Array {
	let n = 1;
	for (const l of labels)
		n += l.length + 1;
	const out = new Uint8Array(n);
	let p = 0;
	for (const l of labels) {
		out[p++] = l.length;
		for (const c of l)
			out[p++] = lower && c >= 0x41 && c <= 0x5a ? c + 32 : c;
	}
	out[p] = 0;
	return out;
}

/*
 * The layout of RDATA that holds names: "n" a name, "2" "4" "6" "18"
 * that many fixed octets, "s" a character string, "*" the rest. These
 * are the types whose names may be compressed or must be lowercased.
 */
const LAYOUTS: { [type: number]: string[] } = {
	2: ["n"], 3: ["n"], 4: ["n"], 5: ["n"], 7: ["n"], 8: ["n"],
	9: ["n"], 12: ["n"], 39: ["n"],
	6: ["n", "n", "20"],
	14: ["n", "n"], 17: ["n", "n"],
	15: ["2", "n"], 18: ["2", "n"], 21: ["2", "n"], 36: ["2", "n"],
	26: ["2", "n", "n"],
	33: ["6", "n"],
	35: ["4", "s", "s", "s", "n"],
	46: ["18", "n", "*"],
	47: ["n", "*"],
};

/*
 * RFC 4034 section 6.2 item 3, less NSEC as RFC 6840 section 5.1 says:
 * the types whose embedded names are lowercased in canonical form.
 */
const LOWERCASE = new Set([2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15, 17, 18,
    21, 26, 33, 35, 36, 39, 46]);

/*
 * RDATA in canonical form (RFC 4034 section 6.2): names expanded and,
 * for the types listed above, lowercased. Other types are returned as
 * they arrived. Throws DnsParseError on malformed RDATA.
 */
export function canonicalRdata(buf: Uint8Array, off: number, len: number,
    type: number, shared?: Shared): Uint8Array {
	const layout = LAYOUTS[type];
	if (layout === undefined)
		return buf.slice(off, off + len);
	const r = new Reader(buf, off, off + len, shared);
	const lower = LOWERCASE.has(type);
	const parts: Uint8Array[] = [];
	for (const f of layout) {
		if (f === "n")
			parts.push(nameWire(r.name(), lower));
		else if (f === "s") {
			r.need(1);
			parts.push(r.bytes(r.buf[r.pos] + 1));
		}
		else if (f === "*")
			parts.push(r.rest());
		else
			parts.push(r.bytes(Number(f)));
	}
	if (r.left() > 0)
		throw new DnsParseError(
		    `${r.left()} octets left over in ${typeName(type)} RDATA`);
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
