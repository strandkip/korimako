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
 * The DNS message format (RFC 1035 section 4, with EDNS from RFC 6891):
 * building queries and taking responses apart. Everything that arrives
 * from the network is treated as hostile: every read is bounds-checked,
 * compression pointers may only point backwards, and names are held to
 * 255 octets.
 */

import { canonicalRdata, decodeRdata } from "./rdata.ts";

export class DnsParseError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "DnsParseError";
	}
}

export class DnsInputError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "DnsInputError";
	}
}

export interface Header {
	id: number;
	qr: boolean;
	opcode: number;
	aa: boolean;
	tc: boolean;
	rd: boolean;
	ra: boolean;
	z: boolean;
	ad: boolean;
	cd: boolean;
	rcode: number;		/* the low four bits, from the header */
}

export interface Question {
	name: string;
	type: number;
	class: number;
}

export interface Record {
	name: string;
	type: number;
	class: number;
	ttl: number;
	rdlength: number;
	rdata: string;		/* presentation format */
	fields?: { [k: string]: unknown };
	malformed?: string;	/* why the RDATA could not be decoded */
	owner?: Uint8Array[];	/* the owner name's labels */
	wire?: Uint8Array;	/* RDATA in canonical form, RFC 4034 6.2 */
}

export interface EdnsOption {
	code: number;
	data: Uint8Array;
}

export interface Edns {
	version: number;
	udpSize: number;
	do: boolean;
	flags: number;		/* all sixteen bits, DO included */
	extRcode: number;	/* the upper eight bits of the RCODE */
	options: EdnsOption[];
}

export interface Message {
	header: Header;
	rcode: number;		/* the full RCODE, EDNS included */
	question: Question[];
	answer: Record[];
	authority: Record[];
	additional: Record[];	/* without the OPT record */
	edns: Edns | null;
	size: number;
	expanded: number;	/* what it came to, decoded: see Shared */
	warnings: string[];
}

export const MAX_NAME = 255;
export const MAX_LABEL = 63;

/*
 * The most a message's names and type bit maps may come to once they
 * are written out, in octets or thereabouts. Compression lets 64 KB
 * stand for hundreds of times as much. A message full of the smallest
 * records for the longest names under ip6.arpa comes to three fifths.
 */
export const MAX_EXPANDED = 2500000;

/* A message that comes to more than that. It is not decoded at all. */
export class DnsSizeError extends DnsParseError {}

/* What the readers of one message share. */
export class Shared {
	expanded = 0;
	/* Labels already read, by offset, so that names can share them. */
	readonly labels = new Map<number, Uint8Array>();

	charge(n: number): void {
		this.expanded += n;
		if (this.expanded > MAX_EXPANDED)
			throw new DnsSizeError("its names and types come to more " +
			    `than ${MAX_EXPANDED} octets when expanded`);
	}
}

/*
 * A cursor over a received message. Every read checks bounds and throws
 * DnsParseError rather than returning garbage.
 */
export class Reader {
	readonly buf: Uint8Array;
	pos: number;
	readonly end: number;
	readonly shared: Shared;

	constructor(buf: Uint8Array, pos = 0, end = buf.length,
	    shared = new Shared()) {
		this.buf = buf;
		this.pos = pos;
		this.end = end;
		this.shared = shared;
	}

	need(n: number): void {
		if (n < 0 || this.pos + n > this.end)
			throw new DnsParseError(
			    `truncated at offset ${this.pos}: wanted ${n} octets, ` +
			    `${this.end - this.pos} left`);
	}

	left(): number {
		return this.end - this.pos;
	}

	u8(): number {
		this.need(1);
		return this.buf[this.pos++];
	}

	u16(): number {
		this.need(2);
		const v = (this.buf[this.pos] << 8) | this.buf[this.pos + 1];
		this.pos += 2;
		return v;
	}

	u32(): number {
		this.need(4);
		const b = this.buf, p = this.pos;
		this.pos += 4;
		return ((b[p] << 24) >>> 0) + (b[p + 1] << 16) +
		    (b[p + 2] << 8) + b[p + 3];
	}

	bytes(n: number): Uint8Array {
		this.need(n);
		const v = this.buf.subarray(this.pos, this.pos + n);
		this.pos += n;
		return v;
	}

	/* The rest of this reader's span. */
	rest(): Uint8Array {
		return this.bytes(this.left());
	}

	/*
	 * A domain name, possibly compressed. A pointer may point anywhere
	 * earlier in the message, even outside this reader's span, but only
	 * strictly backwards, so loops are impossible.
	 */
	name(): Uint8Array[] {
		const labels: Uint8Array[] = [];
		let total = 1;
		let p = this.pos;
		let limit = p;		/* pointers must go below this */
		let jumped = false;

		for (;;) {
			if (p >= (jumped ? this.buf.length : this.end))
				throw new DnsParseError(
				    `name runs off the end at offset ${p}`);
			const len = this.buf[p];
			if ((len & 0xc0) === 0xc0) {
				if (p + 1 >= this.buf.length ||
				    (!jumped && p + 1 >= this.end))
					throw new DnsParseError(
					    `truncated compression pointer at offset ${p}`);
				const target = ((len & 0x3f) << 8) | this.buf[p + 1];
				if (!jumped)
					this.pos = p + 2;
				if (target >= limit)
					throw new DnsParseError(
					    `compression pointer at offset ${p} ` +
					    `does not point backwards`);
				this.shared.charge(1);
				jumped = true;
				limit = target;
				p = target;
				continue;
			}
			if ((len & 0xc0) !== 0)
				throw new DnsParseError(
				    `unknown label type 0x${len.toString(16)} ` +
				    `at offset ${p}`);
			if (len === 0) {
				if (!jumped)
					this.pos = p + 1;
				return labels;
			}
			total += len + 1;
			if (total > MAX_NAME)
				throw new DnsParseError(
				    `name longer than ${MAX_NAME} octets at offset ${p}`);
			const stop = jumped ? this.buf.length : this.end;
			if (p + 1 + len > stop)
				throw new DnsParseError(
				    `label runs off the end at offset ${p}`);
			this.shared.charge(len + 2);
			let label = this.shared.labels.get(p);
			if (label === undefined) {
				label = this.buf.subarray(p + 1, p + 1 + len);
				this.shared.labels.set(p, label);
			}
			labels.push(label);
			p += 1 + len;
		}
	}
}

/*
 * Characters that are escaped with a backslash in presentation format,
 * as dig and the master file format do.
 */
const SPECIAL = new Set([0x2e, 0x5c, 0x22, 0x28, 0x29, 0x3b, 0x40, 0x24,
    0x20]);

export function labelText(label: Uint8Array): string {
	let s = "";
	for (const c of label) {
		if (SPECIAL.has(c))
			s += "\\" + String.fromCharCode(c);
		else if (c < 0x21 || c > 0x7e)
			s += "\\" + c.toString().padStart(3, "0");
		else
			s += String.fromCharCode(c);
	}
	return s;
}

export function nameText(labels: Uint8Array[]): string {
	if (labels.length === 0)
		return ".";
	return labels.map(labelText).join(".") + ".";
}

/*
 * Presentation format to wire format labels. Accepts \X and \DDD
 * escapes, an optional trailing dot, and IDNs, which are converted to
 * A-labels.
 */
export function parseName(input: string): Uint8Array[] {
	let s = input.trim();
	if (s === "" )
		throw new DnsInputError("empty name");
	if (s === ".")
		return [];
	if (/[^\x00-\x7f]/.test(s)) {
		if (s.includes("\\"))
			throw new DnsInputError(
			    "escapes and non-ASCII characters cannot be mixed");
		const dot = s.endsWith(".");
		try {
			s = new URL(`http://${dot ? s.slice(0, -1) : s}/`).hostname;
		} catch {
			throw new DnsInputError(`not a valid IDN: ${input}`);
		}
	}
	const labels: Uint8Array[] = [];
	let cur: number[] = [];
	let total = 1;
	let i = 0;
	const finish = () => {
		if (cur.length === 0)
			throw new DnsInputError(`empty label in ${input}`);
		if (cur.length > MAX_LABEL)
			throw new DnsInputError(
			    `label longer than ${MAX_LABEL} octets in ${input}`);
		total += cur.length + 1;
		labels.push(Uint8Array.from(cur));
		cur = [];
	};
	while (i < s.length) {
		const ch = s.charCodeAt(i);
		if (ch === 0x2e) {
			finish();
			i++;
			continue;
		}
		if (ch === 0x5c) {
			const d = s.slice(i + 1, i + 4);
			if (/^[0-9]{3}$/.test(d)) {
				const v = Number(d);
				if (v > 255)
					throw new DnsInputError(
					    `bad escape \\${d} in ${input}`);
				cur.push(v);
				i += 4;
				continue;
			}
			if (i + 1 >= s.length)
				throw new DnsInputError(
				    `trailing backslash in ${input}`);
			cur.push(s.charCodeAt(i + 1) & 0xff);
			i += 2;
			continue;
		}
		if (ch > 0x7e || ch < 0x20)
			throw new DnsInputError(`bad character in ${input}`);
		cur.push(ch);
		i++;
	}
	if (cur.length > 0)
		finish();
	if (total > MAX_NAME)
		throw new DnsInputError(
		    `name longer than ${MAX_NAME} octets: ${input}`);
	return labels;
}

export interface QueryOptions {
	id: number;
	name: Uint8Array[];
	type: number;
	class: number;
	rd: boolean;
	cd: boolean;
	ad: boolean;
	edns: boolean;
	do: boolean;
	udpSize: number;
	nsid: boolean;
}

export function encodeQuery(q: QueryOptions): Uint8Array {
	const out: number[] = [];
	const u16 = (v: number) => out.push((v >> 8) & 0xff, v & 0xff);
	u16(q.id);
	out.push((q.rd ? 0x01 : 0));
	out.push((q.ad ? 0x20 : 0) | (q.cd ? 0x10 : 0));
	u16(1);			/* QDCOUNT */
	u16(0);			/* ANCOUNT */
	u16(0);			/* NSCOUNT */
	u16(q.edns ? 1 : 0);	/* ARCOUNT */
	for (const l of q.name) {
		out.push(l.length);
		for (const c of l)
			out.push(c);
	}
	out.push(0);
	u16(q.type);
	u16(q.class);
	if (q.edns) {
		out.push(0);			/* root owner */
		u16(41);			/* OPT */
		u16(q.udpSize);
		out.push(0, 0);			/* extended RCODE, version 0 */
		u16(q.do ? 0x8000 : 0);
		if (q.nsid) {
			u16(4);
			u16(3);			/* NSID, empty */
			u16(0);
		} else
			u16(0);
	}
	return Uint8Array.from(out);
}

function readRecord(r: Reader): { rr: Record; raw: Uint8Array;
    rdstart: number } {
	const owner = r.name();
	const type = r.u16();
	const klass = r.u16();
	const ttl = r.u32();
	const rdlength = r.u16();
	r.need(rdlength);
	const rdstart = r.pos;
	const raw = r.bytes(rdlength);
	const rr: Record = {
		name: nameText(owner), type, class: klass, ttl, rdlength,
		rdata: "", owner,
	};
	if (type !== 41) {
		try {
			const d = decodeRdata(r.buf, rdstart, rdlength, type,
			    klass, r.shared);
			rr.rdata = d.text;
			if (d.fields)
				rr.fields = d.fields;
		} catch (e) {
			if (!(e instanceof DnsParseError) ||
			    e instanceof DnsSizeError)
				throw e;
			rr.malformed = e.message;
			rr.rdata = genericRdata(raw);
		}
		try {
			rr.wire = rr.malformed ? raw.slice() :
			    canonicalRdata(r.buf, rdstart, rdlength, type,
			    r.shared);
		} catch (e) {
			if (!(e instanceof DnsParseError) ||
			    e instanceof DnsSizeError)
				throw e;
			rr.wire = raw.slice();
		}
	}
	return { rr, raw, rdstart };
}

export function hex(b: Uint8Array): string {
	let s = "";
	for (const c of b)
		s += c.toString(16).padStart(2, "0");
	return s.toUpperCase();
}

/* RFC 3597 section 5. */
export function genericRdata(b: Uint8Array): string {
	return b.length === 0 ? "\\# 0" : `\\# ${b.length} ${hex(b)}`;
}

export function decodeMessage(buf: Uint8Array): Message {
	const r = new Reader(buf);
	if (buf.length < 12)
		throw new DnsParseError(
		    `message is ${buf.length} octets, shorter than a header`);
	const id = r.u16();
	const f1 = r.u8();
	const f2 = r.u8();
	const header: Header = {
		id,
		qr: (f1 & 0x80) !== 0,
		opcode: (f1 >> 3) & 0x0f,
		aa: (f1 & 0x04) !== 0,
		tc: (f1 & 0x02) !== 0,
		rd: (f1 & 0x01) !== 0,
		ra: (f2 & 0x80) !== 0,
		z: (f2 & 0x40) !== 0,
		ad: (f2 & 0x20) !== 0,
		cd: (f2 & 0x10) !== 0,
		rcode: f2 & 0x0f,
	};
	const qd = r.u16(), an = r.u16(), ns = r.u16(), ar = r.u16();
	const warnings: string[] = [];

	const question: Question[] = [];
	for (let i = 0; i < qd; i++) {
		const name = nameText(r.name());
		question.push({ name, type: r.u16(), class: r.u16() });
	}
	const section = (n: number) => {
		const rrs: { rr: Record; raw: Uint8Array }[] = [];
		for (let i = 0; i < n; i++)
			rrs.push(readRecord(r));
		return rrs;
	};
	const answer = section(an).map((x) => x.rr);
	const authority = section(ns).map((x) => x.rr);
	const extra = section(ar);

	let edns: Edns | null = null;
	const additional: Record[] = [];
	for (const { rr, raw } of extra) {
		if (rr.type !== 41) {
			additional.push(rr);
			continue;
		}
		if (edns !== null) {
			warnings.push("more than one OPT record; " +
			    "the extra ones are ignored");
			continue;
		}
		if (rr.name !== ".")
			warnings.push(`OPT record owner is ${rr.name}, not the root`);
		const options: EdnsOption[] = [];
		const o = new Reader(raw);
		/* Malformed options spoil the options, not the message. */
		try {
			while (o.left() > 0) {
				const code = o.u16();
				const len = o.u16();
				options.push({ code, data: o.bytes(len) });
			}
		} catch (e) {
			if (!(e instanceof DnsParseError))
				throw e;
			warnings.push("the OPT record's options run past its " +
			    "RDATA; the rest are ignored");
		}
		const flags = rr.ttl & 0xffff;
		edns = {
			version: (rr.ttl >>> 16) & 0xff,
			udpSize: rr.class,
			do: (flags & 0x8000) !== 0,
			flags,
			extRcode: rr.ttl >>> 24,
			options,
		};
	}
	if (r.left() > 0)
		warnings.push(`${r.left()} octets of trailing data ignored`);

	const rcode = edns ? (edns.extRcode << 4) | header.rcode : header.rcode;
	return {
		header, rcode, question, answer, authority, additional, edns,
		size: buf.length, expanded: r.shared.expanded, warnings,
	};
}
