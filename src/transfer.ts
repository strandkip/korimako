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
 * dns_transfer: a zone by AXFR (RFC 5936) from a server of the caller's
 * choosing, signed with TSIG if a key is given. Records are counted and
 * shown as they arrive, so that a large zone is never held whole. With
 * a key, none are shown until a signature that covers them is checked.
 */

import { className, rcodeName, typeName, typeNumber } from "./constants.ts";
import { TRANSFER } from "./limits.ts";
import { edes, oneLine } from "./many.ts";
import { recordLine } from "./present.ts";
import { type Transport, UDP_SIZE, serverAddress, serverPort } from
    "./query.ts";
import { DEFAULT_ALGORITHM, type TsigKey, TsigVerifier, signQuery,
    tsigErrorName, tsigKey } from "./tsig.ts";
import { DnsInputError, DnsParseError, type Message, type Record,
    decodeMessage, encodeQuery, hex, nameText, parseName } from "./wire.ts";

const AXFR = 252;
const SOA = 6;
const IN = 1;

export interface TransferArgs {
	zone: Uint8Array[];
	server: string;
	port: number;
	key?: TsigKey;
	edns: boolean;
	/* Types to show, or all of them. */
	types?: Set<number>;
	/* How many of those to pass over first. */
	offset: number;
	maxChars: number;
	format: "text" | "json";
}

/*
 * complete: the closing SOA arrived. refused: the server answered with
 * an error instead of a zone. stopped: one of our limits was reached.
 * failed: anything else.
 */
export type Outcome = "complete" | "refused" | "stopped" | "failed";

export interface TransferResult {
	args: TransferArgs;
	zone: string;
	server: { name?: string; address: string; port: number };
	when: string;
	elapsedMs: number;
	outcome: Outcome;
	/* What went wrong, unless the transfer is complete. */
	why?: string;
	rcode?: string;
	ede: string[];
	serial?: number;
	/* As dig counts them, both copies of the SOA included. */
	records: number;
	messages: number;
	octets: number;
	types: Map<number, number>;
	/* With a key: whether signatures cover the records counted here. */
	verified: boolean;
	tsigError?: string;
	/* Records of the types asked for, and those shown. */
	matched: number;
	shown: string[];
	next?: number;
	warnings: string[];
}

function str(v: unknown, what: string): string | undefined {
	if (v === undefined || v === null)
		return undefined;
	if (typeof v !== "string" || v.trim() === "")
		throw new DnsInputError(`${what} must be a string, not empty`);
	return v;
}

function int(v: unknown, what: string, dflt: number, min: number,
    max: number): number {
	if (v === undefined || v === null)
		return dflt;
	if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max)
		throw new DnsInputError(`${what} must be a whole number from ` +
		    `${min} to ${max}`);
	return v;
}

export function transferArgs(args: { [k: string]: unknown }): TransferArgs {
	const zone = str(args.zone, "zone");
	const server = str(args.server, "server");
	if (zone === undefined || server === undefined)
		throw new DnsInputError("zone and server are both required");
	const name = str(args.key_name, "key_name");
	const algorithm = str(args.algorithm, "algorithm");
	const secret = str(args.secret, "secret");
	if ((name === undefined) !== (secret === undefined))
		throw new DnsInputError("TSIG needs both key_name and secret: " +
		    "the server finds the key by its name");
	if (algorithm !== undefined && secret === undefined)
		throw new DnsInputError("algorithm only applies with key_name " +
		    "and secret");
	if (args.edns !== undefined && typeof args.edns !== "boolean")
		throw new DnsInputError("edns must be true or false");
	const format = args.format ?? "text";
	if (format !== "text" && format !== "json")
		throw new DnsInputError("format must be text or json");
	let types: Set<number> | undefined;
	if (args.types !== undefined) {
		if (!Array.isArray(args.types) || args.types.length === 0)
			throw new DnsInputError("types must be a list of types, " +
			    "with at least one");
		types = new Set();
		for (const x of args.types) {
			const n = typeof x === "string" ? typeNumber(x) : undefined;
			if (n === undefined)
				throw new DnsInputError(`unknown type ${x}`);
			types.add(n);
		}
	}
	return {
		zone: parseName(zone), server, port: serverPort(args.port, 53),
		key: name === undefined || secret === undefined ? undefined :
		    tsigKey(name, algorithm ?? DEFAULT_ALGORITHM, secret),
		edns: args.edns !== false, types,
		offset: int(args.offset, "offset", 0, 0, 1e9),
		maxChars: int(args.max_chars, "max_chars", TRANSFER.chars, 1,
		    TRANSFER.charsMax),
		format,
	};
}

/* Why a transfer ended early. Not an error to report as a fault here. */
class Ended extends Error {
	readonly outcome: Outcome;
	constructor(outcome: Outcome, message: string) {
		super(message);
		this.outcome = outcome;
	}
}

/* "1 record", "2 records" */
const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

/* Seconds since 1970; 48 bits of them can be past what Date can hold. */
const clock = (s: number) => s <= 8.64e12 ?
    new Date(s * 1000).toISOString() : `${s} s since 1970`;

const sameBytes = (a: Uint8Array | undefined, b: Uint8Array | undefined) =>
    a !== undefined && b !== undefined && a.length === b.length &&
    a.every((x, i) => x === b[i]);

/* The records of one zone transfer, message by message. */
class Zone {
	private readonly r: TransferResult;
	private readonly apex: string;
	private soa: Record | undefined;
	private size = 0;
	private outside = 0;
	private otherClass = 0;
	done = false;

	constructor(r: TransferResult) {
		this.r = r;
		this.apex = r.zone.toLowerCase();
	}

	isSOA(rr: Record): boolean {
		return rr.type === SOA && rr.name.toLowerCase() === this.apex;
	}

	/* Whether a message, not the first, is the zone's last. */
	ends(m: Message): boolean {
		return m.answer.some((rr) => this.isSOA(rr));
	}

	add(m: Message): void {
		const { r } = this;
		for (const rr of m.answer) {
			if (this.done) {
				r.warnings.push("there are records after the closing " +
				    "SOA, left out here");
				break;
			}
			if (this.soa === undefined) {
				if (!this.isSOA(rr))
					throw new Ended("failed", "the answer does not " +
					    "begin with the zone's SOA record");
				this.soa = rr;
				const serial = rr.fields?.serial;
				if (typeof serial === "number")
					r.serial = serial;
			} else if (this.isSOA(rr)) {
				this.done = true;
				if (!sameBytes(rr.wire, this.soa.wire))
					r.warnings.push("the closing SOA is not the " +
					    "same as the first, so the zone may have " +
					    "changed during the transfer");
			}
			if (rr.class !== IN)
				this.otherClass++;
			if (!this.inside(rr))
				this.outside++;
			this.record(rr);
		}
	}

	private inside(rr: Record): boolean {
		const zone = this.r.args.zone, owner = rr.owner ?? [];
		const skip = owner.length - zone.length;
		return skip >= 0 && nameText(owner.slice(skip)).toLowerCase() ===
		    this.apex;
	}

	private record(rr: Record): void {
		const { r } = this, { args } = r;
		r.records++;
		r.types.set(rr.type, (r.types.get(rr.type) ?? 0) + 1);
		if (args.types !== undefined && !args.types.has(rr.type))
			return;
		const i = r.matched++;
		if (i < args.offset || r.next !== undefined)
			return;
		const s = args.format === "json" ? JSON.stringify({
			name: rr.name, ttl: rr.ttl, class: className(rr.class),
			type: typeName(rr.type), rdata: rr.rdata,
			...(rr.malformed ? { malformed: rr.malformed } : {}),
		}) : recordLine(rr);
		/* Always one, however long, or the next call would not move. */
		if (r.shown.length > 0 && this.size + s.length + 1 > args.maxChars) {
			r.next = i;
			return;
		}
		this.size += s.length + 1;
		r.shown.push(s);
	}

	finish(): void {
		if (this.outside > 0)
			this.r.warnings.push(`${count(this.outside, "record")} ` +
			    "outside the zone");
		if (this.otherClass > 0)
			this.r.warnings.push(`${count(this.otherClass, "record")} ` +
			    `${this.otherClass === 1 ? "is" : "are"} not of class IN`);
	}
}

/* The header and question, which every message must get right. */
function checkMessage(r: TransferResult, m: Message, id: number): void {
	const h = m.header;
	if (!h.qr || h.opcode !== 0 || h.id !== id)
		throw new Ended("failed", "the server sent something that is not " +
		    "an answer to this query");
	const q = m.question[0];
	if (m.question.length > 1 || (q !== undefined && (q.type !== AXFR ||
	    q.class !== IN || q.name.toLowerCase() !== r.zone.toLowerCase())))
		throw new Ended("failed", "the question in the answer is not the " +
		    "one asked");
	if (r.messages > 1)
		return;
	if (q === undefined)
		r.warnings.push("the first message has no question, which RFC " +
		    "5936 section 2.2.1 requires");
	if (m.rcode === 0 && !h.aa)
		r.warnings.push("the first message does not have AA set");
}

async function receive(t: Transport, r: TransferResult, query: Uint8Array,
    id: number, verifier: TsigVerifier | undefined): Promise<void> {
	if (t.tcpMessages === undefined)
		throw new Error("this transport has no tcpMessages");
	const zone = new Zone(r);
	const start = t.now();
	/*
	 * Messages that no signature covers yet, as they came: decoded, up
	 * to 99 of them could take more memory than there is.
	 */
	let waiting: Uint8Array[] = [];
	try {
		for await (const raw of t.tcpMessages(r.server.address,
		    r.server.port, query, TRANSFER.messageMs)) {
			r.messages++;
			r.octets += raw.length;
			const m = decodeMessage(raw);
			const c = await verifier?.check(raw, t.now());
			if (c?.state === "bad")
				throw new Ended("failed", `TSIG: ${c.why}`);
			const signed = c?.state !== "unsigned";
			if (c?.state === "verified")
				r.verified = true;
			checkMessage(r, m, id);
			r.ede.push(...edes(m).slice(0, TRANSFER.edes - r.ede.length));
			if (c !== undefined && c.tsig !== null && c.tsig.error !== 0) {
				r.tsigError = tsigErrorName(c.tsig.error);
				if (c.tsig.error === 18 && c.tsig.other.length === 6)
					r.tsigError += ", the server's clock says " +
					    clock(parseInt(hex(c.tsig.other), 16));
			}
			if (m.rcode !== 0) {
				r.rcode = rcodeName(m.rcode);
				throw new Ended(r.messages === 1 ? "refused" : "failed",
				    (r.messages === 1 ? "the server answered " :
				    "the server broke off with ") + r.rcode +
				    (r.tsigError ? ` (TSIG ${r.tsigError})` : "") +
				    (signed ? "" : ", in a message that is not signed"));
			}
			if (m.header.tc)
				throw new Ended("failed", "the server sent a truncated " +
				    "message (TC is set)");
			if (!signed) {
				waiting.push(raw);
				if (r.messages === 1 || zone.ends(m))
					throw new Ended("failed", "TSIG: the " +
					    (r.messages === 1 ? "first" : "last") +
					    " message is not signed");
			} else {
				for (const x of waiting)
					zone.add(decodeMessage(x));
				waiting = [];
				zone.add(m);
			}
			if (r.messages === 1 && r.records === 0)
				throw new Ended("failed", "the server answered " +
				    "NOERROR, but with no records");
			if (zone.done)
				return;
			if (r.octets > TRANSFER.octets)
				throw new Ended("stopped", "the zone is larger than " +
				    `the ${TRANSFER.octets} octets this tool reads`);
			if (t.now() - start > TRANSFER.timeMs)
				throw new Ended("stopped", "the transfer took longer " +
				    `than ${TRANSFER.timeMs / 1000} s`);
		}
		throw new Ended("failed", "the server closed the connection " +
		    (r.messages === 0 ? "without answering" : "before the " +
		    "closing SOA"));
	} finally {
		if (waiting.length > 0 && r.records > 0)
			r.warnings.push("no signature covers the last " +
			    `${count(waiting.length, "message")}, left out here`);
		zone.finish();
	}
}

export async function runTransfer(t: Transport, a: TransferArgs):
    Promise<TransferResult> {
	const server = await serverAddress(t, a.server);
	const id = t.random16();
	/* RFC 5936 section 2.1.1: every flag clear. */
	let query = encodeQuery({ id, name: a.zone, type: AXFR, class: IN,
	    rd: false, cd: false, ad: false, edns: a.edns, do: false,
	    udpSize: UDP_SIZE, nsid: false });
	const start = t.now();
	let verifier: TsigVerifier | undefined;
	if (a.key !== undefined) {
		const s = await signQuery(query, a.key, start);
		query = s.message;
		verifier = new TsigVerifier(a.key, s.mac);
	}
	const r: TransferResult = {
		args: a, zone: nameText(a.zone),
		server: { ...server, port: a.port },
		when: new Date(start).toISOString(), elapsedMs: 0,
		outcome: "complete", ede: [], records: 0, messages: 0, octets: 0,
		types: new Map(), verified: false, matched: 0, shown: [],
		warnings: [],
	};
	try {
		await receive(t, r, query, id, verifier);
	} catch (e) {
		if (e instanceof Ended)
			r.outcome = e.outcome;
		else if (e instanceof DnsParseError ||
		    (e instanceof Error && e.name === "NetError"))
			r.outcome = "failed";
		else
			throw e;
		r.why = e instanceof DnsParseError ?
		    `could not parse message ${r.messages}: ${e.message}` :
		    e.message;
	}
	r.elapsedMs = t.now() - start;
	return r;
}

function tsigText(r: TransferResult): string {
	const { key } = r.args;
	if (key === undefined)
		return "not used";
	const by = `${nameText(key.name)} (${key.algorithm})`;
	return r.verified ? (r.outcome === "complete" || r.records === 0 ?
	    "" : "the records here are ") + `verified with key ${by}` :
	    `NOT verified; the query was signed with key ${by}`;
}

const byCount = (r: TransferResult) => [...r.types]
    .sort((a, b) => b[1] - a[1]).map(([k, n]) => [typeName(k), n] as const);

export function renderTransfer(r: TransferResult): string {
	const { args: a, server: s } = r;
	const again = r.next === undefined ? "" : `call again with offset ` +
	    `${r.next}, which transfers the zone again` +
	    (r.serial === undefined ? "" : `; if its serial is no longer ` +
	    `${r.serial}, start from 0`);
	if (a.format === "json") {
		const status = {
			outcome: r.outcome, ...(r.why ? { why: r.why } : {}),
			...(r.rcode ? { rcode: r.rcode } : {}),
			...(r.ede.length ? { ede: r.ede } : {}),
			...(r.serial !== undefined ? { serial: r.serial } : {}),
			records: r.records, messages: r.messages, octets: r.octets,
			elapsed_ms: r.elapsedMs, when: r.when,
			types: Object.fromEntries(byCount(r)),
			tsig: a.key === undefined ? null : {
				key_name: nameText(a.key.name),
				algorithm: a.key.algorithm, verified: r.verified,
				...(r.tsigError ? { error: r.tsigError } : {}) },
			matched: r.matched, offset: a.offset, shown: r.shown.length,
			...(r.next !== undefined ? { next_offset: r.next,
			    next: again } : {}),
			...(r.warnings.length ? { warnings: r.warnings } : {}),
		};
		return `{"zone":${JSON.stringify(r.zone)},\n"server":` +
		    `${JSON.stringify(s)},\n"status":${JSON.stringify(status)},\n` +
		    `"records":[${r.shown.join(",\n")}]}`;
	}
	const out = [`; <<>> korimako <<>> ${r.zone} IN AXFR`];
	const add = (x: string) => out.push(`;; ${oneLine(x)}`);
	if (r.why !== undefined)
		add(`${r.records > 0 ? "INCOMPLETE" : "NO"} TRANSFER: ${r.why}`);
	else
		add("transfer complete");
	for (const e of r.ede)
		add(e);
	if (r.records > 0) {
		add(`${r.serial === undefined ? "" : `serial ${r.serial}; `}` +
		    `${count(r.records, "record")}, counting the SOA at each end; ` +
		    `${count(r.messages, "message")}, ${r.octets} octets`);
		add(`types: ${byCount(r).map(([k, n]) => `${n} ${k}`)
		    .join(", ")}`);
	}
	add(`TSIG: ${tsigText(r)}`);
	for (const w of r.warnings)
		add(`WARNING: ${w}`);
	if (r.records > 0 && (r.next !== undefined || a.offset > 0 || a.types))
		add(`showing ${count(r.shown.length, "record")} from offset ${a.offset}, ` +
		    `of ${r.matched}` + (a.types ? ` of type ` +
		    `${[...a.types].map(typeName).join(", ")}` : ""));
	if (again !== "")
		add(`more: ${again}`);
	add(`SERVER: ${s.address}#${s.port}${s.name ? ` (${s.name})` : ""} ` +
	    "over TCP");
	add(`WHEN: ${r.when}, in ${r.elapsedMs} msec`);
	if (r.shown.length > 0)
		out.push("", ...r.shown);
	return out.join("\n") + "\n";
}
