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
 * One DNS query, from the tool's arguments to a decoded answer. The
 * network is reached through a Transport, so that the tests can stand
 * in for it.
 */

import {
	EDE_CODES, EDNS_OPTIONS, className, classNumber, opcodeName,
	rcodeName, typeName, typeNumber,
} from "./constants.ts";
import { ANSWER_CHARS } from "./limits.ts";
import { base64, ipv4, ipv6 } from "./rdata.ts";
import {
	DnsInputError, type Message, decodeMessage, encodeQuery, hex,
	nameText, parseName,
} from "./wire.ts";

export interface Transport {
	/* POST a query to a DoH URL (RFC 8484), returning the response. */
	doh(url: string, query: Uint8Array, timeoutMs: number):
	    Promise<Uint8Array>;
	/* Send a query over TCP (RFC 7766), returning the response. */
	tcp(address: string, port: number, query: Uint8Array,
	    timeoutMs: number): Promise<Uint8Array>;
	/*
	 * The same over TLS (RFC 7858). host is a name or an address, and
	 * the server's certificate must match it.
	 */
	tls(host: string, port: number, query: Uint8Array,
	    timeoutMs: number): Promise<Uint8Array>;
	/*
	 * Several queries to one address over one TCP connection, pipelined
	 * (RFC 7766 section 6.2.1.1). Each answer, or the error for it, is
	 * returned in the order asked. Optional: without it, dns_audit
	 * sends the queries one connection at a time.
	 */
	tcpMany?(address: string, port: number, queries: Uint8Array[],
	    timeoutMs: number): Promise<(Uint8Array | Error)[]>;
	/*
	 * Sends one query over TCP and gives every message that comes back
	 * until the server closes the connection or the caller stops. Each
	 * must arrive whole within timeoutMs. Optional: only dns_transfer
	 * needs it.
	 */
	tcpMessages?(address: string, port: number, query: Uint8Array,
	    timeoutMs: number): AsyncIterable<Uint8Array>;
	random16(): number;
	now(): number;
}

/* Public validating resolvers that speak DoH. */
export const RESOLVERS: { [k: string]: string } = {
	cloudflare: "https://cloudflare-dns.com/dns-query",
	google: "https://dns.google/dns-query",
	quad9: "https://dns.quad9.net/dns-query",
};

export const DEFAULT_RESOLVER = "cloudflare";
export const TIMEOUT_MS = 5000;
export const UDP_SIZE = 1232;

export interface QueryArgs {
	name: string;
	type?: string;
	class?: string;
	resolver?: string;
	server?: string;
	transport?: string;
	port?: number;
	dnssec?: boolean;
	cd?: boolean;
	rd?: boolean;
	edns?: boolean;
	nsid?: boolean;
}

export interface QueryResult {
	query: {
		name: string;
		type: string;
		class: string;
		flags: string[];
		edns: { udp: number; do: boolean; nsid: boolean } | null;
	};
	server: {
		transport: "DoH" | "TCP" | "TLS";
		resolver?: string;
		url?: string;
		name?: string;
		address?: string;
		port?: number;
	};
	elapsedMs: number;
	when: string;
	/* The query and the response as they crossed the network. */
	wire: { query: Uint8Array; response: Uint8Array };
	message: Message;
	warnings: string[];
}

const IPV4 = /^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;

export function isIPv4(s: string): boolean {
	return IPV4.test(s);
}

export function isIPv6(s: string): boolean {
	if (!s.includes(":"))
		return false;
	try {
		return new URL(`http://[${s}]/`).hostname !== "";
	} catch {
		return false;
	}
}

function bool(v: unknown, name: string, dflt: boolean): boolean {
	if (v === undefined || v === null)
		return dflt;
	if (typeof v !== "boolean")
		throw new DnsInputError(`${name} must be true or false`);
	return v;
}

function str(v: unknown, name: string): string | undefined {
	if (v === undefined || v === null)
		return undefined;
	if (typeof v !== "string")
		throw new DnsInputError(`${name} must be a string`);
	return v;
}

/*
 * A DoH URL from the server argument: a whole https URL, or a host name
 * or address, which gets /dns-query. Only https on port 443, and no
 * credentials, so the tool cannot be used to fetch arbitrary things.
 */
export function dohURL(server: string): string {
	let s = server.trim();
	/*
	 * A host and port, such as dns.example:443, would parse as a URL
	 * whose scheme is the host name.
	 */
	if (/^[^/:]+:[0-9]+$/.test(s))
		s = `https://${s}/dns-query`;
	else if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) {
		if (isIPv6(s))
			s = `[${s}]`;
		s = `https://${s}/dns-query`;
	}
	let u: URL;
	try {
		u = new URL(s);
	} catch {
		throw new DnsInputError(`not a valid DoH URL: ${server}`);
	}
	if (u.protocol !== "https:")
		throw new DnsInputError("DoH URLs must be https");
	if (u.port !== "" && u.port !== "443")
		throw new DnsInputError("DoH URLs must use port 443");
	if (u.username !== "" || u.password !== "")
		throw new DnsInputError("DoH URLs may not carry credentials");
	u.hash = "";
	return u.toString();
}

/* Find an address for a server given by name, over DoH. */
async function addressOf(t: Transport, host: string): Promise<string> {
	const labels = parseName(host);
	for (const type of [1, 28]) {
		const q = encodeQuery({ id: 0, name: labels, type, class: 1,
		    rd: true, cd: false, ad: false, edns: true, do: false,
		    udpSize: UDP_SIZE, nsid: false });
		const m = decodeMessage(await t.doh(RESOLVERS[DEFAULT_RESOLVER],
		    q, TIMEOUT_MS));
		for (const rr of m.answer)
			if (rr.type === type && rr.class === 1 &&
			    typeof rr.fields?.address === "string")
				return rr.fields.address;
	}
	throw new DnsInputError(`server ${host} has no A or AAAA records`);
}

/*
 * Where to connect for a server given by address or by name. A name's
 * first address is used.
 */
export async function serverAddress(t: Transport, server: string):
    Promise<{ name?: string; address: string }> {
	const s = server.trim().replace(/^\[(.*)\]$/, "$1");
	if (isIPv4(s) || isIPv6(s))
		return { address: s };
	return { name: nameText(parseName(s)), address: await addressOf(t, s) };
}

/*
 * The port argument. Only the protocol's own port or an unprivileged
 * one, so that the tool cannot be used to poke at other services.
 */
export function serverPort(v: unknown, dflt: number): number {
	if (v === undefined || v === null)
		return dflt;
	if (typeof v !== "number" || !Number.isInteger(v) ||
	    !(v === dflt || (v >= 1024 && v <= 65535)))
		throw new DnsInputError(
		    `port must be ${dflt}, or from 1024 to 65535`);
	return v;
}

export async function runQuery(t: Transport, args: QueryArgs):
    Promise<QueryResult> {
	const nameArg = str(args.name, "name");
	if (nameArg === undefined)
		throw new DnsInputError("name is required");
	const labels = parseName(nameArg);
	const typeArg = str(args.type, "type") ?? "A";
	const type = typeNumber(typeArg);
	if (type === undefined)
		throw new DnsInputError(`unknown type ${typeArg}`);
	if (type === 251 || type === 252)
		throw new DnsInputError(
		    "dns_query does not do zone transfers; use dns_transfer " +
		    "for AXFR");
	const classArg = str(args.class, "class") ?? "IN";
	const klass = classNumber(classArg);
	if (klass === undefined)
		throw new DnsInputError(`unknown class ${classArg}`);

	const dnssec = bool(args.dnssec, "dnssec", false);
	const cd = bool(args.cd, "cd", false);
	const rd = bool(args.rd, "rd", true);
	const nsid = bool(args.nsid, "nsid", false);
	const edns = bool(args.edns, "edns", true);
	if (!edns && (dnssec || nsid))
		throw new DnsInputError("dnssec and nsid need EDNS");

	const resolverArg = str(args.resolver, "resolver");
	const serverArg = str(args.server, "server");
	const transportArg = str(args.transport, "transport");
	if (resolverArg !== undefined && serverArg !== undefined)
		throw new DnsInputError("give a resolver or a server, not both");
	if (transportArg !== undefined && serverArg === undefined)
		throw new DnsInputError("transport only applies with server");
	const transport = (transportArg ?? "tcp").toLowerCase();
	if (transport !== "tcp" && transport !== "tls" && transport !== "https")
		throw new DnsInputError("transport must be tcp, tls or https");

	let port = transport === "tls" ? 853 : 53;
	if (args.port !== undefined && args.port !== null) {
		if (serverArg === undefined)
			throw new DnsInputError("port only applies with server");
		if (transport === "https")
			throw new DnsInputError(
			    "port does not apply to https; DoH uses 443");
		port = serverPort(args.port, port);
	}

	/* RFC 8484 section 4.1: ID 0 over DoH, for caches. */
	const doh = serverArg === undefined || transport === "https";
	const id = doh ? 0 : t.random16();
	const query = encodeQuery({ id, name: labels, type, class: klass,
	    rd, cd, ad: true, edns, do: dnssec, udpSize: UDP_SIZE, nsid });

	const flags = [...(rd ? ["rd"] : []), "ad", ...(cd ? ["cd"] : [])];
	const result: Omit<QueryResult, "message" | "elapsedMs" | "wire"> = {
		query: {
			name: nameText(labels), type: typeName(type),
			class: className(klass), flags,
			edns: edns ? { udp: UDP_SIZE, do: dnssec, nsid } : null,
		},
		server: { transport: doh ? "DoH" : transport === "tls" ?
		    "TLS" : "TCP" },
		when: new Date(t.now()).toISOString(),
		warnings: [],
	};

	let raw: Uint8Array;
	let start: number;
	if (serverArg === undefined) {
		const resolver = (resolverArg ?? DEFAULT_RESOLVER).toLowerCase();
		const url = RESOLVERS[resolver];
		if (url === undefined)
			throw new DnsInputError(`unknown resolver ${resolverArg}; ` +
			    `try one of ${Object.keys(RESOLVERS).join(", ")}`);
		result.server.resolver = resolver;
		result.server.url = url;
		start = t.now();
		raw = await t.doh(url, query, TIMEOUT_MS);
	} else if (transport === "https") {
		const url = dohURL(serverArg);
		result.server.url = url;
		start = t.now();
		raw = await t.doh(url, query, TIMEOUT_MS);
	} else {
		const s = serverArg.trim().replace(/^\[(.*)\]$/, "$1");
		let address: string;
		if (transport === "tls" && !isIPv4(s) && !isIPv6(s)) {
			/*
			 * The certificate is checked against the name, so
			 * connect() is given the name and finds the address.
			 */
			result.server.name = nameText(parseName(s));
			address = s.replace(/\.$/, "");
		} else {
			const a = await serverAddress(t, s);
			address = a.address;
			if (a.name !== undefined)
				result.server.name = a.name;
		}
		result.server.port = port;
		start = t.now();
		if (transport === "tls") {
			if (result.server.name === undefined)
				result.server.address = address;
			raw = await t.tls(address, port, query, TIMEOUT_MS);
		} else {
			result.server.address = address;
			raw = await t.tcp(address, port, query, TIMEOUT_MS);
		}
	}
	const elapsedMs = t.now() - start;
	const message = decodeMessage(raw);

	const w = result.warnings;
	if (!message.header.qr)
		w.push("the response does not have QR set");
	if (message.header.id !== id)
		w.push(`the response ID ${message.header.id} does not ` +
		    `match the query ID ${id}`);
	const q = message.question[0];
	if (message.question.length !== 1)
		w.push(`the response has ${message.question.length} ` +
		    `questions, not 1`);
	else if (q.name.toLowerCase() !== result.query.name.toLowerCase() ||
	    q.type !== type || q.class !== klass)
		w.push("the question in the response is not the one asked");
	if (message.header.tc)
		w.push("the response is truncated (TC is set)");
	w.push(...message.warnings);

	return { ...result, elapsedMs, wire: { query, response: raw }, message };
}

/* EDNS options, decoded where we know them. */
export function ednsOption(code: number, data: Uint8Array): {
    [k: string]: unknown } {
	const o: { [k: string]: unknown } = {
		code, name: EDNS_OPTIONS[code] ?? `OPT${code}`,
	};
	switch (code) {
	case 3: {		/* NSID */
		o.hex = hex(data);
		/* Not spread into one call: an NSID can be 65535 octets. */
		let t = "";
		for (const c of data)
			t += String.fromCharCode(c);
		if (/^[\x20-\x7e]*$/.test(t))
			o.text = t;
		break;
	}
	case 8:			/* CLIENT-SUBNET, RFC 7871 */
		if (data.length >= 4) {
			const family = (data[0] << 8) | data[1];
			o.family = family;
			o.source_prefix = data[2];
			o.scope_prefix = data[3];
			const a = data.subarray(4);
			if (family === 1 && a.length <= 4) {
				const b = new Uint8Array(4);
				b.set(a);
				o.address = ipv4(b);
			} else if (family === 2 && a.length <= 16) {
				const b = new Uint8Array(16);
				b.set(a);
				o.address = ipv6(b);
			} else
				o.hex = hex(data);
		} else
			o.hex = hex(data);
		break;
	case 10:		/* COOKIE, RFC 7873 */
		o.client = hex(data.subarray(0, 8));
		if (data.length > 8)
			o.server = hex(data.subarray(8));
		break;
	case 11:		/* KEEPALIVE, RFC 7828 */
		if (data.length === 2)
			o.timeout_ms = ((data[0] << 8) | data[1]) * 100;
		break;
	case 12:		/* PADDING */
		o.length = data.length;
		break;
	case 15:		/* EDE, RFC 8914 */
		if (data.length >= 2) {
			const ic = (data[0] << 8) | data[1];
			o.info_code = ic;
			o.purpose = EDE_CODES[ic] ?? "Unassigned";
			if (data.length > 2)
				o.extra_text = new TextDecoder().decode(
				    data.subarray(2));
		} else
			o.hex = hex(data);
		break;
	default:
		o.hex = hex(data);
	}
	return o;
}

function headerFlags(m: Message): string[] {
	const h = m.header;
	const f: string[] = [];
	if (h.qr) f.push("qr");
	if (h.aa) f.push("aa");
	if (h.tc) f.push("tc");
	if (h.rd) f.push("rd");
	if (h.ra) f.push("ra");
	if (h.z) f.push("z");
	if (h.ad) f.push("ad");
	if (h.cd) f.push("cd");
	return f;
}

/*
 * Takes items, written out, until they come to so many characters,
 * and counts the rest. Names repeated in a message make its text far
 * longer than it is.
 */
export class Room {
	leftOut = 0;
	private readonly max: number;
	private chars: number;

	constructor(max = ANSWER_CHARS) {
		this.max = this.chars = max;
	}

	fit<T, U>(items: T[], write: (x: T) => U): U[] {
		const out: U[] = [];
		for (const x of items) {
			if (this.chars <= 0) {
				this.leftOut++;
				continue;
			}
			const y = write(x);
			this.chars -= typeof y === "string" ? y.length :
			    JSON.stringify(y).length;
			if (this.chars < 0)
				this.leftOut++;
			else
				out.push(y);
		}
		return out;
	}

	/* What to say of those left out, if there are any. */
	note(): string | undefined {
		return this.leftOut === 0 ? undefined : `${this.leftOut} ` +
		    "questions, options or records left out: written out, they " +
		    `pass ${this.max} characters; ask with format wire for ` +
		    "the whole message";
	}
}

export function recordJSON(x: Message["answer"][number]) {
	return {
		name: x.name, ttl: x.ttl, class: className(x.class),
		type: typeName(x.type), rdata: x.rdata,
		...(x.fields ? { fields: x.fields } : {}),
		...(x.malformed ? { malformed: x.malformed } : {}),
	};
}

/* The result as plain JSON, with mnemonics instead of numbers. */
export function toJSON(r: QueryResult): unknown {
	const m = r.message;
	const room = new Room();
	const out = {
		query: r.query,
		server: r.server,
		when: r.when,
		elapsed_ms: r.elapsedMs,
		size: m.size,
		header: {
			id: m.header.id,
			opcode: opcodeName(m.header.opcode),
			rcode: rcodeName(m.rcode),
			rcode_value: m.rcode,
			flags: headerFlags(m),
		},
		edns: m.edns && {
			version: m.edns.version,
			udp: m.edns.udpSize,
			do: m.edns.do,
			flags: m.edns.flags,
			options: room.fit(m.edns.options, (o) =>
			    ednsOption(o.code, o.data)),
		},
		question: room.fit(m.question, (q) => ({ name: q.name,
		    class: className(q.class), type: typeName(q.type) })),
		answer: room.fit(m.answer, recordJSON),
		authority: room.fit(m.authority, recordJSON),
		additional: room.fit(m.additional, recordJSON),
	};
	const note = room.note();
	const warnings = note === undefined ? r.warnings :
	    [...r.warnings, note];
	return { ...out, ...(warnings.length ? { warnings } : {}) };
}

/*
 * The messages themselves, in base64, for a program with its own DNS
 * code. Only a response that decodeMessage() accepted gets this far, so
 * that a server that does not speak DNS cannot be read through here.
 */
export function toWire(r: QueryResult): unknown {
	return {
		query: r.query,
		server: r.server,
		when: r.when,
		elapsed_ms: r.elapsedMs,
		size: r.wire.response.length,
		wire: {
			query: base64(r.wire.query),
			response: base64(r.wire.response),
		},
		...(r.warnings.length ? { warnings: r.warnings } : {}),
	};
}

export { headerFlags };
