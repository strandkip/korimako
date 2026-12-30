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
 * dns_audit: walk from the root to a name, ask every relevant
 * authoritative server at every address, and report what is broken or
 * inconsistent. The design is in docs/decisions/0005-dns-audit.md.
 *
 * The walk sends the full name and type to each zone's servers, as a
 * non-minimising iterative resolver would, and follows referrals. Each
 * cut is then audited from both sides: the parent's referral (NS, glue,
 * DS or its denial) and the child's apex (SOA, NS, DNSKEY, CDS,
 * CDNSKEY). By default the final zone and its parent are audited at
 * every address and the cuts above are sampled.
 */

import { addrBytes, isCloudflare } from "./reach.ts";
import { className, rcodeName, typeName, typeNumber } from "./constants.ts";
import {
	type DNSKEY, type DS, type Denial, type DenialKind, KeyCache,
	type NSEC, type NSEC3, type Name, type RRSIG, type Step,
	type TypeMap,
	algorithmKnown, base32hex, digestSupported,
	dsMatches, isSubdomain, lowerName, ownerOf, parseDNSKEY, parseDS,
	parseNSEC, parseNSEC3, parseRRSIG, proveNSEC, proveNSEC3,
	proveWildcard, rsaBits, sameName, serialCompare, sigWindow,
	laddersIn, signedData, signedLabels, verifySig,
} from "./dnssec.ts";
import { RESOLVERS, type Transport, isIPv6 } from "./query.ts";
import type { Ladders } from "./mtl.ts";
import { COMPILED, type Registries, inForce } from "./iana.ts";
import {
	type Policy, ROOT_HINTS, ROOT_HINTS_VERSION, type TrustAnchor,
} from "./registry.ts";
import {
	DnsInputError, DnsParseError, type Message, type Record,
	decodeMessage, encodeQuery, hex, nameText, parseName,
} from "./wire.ts";

/* The limits from the design, section "Limits". */
export const LIMITS = {
	queries: 300, queriesMax: 1000,
	timeMs: 25000, timeMaxMs: 60000,
	queryTimeoutMs: 3000,
	parallel: 6,
	cuts: 10,
	perAddress: 8,
	rootSample: 4,
	/* Of one zone. The root has 13 and 26, and no zone needs more than
	 * twice that; the rest of a longer list are not asked. */
	servers: 40,
	addresses: 80,
	/* What the responses may come to, expanded and written out, before
	 * the audit stops asking. */
	octets: 12000000,
	/* Characters of a finding, and of the responses shown as evidence. */
	findingChars: 4000,
	evidenceChars: 2000000,
	expiringSeconds: 4 * 86400,
	/* Keys with one tag and algorithm to try for one RRSIG, and checks
	 * that may fail in one zone before no more are made there: a zone can
	 * be built to need a great many. */
	sameTag: 4,
	failedChecks: 1000,
	/* RRSIGs listed for a zone. */
	signatures: 200,
};

const T = {
	A: 1, NS: 2, CNAME: 5, SOA: 6, DNAME: 39, AAAA: 28, DS: 43,
	OPT: 41, RRSIG: 46, NSEC: 47, DNSKEY: 48, NSEC3: 50, NSEC3PARAM: 51,
	CDS: 59, CDNSKEY: 60, ANY: 255,
};

const RESOLVER = "resolver:1.1.1.1";

export type Severity = "error" | "warning" | "notice";
export type State = "secure" | "insecure" | "bogus" | "indeterminate";

export interface Finding {
	code: string;
	severity: Severity;
	zone: string;
	message: string;
	servers: { name: string; address: string }[];
	evidence: string[];
	reference?: string;
}

export interface AuditArgs {
	name?: unknown;
	type?: unknown;
	thorough?: unknown;
	families?: unknown;
	max_queries?: unknown;
	time_limit_ms?: unknown;
}

export interface AuditOptions {
	colo?: string;
	limits?: Partial<typeof LIMITS>;
	/* Stand-ins for the root hints and trust anchors, for the tests. */
	hints?: { name: string; addresses: string[] }[];
	anchors?: TrustAnchor[];
	/* IANA's registries as last fetched, not as compiled in. */
	registries?: Registries;
}

type Source = "hints" | "glue" | "child" | "resolver";
type Reach = "tcp" | "unreachable-from-vantage" | "no-response" |
    "via-resolver" | "not-asked";

interface Addr {
	address: string;
	family: 4 | 6;
	source: Source;
	reach: Reach;
}

interface Server {
	name: string;
	addresses: Addr[];
	inParent: boolean;
	inChild: boolean;
}

type Role = "parent" | "child" | "glue" | "resolver";

interface Rec {
	id: string;
	zone: Zone;
	role: Role;
	server: string;
	address: string;
	qname: Name;
	qtype: number;
	transport: "tcp" | "doh";
	rttMs?: number;
	error?: string;
	unreachable?: boolean;
	skipped?: string;
	/* Asked of a zone below r.zone, which r.zone's keys do not sign. */
	apart?: boolean;
	msg?: Message;
	response?: string;
	/* Filled in by validation: NSEC and NSEC3 records whose RRSIGs held. */
	nsec?: NSEC[];
	nsec3?: NSEC3[];
	/* RRsets in this response that validated, by "owner/type", each with
	 * the label count of an RRSIG that held. */
	valid?: Map<string, number>;
	state?: State;
}

interface Zone {
	name: Name;
	text: string;
	parent: Zone | null;
	servers: Server[];
	partial: boolean;	/* it has more servers than were taken */
	mode: "sampled" | "full";
	viaResolver: boolean;
	hidden: boolean;	/* parent and child answered by the same servers */
	state?: State;
	keys: DNSKEY[];
	algorithms: Set<number>;
	failedChecks: number;
	dsSeen: DS[];
	done: Set<string>;
	signatures: Map<string, Signature>;
	moreSignatures: boolean;	/* than were listed */
}

/*
 * What became of one RRSIG. "valid" is that a key the zone publishes
 * verifies it, which in a bogus zone is not to be trusted; "no-key" that
 * the zone publishes no such key; "not-checked" that too many had failed.
 */
type SigResult = "valid" | "invalid" | "expired" | "not-yet-valid" |
    "no-key" | "unsupported" | "not-checked";

interface Signature {
	owner: string;
	type: string;
	sig: RRSIG;
	result: SigResult;
	recs: Set<Rec>;
}

class Budget {
	used = 0;
	octets = 0;
	skipped = new Map<string, number>();
	perAddr = new Map<string, number>();
	readonly max: number;
	readonly maxOctets: number;
	readonly deadline: number;
	readonly now: () => number;

	constructor(max: number, maxOctets: number, deadline: number,
	    now: () => number) {
		this.max = max;
		this.maxOctets = maxOctets;
		this.deadline = deadline;
		this.now = now;
	}

	take(address: string, perAddress: number): string | null {
		if (this.now() >= this.deadline)
			return "time limit";
		if (this.used >= this.max)
			return "query budget";
		if (this.full())
			return "size of the responses";
		const n = this.perAddr.get(address) ?? 0;
		if (n >= perAddress)
			return "per-address limit";
		this.used++;
		this.perAddr.set(address, n + 1);
		return null;
	}

	full(): boolean {
		return this.octets >= this.maxOctets;
	}

	skip(why: string): void {
		this.skipped.set(why, (this.skipped.get(why) ?? 0) + 1);
	}
}


/*
 * How a Worker's connect() fails for an address it may not reach: at
 * once, without a packet leaving, with one of these messages.
 */
const REFUSED_MS = 100;

function refusedHere(error: string): boolean {
	return new RegExp("stream was cancelled|network connection lost|" +
	    "cannot connect to the specified address", "i").test(error);
}

function shorten(s: string, max: number): string {
	return s.length <= max ? s :
	    `${s.slice(0, max)} ... (${s.length} characters)`;
}

function key(owner: Name, type: number): string {
	return `${nameText(owner)}/${type}`;
}

function rrLine(rr: Record): string {
	return `${rr.name} ${rr.ttl} ${className(rr.class)} ` +
	    `${typeName(rr.type)} ${rr.rdata}`;
}

function nsidText(m: Message): string | undefined {
	const o = m.edns?.options.find((x) => x.code === 3);
	if (o === undefined || o.data.length === 0)
		return undefined;
	/* Not spread into one call: an NSID can be 65535 octets. */
	let t = "";
	for (const c of o.data)
		t += String.fromCharCode(c);
	return /^[\x20-\x7e]*$/.test(t) ? t : hex(o.data);
}

function flagList(m: Message): string[] {
	const h = m.header, f: string[] = [];
	for (const [k, v] of [["qr", h.qr], ["aa", h.aa], ["tc", h.tc],
	    ["rd", h.rd], ["ra", h.ra], ["ad", h.ad], ["cd", h.cd]] as const)
		if (v)
			f.push(k);
	return f;
}

/* The records of one RRset in a section, and the RRSIGs over it. */
interface Set_ {
	owner: Name;
	type: number;
	rrs: Record[];
	sigs: { rr: Record; sig: RRSIG }[];
}

function rrsets(records: Record[]): Set_[] {
	const sets = new Map<string, Set_>();
	const sigs: { rr: Record; sig: RRSIG }[] = [];
	for (const rr of records) {
		if (rr.class !== 1 || rr.wire === undefined)
			continue;
		if (rr.type === T.RRSIG) {
			const s = parseRRSIG(rr.wire);
			if (s !== null)
				sigs.push({ rr, sig: s });
			continue;
		}
		const o = ownerOf(rr), k = key(o, rr.type);
		let s = sets.get(k);
		if (s === undefined) {
			s = { owner: o, type: rr.type, rrs: [], sigs: [] };
			sets.set(k, s);
		}
		s.rrs.push(rr);
	}
	for (const x of sigs) {
		const s = sets.get(key(ownerOf(x.rr), x.sig.typeCovered));
		if (s !== undefined)
			s.sigs.push(x);
	}
	return [...sets.values()];
}

function isoTime(seconds: number): string {
	return new Date(seconds * 1000).toISOString();
}

function rdataSet(rrs: Record[]): string[] {
	return [...new Set(rrs.map((r) => r.rdata.toLowerCase()))].sort();
}

const SEVERITY_ORDER: { [s in Severity]: number } =
    { error: 0, warning: 1, notice: 2 };
const STATE_ORDER: { [s in State]: number } =
    { secure: 0, insecure: 1, indeterminate: 2, bogus: 3 };

function worst(states: State[]): State {
	return states.reduce((a, b) => STATE_ORDER[b] > STATE_ORDER[a] ? b : a,
	    "secure" as State);
}

class Audit {
	readonly t: Transport;
	readonly qname: Name;
	readonly qtype: number;
	readonly thorough: boolean;
	readonly families: Set<4 | 6>;
	readonly limits: typeof LIMITS;
	readonly budget: Budget;
	readonly started: number;
	readonly cache = new KeyCache();
	readonly recs: Rec[] = [];
	readonly responses = new Map<string, string>();
	readonly responseList: [string, unknown][] = [];
	readonly findings = new Map<string, Finding>();
	readonly proofs: { zone: Zone; qname: Name; qtype: number;
	    kind: DenialKind; rec: Rec; d: Denial }[] = [];
	readonly zones: Zone[] = [];
	final: Zone | null = null;
	stopped: string | null = null;
	answer = "";
	groups = new Map<string, Rec[]>();	/* the final answers, alike */
	hints = ROOT_HINTS;
	anchors = COMPILED.anchors.anchors;
	registries = COMPILED;

	constructor(t: Transport, qname: Name, qtype: number, thorough: boolean,
	    families: Set<4 | 6>, limits: typeof LIMITS, maxQueries: number,
	    timeMs: number) {
		this.t = t;
		this.qname = lowerName(qname);
		this.qtype = qtype;
		this.thorough = thorough;
		this.families = families;
		this.limits = limits;
		this.started = t.now();
		this.budget = new Budget(maxQueries, limits.octets,
		    this.started + timeMs, () => t.now());
	}

	/* Findings with the same code, zone and message are merged. */
	find(code: string, severity: Severity, zone: Zone | string,
	    message: string, recs: Rec[] = [], reference?: string): void {
		const z = typeof zone === "string" ? zone : zone.text;
		message = shorten(message, this.limits.findingChars);
		const k = `${code}|${z}|${message}`;
		let f = this.findings.get(k);
		if (f === undefined) {
			f = { code, severity, zone: z, message, servers: [],
			    evidence: [], ...(reference ? { reference } : {}) };
			this.findings.set(k, f);
		}
		if (SEVERITY_ORDER[severity] < SEVERITY_ORDER[f.severity])
			f.severity = severity;
		for (const r of recs) {
			if (!f.evidence.includes(r.id))
				f.evidence.push(r.id);
			if (!f.servers.some((s) => s.name === r.server &&
			    s.address === r.address))
				f.servers.push({ name: r.server, address: r.address });
		}
	}

	zone(name: Name, parent: Zone | null): Zone {
		const z: Zone = {
			name: lowerName(name), text: nameText(name), parent,
			servers: [], partial: false, mode: "sampled", viaResolver: false,
			hidden: false, keys: [], algorithms: new Set(), failedChecks: 0,
			dsSeen: [], done: new Set(), signatures: new Map(),
			moreSignatures: false,
		};
		this.zones.push(z);
		return z;
	}

	tooMany(z: Zone, what: string): void {
		z.partial = true;
		this.find("too-many-servers", "notice", z, `${z.text} has more ` +
		    `than ${what} for its servers; the rest were left out, and ` +
		    "its glue was not checked");
	}

	/* z is null for a server that is not one of a zone's. */
	addAddress(z: Zone | null, s: Server, address: string, source: Source): void {
		const a = address.toLowerCase();
		if (s.addresses.some((x) => x.address === a))
			return;
		if (z !== null && z.servers.reduce((n, x) =>
		    n + x.addresses.length, 0) >= this.limits.addresses) {
			this.tooMany(z, `${this.limits.addresses} addresses`);
			return;
		}
		const family = isIPv6(a) ? 6 : 4;
		s.addresses.push({ address: a, family, source,
		    reach: isCloudflare(a) ? "unreachable-from-vantage" :
		    "not-asked" });
	}

	/* The server of that name, or null if z has too many already. */
	server(z: Zone, name: string): Server | null {
		const n = name.toLowerCase();
		let s = z.servers.find((x) => x.name === n);
		if (s === undefined) {
			if (z.servers.length >= this.limits.servers) {
				this.tooMany(z, `${this.limits.servers} names`);
				return null;
			}
			s = { name: n, addresses: [], inParent: false,
			    inChild: false };
			z.servers.push(s);
		}
		return s;
	}

	/* ---- Sending queries ---- */

	record(r: Rec, raw: Uint8Array | null, err: string | null,
	    id: number, rtt: number): void {
		r.rttMs = rtt;
		if (err !== null) {
			r.error = err;
			return;
		}
		if (this.budget.full()) {
			r.skipped = "size of the responses";
			this.budget.skip(r.skipped);
			return;
		}
		try {
			const m = decodeMessage(raw as Uint8Array);
			this.budget.octets += m.size + m.expanded;
			if (!m.header.qr)
				r.error = "the response does not have QR set";
			else if (m.header.id !== id)
				r.error = `response ID ${m.header.id} for query ` +
				    `ID ${id}`;
			else {
				/*
				 * Every query is for class IN, so nothing here reads a
				 * record of another class: a signature that holds over
				 * an RRset says nothing of one beside it with the same
				 * owner and type. They show in the evidence.
				 */
				const only = (rrs: Record[]) => rrs.filter((x) =>
				    x.class === 1);
				r.msg = { ...m, answer: only(m.answer),
				    authority: only(m.authority),
				    additional: only(m.additional) };
				const obj = {
					rcode: rcodeName(m.rcode),
					flags: flagList(m),
					answer: m.answer.map(rrLine),
					authority: m.authority.map(rrLine),
					additional: m.additional.map(rrLine),
					edns: m.edns !== null,
				};
				const s = JSON.stringify(obj);
				let rid = this.responses.get(s);
				if (rid === undefined) {
					this.budget.octets += s.length;
					rid = `r${this.responses.size + 1}`;
					this.responses.set(s, rid);
					this.responseList.push([rid, obj]);
				}
				r.response = rid;
			}
		} catch (e) {
			if (!(e instanceof DnsParseError))
				throw e;
			r.error = `malformed response: ${e.message}`;
		}
	}

	newRec(z: Zone, role: Role, server: string, address: string,
	    qname: Name, qtype: number, transport: "tcp" | "doh"): Rec {
		const r: Rec = { id: `q${this.recs.length + 1}`, zone: z, role,
		    server, address, qname: lowerName(qname), qtype, transport };
		this.recs.push(r);
		return r;
	}

	/* Over DoH to 1.1.1.1, with RD, CD and DO set. */
	async viaResolver(z: Zone, role: Role, qname: Name, qtype: number):
	    Promise<Rec> {
		const r = this.newRec(z, role, RESOLVER, "1.1.1.1", qname, qtype,
		    "doh");
		const why = this.budget.take("doh", Infinity);
		if (why !== null) {
			r.skipped = why;
			this.budget.skip(why);
			return r;
		}
		const q = encodeQuery({ id: 0, name: qname, type: qtype, class: 1,
		    rd: true, cd: true, ad: false, edns: true, do: true,
		    udpSize: 1232, nsid: false });
		const start = this.t.now();
		try {
			const raw = await this.t.doh(RESOLVERS.cloudflare, q,
			    this.limits.queryTimeoutMs);
			this.record(r, raw, null, 0, this.t.now() - start);
		} catch (e) {
			this.record(r, null, e instanceof Error ? e.message :
			    String(e), 0, this.t.now() - start);
		}
		return r;
	}

	/*
	 * Send a list of queries to one address, pipelined on one TCP
	 * connection where the transport can.
	 */
	async batch(z: Zone, s: Server, a: Addr,
	    jobs: { role: Role; qname: Name; qtype: number }[]): Promise<Rec[]> {
		const recs: Rec[] = [];
		const ids: number[] = [];
		const queries: Uint8Array[] = [];
		for (const j of jobs) {
			const r = this.newRec(z, j.role, s.name, a.address, j.qname,
			    j.qtype, "tcp");
			if (a.reach === "unreachable-from-vantage") {
				r.unreachable = true;
				r.error = isCloudflare(a.address) ? "Cloudflare " +
				    "address: a Worker cannot connect to it" : "a Worker " +
				    "cannot connect to this address";
				continue;
			}
			const why = this.budget.take(a.address,
			    this.limits.perAddress);
			if (why !== null) {
				r.skipped = why;
				this.budget.skip(why);
				continue;
			}
			let id = this.t.random16();
			while (ids.includes(id))
				id = (id + 1) & 0xffff;
			ids.push(id);
			queries.push(encodeQuery({ id, name: j.qname, type: j.qtype,
			    class: 1, rd: false, cd: false, ad: false, edns: true,
			    do: true, udpSize: 1232, nsid: true }));
			recs.push(r);
		}
		if (recs.length === 0)
			return recs;
		const start = this.t.now();
		const timeout = this.limits.queryTimeoutMs;
		let out: (Uint8Array | Error)[];
		if (this.t.tcpMany !== undefined)
			out = await this.t.tcpMany(a.address, 53, queries, timeout);
		else {
			out = [];
			for (const q of queries) {
				try {
					out.push(await this.t.tcp(a.address, 53, q, timeout));
				} catch (e) {
					out.push(e instanceof Error ? e : new Error(String(e)));
				}
			}
		}
		const rtt = this.t.now() - start;
		recs.forEach((r, i) => {
			const o = out[i];
			if (o instanceof Error)
				this.record(r, null, o.message, ids[i], rtt);
			else
				this.record(r, o, null, ids[i], rtt);
		});
		if (rtt < REFUSED_MS && recs.every((r) => r.error !== undefined &&
		    refusedHere(r.error))) {
			/*
			 * connect() failed at once, as it does for Cloudflare's
			 * own addresses, so the address most likely appears on
			 * Cloudflare's edge without being in its prefixes. The
			 * E and F root servers' addresses do, because Cloudflare
			 * provides additional infrastructure that supports them.
			 */
			a.reach = "unreachable-from-vantage";
			for (const r of recs)
				r.unreachable = true;
		} else if (recs.some((r) => r.msg !== undefined))
			a.reach = "tcp";
		else if (a.reach === "not-asked")
			a.reach = "no-response";
		return recs;
	}

	/* Run per-address batches, at most limits.parallel at once. */
	async run(tasks: (() => Promise<unknown>)[]): Promise<void> {
		let next = 0;
		const worker = async () => {
			while (next < tasks.length)
				await tasks[next++]();
		};
		await Promise.all(Array.from({ length: Math.min(
		    this.limits.parallel, tasks.length) }, worker));
	}

	addresses(z: Zone): { s: Server; a: Addr }[] {
		const out: { s: Server; a: Addr }[] = [];
		for (const s of z.servers)
			for (const a of s.addresses)
				if (this.families.has(a.family))
					out.push({ s, a });
		return out;
	}

	/* The apex and walk queries for one zone, sampled or in full. */
	async queryZone(z: Zone, mode: "sampled" | "full"): Promise<void> {
		if (z.viaResolver) {
			const types = [T.SOA, T.NS, T.DNSKEY];
			if (mode === "full" && z.parent !== null)
				types.push(T.CDS, T.CDNSKEY);
			const jobs: [Name, number][] = types.map((t) => [z.name, t]);
			jobs.push([this.qname, this.qtype]);
			const pending: Promise<Rec>[] = [];
			for (const [n, t] of jobs) {
				const role: Role = n === this.qname ? "parent" : "child";
				const k = `doh|${role}|${nameText(n)}|${t}`;
				if (z.done.has(k))
					continue;
				z.done.add(k);
				pending.push(this.viaResolver(z, role, n, t));
			}
			await Promise.all(pending);
			return;
		}
		const all = this.addresses(z);
		const apex = [T.SOA, T.NS, T.DNSKEY];
		if (mode === "full" && z.parent !== null &&
		    (this.thorough || z === this.final))
			apex.push(T.CDS, T.CDNSKEY);
		const plan = new Map<Addr, { s: Server; jobs: { role: Role;
		    qname: Name; qtype: number }[] }>();
		const add = (s: Server, a: Addr, role: Role, qname: Name,
		    qtype: number) => {
			const k = `${a.address}|${role}|${nameText(qname)}|${qtype}`;
			if (z.done.has(k))
				return;
			z.done.add(k);
			let p = plan.get(a);
			if (p === undefined) {
				p = { s, jobs: [] };
				plan.set(a, p);
			}
			p.jobs.push({ role, qname, qtype });
		};
		if (mode === "full") {
			for (const { s, a } of all) {
				for (const t of apex)
					add(s, a, "child", z.name, t);
				add(s, a, "parent", this.qname, this.qtype);
			}
		} else {
			/* Reachable addresses first, one per server for the walk. */
			const usable = all.filter(({ a }) =>
			    a.reach !== "unreachable-from-vantage");
			let servers = z.servers.filter((s) => usable.some((u) =>
			    u.s === s));
			if (z.parent === null && servers.length >
			    this.limits.rootSample) {
				const step = servers.length / this.limits.rootSample;
				servers = Array.from({ length: this.limits.rootSample },
				    (_, i) => servers[Math.floor(i * step)]);
			}
			for (const s of servers) {
				const u = usable.find((x) => x.s === s);
				if (u !== undefined)
					add(s, u.a, "parent", this.qname, this.qtype);
			}
			const seen = new Set<Server>();
			let n = 0;
			for (const u of usable) {
				if (n >= 2 || seen.has(u.s))
					continue;
				seen.add(u.s);
				n++;
				for (const t of apex)
					add(u.s, u.a, "child", z.name, t);
			}
		}
		/* The walk query goes first, so a short budget still walks. */
		await this.run([...plan].map(([a, p]) => () => this.batch(z, p.s,
		    a, [...p.jobs].sort((x, y) => (x.role === "parent" ? 0 : 1) -
		    (y.role === "parent" ? 0 : 1)))));
	}

	/* ---- The walk ---- */

	/*
	 * What one response to the walk query at zone z says: a referral to
	 * a cut below z, an answer from z, or a server that is not
	 * authoritative for z.
	 */
	classify(r: Rec, z: Zone): { kind: "referral"; cut: Name } |
	    { kind: "answer" } | { kind: "lame"; why: string } |
	    { kind: "none" } {
		const m = r.msg;
		if (m === undefined)
			return { kind: "none" };
		const rc = m.rcode;
		if (r.transport === "doh")
			return rc === 0 || rc === 3 ? { kind: "answer" } :
			    { kind: "lame", why: `${rcodeName(rc)} from the resolver` };
		if (rc !== 0 && rc !== 3)
			return { kind: "lame", why: rcodeName(rc) };
		if (m.header.aa)
			return { kind: "answer" };
		const ns = m.authority.filter((x) => x.type === T.NS);
		if (m.answer.length === 0 && ns.length > 0) {
			const cut = ownerOf(ns[0]);
			if (isSubdomain(cut, z.name) && !sameName(cut, z.name) &&
			    isSubdomain(this.qname, cut))
				return { kind: "referral", cut };
			return { kind: "lame", why: `a referral to ${nameText(cut)}, ` +
			    `which is not below ${z.text}` };
		}
		if (m.answer.length > 0)
			return { kind: "lame", why: "an answer without AA set" };
		return { kind: "lame", why: "a response without AA set " +
		    "and without a referral" };
	}

	walkRecs(z: Zone): Rec[] {
		return this.recs.filter((r) => r.zone === z &&
		    r.role === "parent" && sameName(r.qname, this.qname) &&
		    r.qtype === this.qtype);
	}

	/*
	 * A cut hidden from the walk because the same server serves parent
	 * and child, or because the answer came from a resolver: the SOA
	 * owner of a negative answer, or the signer of a positive one, lies
	 * below z.
	 */
	hiddenCut(r: Rec, z: Zone): Name | null {
		const m = r.msg;
		if (m === undefined)
			return null;
		let best: Name | null = null;
		const consider = (n: Name) => {
			if (isSubdomain(n, z.name) && !sameName(n, z.name) &&
			    isSubdomain(this.qname, n) &&
			    (best === null || n.length > best.length))
				best = n;
		};
		for (const rr of m.authority)
			if (rr.type === T.SOA)
				consider(ownerOf(rr));
		for (const rr of [...m.answer, ...m.authority])
			if (rr.type === T.RRSIG && rr.wire !== undefined) {
				const s = parseRRSIG(rr.wire);
				if (s !== null && s.typeCovered !== T.DS)
					consider(s.signer);
			}
		return best;
	}

	/*
	 * A cut between z and a referral's cut, hidden because z's servers
	 * also serve the zone in between and answer from it, as nz.'s
	 * servers refer straight to internetnz.net.nz. from net.nz. The
	 * referral's NSEC, NSEC3 or DS are then signed by that zone; if
	 * nothing is signed, ask one of the servers for the SOA of each name
	 * in between, the way a resolver minimising its queries would find
	 * it. Returns the highest such cut, so the walk takes them in turn.
	 */
	async cutBetween(z: Zone, cut: Name, recs: Rec[]): Promise<Name | null> {
		if (cut.length <= z.name.length + 1)
			return null;
		const inside = (n: Name) => isSubdomain(cut, n) &&
		    isSubdomain(n, z.name) && !sameName(n, z.name) &&
		    !sameName(n, cut);
		let best: Name | null = null;
		let signed = false;
		for (const r of recs)
			for (const rr of r.msg?.authority ?? [])
				if (rr.type === T.RRSIG && rr.wire !== undefined) {
					const sig = parseRRSIG(rr.wire);
					if (sig === null)
						continue;
					signed = true;
					if (inside(sig.signer) && (best === null ||
					    sig.signer.length < best.length))
						best = sig.signer;
				}
		if (best !== null || signed)
			return best;
		const r0 = recs[0];
		if (r0.transport !== "tcp")
			return null;
		const s = z.servers.find((x) => x.name === r0.server);
		const a = s?.addresses.find((x) => x.address === r0.address);
		if (s === undefined || a === undefined)
			return null;
		for (let n = z.name.length + 1; n < cut.length; n++) {
			const name = cut.slice(cut.length - n);
			const [r] = await this.batch(z, s, a, [{ role: "parent",
			    qname: name, qtype: T.SOA }]);
			const m = r?.msg;
			if (m !== undefined && m.header.aa && m.answer.some((rr) =>
			    rr.type === T.SOA && sameName(ownerOf(rr), name)))
				return name;
		}
		return null;
	}

	async walk(): Promise<void> {
		const root = this.zone([], null);
		for (const h of this.hints) {
			const s = this.server(root, h.name);
			if (s === null)
				break;
			s.inParent = true;
			for (const a of h.addresses)
				this.addAddress(root, s, a, "hints");
		}
		let z = root;
		for (let depth = 0; ; depth++) {
			if (depth >= this.limits.cuts) {
				this.stopped = `more than ${this.limits.cuts} zone cuts`;
				break;
			}
			await this.queryZone(z, "sampled");
			if (!z.viaResolver && z.parent !== null &&
			    this.useResolverIfNeeded(z, z.hidden ||
			    z.parent.viaResolver ? null : z.parent))
				await this.queryZone(z, "sampled");
			const next = await this.step(z);
			if (next === null)
				break;
			z = next;
		}
		this.final = z;
		const full = this.thorough ? this.zones :
		    [z, ...(z.parent ? [z.parent] : [])];
		for (const f of full)
			f.mode = "full";
		for (const f of full)
			await this.queryZone(f, "full");
		for (const f of this.zones)
			await this.childOnlyServers(f);
		for (const f of full)
			await this.glueChecks(f);
	}

	async step(z: Zone): Promise<Zone | null> {
		const recs = this.walkRecs(z);
		const cuts = new Map<string, { cut: Name; recs: Rec[] }>();
		const answers: Rec[] = [];
		for (const r of recs) {
			const c = this.classify(r, z);
			if (c.kind === "referral") {
				const k = nameText(c.cut);
				const e = cuts.get(k) ?? { cut: c.cut, recs: [] };
				e.recs.push(r);
				cuts.set(k, e);
			} else if (c.kind === "answer")
				answers.push(r);
		}
		if (cuts.size > 0) {
			const list = [...cuts.values()].sort((a, b) =>
			    b.recs.length - a.recs.length);
			if (list.length > 1)
				this.find("parent-ns-disagree", "warning", z,
				    `servers of ${z.text} refer to different cuts: ` +
				    list.map((x) => nameText(x.cut)).join(", "),
				    list.flatMap((x) => x.recs));
			const between = await this.cutBetween(z, list[0].cut,
			    list[0].recs);
			if (between !== null)
				return this.hiddenChild(z, between, list[0].recs);
			return this.child(z, list[0].cut, list[0].recs);
		}
		/* Look for a cut the answers reveal. */
		let hidden: Name | null = null;
		for (const r of answers) {
			const h = this.hiddenCut(r, z);
			if (h !== null && (hidden === null || h.length >
			    (hidden as Name).length))
				hidden = h;
		}
		if (hidden !== null)
			return this.hiddenChild(z, hidden, answers);
		if (answers.length === 0) {
			this.stopped = `no server of ${z.text} gave a usable ` +
			    `answer to the walk query`;
			this.find("no-usable-answer", "error", z, this.stopped, recs);
		}
		return null;
	}

	/* The child zone from a referral, with its servers and glue. */
	async child(p: Zone, cut: Name, recs: Rec[]): Promise<Zone> {
		const c = this.zone(cut, p);
		for (const r of recs) {
			const m = r.msg as Message;
			for (const rr of m.authority)
				if (rr.type === T.NS && sameName(ownerOf(rr), c.name)) {
					const s = this.server(c, String(rr.fields?.target ??
					    rr.rdata));
					if (s !== null)
						s.inParent = true;
				}
			for (const rr of m.additional)
				if ((rr.type === T.A || rr.type === T.AAAA) &&
				    typeof rr.fields?.address === "string") {
					const s = c.servers.find((x) =>
					    x.name === rr.name.toLowerCase());
					if (s !== undefined)
						this.addAddress(c, s, rr.fields.address, "glue");
				}
		}
		await this.resolveMissing(c);
		this.useResolverIfNeeded(c, p.viaResolver ? null : p);
		return c;
	}

	/*
	 * The highest cut between p and cut that the answers to a query for
	 * cut's DS reveal: the DS, or the proof that there is none, comes
	 * from the zone that delegates cut, which is not p if its signer or
	 * its SOA lies in between. A DS from an unsigned zone has neither, so
	 * then ask for the SOA of each name in between, as cutBetween does.
	 */
	async above(p: Zone, cut: Name, recs: Rec[],
	    ask: (n: Name, type: number) => Promise<Rec[]>):
	    Promise<Name | null> {
		let best: Name | null = null;
		let told = false;
		const consider = (n: Name) => {
			if (isSubdomain(n, p.name) && !sameName(n, p.name) &&
			    isSubdomain(cut, n) && !sameName(n, cut) &&
			    (best === null || n.length < best.length))
				best = n;
		};
		for (const r of recs)
			for (const rr of [...r.msg?.answer ?? [],
			    ...r.msg?.authority ?? []])
				if (rr.type === T.SOA) {
					told = true;
					consider(ownerOf(rr));
				} else if (rr.type === T.RRSIG && rr.wire !== undefined) {
					const s = parseRRSIG(rr.wire);
					if (s !== null) {
						told = true;
						consider(s.signer);
					}
				}
		if (told)
			return best;
		for (let n = p.name.length + 1; n < cut.length; n++) {
			const name = cut.slice(cut.length - n);
			for (const r of await ask(name, T.SOA))
				if (r.msg?.answer.some((rr) => rr.type === T.SOA &&
				    sameName(ownerOf(rr), name)))
					return name;
		}
		return null;
	}

	/* A cut seen only in an answer: find its servers and DS. */
	async hiddenChild(p: Zone, cut: Name, answers: Rec[]): Promise<Zone> {
		/* The DS first, from the parent side: p may not be the parent. */
		const ask = async (qname: Name, qtype: number) => {
			if (p.viaResolver)
				return [await this.viaResolver(p, "parent", qname, qtype)];
			const out: Rec[] = [];
			await this.run(this.addresses(p).filter(({ a }) => a.reach ===
			    "tcp").slice(0, 2).map(({ s, a }) => async () => {
				out.push(...await this.batch(p, s, a, [{ role: "parent",
				    qname, qtype }]));
			}));
			return out;
		};
		const between = await this.above(p, cut, await ask(cut, T.DS), ask);
		if (between !== null)
			return this.hiddenChild(p, between, answers);
		const c = this.zone(cut, p);
		c.hidden = true;
		const r0 = answers[0];
		let ns: Rec;
		if (r0.transport === "doh")
			ns = await this.viaResolver(c, "child", cut, T.NS);
		else {
			const s = p.servers.find((x) => x.name === r0.server) as Server;
			const a = s.addresses.find((x) => x.address === r0.address) as
			    Addr;
			[ns] = await this.batch(c, s, a, [{ role: "child", qname: cut,
			    qtype: T.NS }]);
		}
		for (const rr of ns.msg?.answer ?? [])
			if (rr.type === T.NS && sameName(ownerOf(rr), c.name)) {
				const s = this.server(c, String(rr.fields?.target ??
				    rr.rdata));
				if (s !== null)
					s.inChild = true;
			}
		for (const rr of ns.msg?.additional ?? [])
			if ((rr.type === T.A || rr.type === T.AAAA) &&
			    typeof rr.fields?.address === "string") {
				const s = c.servers.find((x) =>
				    x.name === rr.name.toLowerCase());
				if (s !== undefined)
					this.addAddress(c, s, rr.fields.address, "child");
			}
		this.find("hidden-cut", "notice", c, `the cut at ${c.text} was ` +
		    `not seen as a referral: ${r0.transport === "doh" ?
		    "the answer came from a resolver" : "the same servers " +
		    "answer for both sides"}`, [r0]);
		await this.resolveMissing(c);
		this.useResolverIfNeeded(c, null);
		return c;
	}

	/* Addresses for NS names that came without any, from 1.1.1.1. */
	async resolveMissing(z: Zone): Promise<void> {
		const work: Promise<void>[] = [];
		for (const s of z.servers) {
			if (s.addresses.length > 0)
				continue;
			const n = parseName(s.name);
			work.push((async () => {
				const rs = await Promise.all([T.A, T.AAAA].filter((t) =>
				    this.families.has(t === T.A ? 4 : 6)).map((t) =>
				    this.viaResolver(z, "resolver", n, t)));
				for (const r of rs)
					for (const rr of r.msg?.answer ?? []) {
						if (rr.type === T.CNAME && sameName(ownerOf(rr),
						    lowerName(n)))
							this.find("ns-is-alias", "warning", z,
							    `${s.name} is an alias`, [r],
							    "RFC 2181 section 10.3");
						if ((rr.type === T.A || rr.type === T.AAAA) &&
						    typeof rr.fields?.address === "string")
							this.addAddress(z, s, rr.fields.address,
							    "resolver");
					}
				if (s.addresses.length === 0 && !z.partial)
					this.find("ns-no-address", "error", z,
					    `${s.name} has no A or AAAA records; audit ` +
					    `its own zone to see why`, rs);
			})());
		}
		await Promise.all(work);
	}

	/*
	 * Read z through 1.1.1.1 if a Worker can reach none of its servers.
	 * referrer is the zone whose servers gave the referral to z, asked
	 * directly, or null if no referral was seen.
	 */
	useResolverIfNeeded(z: Zone, referrer: Zone | null): boolean {
		const all = this.addresses(z);
		if (all.length === 0 || all.some((x) =>
		    x.a.reach !== "unreachable-from-vantage"))
			return false;
		z.viaResolver = true;
		const where = all.every((x) => isCloudflare(x.a.address)) ?
		    "is on Cloudflare, which a Worker cannot reach" :
		    "is out of a Worker's reach";
		this.find("via-resolver", "notice", z, `every server of ${z.text} ` +
		    `${where}, so ${z.text}'s own data came from 1.1.1.1 and is ` +
		    `not authoritative, with the resolver's TTLs; ` + (referrer ?
		    `the referral to it came from the servers of ` +
		    `${referrer.text}, asked directly` : `no referral to it was ` +
		    `seen`));
		return true;
	}

	/* Servers the child lists at its apex that the parent does not. */
	async childOnlyServers(z: Zone): Promise<void> {
		const added: Server[] = [];
		for (const r of this.recs) {
			/* Through the resolver, the apex NS set has no aa. */
			if (r.zone !== z || r.role !== "child" || r.qtype !== T.NS ||
			    r.msg === undefined || !(r.msg.header.aa ||
			    (z.viaResolver && r.transport === "doh")))
				continue;
			for (const rr of r.msg.answer)
				if (rr.type === T.NS && sameName(ownerOf(rr), z.name)) {
					const name = String(rr.fields?.target ?? rr.rdata)
					    .toLowerCase();
					const s = this.server(z, name);
					if (s === null)
						continue;
					if (!s.inChild && !s.inParent)
						added.push(s);
					s.inChild = true;
				}
			for (const rr of r.msg.additional)
				if ((rr.type === T.A || rr.type === T.AAAA) &&
				    typeof rr.fields?.address === "string") {
					const s = added.find((x) =>
					    x.name === rr.name.toLowerCase());
					if (s !== undefined)
						this.addAddress(z, s, rr.fields.address, "child");
				}
		}
		if (added.length === 0 || z.viaResolver)
			return;
		await this.resolveMissing(z);
		if (z.mode === "full")
			await this.queryZone(z, "full");
	}

	/*
	 * The child's own A and AAAA for in-bailiwick NS names, each from
	 * two of its addresses, to compare with the parent's glue. The
	 * names are spread over the addresses, so that no one address
	 * runs into the per-address limit.
	 */
	async glueChecks(z: Zone): Promise<void> {
		if (z.viaResolver || z.parent === null)
			return;
		const names = z.servers.filter((s) =>
		    isSubdomain(lowerName(parseName(s.name)), z.name));
		if (names.length === 0)
			return;
		const at = this.addresses(z).filter(({ a }) => a.reach === "tcp");
		if (at.length === 0)
			return;
		const types = [T.A, T.AAAA].filter((t) =>
		    this.families.has(t === T.A ? 4 : 6));
		const jobs = at.map(() => [] as { role: Role; qname: Name;
		    qtype: number }[]);
		names.forEach((n, i) => {
			const pick = new Set([(2 * i) % at.length,
			    (2 * i + 1) % at.length]);
			for (const k of pick)
				for (const t of types)
					jobs[k].push({ role: "glue", qname: parseName(n.name),
					    qtype: t });
			/*
			 * And the SOA, once: the name may be in a zone of its own
			 * that z's servers also serve, as a0.nic.io. is in nic.io.,
			 * not io. (see servedApart).
			 */
			jobs[(2 * i) % at.length].push({ role: "glue",
			    qname: parseName(n.name), qtype: T.SOA });
		});
		await this.run(at.flatMap(({ s, a }, k) => jobs[k].length === 0 ?
		    [] : [() => this.batch(z, s, a, jobs[k])]));
		await this.glueBelowCut(z, types);
	}

	/*
	 * A name server name of z's in a zone below z, as pch.nic.ht. is in
	 * nic.ht. under ht.: z's servers refer the glue query onwards, so
	 * ask one of that zone's servers instead, through 1.1.1.1 if a
	 * Worker cannot reach any, for glueVsChild to compare.
	 */
	async glueBelowCut(z: Zone, types: number[]): Promise<void> {
		const done = new Set<string>();
		const tasks: (() => Promise<unknown>)[] = [];
		for (const r of this.recsOf(z, "glue")) {
			const m = r.msg as Message;
			const name = nameText(r.qname);
			if (m.header.aa || done.has(name) || (r.qtype !== T.A &&
			    r.qtype !== T.AAAA))
				continue;
			const ns = m.authority.filter((x) => x.type === T.NS);
			if (m.answer.length > 0 || ns.length === 0)
				continue;
			const cut = ownerOf(ns[0]);
			if (!isSubdomain(cut, z.name) || sameName(cut, z.name) ||
			    !isSubdomain(r.qname, cut))
				continue;
			done.add(name);
			const targets = new Set(ns.map((x) => String(x.fields?.target ??
			    x.rdata).toLowerCase()));
			let pick: { s: Server; a: Addr } | null = null;
			for (const x of m.additional) {
				const t = x.name.toLowerCase();
				if ((x.type !== T.A && x.type !== T.AAAA) ||
				    !targets.has(t) || typeof x.fields?.address !== "string")
					continue;
				const s: Server = { name: t, addresses: [],
				    inParent: false, inChild: false };
				this.addAddress(null, s, x.fields.address, "glue");
				const a = s.addresses[0];
				if (this.families.has(a.family) &&
				    a.reach !== "unreachable-from-vantage") {
					pick = { s, a };
					break;
				}
			}
			const p = pick;
			const jobs = types.map((qtype) => ({ role: "glue" as Role,
			    qname: r.qname, qtype }));
			const mark = (rs: Rec[]) => {
				for (const x of rs)
					x.apart = true;
			};
			tasks.push(p !== null ? async () => mark(await this.batch(z,
			    p.s, p.a, jobs)) : async () => mark(await Promise.all(
			    types.map((t) => this.viaResolver(z, "glue", r.qname,
			    t)))));
		}
		await this.run(tasks);
	}

	/* ---- Analysis ---- */

	recsOf(z: Zone, role: Role, qtype?: number): Rec[] {
		return this.recs.filter((r) => r.zone === z && r.role === role &&
		    (qtype === undefined || r.qtype === qtype) &&
		    r.msg !== undefined);
	}

	/* The referral responses from z's parent that led to z. */
	referrals(z: Zone): Rec[] {
		if (z.parent === null)
			return [];
		return this.walkRecs(z.parent).filter((r) => {
			const c = this.classify(r, z.parent as Zone);
			return c.kind === "referral" && sameName(c.cut, z.name);
		});
	}

	reachability(): void {
		/*
		 * If no IPv6 address answered anywhere while IPv4 ones did, the
		 * fault is most likely this vantage point's, not every zone's.
		 */
		const asked = this.zones.flatMap((z) => this.addresses(z))
		    .map((x) => x.a).filter((a) => a.reach === "tcp" ||
		    a.reach === "no-response");
		const v6dark = asked.some((a) => a.family === 6) &&
		    !asked.some((a) => a.family === 6 && a.reach === "tcp") &&
		    asked.some((a) => a.family === 4 && a.reach === "tcp");
		if (v6dark)
			this.find("ipv6-unreachable-from-vantage", "notice", ".",
			    "no IPv6 address answered during this audit while IPv4 " +
			    "ones did, so IPv6 failures are not reported per server; " +
			    "audit again with families [\"ipv4\"] to save queries");
		for (const z of this.zones)
			for (const s of z.servers)
				for (const a of s.addresses) {
					if (v6dark && a.family === 6)
						continue;
					const recs = this.recs.filter((r) => r.zone === z &&
					    r.server === s.name && r.address === a.address &&
					    r.transport === "tcp");
					if (recs.length === 0)
						continue;
					if (a.reach === "unreachable-from-vantage" &&
					    isCloudflare(a.address))
						this.find("unreachable-from-vantage", "notice", z,
						    "Cloudflare addresses, which a Worker cannot " +
						    "reach; not a fault in the zone", recs);
					else if (a.reach === "unreachable-from-vantage")
						this.find("unreachable-from-vantage", "notice", z,
						    "addresses a Worker cannot reach: the " +
						    "connection fails at once, as it does for " +
						    "Cloudflare's own addresses; not a fault in " +
						    "the zone" + (z.parent === null && ["e", "f"]
						    .some((l) => s.name === `${l}.root-servers.net.`) ?
						    ". Cloudflare provides additional " +
						    "infrastructure that supports the E and F " +
						    "root servers, so their addresses appear on " +
						    "Cloudflare's edge; E is run by NASA and F by " +
						    "ISC" : ""), recs);
					else if (recs.every((r) => r.error !== undefined))
						this.find("no-response", "warning", z,
						    "no answer over TCP", recs);
					for (const r of recs)
						if (r.msg?.header.tc)
							this.find("tc-over-tcp", "warning", z,
							    "TC set on a response over TCP", [r]);
					for (const r of recs)
						if (r.msg !== undefined && (r.msg.edns === null ||
						    r.msg.rcode === 1))
							this.find("edns-broken", "warning", z,
							    r.msg.rcode === 1 ? "FORMERR in reply to " +
							    "EDNS(0)" : "no OPT record in the response",
							    [r], "RFC 6891");
				}
		for (const z of this.zones) {
			const mine = this.addresses(z).filter(({ a }) =>
			    !(v6dark && a.family === 6));
			const tcpAddrs = mine.filter(({ a }) =>
			    a.reach === "no-response");
			const all = mine.filter(({ a }) =>
			    a.reach !== "unreachable-from-vantage" &&
			    a.reach !== "not-asked");
			if (all.length > 0 && tcpAddrs.length === all.length)
				this.find("no-response", "error", z, "no address of " +
				    `${z.text} answered over TCP`);
		}
	}

	/* Servers that answer for z but not authoritatively. */
	lameness(): void {
		for (const z of this.zones) {
			for (const r of this.recs) {
				if (r.zone !== z || r.msg === undefined ||
				    r.transport !== "tcp")
					continue;
				if (r.role === "child") {
					const m = r.msg;
					if (m.rcode !== 0 && m.rcode !== 3)
						this.find("lame", "error", z, `${rcodeName(m.rcode)}` +
						    ` for the apex of ${z.text}`, [r]);
					else if (!m.header.aa)
						this.find("lame", "error", z, `not authoritative ` +
						    `for ${z.text} (AA clear)`, [r]);
				} else if (r.role === "parent" &&
				    sameName(r.qname, this.qname)) {
					const c = this.classify(r, z);
					if (c.kind === "lame")
						this.find("lame", "error", z, `not authoritative ` +
						    `for ${z.text}: ${c.why}`, [r]);
				}
			}
		}
	}

	delegation(z: Zone): void {
		const refs = this.referrals(z);
		const p = z.parent;
		if (p === null)
			return;
		/* NS sets, glue and DS across the parent's servers. */
		const groups = <K>(f: (r: Rec) => K) => {
			const m = new Map<string, Rec[]>();
			for (const r of refs) {
				const k = JSON.stringify(f(r));
				m.set(k, [...(m.get(k) ?? []), r]);
			}
			return m;
		};
		const nsOf = (r: Rec) => rdataSet((r.msg as Message).authority
		    .filter((x) => x.type === T.NS && sameName(ownerOf(x), z.name)));
		const glueOf = (r: Rec) => (r.msg as Message).additional
		    .filter((x) => x.type === T.A || x.type === T.AAAA)
		    .map((x) => `${x.name.toLowerCase()} ${x.rdata}`).sort();
		const dsOf = (r: Rec) => {
			const m = r.msg as Message;
			const ds = rdataSet(m.authority.filter((x) => x.type === T.DS &&
			    sameName(ownerOf(x), z.name)));
			if (ds.length > 0)
				return ds;
			if (m.authority.some((x) => x.type === T.NSEC ||
			    x.type === T.NSEC3))
				return ["(denial)"];
			return ["(nothing)"];
		};
		const disagree = (code: string, sev: Severity, what: string,
		    g: Map<string, Rec[]>) => {
			if (g.size < 2)
				return;
			const parts = [...g].map(([k, rs]) => `${rs.length} give ` +
			    (JSON.parse(k) as string[]).join(", "));
			this.find(code, sev, z, `servers of ${p.text} disagree on ` +
			    `${what} for ${z.text}: ${parts.join("; ")}`,
			    [...g.values()].flat());
		};
		disagree("parent-ns-disagree", "warning", "the NS set", groups(nsOf));
		disagree("parent-glue-disagree", "warning", "glue", groups(glueOf));
		disagree("parent-ds-disagree", "error", "the DS set", groups(dsOf));

		/* In-bailiwick NS names need glue. */
		for (const s of z.servers)
			if (s.inParent && !z.partial && isSubdomain(lowerName(parseName(s.name)),
			    z.name) && !s.addresses.some((a) => a.source === "glue"))
				this.find("glue-missing", "error", z, `${s.name} is ` +
				    `inside ${z.text} but the referral has no glue for it`,
				    refs);

		/* The child's view: apex NS, SOA serials and DNSKEY sets. */
		const childNS = this.recsOf(z, "child", T.NS).filter((r) =>
		    (r.msg as Message).header.aa || r.transport === "doh");
		const cNS = new Map<string, Rec[]>();
		for (const r of childNS) {
			const k = JSON.stringify(rdataSet((r.msg as Message).answer
			    .filter((x) => x.type === T.NS && sameName(ownerOf(x),
			    z.name))));
			cNS.set(k, [...(cNS.get(k) ?? []), r]);
		}
		if (cNS.size > 1) {
			const parts = [...cNS].map(([k, rs]) => `${rs.length} give ` +
			    (JSON.parse(k) as string[]).join(", "));
			this.find("child-ns-disagree", "warning", z, `servers of ` +
			    `${z.text} disagree on its apex NS set: ` +
			    parts.join("; "), [...cNS.values()].flat());
		}
		const parentSet = new Set(z.servers.filter((s) => s.inParent)
		    .map((s) => s.name));
		const childSet = new Set(z.servers.filter((s) => s.inChild)
		    .map((s) => s.name));
		if (childNS.length > 0 && refs.length > 0) {
			const onlyP = [...parentSet].filter((n) => !childSet.has(n));
			const onlyC = [...childSet].filter((n) => !parentSet.has(n));
			if (onlyP.length > 0 || onlyC.length > 0) {
				const lame = onlyP.some((n) => {
					const s = z.servers.find((x) => x.name === n) as Server;
					const rs = this.recs.filter((r) => r.zone === z &&
					    r.server === n && r.role === "child");
					return s.addresses.length > 0 && rs.length > 0 &&
					    rs.every((r) => r.msg === undefined ||
					    !r.msg.header.aa);
				});
				this.find("parent-child-ns-differ", lame ? "error" :
				    "warning", z, `the referral and the apex NS set ` +
				    `differ` + (onlyP.length ? `; only the parent ` +
				    `lists ${onlyP.join(", ")}` : "") + (onlyC.length ?
				    `; only the child lists ${onlyC.join(", ")}` : "") +
				    (lame ? "; a server only the parent lists is lame" :
				    ""), [...refs, ...childNS], "RFC 1034 section 4.2.2");
			}
		}
		if (!z.partial)
			this.glueVsChild(z);
	}

	glueVsChild(z: Zone): void {
		for (const r of this.recsOf(z, "glue")) {
			const m = r.msg as Message;
			const doh = r.transport === "doh";
			if ((!m.header.aa && !doh) || (r.qtype !== T.A &&
			    r.qtype !== T.AAAA))
				continue;
			const name = nameText(r.qname);
			const s = z.servers.find((x) => x.name === name);
			if (s === undefined)
				continue;
			const fam = r.qtype === T.A ? 4 : 6;
			const glue = s.addresses.filter((a) => a.source === "glue" &&
			    a.family === fam).map((a) => a.address).sort();
			const child = m.answer.filter((x) => x.type === r.qtype &&
			    typeof x.fields?.address === "string")
			    .map((x) => String(x.fields?.address)).sort();
			for (const rr of m.answer)
				if (rr.type === T.CNAME)
					this.find("ns-is-alias", "warning", z,
					    `${name} is an alias`, [r], "RFC 2181 section 10.3");
			if (glue.length === 0 && !s.inParent)
				continue;
			if (JSON.stringify(glue) !== JSON.stringify(child))
				this.find("glue-child-differ", "warning", z, `glue for ` +
				    `${name} ${typeName(r.qtype)} is ` +
				    `${glue.join(", ") || "absent"} but ` +
				    `${z.servers.some((x) => x.name === r.server) ?
				    z.text : "its own zone"} ` +
				    `serves ${child.join(", ") || "nothing"}` +
				    (doh ? ", through 1.1.1.1" : ""), [r]);
		}
	}

	apexConsistency(z: Zone): void {
		const soa = this.recsOf(z, "child", T.SOA).filter((r) =>
		    (r.msg as Message).header.aa || r.transport === "doh");
		const serials = new Map<number, Rec[]>();
		const others = new Map<string, Rec[]>();
		for (const r of soa) {
			const rr = (r.msg as Message).answer.find((x) =>
			    x.type === T.SOA && sameName(ownerOf(x), z.name));
			if (rr?.fields === undefined)
				continue;
			const f = rr.fields;
			const serial = Number(f.serial);
			serials.set(serial, [...(serials.get(serial) ?? []), r]);
			const o = `${f.mname} ${f.rname} ${f.refresh} ${f.retry} ` +
			    `${f.expire} ${f.minimum}`;
			others.set(o, [...(others.get(o) ?? []), r]);
		}
		const list = [...serials].sort((a, b) => serialCompare(a[0], b[0]));
		const moved = serials.size > 1 && this.serialMoved(list[0][0],
		    list[list.length - 1][0]);
		if (moved)
			this.find("serial-moved", "notice", z, `the SOA serial is a ` +
			    `Unix time and went from ${list[0][0]} to ` +
			    `${list[list.length - 1][0]} during the audit, so the ` +
			    `zone was updated while it ran; that is not skew`,
			    list.flatMap((x) => x[1]), "RFC 1982");
		else if (serials.size > 1) {
			this.find("serial-skew", "warning", z, `servers give ` +
			    `different SOA serials, oldest first: ` + list.map(([s,
			    rs]) => `${s} from ${[...new Set(rs.map((r) =>
			    r.server))].join(", ")}`).join("; "),
			    list.flatMap((x) => x[1]), "RFC 1982");
		} else if (others.size > 1)
			this.find("soa-differ", "notice", z, "servers give the " +
			    "same serial with different SOA fields",
			    [...others.values()].flat());

		const keys = new Map<string, Rec[]>();
		for (const r of this.recsOf(z, "child", T.DNSKEY)) {
			const m = r.msg as Message;
			if (!m.header.aa && r.transport !== "doh")
				continue;
			const k = JSON.stringify(rdataSet(m.answer.filter((x) =>
			    x.type === T.DNSKEY)));
			keys.set(k, [...(keys.get(k) ?? []), r]);
		}
		if (keys.size > 1)
			this.find("dnskey-disagree", "error", z, `servers give ` +
			    `${keys.size} different DNSKEY RRsets`,
			    [...keys.values()].flat());

		for (const t of [T.CDS, T.CDNSKEY]) {
			const g = new Map<string, Rec[]>();
			for (const r of this.recsOf(z, "child", t)) {
				const m = r.msg as Message;
				if (!m.header.aa && r.transport !== "doh")
					continue;
				const k = JSON.stringify(rdataSet(m.answer.filter((x) =>
				    x.type === t)));
				g.set(k, [...(g.get(k) ?? []), r]);
			}
			if (g.size > 1)
				this.find("cds-disagree", "warning", z, `servers give ` +
				    `different ${typeName(t)} RRsets`,
				    [...g.values()].flat(), "RFC 7344 section 4.1");
		}

		/* RFC 2182: more than one server, and not all in one network. */
		const names = z.servers.filter((s) => s.inParent || s.inChild);
		const addrs = names.flatMap((s) => s.addresses);
		const net = (a: Addr) => {
			const b = addrBytes(a.address);
			return a.family === 4 ? `4/${b[0]}.${b[1]}.${b[2]}` :
			    `6/${hex(b.subarray(0, 6))}`;
		};
		if (names.length > 0 && names.length < 2)
			this.find("few-servers", "warning", z, `only one NS name, ` +
			    `${names[0].name}`, [], "RFC 2182 section 5");
		else if (addrs.length > 1 && new Set(addrs.map(net)).size === 1)
			this.find("few-servers", "warning", z, `every address is in ` +
			    `one IPv4 /24 or IPv6 /48`, [], "RFC 2182 section 3.1");
	}

	/*
	 * The final answer in one line, from the answer most servers gave:
	 * the records, or NXDOMAIN, or NODATA. In a secure zone, records
	 * without a signature that holds are marked, since the validation
	 * beside this line does not cover them.
	 */
	answerLine(g: Map<string, Rec[]>, z: Zone): string {
		const q = `${nameText(this.qname)} ${typeName(this.qtype)}`;
		const groups = [...g.values()].sort((a, b) => b.length - a.length);
		if (groups.length === 0)
			return `none for ${q}: ${this.stopped ?? "no server answered"}`;
		const rs = groups[0], m = rs[0].msg as Message;
		const rrs = m.answer.filter((x) => x.type !== T.RRSIG);
		const n = rs.length;
		const from = z.viaResolver ? "through 1.1.1.1" :
		    `from ${n} server address${n === 1 ? "" : "es"}`;
		const mark = (x: Record) => z.state === "secure" && !rs.every((r) =>
		    r.valid?.has(key(ownerOf(x), x.type))) ? " (not validated)" :
		    "";
		let body: string;
		if (m.rcode === 3 && rrs.length === 0)
			body = `NXDOMAIN: ${nameText(this.qname)} does not exist`;
		else if (m.rcode !== 0 && m.rcode !== 3)
			body = `${rcodeName(m.rcode)} for ${q}`;
		else if (rrs.length === 0)
			body = `NODATA: ${nameText(this.qname)} exists but has no ` +
			    `${typeName(this.qtype)}`;
		else {
			const shown = rrs.slice(0, 8).map((x) => `${x.name} ${x.ttl} ` +
			    `${typeName(x.type)} ${x.rdata}${mark(x)}`);
			body = shown.join("; ") + (rrs.length > 8 ? `; and ` +
			    `${rrs.length - 8} more` : "") + (m.rcode === 3 ?
			    `; with NXDOMAIN` + (z.state === "secure" ?
			    " (not validated)" : "") : "");
		}
		return (groups.length > 1 ? `servers disagree; the most ` +
		    `common answer, ` : "") + `${body} (${from})`;
	}

	/*
	 * Whether serials a and b (a older) both look like Unix times near
	 * now, as com.'s do, and lie no further apart than the audit has
	 * run, with five minutes for the servers to catch up.
	 */
	serialMoved(a: number, b: number): boolean {
		const now = this.t.now() / 1000;
		const near = (x: number) => Math.abs(x - now) < 366 * 86400;
		const gap = (b - a + 0x100000000) % 0x100000000;
		return near(a) && near(b) && gap <= (this.t.now() -
		    this.started) / 1000 + 300;
	}

	leaf(): void {
		const z = this.final;
		if (z === null)
			return;
		const recs = this.walkRecs(z).filter((r) =>
		    this.classify(r, z).kind === "answer");
		const g = new Map<string, Rec[]>();
		const ttls = new Map<string, Rec[]>();
		for (const r of recs) {
			const m = r.msg as Message;
			const body = JSON.stringify([rcodeName(m.rcode),
			    rdataSet(m.answer.filter((x) => x.type !== T.RRSIG))
			    .map((x) => x)]);
			g.set(body, [...(g.get(body) ?? []), r]);
			const t = JSON.stringify(m.answer.filter((x) =>
			    x.type !== T.RRSIG).map((x) => x.ttl).sort());
			ttls.set(body + t, [...(ttls.get(body + t) ?? []), r]);
			for (const rr of m.answer)
				if ((rr.type === T.CNAME || rr.type === T.DNAME) &&
				    this.qtype !== rr.type)
					this.find("cname-not-followed", "notice", z,
					    `${rr.name} is ${typeName(rr.type)} ${rr.rdata}; ` +
					    `audit that name to follow it`, [r]);
		}
		this.groups = g;
		if (g.size > 1)
			this.find("answer-disagree", "error", z, `servers give ` +
			    `${g.size} different answers to ${nameText(this.qname)} ` +
			    `${typeName(this.qtype)}`, [...g.values()].flat());
		else if (ttls.size > 1)
			this.find("ttl-disagree", "notice", z, "servers give the " +
			    "same answer with different TTLs",
			    [...ttls.values()].flat());
	}

	rootHints(): void {
		const root = this.zones[0];
		const hints = new Set(this.hints.map((h) => h.name));
		for (const r of this.recsOf(root, "child", T.NS)) {
			const ns = new Set((r.msg as Message).answer.filter((x) =>
			    x.type === T.NS).map((x) => String(x.fields?.target)
			    .toLowerCase()));
			if (ns.size > 0 && (ns.size !== hints.size ||
			    [...ns].some((n) => !hints.has(n))))
				this.find("root-hints-stale", "notice", ".",
				    `the root NS set differs from the hints of root ` +
				    `zone version ${ROOT_HINTS_VERSION}`, [r]);
			for (const rr of (r.msg as Message).additional) {
				const h = this.hints.find((x) =>
				    x.name === rr.name.toLowerCase());
				if (h && typeof rr.fields?.address === "string" &&
				    !h.addresses.includes(rr.fields.address))
					this.find("root-hints-stale", "notice", ".",
					    `${rr.name} has address ${rr.fields.address}, ` +
					    `not in the hints`, [r]);
			}
		}
	}

	/* ---- DNSSEC ---- */

	/*
	 * Check the signatures over every RRset in a response that zone z
	 * signs, with z's validated keys. Records the RRsets that held and
	 * the NSEC and NSEC3 records that can be used as proof.
	 *
	 * Given untrusted keys, those that a bogus zone publishes, it only
	 * reports what is wrong: nothing that they sign is recorded as valid.
	 */
	async checkSigs(r: Rec, z: Zone, now: number, untrusted?: DNSKEY[]):
	    Promise<void> {
		const m = r.msg;
		if (m === undefined || r.apart)
			return;
		const valid = new Map<string, number>();
		const nsec: NSEC[] = [], nsec3: NSEC3[] = [];
		if (untrusted === undefined) {
			r.valid = valid;
			r.nsec = nsec;
			r.nsec3 = nsec3;
		}
		const deeper = this.zones.filter((x) => x.parent === z);
		const sets = rrsets([...m.answer, ...m.authority]);
		const ladders = this.laddersOf(z, m);
		for (const s of sets) {
			if (!isSubdomain(s.owner, z.name))
				continue;
			const cut = deeper.find((d) => isSubdomain(s.owner, d.name));
			if (cut !== undefined) {
				/* At a cut only DS, NSEC and NSEC3 belong to z. */
				if (!sameName(s.owner, cut.name) || ![T.DS, T.NSEC]
				    .includes(s.type))
					continue;
			}
			if (s.type === T.NS && !sameName(s.owner, z.name))
				continue;	/* a delegation, never signed */
			const mine = s.sigs.filter((x) => sameName(x.sig.signer,
			    z.name));
			if (mine.length === 0) {
				if (s.sigs.length === 0 && r.transport === "tcp" &&
				    !this.servedApart(s.owner, z) &&
				    !(r.role === "glue" && this.zoneUnknown(s.owner, z)))
					this.find("do-ignored", "error", z, `no RRSIG over ` +
					    `${nameText(s.owner)} ${typeName(s.type)} from a ` +
					    `server of a signed zone`, [r]);
				continue;
			}
			let good: RRSIG | null = null;
			let bad = 0, early = 0, unsupported = 0;
			const expired: RRSIG[] = [];
			const algs = new Set<number>();
			for (const { sig } of mine) {
				const note = (x: SigResult) =>
				    this.noteSig(z, r, s, sig, x);
				const w = sigWindow(sig, now);
				if (w === null) {
					note("not-yet-valid");
					early++;
					continue;
				}
				if (w < 0) {
					note("expired");
					expired.push(sig);
					continue;
				}
				const keys = (untrusted ?? z.keys).filter((k) =>
				    k.tag === sig.keyTag &&
				    k.algorithm === sig.algorithm)
				    .slice(0, this.limits.sameTag);
				if (keys.length === 0) {
					note("no-key");
					if (!algorithmKnown(sig.algorithm))
						unsupported++;
					else
						bad++;
					continue;
				}
				const data = signedData(sig, s.owner, s.type, 1,
				    s.rrs.map((x) => x.wire as Uint8Array));
				let v: SigResult = "not-checked";
				for (const k of keys) {
					if (this.checkedEnough(z, r))
						break;
					v = await verifySig(this.cache, k, sig, data, ladders);
					if (v !== "invalid")
						break;
					z.failedChecks++;
				}
				note(v);
				if (v === "valid") {
					algs.add(sig.algorithm);
					if (good === null || sigWindow(sig, now) as number >
					    (sigWindow(good, now) as number))
						good = sig;
				} else if (v === "unsupported")
					unsupported++;
				else
					bad++;
			}
			const what = `${nameText(s.owner)} ${typeName(s.type)}`;
			if (good === null) {
				if (expired.length > 0)
					this.find("sig-expired", "error", z, `every RRSIG ` +
					    `over ${what} has expired`, [r]);
				else if (early > 0)
					this.find("sig-not-yet-valid", "error", z, `the ` +
					    `RRSIGs over ${what} are not yet valid`, [r]);
				else if (unsupported > 0 && bad === 0) {
					/* Said once, of the zone, if it is indeterminate. */
					if (z.state !== "indeterminate")
						this.find("unsupported-by-tool", "notice", z,
						    `the RRSIGs over ${what} use an algorithm ` +
						    `this tool cannot check`, [r]);
				} else
					this.find("sig-invalid", "error", z, `no RRSIG over ` +
					    `${what} verifies`, [r]);
				continue;
			}
			valid.set(key(s.owner, s.type), good.labels);
			if (bad > 0)
				this.find("sig-invalid", "warning", z, `an RRSIG over ` +
				    `${what} fails to verify, though another holds`, [r]);
			if (expired.length > 0) {
				const by = [...new Set(expired.map((x) => `by key ` +
				    `${x.keyTag} on ${isoTime(x.expiration)
				    .slice(0, 10)}`))];
				this.find("sig-expired", "warning", z, `an RRSIG over ` +
				    `${what} has expired, though another holds: ` +
				    by.slice(0, 4).join(", ") + (by.length > 4 ?
				    ` and ${by.length - 4} more` : ""), [r]);
			}
			/*
			 * Warn when less than four days are left, or a quarter of
			 * the signature's own validity if that is shorter, so that
			 * signers with short-lived signatures (Cloudflare's last
			 * about a day) are not warned about forever; and always
			 * when the signature would expire within its original TTL.
			 */
			const left = sigWindow(good, now) as number;
			const life = (good.expiration - good.inception +
			    0x100000000) % 0x100000000;
			if (left < Math.max(Math.min(this.limits.expiringSeconds,
			    life / 4), good.originalTtl))
				this.find("sig-expiring", "warning", z, `the RRSIGs ` +
				    `over ${what} expire within ` +
				    `${Math.ceil(left / 3600)} hours`, [r]);
			if (r.transport === "tcp" && s.rrs.some((x) =>
			    x.ttl > (good as RRSIG).originalTtl))
				this.find("ttl-exceeds-original", "warning", z, `${what} ` +
				    `has a TTL above the RRSIG's original TTL`, [r],
				    "RFC 4034 section 3.1.4; RFC 4035 section 5.3.3");
			const missing = [...z.algorithms].filter((a) => !algs.has(a) &&
			    !mine.some((x) => x.sig.algorithm === a));
			if (missing.length > 0)
				this.find("algorithm-incomplete", "warning", z, `${what} ` +
				    `is not signed with algorithm ${missing.join(", ")} ` +
				    `from the DNSKEY RRset`, [r],
				    "RFC 4035 section 2.2; RFC 6840 section 5.11");
			/*
			 * One expanded from a wildcard says nothing about the
			 * name it is given here, only about the wildcard.
			 */
			if (good.labels !== signedLabels(s.owner))
				continue;
			if (s.type === T.NSEC)
				for (const x of s.rrs) {
					const n = parseNSEC(s.owner, x.wire as Uint8Array);
					if (n !== null)
						nsec.push(n);
				}
			if (s.type === T.NSEC3)
				for (const x of s.rrs) {
					const n = parseNSEC3(s.owner, x.wire as Uint8Array);
					if (n !== null)
						nsec3.push(n);
				}
		}
	}

	/*
	 * Add an RRSIG to z's list. Those alike in all that is listed are one
	 * entry, whatever their octets: a zone signed as it is asked has a
	 * new ECDSA signature in every answer. One that holds over what one
	 * server sent and not over what another did is two, by its result.
	 */
	noteSig(z: Zone, r: Rec, s: Set_, sig: RRSIG, result: SigResult): void {
		const owner = nameText(s.owner), type = typeName(s.type);
		const k = [owner, type, sig.keyTag, sig.algorithm, sig.inception,
		    sig.expiration, result].join("|");
		const x = z.signatures.get(k);
		if (x !== undefined)
			x.recs.add(r);
		else if (z.signatures.size < this.limits.signatures)
			z.signatures.set(k, { owner, type, sig, result,
			    recs: new Set([r]) });
		else
			z.moreSignatures = true;
	}

	/*
	 * The signed ladders that a response's RRSIGs by algorithm 19 may
	 * share, wherever in it they are.
	 */
	laddersOf(z: Zone, m: Message): Ladders {
		return laddersIn([...m.answer, ...m.authority, ...m.additional],
		    !z.viaResolver);
	}

	/* Whether too many checks of z's signatures have failed to make more. */
	checkedEnough(z: Zone, r: Rec): boolean {
		if (z.failedChecks < this.limits.failedChecks)
			return false;
		this.find("too-many-failures", "error", z, `more than ` +
		    `${this.limits.failedChecks} checks of signatures failed, so ` +
		    `the rest were not made and count as failures`, [r]);
		return true;
	}

	async validate(): Promise<void> {
		const now = this.t.now();
		for (const z of this.zones) {
			await this.validateZone(z, now);
			/*
			 * A break in the chain is not the only fault a bogus zone
			 * can have, so its signatures are checked too, against
			 * the keys that it publishes. One with none is unsigned.
			 * So are those of a zone that could not be judged, which
			 * is signed all the same.
			 */
			const untrusted = z.state === "bogus" ||
			    z.state === "indeterminate" ? this.allKeys(z)
			    .filter((k) => (k.flags & 0x0100) && k.protocol === 3) :
			    undefined;
			if (z.state !== "secure" && !untrusted?.length)
				continue;
			for (const r of this.recs)
				if (r.zone === z && r.msg !== undefined)
					await this.checkSigs(r, z, now, untrusted);
		}
		this.leafState();
	}

	/*
	 * Whether z's servers answer for name from a zone below z that the
	 * walk did not pass through: the SOA they give for the name is
	 * owned by a name under z. Its data is then that zone's, not z's,
	 * and carries no RRSIG of z's; a0.nic.io. in nic.io., an unsigned
	 * zone that io.'s servers also serve, is the usual case.
	 */
	servedApart(name: Name, z: Zone): boolean {
		for (const r of this.recs) {
			const m = r.msg;
			if (r.zone !== z || r.role !== "glue" || r.qtype !== T.SOA ||
			    m === undefined || !m.header.aa)
				continue;
			for (const rr of [...m.answer, ...m.authority]) {
				const apex = ownerOf(rr);
				if (rr.type === T.SOA && isSubdomain(apex, z.name) &&
				    !sameName(apex, z.name) && isSubdomain(name, apex))
					return true;
			}
		}
		return false;
	}

	/*
	 * Whether nothing says which zone a name server's name is in, because
	 * no SOA query for it was answered with one. The per-address limit skipped
	 * them all for nz., whose ns1.dns.net.nz. and the rest are in an
	 * unsigned zone, so data without an RRSIG may be right.
	 */
	zoneUnknown(name: Name, z: Zone): boolean {
		return !this.recs.some((r) => r.zone === z && r.role === "glue" &&
		    r.qtype === T.SOA && r.msg?.header.aa === true &&
		    sameName(r.qname, name) && [...r.msg.answer,
		    ...r.msg.authority].some((x) => x.type === T.SOA));
	}

	/* The DS RRset for z from its parent, with the RRSIGs checked. */
	async trustedDS(z: Zone, now: number): Promise<{ ds: DS[]; seen: boolean;
	    denied: Denial | null; recs: Rec[] }> {
		const p = z.parent as Zone;
		const recs = [...this.referrals(z), ...this.recs.filter((r) =>
		    r.zone === p && r.role === "parent" && r.qtype === T.DS &&
		    sameName(r.qname, z.name) && r.msg !== undefined)];
		const ds: DS[] = [];
		let seen = false, denied: Denial | null = null;
		for (const r of recs) {
			await this.checkSigs(r, p, now);
			const m = r.msg as Message;
			const rrs = [...m.answer, ...m.authority].filter((x) =>
			    x.type === T.DS && sameName(ownerOf(x), z.name));
			if (rrs.length > 0)
				seen = true;
			for (const x of rrs) {
				const d = parseDS(x.wire as Uint8Array);
				if (d === null)
					continue;
				if (!z.dsSeen.some((y) => sameDS(y, d)))
					z.dsSeen.push(d);
				if (r.valid?.has(key(z.name, T.DS)) &&
				    !ds.some((y) => sameDS(y, d)))
					ds.push(d);
			}
			if (rrs.length === 0 && r.valid !== undefined) {
				const d = (r.nsec ?? []).length > 0 ?
				    proveNSEC(r.nsec ?? [], p.name, z.name, T.DS, "nods") :
				    (r.nsec3 ?? []).length > 0 ? await proveNSEC3(r.nsec3 ??
				    [], p.name, z.name, T.DS, "nods") : null;
				if (d !== null) {
					this.proof(p, z.name, T.DS, "nods", r, d);
					if (denied?.ok !== true)
						denied = d;
				}
			}
		}
		return { ds, seen, denied, recs };
	}

	/* What the registries say, by number. */
	get algorithms(): { [n: number]: Policy } {
		return this.registries.algorithms.policy;
	}

	get names(): { [n: number]: [string, string] } {
		return this.registries.algorithms.names;
	}

	get digests(): { [n: number]: Policy } {
		return this.registries.digests.policy;
	}

	/* The trust anchors in force at now, by their validFrom and validUntil. */
	liveAnchors(now: number): TrustAnchor[] {
		return this.anchors.filter((a) => inForce(a, now));
	}

	async validateZone(z: Zone, now: number): Promise<void> {
		let ds: DS[];
		if (z.parent === null)
			ds = this.liveAnchors(now).map((a) => ({ keyTag: a.keyTag,
			    algorithm: a.algorithm, digestType: a.digestType,
			    digest: Uint8Array.from(a.digest.match(/../g) as string[],
			    (h) => parseInt(h, 16)) }));
		else {
			const ps = z.parent.state as State;
			if (ps !== "secure") {
				z.state = ps;
				this.collectKeys(z);
				return;
			}
			const t = await this.trustedDS(z, now);
			if (t.ds.length === 0) {
				this.collectKeys(z);
				if (t.seen) {
					z.state = "bogus";
					this.find("sig-invalid", "error", z, `the DS RRset ` +
					    `for ${z.text} does not validate`, t.recs);
				} else if (t.denied?.ok)
					z.state = "insecure";
				else if (t.recs.length === 0)
					z.state = "indeterminate";
				else {
					z.state = "bogus";
					this.find("denial-invalid", "error", z, `no DS for ` +
					    `${z.text}, and no valid proof that there is ` +
					    `none: ${t.denied?.ok === false ? t.denied.why :
					    "no NSEC or NSEC3 records"}`, t.recs);
				}
				return;
			}
			ds = t.ds;
		}
		/* RFC 4035 section 5.2, with the registry deciding support. */
		const may = (p: Policy | undefined) => p !== undefined &&
		    p.use[1] !== "MUST NOT";
		const usable = ds.filter((d) =>
		    may(this.digests[d.digestType]) && may(this.algorithms[d.algorithm]));
		if (usable.length === 0) {
			z.state = "insecure";
			this.find("digest-treated-insecure", "error", z, `every DS ` +
			    `for ${z.text} uses a digest type or algorithm that the ` +
			    `registry says MUST NOT be used for validation, or does ` +
			    `not give for signing zones, so validators treat the ` +
			    `zone as unsigned`, [],
			    "RFC 4035 section 5.2; RFC 9904");
			this.collectKeys(z);
			return;
		}
		/*
		 * Whether a DS matches a key, and whether that key has a
		 * signature in date, needs no support for its algorithm.
		 */
		const checkable = usable.filter((d) =>
		    digestSupported(d.digestType));
		const owner = z.name;
		const results: { r: Rec; ok: boolean; why: string;
		    unchecked: boolean }[] = [];
		let unsupported = checkable.length === 0;
		/* Whether any DS names an algorithm that we can check. */
		let judged = false;
		for (const d of checkable)
			if (await this.cache.supports(d.algorithm))
				judged = true;
		const without: Rec[] = [];
		for (const r of this.recsOf(z, "child", T.DNSKEY)) {
			const m = r.msg as Message;
			const set = rrsets(m.answer).find((s) => s.type === T.DNSKEY &&
			    sameName(s.owner, owner));
			if (set === undefined) {
				/* An answer that there are none, not a failure. */
				if (m.rcode === 0 && (m.header.aa ||
				    z.viaResolver))
					without.push(r);
				continue;
			}
			const keys = set.rrs.map((x) => parseDNSKEY(x.wire as
			    Uint8Array)).filter((k): k is DNSKEY => k !== null);
			const ladders = this.laddersOf(z, m);
			const seps: DNSKEY[] = [];
			for (const k of keys)
				for (const d of checkable)
					if (await dsMatches(owner, d, k) && !seps.includes(k))
						seps.push(k);
			let ok = false, why = "no DNSKEY matches a DS";
			let unchecked = unsupported && checkable.length === 0;
			for (const k of seps) {
				if (k.protocol !== 3 || (k.flags & 0x0100) === 0) {
					why = `key ${k.tag} is not a zone key`;
					continue;
				}
				if (k.flags & 0x0080) {
					this.find("key-revoked", "warning", z, `key ${k.tag} ` +
					    `matches a DS but has REVOKE set`, [r],
					    "RFC 5011 section 2.1");
					continue;
				}
				for (const { sig } of set.sigs) {
					if (sig.keyTag !== k.tag || sig.algorithm !==
					    k.algorithm || !sameName(sig.signer, owner))
						continue;
					if (this.checkedEnough(z, r))
						break;
					const w = sigWindow(sig, now);
					if (w === null || w < 0) {
						why = `the RRSIG by key ${k.tag} is outside ` +
						    `its validity period`;
						continue;
					}
					const v = await verifySig(this.cache, k, sig,
					    signedData(sig, owner, T.DNSKEY, 1,
					    set.rrs.map((x) => x.wire as Uint8Array)),
					    ladders);
					if (v === "valid")
						ok = true;
					else if (v === "unsupported")
						unsupported = unchecked = true;
					else {
						z.failedChecks++;
						why = `the RRSIG by key ${k.tag} fails to verify`;
					}
				}
				if (!ok && why === "no DNSKEY matches a DS")
					why = `no valid RRSIG by key ${k.tag}`;
			}
			results.push({ r, ok, why, unchecked });
			if (ok)
				for (const k of keys)
					if ((k.flags & 0x0100) && k.protocol === 3 &&
					    !z.keys.some((y) => y.tag === k.tag &&
					    y.algorithm === k.algorithm &&
					    sameBytes(y.rdata, k.rdata)))
						z.keys.push(k);
		}
		this.collectKeys(z);
		const all = this.allKeys(z);
		for (const d of checkable) {
			let found = false;
			for (const k of all)
				if (await dsMatches(owner, d, k))
					found = true;
			if (!found)
				this.find("ds-no-key", results.some((x) => x.ok) ?
				    "notice" : "error", z, `DS ${d.keyTag} ${d.algorithm} ` +
				    `${d.digestType} matches no DNSKEY at ${z.text}`,
				    [...results.map((x) => x.r), ...without]);
		}
		/*
		 * A signature this runtime cannot check (Workers has no Ed448)
		 * is not a failure of the zone's.
		 */
		for (const x of results)
			if (!x.ok && !x.unchecked)
				this.find("dnskey-unsigned", "error", z, `the DNSKEY ` +
				    `RRset does not validate from the DS: ${x.why}`, [x.r]);
		if (results.some((x) => x.ok)) {
			z.state = "secure";
			/* The root's keys answer to trust anchors, not DS. */
			for (const k of z.parent === null ? [] : all)
				if ((k.flags & 0x0181) === 0x0101 && k.protocol === 3 &&
				    !z.dsSeen.some((d) => d.keyTag === k.tag &&
				    d.algorithm === k.algorithm))
					this.find("ksk-no-ds", "notice", z, `key ${k.tag} ` +
					    `has the SEP flag but no DS at ` +
					    `${(z.parent as Zone).text} names it; perhaps ` +
					    `it is published ahead of a rollover`,
					    results.map((x) => x.r), "RFC 6781 section 4.1.2");
		} else if (unsupported) {
			z.state = "indeterminate";
			this.find("unsupported-by-tool", "notice", z, `${z.text} ` +
			    `uses an algorithm or digest this tool cannot check`);
		} else if (results.length === 0 && without.length === 0)
			z.state = "indeterminate";
		else if (!judged) {
			/*
			 * A validator with the algorithm finds this zone bogus, and
			 * one without it takes the zone for unsigned.
			 */
			z.state = "indeterminate";
			this.find("unsupported-by-tool", "notice", z, `every DS for ` +
			    `${z.text} names an algorithm this tool cannot check; ` +
			    `a validator that cannot either should treat the zone as ` +
			    `unsigned, and one that can will find it bogus`, [],
			    "RFC 4035 section 5.2");
		} else
			/*
			 * With a DS and no DNSKEY RRset, too: RFC 4035 section 5.2
			 * takes a zone for unsigned only on proof of no DS.
			 */
			z.state = "bogus";
	}

	allKeys(z: Zone): DNSKEY[] {
		const out: DNSKEY[] = [];
		for (const r of this.recsOf(z, "child", T.DNSKEY))
			for (const x of (r.msg as Message).answer)
				if (x.type === T.DNSKEY && sameName(ownerOf(x), z.name)) {
					const k = parseDNSKEY(x.wire as Uint8Array);
					if (k !== null && !out.some((y) => sameBytes(y.rdata,
					    k.rdata)))
						out.push(k);
				}
		return out;
	}

	collectKeys(z: Zone): void {
		for (const k of this.allKeys(z))
			z.algorithms.add(k.algorithm);
	}

	leafState(): void {
		const z = this.final;
		if (z === null)
			return;
		for (const r of this.walkRecs(z)) {
			if (this.classify(r, z).kind !== "answer")
				continue;
			r.state = z.state;
		}
	}

	async leafProofs(): Promise<void> {
		const z = this.final;
		if (z === null || z.state !== "secure")
			return;
		for (const r of this.walkRecs(z)) {
			if (this.classify(r, z).kind !== "answer" ||
			    r.msg === undefined)
				continue;
			const m = r.msg;
			const sets = rrsets(m.answer);
			const at = sets.filter((s) => sameName(s.owner, this.qname));
			let d: Denial | null = null;
			/*
			 * Signatures show that records are genuine, not that they
			 * answer the question, and nothing signs the RCODE.
			 */
			const cname = at.some((s) => s.type === T.CNAME);
			const answers = cname || (m.rcode === 0 && at.some((s) =>
			    s.type === this.qtype || this.qtype === T.ANY));
			if (sets.length > 0 && !answers) {
				r.state = "bogus";
				this.find("answer-mismatch", "error", z, `the records ` +
				    `in the answer do not answer ${nameText(this.qname)} ` +
				    `${typeName(this.qtype)}` + (m.rcode === 3 ?
				    " with NXDOMAIN" : ""), [r]);
			} else if (at.length > 0) {
				const ok = at.every((s) => r.valid?.has(key(s.owner,
				    s.type)) || !isSubdomain(s.owner, z.name));
				r.state = ok ? "secure" : "bogus";
				for (const s of at) {
					const labels = r.valid?.get(key(s.owner, s.type));
					if (labels === undefined ||
					    labels === signedLabels(s.owner))
						continue;
					d = await proveWildcard(r.nsec ?? [], r.nsec3 ??
					    [], z.name, this.qname, labels);
					this.proof(z, this.qname, this.qtype,
					    "wildcard", r, d);
					if (!d.ok)
						break;
				}
			} else {
				const kind = m.rcode === 3 ? "nxdomain" : "nodata";
				d = (r.nsec ?? []).length > 0 ? proveNSEC(r.nsec ?? [],
				    z.name, this.qname, this.qtype, kind) :
				    await proveNSEC3(r.nsec3 ?? [], z.name, this.qname,
				    this.qtype, kind);
				this.proof(z, this.qname, this.qtype, kind, r, d);
				r.state = d.ok ? "secure" : "bogus";
			}
			if (d !== null && !d.ok) {
				r.state = "bogus";
				this.find("denial-invalid", "error", z, `the denial ` +
				    `proof does not hold: ${d.why}`, [r]);
			} else if (d?.ok && d.optOut && r.state === "secure") {
				/* RFC 5155 section 9.2: no AD on an opt-out proof. */
				r.state = "insecure";
				this.find("nsec3-opt-out-answer", "notice", z, `the ` +
				    `proof rests on an opt-out NSEC3 covering the next ` +
				    `closer name, which could hide an unsigned ` +
				    `delegation, so the answer is not authenticated`,
				    [r], "RFC 5155 section 9.2");
			}
		}
	}

	/* Keep a denial proof for the PROOFS section, and its complaints. */
	proof(z: Zone, qname: Name, qtype: number, kind: DenialKind, r: Rec,
	    d: Denial): void {
		this.proofs.push({ zone: z, qname, qtype, kind, rec: r, d });
		for (const why of d.ignored ?? [])
			this.find("nsec3-ignored", "warning", z, `an NSEC3 record ` +
			    `that validators must ignore: ${why}`, [r]);
	}

	/* ---- The registry ---- */

	/* An algorithm that the registry has no levels for. */
	unlisted(z: Zone, what: string, a: number): void {
		const n = this.names[a];
		if (n === undefined)
			this.find("algorithm-unassigned", "warning", z, `${what} ` +
			    `names algorithm ${a}, which is not in the registry`,
			    [], "RFC 9904");
		else
			this.find("algorithm-not-for-zones", "warning", z,
			    `${what} names algorithm ${a}, ${n[0]}, which the ` +
			    `registry does not give for signing zones`, [],
			    "RFC 9904");
	}

	/* What the registry said of each algorithm and digest type seen. */
	named(): { algorithms: object; digests: object } {
		const algs = new Set<number>(), digs = new Set<number>();
		for (const a of this.liveAnchors(this.t.now())) {
			algs.add(a.algorithm);
			digs.add(a.digestType);
		}
		for (const z of this.zones) {
			for (const k of this.allKeys(z))
				algs.add(k.algorithm);
			for (const d of z.dsSeen) {
				algs.add(d.algorithm);
				digs.add(d.digestType);
			}
			for (const s of z.signatures.values())
				algs.add(s.sig.algorithm);
		}
		const of = (from: Set<number>, f: (n: number) => object) =>
		    Object.fromEntries([...from].sort((a, b) => a - b)
		    .map((n) => [n, f(n)]));
		return {
			algorithms: of(algs, (n) => ({
				name: this.names[n]?.[0] ?? null,
				description: this.names[n]?.[1] ?? null,
				signing: this.algorithms[n]?.use[0] ?? null,
				validation: this.algorithms[n]?.use[1] ?? null })),
			digests: of(digs, (n) => ({
				name: this.digests[n]?.name ?? null,
				delegation: this.digests[n]?.use[0] ?? null,
				validation: this.digests[n]?.use[1] ?? null })),
		};
	}

	policy(): void {
		for (const z of this.zones) {
			const algs = z.algorithms;
			for (const a of algs) {
				const p = this.algorithms[a];
				if (p === undefined)
					this.unlisted(z, "DNSKEY", a);
				else if (p.use[0] === "MUST NOT")
					this.find("algorithm-must-not-sign", "warning", z,
					    `signed with ${p.name} (${a}); the registry says ` +
					    `Use for DNSSEC Signing: MUST NOT`, [], "RFC 9904");
				else if (p.use[0] === "NOT RECOMMENDED")
					this.find("algorithm-not-recommended", "warning", z,
					    `signed with ${p.name} (${a}); the registry says ` +
					    `Use for DNSSEC Signing: NOT RECOMMENDED`, [],
					    "RFC 9904");
			}
			const list = [...algs];
			if (list.length > 0 && z.dsSeen.length > 0 &&
			    list.every((a) => this.algorithms[a]?.use[1] ===
			    "MUST NOT"))
				this.find("algorithm-treated-insecure", "error", z,
				    `every algorithm in the DNSKEY RRset is Use for ` +
				    `DNSSEC Validation: MUST NOT, so validators treat ` +
				    `the zone as unsigned`, [], "RFC 9904");
			else if (list.length > 0 && list.every((a) =>
			    this.algorithms[a]?.use[1] === "MAY"))
				this.find("algorithm-validation-optional", "warning", z,
				    `every algorithm in the DNSKEY RRset is Use for ` +
				    `DNSSEC Validation: MAY, so many validators may ` +
				    `treat the zone as unsigned`, [], "RFC 9904");
			for (const d of z.dsSeen) {
				const p = this.digests[d.digestType];
				if (p === undefined)
					this.find("digest-unassigned", "warning", z, `DS ` +
					    `digest type ${d.digestType} is not in the ` +
					    `registry`, [], "RFC 9904");
				else if (p.use[0] === "MUST NOT")
					this.find("digest-must-not-delegate", "warning", z,
					    `DS ${d.keyTag} uses ${p.name} (${d.digestType}); ` +
					    `the registry says Use for DNSSEC Delegation: ` +
					    `MUST NOT`, [], "RFC 9904");
				if (this.algorithms[d.algorithm] === undefined)
					this.unlisted(z, `DS ${d.keyTag}`, d.algorithm);
			}
			/*
			 * Key sizes for the zones audited in full, not the root:
			 * every audit would otherwise say the same about it.
			 */
			const facts = new Set<string>();
			for (const k of z.parent === null || z.mode !== "full" ? [] :
			    this.allKeys(z))
				if ([5, 7, 8, 10].includes(k.algorithm)) {
					const b = rsaBits(k.key);
					if (b !== null)
						facts.add(`key ${k.tag}: ${b} bits`);
				}
			if (facts.size > 0)
				this.find("rsa-key-size", "notice", z, `RSA modulus ` +
				    `lengths: ${[...facts].join(", ")}`);
		}
		/*
		 * RFC 9276 section 3.1: iterations MUST be 0, and there
		 * SHOULD NOT be a salt. Section 3.2 lets validators treat
		 * any iterations above 0 as insecure, or fail.
		 */
		for (const r of this.recs)
			for (const n of r.nsec3 ?? []) {
				if (n.iterations > 0)
					this.find("nsec3-iterations", "warning", r.zone,
					    `NSEC3 with ${n.iterations} additional ` +
					    `iterations, where RFC 9276 says 0 MUST be used; ` +
					    `validators may treat the zone's denials as ` +
					    `insecure, or fail them`, [r],
					    "RFC 9276 sections 3.1 and 3.2");
				if (n.salt.length > 0)
					this.find("nsec3-salt", "warning", r.zone,
					    `NSEC3 with salt ${hex(n.salt).toUpperCase()}, ` +
					    `where RFC 9276 says operators SHOULD NOT use ` +
					    `one`, [r], "RFC 9276 section 3.1");
			}
		for (const r of this.recs)
			for (const n of r.nsec3 ?? [])
				if (n.flags & 1)
					this.find("nsec3-opt-out", "notice", r.zone,
					    "NSEC3 opt-out is in use", [r], "RFC 5155");
		for (const z of this.zones) {
			const rs = this.recs.filter((r) => r.zone === z &&
			    (r.nsec3 ?? []).length > 0);
			if (rs.length > 0 && rs.every((r) => (r.nsec3 ?? [])
			    .every((n) => (n.flags & 1) === 0)))
				this.find("nsec3-no-opt-out", "notice", z, "NSEC3 " +
				    "without opt-out; unless the hashing of names is " +
				    "wanted, NSEC SHOULD be used in preference to NSEC3",
				    rs, "RFC 9276 section 3.1");
		}
	}

	/*
	 * What the child's CDS and CDNSKEY ask of the parent (RFC 7344,
	 * RFC 8078), against the DS RRset the parent serves now.
	 */
	async cdsChecks(): Promise<void> {
		for (const z of this.zones) {
			const p = z.parent;
			if (p === null)
				continue;
			/* In a secure zone, a parent acts only on what validates. */
			const get = (t: number) => {
				const bad: Rec[] = [];
				for (const r of this.recsOf(z, "child", t)) {
					const m = r.msg as Message;
					if (!m.header.aa && r.transport !== "doh")
						continue;
					const rrs = m.answer.filter((x) => x.type === t &&
					    sameName(ownerOf(x), z.name));
					if (rrs.length === 0 || z.state !== "secure" ||
					    r.valid?.has(key(z.name, t)))
						return { r, rrs };
					bad.push(r);
				}
				if (bad.length > 0)
					this.find("cds-not-validated", "warning", z, `the ` +
					    `${typeName(t)} RRset does not validate, so what it ` +
					    `asks for is left out here, and ${p.text} should ` +
					    `not act on it`, bad, "RFC 7344 section 4.1");
				return null;
			};
			const cds = get(T.CDS), cdnskey = get(T.CDNSKEY);
			const cdsList = (cds?.rrs ?? []).map((x) => parseDS(x.wire as
			    Uint8Array)).filter((d): d is DS => d !== null);
			const keyList = (cdnskey?.rrs ?? []).map((x) => parseDNSKEY(
			    x.wire as Uint8Array)).filter((k): k is DNSKEY => k !== null);
			if (cdsList.length === 0 && keyList.length === 0)
				continue;
			const recs = [cds?.r, cdnskey?.r].filter((r): r is Rec =>
			    r !== undefined && (r.msg as Message).answer.length > 0);
			if (cdsList.some((d) => d.algorithm === 0) ||
			    keyList.some((k) => k.algorithm === 0)) {
				this.find("cds-delete", "notice", z, `${z.text} asks ` +
				    `${p.text} to remove its DS RRset` +
				    (p.state === "secure" && z.dsSeen.length === 0 ?
				    `, and there is none` : ""), recs,
				    "RFC 8078 section 4");
				continue;
			}
			const match = async (d: DS) => {
				for (const k of keyList)
					if (await dsMatches(z.name, d, k))
						return true;
				return false;
			};
			if (cdsList.length > 0 && keyList.length > 0) {
				let differ = false;
				for (const d of cdsList)
					if (digestSupported(d.digestType) && !await match(d))
						differ = true;
				for (const k of keyList)
					if (!cdsList.some((d) => d.keyTag === k.tag &&
					    d.algorithm === k.algorithm))
						differ = true;
				if (differ)
					this.find("cds-cdnskey-differ", "warning", z, `the CDS ` +
					    `and CDNSKEY RRsets do not match in content`, recs,
					    "RFC 7344 section 4");
			}
			/* dsSeen holds the parent's DS only where it was checked. */
			if (p.state !== "secure")
				continue;
			const tags = (ds: DS[]) => [...new Set(ds.map((d) =>
			    d.keyTag))].sort((a, b) => a - b).join(", ");
			let add: string, drop: string;
			if (cdsList.length > 0) {
				add = tags(cdsList.filter((d) => !z.dsSeen.some((y) =>
				    sameDS(y, d))));
				drop = tags(z.dsSeen.filter((d) => !cdsList.some((y) =>
				    sameDS(y, d))));
			} else {
				const unmatched: DS[] = [];
				for (const d of z.dsSeen)
					if (digestSupported(d.digestType) && !await match(d))
						unmatched.push(d);
				drop = tags(unmatched);
				add = [...new Set(keyList.filter((k) => !z.dsSeen.some((d) =>
				    d.keyTag === k.tag && d.algorithm === k.algorithm))
				    .map((k) => k.tag))].sort((a, b) => a - b).join(", ");
			}
			if (add !== "" || drop !== "")
				this.find("cds-pending", "notice", z, `${z.text}'s ` +
				    `${cdsList.length > 0 ? "CDS" : "CDNSKEY"} asks ` +
				    `${p.text} to change its DS RRset, not yet done:` +
				    (add ? ` add key ${add}` : "") + (add && drop ? ";" :
				    "") + (drop ? ` remove key ${drop}` : ""), recs,
				    "RFC 7344 section 4.1");
			/*
			 * Signed by a key the current DS names, unless this is
			 * the first DS (RFC 7344 section 4.1).
			 */
			const dsTags = new Set(z.dsSeen.map((d) => d.keyTag));
			if (z.state === "secure" && dsTags.size > 0)
				for (const [x, t] of [[cds, T.CDS], [cdnskey, T.CDNSKEY]] as
				    const) {
					if (x === null || x.rrs.length === 0)
						continue;
					const sigs = rrsets((x.r.msg as Message).answer)
					    .find((y) => y.type === t)?.sigs ?? [];
					if (!sigs.some(({ sig }) => dsTags.has(sig.keyTag) &&
					    sameName(sig.signer, z.name)))
						this.find("cds-signer", "warning", z, `the ` +
						    `${typeName(t)} RRset is not signed by a key ` +
						    `that a DS at ${p.text} names, so ${p.text} ` +
						    `should not act on it`, [x.r],
						    "RFC 7344 section 4.1");
				}
		}
	}

	/* ---- Output ---- */

	result(colo: string | undefined): AuditResult {
		const zstate = (z: Zone) => z.state ?? "indeterminate";
		const leafStates = this.final ? this.walkRecs(this.final)
		    .map((r) => r.state).filter((s): s is State => s !== undefined) :
		    [];
		const validation = leafStates.length ? worst(leafStates) :
		    this.final ? zstate(this.final) : "indeterminate";
		const skipped = [...this.budget.skipped].map(([why, n]) =>
		    `${n} queries skipped (${why})`);
		if (skipped.length > 0 || this.stopped !== null)
			this.find("budget-exhausted", "notice", ".", [
			    ...(this.stopped ? [this.stopped] : []), ...skipped]
			    .join("; "));
		const findings = [...this.findings.values()].sort((a, b) =>
		    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
		    this.zoneIndex(a.zone) - this.zoneIndex(b.zone));
		const count = (s: Severity) => findings.filter((f) =>
		    f.severity === s).length;
		return {
			query: { name: nameText(this.qname), type: typeName(this.qtype) },
			vantage: {
				...(colo ? { colo } : {}),
				started: new Date(this.started).toISOString(),
				duration_ms: this.t.now() - this.started,
			},
			budget: { queries: this.budget.used, max_queries:
			    this.budget.max, exhausted: skipped.length > 0 },
			policy: { dns_sec_alg_numbers:
			    this.registries.algorithms.updated,
			    ds_rr_types: this.registries.digests.updated,
			    /* When each was fetched; null for a compiled copy. */
			    fetched: { algorithms:
			    this.registries.algorithms.fetched,
			    digests: this.registries.digests.fetched,
			    trust_anchors: this.registries.anchors.fetched },
			    root_hints: ROOT_HINTS_VERSION,
			    trust_anchors: this.liveAnchors(this.t.now()).map((a) =>
			    a.keyTag), ...this.named() },
			summary: { validation, answer: this.answer ||
			    `none for ${nameText(this.qname)} ` +
			    `${typeName(this.qtype)}: ${this.stopped ??
			    "the walk did not reach a zone that answers"}`,
			    errors: count("error"), warnings: count("warning"),
			    notices: count("notice") },
			findings,
			proofs: this.proofList(),
			zones: this.zones.map((z) => ({
				zone: z.text,
				parent: z.parent?.text ?? null,
				mode: z.mode,
				validation: zstate(z),
				...(z.viaResolver ? { via_resolver: true } : {}),
				...(z.hidden ? { hidden_cut: true } : {}),
				servers: z.servers.map((s) => ({
					name: s.name, in_parent: s.inParent,
					in_child: s.inChild,
					addresses: s.addresses.map((a) => ({
						address: a.address, source: a.source,
						reach: a.reach,
					})),
				})),
				ds: z.dsSeen.map((d) => ({ key_tag: d.keyTag,
				    algorithm: d.algorithm, digest_type: d.digestType })),
				dnskey: this.allKeys(z).map((k) => ({ key_tag: k.tag,
				    algorithm: k.algorithm, flags: k.flags })),
				signatures: [...z.signatures.values()].map((x) => ({
					owner: x.owner, type: x.type,
					key_tag: x.sig.keyTag, algorithm: x.sig.algorithm,
					inception: isoTime(x.sig.inception),
					expiration: isoTime(x.sig.expiration),
					result: x.result,
					responses: [...new Set([...x.recs].map((r) =>
					    r.response).filter((i) => i !== undefined))],
				})),
				...(z.moreSignatures ? { more_signatures: true } : {}),
			})),
			queries: this.recs.map((r) => ({
				/* The walk query through 1.1.1.1 is not the parent's. */
				id: r.id, zone: r.zone.text, role: r.transport === "doh" &&
				    r.role === "parent" ? "resolver" : r.role,
				server: r.server,
				address: r.address, transport: r.transport,
				qname: nameText(r.qname), qtype: typeName(r.qtype),
				...(r.msg ? { rcode: rcodeName(r.msg.rcode),
				    flags: flagList(r.msg) } : {}),
				...(r.msg && nsidText(r.msg) !== undefined ?
				    { nsid: nsidText(r.msg) } : {}),
				...(r.rttMs !== undefined ? { rtt_ms: r.rttMs } : {}),
				...(r.response ? { response: r.response } : {}),
				...(r.error ? { error: r.error } : {}),
				...(r.skipped ? { skipped: r.skipped } : {}),
			})),
			...this.evidence(),
		};
	}

	/* The responses, as many as fit. */
	evidence(): Pick<AuditResult, "responses" | "responses_left_out"> {
		let size = 0, n = 0;
		for (const [, r] of this.responseList) {
			size += JSON.stringify(r).length;
			if (size > this.limits.evidenceChars)
				break;
			n++;
		}
		const left = this.responseList.length - n;
		return { responses: Object.fromEntries(
		    this.responseList.slice(0, n)),
		    ...(left > 0 ? { responses_left_out: left } : {}) };
	}

	/*
	 * Each distinct denial proof, step by step: what it is about, the
	 * NSEC3 hash of each name, and the record that matches or covers
	 * it. Servers that sent the same proof share one entry.
	 */
	proofList(): Proof[] {
		const out = new Map<string, Proof>();
		for (const p of this.proofs) {
			const d = p.d;
			const n3 = d.params !== undefined;
			const e: Proof = {
				zone: p.zone.text,
				qname: nameText(p.qname),
				qtype: typeName(p.qtype),
				claim: p.kind,
				method: n3 ? "NSEC3" : "NSEC",
				...(d.params ? { parameters: { algorithm: 1,
				    iterations: d.params.iterations,
				    salt: d.params.salt.length ?
				    hex(d.params.salt).toUpperCase() : "-" } } : {}),
				result: !d.ok ? "fails" : d.optOut ? "holds, opt-out" :
				    "holds",
				...(d.ok ? { how: d.how } : { why: d.why }),
				steps: d.steps.map((x) => stepJSON(x)),
				...(d.ignored ? { ignored: d.ignored } : {}),
				responses: [],
			};
			const k = JSON.stringify(e);
			const f = out.get(k) ?? e;
			if (!f.responses.includes(p.rec.id))
				f.responses.push(p.rec.id);
			out.set(k, f);
		}
		return [...out.values()];
	}

	zoneIndex(text: string): number {
		const i = this.zones.findIndex((z) => z.text === text);
		return i < 0 ? -1 : i;
	}
}

export interface Proof {
	zone: string;
	qname: string;
	qtype: string;
	claim: DenialKind;
	method: "NSEC" | "NSEC3";
	parameters?: { algorithm: number; iterations: number; salt: string };
	result: "holds" | "holds, opt-out" | "fails";
	how?: string;
	why?: string;
	steps: { role: string; name: string; hash?: string; relation: string;
	    record?: string; needs?: string; ok: boolean }[];
	ignored?: string[];
	responses: string[];
}

/* " A NS SOA", with the space, or nothing. No real name has so many. */
function typeList(types: TypeMap): string {
	const max = 200, list = types.first(max + 1);
	return list.slice(0, max).map((t) => ` ${typeName(t)}`).join("") +
	    (list.length > max ? " and more" : "");
}

/* The record a step rests on, in presentation format. */
function stepJSON(x: Step): Proof["steps"][number] {
	let record: string | undefined;
	if (x.nsec3) {
		const n = x.nsec3;
		record = `${base32hex(n.hash)}.${nameText(n.owner.slice(1))
		    .replace(/^\.$/, "")} NSEC3 ${n.algorithm} ${n.flags} ` +
		    `${n.iterations} ${n.salt.length ? hex(n.salt)
		    .toUpperCase() : "-"} ${base32hex(n.next)}` +
		    typeList(n.types) +
		    (x.relation === "covers" && (n.flags & 1) ? " (opt-out)" : "");
	} else if (x.nsec)
		record = `${nameText(x.nsec.owner)} NSEC ` +
		    `${nameText(x.nsec.next)}` + typeList(x.nsec.types);
	return {
		role: x.role, name: nameText(x.name),
		...(x.hash ? { hash: base32hex(x.hash) } : {}),
		relation: x.relation,
		...(record ? { record } : {}),
		...(x.check ? { needs: x.check } : {}),
		ok: x.ok,
	};
}

const CLAIMS: { [k in DenialKind]: (q: string, t: string) => string } = {
	nxdomain: (q) => `${q} does not exist`,
	nodata: (q, t) => `${q} has no ${t}`,
	nods: (q) => `${q} is an unsigned delegation, with no DS`,
	wildcard: (q, t) => `${q} ${t} was expanded from a wildcard, and ` +
	    `${q} itself does not exist`,
};

function sameDS(a: DS, b: DS): boolean {
	return a.keyTag === b.keyTag && a.algorithm === b.algorithm &&
	    a.digestType === b.digestType && sameBytes(a.digest, b.digest);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
	return a.length === b.length && a.every((x, i) => x === b[i]);
}

export interface AuditResult {
	query: { name: string; type: string };
	vantage: { colo?: string; started: string; duration_ms: number };
	budget: { queries: number; max_queries: number; exhausted: boolean };
	policy: { [k: string]: unknown };
	summary: { validation: State; answer: string; errors: number;
	    warnings: number; notices: number };
	findings: Finding[];
	proofs: Proof[];
	zones: unknown[];
	queries: { [k: string]: unknown }[];
	responses: { [k: string]: unknown };
	/* How many more there were than would fit. */
	responses_left_out?: number;
	/* Set when the evidence was cut down to what is cited. */
	omitted?: { queries: number; responses: number };
}

/*
 * The result without the evidence nobody cites: only the queries named
 * by a finding or a proof, and no responses, nor which of them held
 * each signature. A full audit runs to
 * 200,000 characters, past what an agent's client will take.
 */
export function compact(r: AuditResult): AuditResult {
	const cited = new Set<string>([...r.findings.flatMap((f) => f.evidence),
	    ...r.proofs.flatMap((p) => p.responses)]);
	const queries = r.queries.filter((q) => cited.has(String(q.id)));
	const { responses_left_out: left = 0, ...rest } = r;
	const zones = (rest.zones as { signatures: { responses?: string[] }[] }[])
	    .map((z) => ({ ...z, signatures: z.signatures.map(
	    ({ responses: _, ...s }) => s) }));
	return { ...rest, zones, queries, responses: {}, omitted: {
	    queries: r.queries.length - queries.length,
	    responses: Object.keys(r.responses).length + left } };
}

function int(v: unknown, name: string, dflt: number, max: number): number {
	if (v === undefined || v === null)
		return dflt;
	if (typeof v !== "number" || !Number.isInteger(v) || v < 1)
		throw new DnsInputError(`${name} must be a positive integer`);
	if (v > max)
		throw new DnsInputError(`${name} may be at most ${max}`);
	return v;
}

/*
 * The arguments, checked, so that a caller can refuse bad ones before
 * spending anything on them. Throws DnsInputError.
 */
export function auditArgs(args: AuditArgs,
    limits: typeof LIMITS = LIMITS) {
	if (typeof args.name !== "string")
		throw new DnsInputError("name is required");
	const qname = parseName(args.name);
	const typeArg = args.type ?? "A";
	if (typeof typeArg !== "string")
		throw new DnsInputError("type must be a string");
	const qtype = typeNumber(typeArg);
	if (qtype === undefined)
		throw new DnsInputError(`unknown type ${typeArg}`);
	/*
	 * Not a type that a zone holds (RFC 6895 section 3.1), nor RRSIG, which
	 * nothing signs, so that there would be nothing to validate.
	 */
	if (qtype === 0 || qtype === T.OPT || qtype === T.RRSIG ||
	    qtype >= 128 && qtype <= 255)
		throw new DnsInputError(`${typeArg} cannot be audited`);
	if (args.thorough !== undefined && typeof args.thorough !== "boolean")
		throw new DnsInputError("thorough must be true or false");
	let families = new Set<4 | 6>([4, 6]);
	if (args.families !== undefined) {
		if (!Array.isArray(args.families) || args.families.length === 0 ||
		    args.families.some((f) => f !== "ipv4" && f !== "ipv6"))
			throw new DnsInputError(
			    "families must be a list of ipv4 and ipv6");
		families = new Set(args.families.map((f) => f === "ipv4" ? 4 : 6));
	}
	const maxQueries = int(args.max_queries, "max_queries", limits.queries,
	    limits.queriesMax);
	const timeMs = int(args.time_limit_ms, "time_limit_ms", limits.timeMs,
	    limits.timeMaxMs);
	return { qname, qtype, thorough: args.thorough === true, families,
	    maxQueries, timeMs };
}

export async function runAudit(t: Transport, args: AuditArgs,
    opts: AuditOptions = {}): Promise<AuditResult> {
	const limits = { ...LIMITS, ...opts.limits };
	const { qname, qtype, thorough, families, maxQueries, timeMs } =
	    auditArgs(args, limits);
	const a = new Audit(t, qname, qtype, thorough, families,
	    limits, maxQueries, timeMs);
	if (opts.hints)
		a.hints = opts.hints;
	if (opts.registries) {
		a.registries = opts.registries;
		a.anchors = opts.registries.anchors.anchors;
	}
	if (opts.anchors)
		a.anchors = opts.anchors;
	await a.walk();
	a.reachability();
	a.lameness();
	a.rootHints();
	for (const z of a.zones) {
		a.delegation(z);
		a.apexConsistency(z);
	}
	a.leaf();
	await a.validate();
	await a.leafProofs();
	if (a.final !== null)
		a.answer = shorten(a.answerLine(a.groups, a.final),
		    limits.findingChars);
	a.policy();
	await a.cdsChecks();
	return a.result(opts.colo);
}

/* The result as text: summary, findings, zones, queries, responses. */
export function auditText(r: AuditResult): string {
	const out: string[] = [];
	const p = r.policy;
	out.push(`; korimako dns_audit ${r.query.name} ${r.query.type}`);
	out.push(`; ${r.vantage.colo ? `from ${r.vantage.colo}, ` : ""}` +
	    `${r.vantage.started}, ${r.vantage.duration_ms} ms, ` +
	    `${r.budget.queries} of ${r.budget.max_queries} queries`);
	out.push(`; registry snapshot: algorithms ${p.dns_sec_alg_numbers}, ` +
	    `digests ${p.ds_rr_types}; root hints ${p.root_hints}; ` +
	    `trust anchors ${(p.trust_anchors as number[]).join(" ")}`);
	const s = r.summary;
	out.push(`;; SUMMARY: ${s.validation}; ${s.errors} errors, ` +
	    `${s.warnings} warnings, ${s.notices} notices`);
	out.push(`;; ANSWER: ${s.answer}`, "");
	out.push(";; FINDINGS");
	if (r.findings.length === 0)
		out.push("; none");
	for (const f of r.findings) {
		out.push(`${f.severity.padEnd(8)}${f.code} ${f.zone}: ${f.message}` +
		    (f.reference ? ` (${f.reference})` : ""));
		if (f.servers.length > 0)
			out.push(`        servers: ${f.servers.map((x) =>
			    `${x.name} ${x.address}`).join(", ")}`);
		if (f.evidence.length > 0)
			out.push(`        evidence: ${f.evidence.join(" ")}`);
	}
	out.push("", ";; PROOFS");
	if (r.proofs.length === 0)
		out.push("; none");
	for (const p of r.proofs) {
		const par = p.parameters ? `, SHA-1, ${p.parameters.iterations} ` +
		    `iterations, salt ${p.parameters.salt}` : "";
		out.push(`${p.zone}: ${CLAIMS[p.claim](p.qname, p.qtype)}; ` +
		    `${p.method}${par}; ${p.result === "fails" ?
		    `fails: ${p.why}` : `${p.result}: ${p.how}`} ` +
		    `[${p.responses.join(" ")}]`);
		for (const x of p.steps) {
			const what = x.record ? `${x.relation === "covers" ?
			    "covered by" : "matched by"} ${x.record}` : x.relation;
			out.push(`  ${x.ok ? "ok " : "NO "} ${x.role}: ${x.name}` +
			    (x.hash ? ` (hash ${x.hash})` : "") + ` ${what}` +
			    (x.needs ? `; needs ${x.needs}` : ""));
		}
		for (const i of p.ignored ?? [])
			out.push(`  ignored ${i}`);
	}
	out.push("", ";; ZONES");
	for (const z of r.zones as {
		zone: string; parent: string | null; mode: string;
		validation: string; via_resolver?: boolean; hidden_cut?: boolean;
		servers: { name: string; in_parent: boolean; in_child: boolean;
		    addresses: { address: string; source: string;
		    reach: string }[] }[];
		ds: { key_tag: number; algorithm: number; digest_type: number }[];
		dnskey: { key_tag: number; algorithm: number; flags: number }[];
		signatures: { type: string; key_tag: number; result: string }[];
		more_signatures?: boolean;
	}[]) {
		out.push(`${z.zone} (${z.parent ? `parent ${z.parent}, ` : ""}` +
		    `${z.mode}, ${z.validation}` +
		    `${z.via_resolver ? ", via resolver" : ""}` +
		    `${z.hidden_cut ? ", hidden cut" : ""})`);
		for (const sv of z.servers) {
			const side = [sv.in_parent ? "parent" : "",
			    sv.in_child ? "child" : ""].filter((x) => x).join("+") ||
			    "-";
			out.push(`  ${sv.name} [${side}] ` + (sv.addresses.map((a) =>
			    `${a.address} (${a.source}, ${a.reach})`).join(", ") ||
			    "no address"));
		}
		if (z.ds.length > 0)
			out.push(`  DS: ${z.ds.map((d) => `${d.key_tag} ` +
			    `${d.algorithm} ${d.digest_type}`).join(", ")}`);
		if (z.dnskey.length > 0)
			out.push(`  DNSKEY: ${z.dnskey.map((k) => `${k.key_tag} ` +
			    `${k.algorithm} ${k.flags}`).join(", ")}`);
		const by = new Map<string, Set<string>>();
		for (const x of z.signatures) {
			const k = `${x.key_tag} ${x.result} over `;
			by.set(k, (by.get(k) ?? new Set()).add(x.type));
		}
		if (by.size > 0)
			out.push(`  RRSIG: ${[...by].map(([k, types]) =>
			    k + [...types].join(" ")).join(", ")}` +
			    (z.more_signatures ? ", and more" : ""));
	}
	out.push("", `;; QUERIES${r.omitted ? ", those cited" : ""}: id zone ` +
	    "role server address qname qtype rcode flags nsid ms response");
	for (const q of r.queries)
		out.push([q.id, q.zone, q.role, q.server, q.address, q.qname,
		    q.qtype, q.rcode ?? "-", (q.flags as string[] | undefined)
		    ?.join(",") || "-", q.nsid ?? "-", q.rtt_ms ?? "-",
		    q.response ?? (q.error ? `error: ${q.error}` : q.skipped ?
		    `skipped: ${q.skipped}` : "-")].join(" "));
	if (r.omitted) {
		out.push("", `; ${r.omitted.queries} other queries and ` +
		    `${r.omitted.responses} responses left out; audit again with ` +
		    `evidence true to see them all`);
		return out.join("\n") + "\n";
	}
	out.push("", ";; RESPONSES");
	for (const [id, v] of Object.entries(r.responses)) {
		const x = v as { rcode: string; flags: string[]; answer: string[];
		    authority: string[]; additional: string[]; edns: boolean };
		out.push(`${id}: ${x.rcode} ${x.flags.join(" ")}` +
		    (x.edns ? "" : " (no EDNS)"));
		for (const [n, sec] of [["ANSWER", x.answer],
		    ["AUTHORITY", x.authority], ["ADDITIONAL", x.additional]] as
		    const)
			for (const l of sec)
				out.push(`  ${n.padEnd(10)} ${l}`);
	}
	if (r.responses_left_out)
		out.push(`; ${r.responses_left_out} more responses left out: ` +
		    "too long to show");
	return out.join("\n") + "\n";
}
