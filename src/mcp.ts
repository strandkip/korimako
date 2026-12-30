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
 * The MCP server: JSON-RPC 2.0 over the Streamable HTTP transport,
 * stateless, answering every POST with a single JSON body. No sessions,
 * no server-sent events, no state kept between requests.
 */

import type { Grant } from "./allowance.ts";
import { LIMITS, auditArgs, auditText, compact, runAudit } from "./audit.ts";
import { MANY, TRANSFER, TRANSFERS_PER_HOUR, TRANSFERS_PER_MINUTE } from
    "./limits.ts";
import { manyArgs, renderMany, runMany } from "./many.ts";
import { digText } from "./present.ts";
import {
	RESOLVERS, type Transport, runQuery, toJSON, toWire,
} from "./query.ts";
import { renderTransfer, runTransfer, transferArgs } from "./transfer.ts";
import type { Registries } from "./iana.ts";
import { DEFAULT_ALGORITHM, TSIG_ALGORITHMS } from "./tsig.ts";
import { DnsInputError, DnsParseError } from "./wire.ts";

export const VERSION = "0.1.0";

export const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26",
    "2024-11-05"];

const INSTRUCTIONS = "korimako makes DNS queries on your behalf, for " +
    "when you cannot send DNS packets yourself. Use dns_query as you " +
    "would use dig. By default it asks a public validating resolver " +
    "over DoH, so the AD flag in the answer means the resolver " +
    "validated it with DNSSEC; give server to ask a particular name " +
    "server directly over TCP instead. When you have a list of names " +
    "to look up, use dns_query_many once rather than dns_query for " +
    "each. Use dns_audit to check a " +
    "delegation from the root down: it asks every authoritative " +
    "server at every address, validates DNSSEC, and lists what is " +
    "broken or inconsistent. Use dns_transfer to transfer a whole zone " +
    "(AXFR) from a server that allows it, with a TSIG key if it needs one.";

export const TOOLS = [
	{
		name: "dns_query",
		title: "DNS query",
		description: "Make one DNS query, like dig, and return the " +
		    "complete response: header flags (aa tc rd ra ad cd), " +
		    "the RCODE including extended RCODEs, the EDNS OPT " +
		    "record and its options (NSID, EDE, cookies), and the " +
		    "answer, authority and additional sections with TTLs. " +
		    "Without server, the query goes over DNS-over-HTTPS to a " +
		    "public validating resolver (Cloudflare by default). " +
		    "With server, it goes straight to that server, over TCP " +
		    "port 53 by default, or over DoT or DoH with transport. " +
		    "Set " +
		    "dnssec to get RRSIG and other DNSSEC records (the DO " +
		    "bit). For a zone transfer, use dns_transfer.",
		inputSchema: {
			type: "object",
			properties: {
				name: { type: "string", description:
				    "The domain name to query, e.g. example.com. " +
				    "IDNs are converted to A-labels; \\. and " +
				    "\\DDD escapes are understood." },
				type: { type: "string", description:
				    "The RR type: a mnemonic such as A, AAAA, " +
				    "MX, TXT, NS, SOA, DS, DNSKEY, HTTPS, or " +
				    "TYPEnnn. Defaults to A." },
				class: { type: "string", description:
				    "The class: IN (default), CH, HS, or CLASSnnn. " +
				    "CH with type TXT reaches id.server and " +
				    "version.bind." },
				resolver: { type: "string",
				    enum: Object.keys(RESOLVERS),
				    description: "Which public resolver to ask " +
				    "over DoH. Defaults to cloudflare. Cannot be " +
				    "combined with server." },
				server: { type: "string", description:
				    "A name server to ask directly over TCP, by " +
				    "IPv4 or IPv6 address or by name, like dig's " +
				    "@server. Cloudflare's own addresses, " +
				    "including the name servers of zones hosted " +
				    "on Cloudflare (*.ns.cloudflare.com), cannot " +
				    "be reached this way." },
				transport: { type: "string",
				    enum: ["tcp", "tls", "https"], description:
				    "How to reach server: tcp (default; port 53), " +
				    "tls for DNS over TLS (RFC 7858; port 853, " +
				    "and the certificate must match server), or " +
				    "https for DoH (RFC 8484), where server is a " +
				    "URL such as https://dns.example/dns-query, " +
				    "or a host name that gets /dns-query." },
				port: { type: "integer", description:
				    "The port for server over tcp or tls: 53 or " +
				    "853 by default, or from 1024 to 65535." },
				dnssec: { type: "boolean", description:
				    "Set the DO bit to ask for DNSSEC records. " +
				    "Default false." },
				cd: { type: "boolean", description:
				    "Set CD (checking disabled), so a validating " +
				    "resolver returns data even if validation " +
				    "fails. Default false." },
				rd: { type: "boolean", description:
				    "Set RD (recursion desired). Default true." },
				edns: { type: "boolean", description:
				    "Include an EDNS OPT record (UDP size 1232). " +
				    "Default true." },
				nsid: { type: "boolean", description:
				    "Ask for the server's NSID. Default false." },
				format: { type: "string", enum: ["dig", "json", "wire"],
				    description: "dig (default) for dig-style " +
				    "text, json for the same response as " +
				    "structured JSON, with per-type fields such " +
				    "as TXT strings, DNSKEY key tags and RRSIG " +
				    "times. wire is for programs with their own " +
				    "DNS code: JSON with the query and the " +
				    "response as sent and received, in base64 " +
				    "(wire.query and wire.response), and no " +
				    "decoded sections." },
			},
			required: ["name"],
			additionalProperties: false,
		},
		annotations: {
			title: "DNS query",
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: true,
		},
	},
	{
		name: "dns_query_many",
		title: "DNS queries for a list of names",
		description: "Look up a list of names in one call: every name " +
		    "for every type given, asked of a public validating " +
		    `resolver over DoH, up to ${MANY.questions} questions ` +
		    "(names times types). Use it instead of calling dns_query " +
		    "many times. The answer gives each question's RCODE, " +
		    "whether AD was set, any Extended DNS Error, and the " +
		    "answer records with TTLs; use dns_query to see a whole " +
		    "message. A list usually takes a few seconds. Limits: " +
		    `${MANY.perMinute} questions a minute per client address, ` +
		    "which claude.ai's users share, and " +
		    `${MANY.perHour} an hour for the whole service. If a limit ` +
		    "stops it early you still get the answers so far: the " +
		    "first lines say how many are left, how many seconds to " +
		    "wait and about how long the rest will take, and the end " +
		    "gives the arguments for the next call.",
		inputSchema: {
			type: "object",
			properties: {
				names: { type: "array", items: { type: "string" },
				    minItems: 1, description:
				    "The names to look up. Duplicates are asked " +
				    "once. IDNs are converted to A-labels." },
				types: { type: "array", items: { type: "string" },
				    minItems: 1, description:
				    "The RR types to ask for at each name, as for " +
				    "dns_query. Defaults to A alone." },
				resolver: { type: "string",
				    enum: Object.keys(RESOLVERS), description:
				    "Which public resolver to ask. Defaults to " +
				    "cloudflare. To ask a server of your own " +
				    "choosing, use dns_query." },
				dnssec: { type: "boolean", description:
				    "Set the DO bit, to get RRSIG records too. " +
				    "Default false." },
				cd: { type: "boolean", description:
				    "Set CD (checking disabled). Default false." },
				format: { type: "string", enum: ["text", "json"],
				    description: "text (default) or json." },
			},
			required: ["names"],
			additionalProperties: false,
		},
		annotations: {
			title: "DNS queries for a list of names",
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: true,
		},
	},
	{
		name: "dns_audit",
		title: "DNS delegation audit",
		description: "Audit the delegation chain of a name, from the " +
		    "root down, the way a careful DNS operator would. At each " +
		    "zone cut it asks every parent and child name server, at " +
		    "every address, over TCP: the referral (NS, glue, DS) " +
		    "and the child's apex (SOA, NS, DNSKEY, CDS, CDNSKEY). " +
		    "It compares them, validates DNSSEC from the root trust " +
		    "anchor (DS against DNSKEY, RRSIGs, validity windows, NSEC " +
		    "and NSEC3 proofs), checks algorithms and digest types " +
		    "against the IANA registries (RFC 9904), and compares the " +
		    "final answer across the authoritative servers. It " +
		    "returns a summary with the validation state and a " +
		    "one-line answer, then findings, each with a severity " +
		    "(error, warning, " +
		    "notice), the servers involved and the query ids it rests " +
		    "on; then each denial-of-existence proof step by step " +
		    "(closest encloser, next closer name, wildcard, and the " +
		    "NSEC or NSEC3 record that matches or covers each); then " +
		    "the zones, each with its keys, its signatures and whether " +
		    "they hold, and the queries the findings cite. With " +
		    "evidence set, every query and every distinct response " +
		    "follows, which can run to 200,000 characters. The final zone and its parent are audited at " +
		    "every address; the cuts above are sampled unless " +
		    "thorough is set. Servers on Cloudflare's own addresses " +
		    "cannot be reached from here; those zones are read " +
		    "through 1.1.1.1 and marked as not authoritative. One " +
		    "vantage point, TCP only.",
		inputSchema: {
			type: "object",
			properties: {
				name: { type: "string", description:
				    "The name to audit, e.g. www.example.com." },
				type: { type: "string", description:
				    "The type asked for at the end of the walk. " +
				    "Defaults to A." },
				thorough: { type: "boolean", description:
				    "Audit every zone cut at every address, not " +
				    "only the last two. Default false." },
				families: { type: "array", items: { type: "string",
				    enum: ["ipv4", "ipv6"] }, description:
				    "Address families to use. Default both." },
				max_queries: { type: "integer", description:
				    `Query budget, default ${LIMITS.queries}, at ` +
				    `most ${LIMITS.queriesMax}.` },
				time_limit_ms: { type: "integer", description:
				    `Time budget in ms, default ${LIMITS.timeMs}, ` +
				    `at most ${LIMITS.timeMaxMs}.` },
				evidence: { type: "boolean", description:
				    "Include every query and every distinct " +
				    "response, not only the queries findings " +
				    "cite. Default false." },
				format: { type: "string", enum: ["text", "json"],
				    description: "text (default) or json." },
			},
			required: ["name"],
			additionalProperties: false,
		},
		annotations: {
			title: "DNS delegation audit",
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: true,
		},
	},
	{
		name: "dns_transfer",
		title: "DNS zone transfer",
		description: "Transfer a zone from a name server with AXFR " +
		    "(RFC 5936), over TCP, like dig AXFR. Give zone and " +
		    "server. If the server wants a TSIG signature (RFC 8945), " +
		    "give key_name, secret and algorithm too: the query is " +
		    "signed, the answer's signatures are checked, and no " +
		    "record is shown that they do not cover. A refusal is " +
		    "reported with its RCODE and any TSIG or Extended DNS " +
		    "Error. The answer starts with whether the transfer is " +
		    "complete, the SOA serial and the number of records of " +
		    "each type, then gives the records as a master file, up " +
		    `to ${TRANSFER.chars} characters by default; types shows ` +
		    "only some types, and offset carries on from an earlier " +
		    `call. Limits: ${TRANSFER.octets / 1048576} MB and ` +
		    `${TRANSFER.timeMs / 1000} s for each transfer, ` +
		    `${TRANSFERS_PER_MINUTE} transfers a minute per client ` +
		    `address, and ${TRANSFERS_PER_HOUR} an hour for the whole ` +
		    "service. Servers on Cloudflare's own addresses cannot be " +
		    "reached. IXFR and transfers over TLS are not supported.",
		inputSchema: {
			type: "object",
			properties: {
				zone: { type: "string", description:
				    "The zone to transfer, e.g. example.com." },
				server: { type: "string", description:
				    "The name server to ask, by IPv4 or IPv6 " +
				    "address or by name. A name's first address " +
				    "is used." },
				port: { type: "integer", description:
				    "The port: 53 by default, or from 1024 to " +
				    "65535." },
				key_name: { type: "string", description:
				    "The TSIG key's name, exactly as the server " +
				    "has it. Needed with secret." },
				secret: { type: "string", description:
				    "The TSIG key's secret, in base64. It is used " +
				    "for this call and not kept or logged, but it " +
				    "passes through korimako and stays in your " +
				    "conversation, so use a key that allows " +
				    "transfers and nothing else. Do not ask " +
				    "a person for a secret they have not offered." },
				algorithm: { type: "string", enum: TSIG_ALGORITHMS,
				    description: "The TSIG key's algorithm. " +
				    `Defaults to ${DEFAULT_ALGORITHM}.` },
				types: { type: "array", items: { type: "string" },
				    minItems: 1, description:
				    "Show only records of these types, e.g. " +
				    "[\"NS\", \"DS\"]. The whole zone is still " +
				    "transferred and counted. Default all." },
				offset: { type: "integer", minimum: 0, description:
				    "How many records to pass over before the " +
				    "first one shown, as an earlier answer " +
				    "said. Default 0." },
				max_chars: { type: "integer", minimum: 1,
				    maximum: TRANSFER.charsMax, description:
				    "The most characters of records to return. " +
				    `Default ${TRANSFER.chars}. More is for ` +
				    "programs that call korimako themselves." },
				edns: { type: "boolean", description:
				    "Include an EDNS OPT record, so that a " +
				    "refusal can be explained. Default true; try " +
				    "false if the server answers FORMERR." },
				format: { type: "string", enum: ["text", "json"],
				    description: "text (default) or json." },
			},
			required: ["zone", "server"],
			additionalProperties: false,
		},
		annotations: {
			title: "DNS zone transfer",
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: true,
		},
	},
];

/* What a tools/call needs from the Worker beyond the network. */
export interface CallContext {
	colo?: string;
	/* Returns an error message if this audit may not run now. */
	admitAudit?: () => Promise<string | null>;
	/* The same for a zone transfer. */
	admitTransfer?: () => Promise<string | null>;
	/* IANA's registries as last fetched, if they can be had. */
	registries?: () => Promise<Registries | undefined>;
	/*
	 * Asks to send this many questions. Returns how many may go, or an
	 * error message.
	 */
	admitMany?: (want: number) => Promise<Grant | string>;
	/* Returns n questions granted at the time taken, but not asked. */
	giveBack?: (taken: number, n: number) => Promise<void>;
}

type Id = string | number | null;

interface Rpc {
	jsonrpc: "2.0";
	id?: Id;
	method?: string;
	params?: unknown;
}

function error(id: Id, code: number, message: string) {
	return { jsonrpc: "2.0", id, error: { code, message } };
}

function result(id: Id, r: unknown) {
	return { jsonrpc: "2.0", id, result: r };
}

function isObject(v: unknown): v is { [k: string]: unknown } {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

async function callTool(t: Transport, params: unknown,
    ctx: CallContext) {
	if (!isObject(params) || typeof params.name !== "string")
		throw new RpcError(-32602, "tools/call needs a tool name");
	const tool = TOOLS.find((x) => x.name === params.name);
	if (tool === undefined)
		throw new RpcError(-32602, `unknown tool ${params.name}`);
	const args = params.arguments ?? {};
	if (!isObject(args))
		throw new RpcError(-32602, "arguments must be an object");
	const known = Object.keys(tool.inputSchema.properties);
	for (const k of Object.keys(args))
		if (!known.includes(k))
			return toolError(`unknown argument ${k}`);
	if (tool.name === "dns_audit")
		return callAudit(t, args, ctx);
	if (tool.name === "dns_query_many")
		return callMany(t, args, ctx);
	if (tool.name === "dns_transfer")
		return callTransfer(t, args, ctx);
	const format = args.format ?? "dig";
	if (format !== "dig" && format !== "json" && format !== "wire")
		return toolError("format must be dig, json or wire");
	try {
		const r = await runQuery(t, args as never);
		const text = format === "dig" ? digText(r) : JSON.stringify(
		    format === "json" ? toJSON(r) : toWire(r), null, 1);
		return { content: [{ type: "text", text }], isError: false };
	} catch (e) {
		if (e instanceof DnsInputError)
			return toolError(e.message);
		if (e instanceof DnsParseError)
			return toolError(`could not parse the response: ${e.message}`);
		if (e instanceof Error && e.name === "NetError")
			return toolError(e.message);
		throw e;
	}
}

async function callMany(t: Transport, args: { [k: string]: unknown },
    ctx: CallContext) {
	const format = args.format ?? "text";
	if (format !== "text" && format !== "json")
		return toolError("format must be text or json");
	try {
		/* Check the arguments before spending any allowance. */
		const a = manyArgs(args);
		const want = a.questions.length;
		const grant = want > 0 && ctx.admitMany ?
		    await ctx.admitMany(want) : undefined;
		if (typeof grant === "string")
			return toolError(grant);
		const r = await runMany(t, a, format, grant);
		const unused = grant === undefined ? 0 : grant.granted - r.asked;
		if (unused > 0 && grant !== undefined && ctx.giveBack) {
			await ctx.giveBack(grant.at, unused);
			grant.minuteLeft += unused;
			grant.hourLeft += unused;
		}
		return { content: [{ type: "text", text: renderMany(r) }],
		    isError: r.asked === 0 };
	} catch (e) {
		if (e instanceof DnsInputError)
			return toolError(e.message);
		throw e;
	}
}

async function callAudit(t: Transport, args: { [k: string]: unknown },
    ctx: CallContext) {
	const format = args.format ?? "text";
	if (format !== "text" && format !== "json")
		return toolError("format must be text or json");
	if (args.evidence !== undefined && typeof args.evidence !== "boolean")
		return toolError("evidence must be true or false");
	const { evidence, ...rest } = args;
	try {
		const r = await (async () => {
			/* Check the arguments before spending an admission. */
			auditArgs(rest);
			const refused = ctx.admitAudit ? await ctx.admitAudit() :
			    null;
			if (refused !== null)
				throw new DnsInputError(refused);
			const full = await runAudit(t, rest, { colo: ctx.colo,
			    registries: await ctx.registries?.() });
			return evidence === true ? full : compact(full);
		})();
		const text = format === "json" ? JSON.stringify(r, null, 1) :
		    auditText(r);
		return { content: [{ type: "text", text }], isError: false };
	} catch (e) {
		if (e instanceof DnsInputError)
			return toolError(e.message);
		throw e;
	}
}

async function callTransfer(t: Transport, args: { [k: string]: unknown },
    ctx: CallContext) {
	try {
		/* Check the arguments before spending an admission. */
		const a = transferArgs(args);
		const refused = ctx.admitTransfer ? await ctx.admitTransfer() :
		    null;
		if (refused !== null)
			return toolError(refused);
		const r = await runTransfer(t, a);
		/* A refusal is an answer: the tool did what was asked. */
		return { content: [{ type: "text", text: renderTransfer(r) }],
		    isError: r.outcome === "failed" };
	} catch (e) {
		if (e instanceof DnsInputError)
			return toolError(e.message);
		if (e instanceof DnsParseError)
			return toolError("could not parse the server's address " +
			    `records: ${e.message}`);
		if (e instanceof Error && e.name === "NetError")
			return toolError(e.message);
		throw e;
	}
}

function toolError(message: string) {
	return { content: [{ type: "text", text: message }], isError: true };
}

class RpcError extends Error {
	readonly code: number;
	constructor(code: number, message: string) {
		super(message);
		this.code = code;
	}
}

async function one(t: Transport, m: unknown, ctx: CallContext):
    Promise<unknown | null> {
	if (!isObject(m) || m.jsonrpc !== "2.0")
		return error(null, -32600, "not a JSON-RPC 2.0 message");
	const rpc = m as unknown as Rpc;
	if (typeof rpc.method !== "string") {
		/* A response from the client; we never ask for one. */
		return null;
	}
	const isNotification = !("id" in m);
	if (isNotification)
		return null;
	const id = rpc.id ?? null;
	try {
		switch (rpc.method) {
		case "initialize": {
			const p = isObject(rpc.params) ? rpc.params : {};
			const asked = typeof p.protocolVersion === "string" ?
			    p.protocolVersion : "";
			const v = PROTOCOL_VERSIONS.includes(asked) ? asked :
			    PROTOCOL_VERSIONS[0];
			return result(id, {
				protocolVersion: v,
				capabilities: { tools: { listChanged: false } },
				serverInfo: { name: "korimako", title: "korimako",
				    version: VERSION },
				instructions: INSTRUCTIONS,
			});
		}
		case "ping":
			return result(id, {});
		case "tools/list":
			return result(id, { tools: TOOLS });
		case "tools/call":
			return result(id, await callTool(t, rpc.params, ctx));
		case "resources/list":
			return result(id, { resources: [] });
		case "prompts/list":
			return result(id, { prompts: [] });
		default:
			return error(id, -32601, `no such method ${rpc.method}`);
		}
	} catch (e) {
		if (e instanceof RpcError)
			return error(id, e.code, e.message);
		return error(id, -32603, "internal error");
	}
}

/*
 * Handle one POSTed body: a single message or, for clients of the
 * 2025-03-26 revision, a batch. Returns null when nothing needs to be
 * sent back, which is HTTP 202.
 */
export async function handleRpc(t: Transport, body: unknown,
    ctx: CallContext = {}): Promise<unknown | null> {
	if (Array.isArray(body)) {
		if (body.length === 0)
			return error(null, -32600, "empty batch");
		const out = [];
		/* One at a time, so that a batch of audits runs in series. */
		for (const m of body) {
			const x = await one(t, m, ctx);
			if (x !== null)
				out.push(x);
		}
		return out.length ? out : null;
	}
	return one(t, body, ctx);
}
