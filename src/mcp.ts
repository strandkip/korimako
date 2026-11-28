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
 * The MCP server: JSON-RPC 2.0 over the Streamable HTTP transport,
 * stateless, answering every POST with a single JSON body. No sessions,
 * no server-sent events, no state kept between requests.
 */

import { digText } from "./present.ts";
import { RESOLVERS, type Transport, runQuery, toJSON } from "./query.ts";
import { DnsInputError, DnsParseError } from "./wire.ts";

export const VERSION = "0.1.0";

export const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26",
    "2024-11-05"];

const INSTRUCTIONS = "korimako makes DNS queries on your behalf, for " +
    "when you cannot send DNS packets yourself. Use dns_query as you " +
    "would use dig. By default it asks a public validating resolver " +
    "over DoH, so the AD flag in the answer means the resolver " +
    "validated it with DNSSEC; give server to ask a particular name " +
    "server directly over TCP instead.";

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
		    "bit). Zone transfers are not supported.",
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
				format: { type: "string", enum: ["dig", "json"],
				    description: "dig (default) for dig-style " +
				    "text, json for the same response as " +
				    "structured JSON, with per-type fields such " +
				    "as TXT strings, DNSKEY key tags and RRSIG " +
				    "times." },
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
];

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

async function callTool(t: Transport, params: unknown) {
	if (!isObject(params) || typeof params.name !== "string")
		throw new RpcError(-32602, "tools/call needs a tool name");
	if (params.name !== "dns_query")
		throw new RpcError(-32602, `unknown tool ${params.name}`);
	const args = params.arguments ?? {};
	if (!isObject(args))
		throw new RpcError(-32602, "arguments must be an object");
	const known = Object.keys(TOOLS[0].inputSchema.properties);
	for (const k of Object.keys(args))
		if (!known.includes(k))
			return toolError(`unknown argument ${k}`);
	const format = args.format ?? "dig";
	if (format !== "dig" && format !== "json")
		return toolError("format must be dig or json");
	try {
		const r = await runQuery(t, args as never);
		const text = format === "json" ?
		    JSON.stringify(toJSON(r), null, 1) : digText(r);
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

async function one(t: Transport, m: unknown): Promise<unknown | null> {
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
			return result(id, await callTool(t, rpc.params));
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
export async function handleRpc(t: Transport, body: unknown):
    Promise<unknown | null> {
	if (Array.isArray(body)) {
		if (body.length === 0)
			return error(null, -32600, "empty batch");
		const out = (await Promise.all(body.map((m) => one(t, m))))
		    .filter((x) => x !== null);
		return out.length ? out : null;
	}
	return one(t, body);
}
