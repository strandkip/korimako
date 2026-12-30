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
 * What a Worker can reach: Cloudflare's prefixes, and what to say when
 * connect() fails. net.ts uses it, but it lives apart from net.ts so
 * that the tests can load it.
 */

import { isIPv4, isIPv6 } from "./query.ts";
import { CLOUDFLARE_PREFIXES, ROOT_HINTS } from "./registry.ts";

export function addrBytes(a: string): Uint8Array {
	if (!a.includes(":"))
		return Uint8Array.from(a.split(".").map(Number));
	const [h, t] = a.split("::");
	const g = (s: string | undefined) => s ? s.split(":")
	    .map((x) => parseInt(x, 16)) : [];
	const head = g(h), tail = g(t);
	const groups = t === undefined ? head : [...head,
	    ...Array(8 - head.length - tail.length).fill(0), ...tail];
	const out = new Uint8Array(16);
	groups.forEach((v, i) => {
		out[2 * i] = v >> 8;
		out[2 * i + 1] = v & 0xff;
	});
	return out;
}

function parsePrefix(p: string): { bytes: Uint8Array; len: number } {
	const [a, l] = p.split("/");
	return { bytes: addrBytes(a), len: Number(l) };
}

function inPrefix(a: Uint8Array, p: { bytes: Uint8Array; len: number }):
    boolean {
	if (a.length !== p.bytes.length)
		return false;
	for (let i = 0; i < p.len; i++) {
		const bit = 0x80 >> (i % 8);
		if ((a[i >> 3] & bit) !== (p.bytes[i >> 3] & bit))
			return false;
	}
	return true;
}

const CF = CLOUDFLARE_PREFIXES.map(parsePrefix);

export function isCloudflare(address: string): boolean {
	const b = addrBytes(address);
	return CF.some((p) => inPrefix(b, p));
}

/* The E and F root servers' addresses, which appear on Cloudflare's edge. */
const EF = new Set(ROOT_HINTS.filter((h) =>
    h.name === "e.root-servers.net." || h.name === "f.root-servers.net.")
    .flatMap((h) => h.addresses.map((a) => addrBytes(a).join("."))));

/*
 * What to add to the runtime's message when connect() to host and port
 * fails before the connection is open. The runtime says "Stream was
 * cancelled" or "Network connection lost", which do not tell a refused
 * connection from an address a Worker may not reach, so the address
 * decides.
 * host is an address, or for TLS it may be a name.
 */
function connectHint(host: string, port: number): string {
	if (!isIPv4(host) && !isIPv6(host))
		return `nothing at ${host} accepted a TCP connection on port ` +
		    `${port}, or its addresses are Cloudflare's own, which a ` +
		    `Worker cannot open TCP connections to`;
	if (isCloudflare(host))
		return `${host} is one of Cloudflare's own addresses, which a ` +
		    `Worker cannot open TCP connections to, Cloudflare-hosted ` +
		    `name servers included; ask through a resolver instead`;
	if (EF.has(addrBytes(host).join(".")))
		return `${host} is a root server address, and Cloudflare ` +
		    `provides additional infrastructure that supports the E ` +
		    `and F root servers, so their addresses appear on ` +
		    `Cloudflare's edge, where a Worker cannot connect to them; ` +
		    `E is run by NASA and F by ISC. Ask another root server`;
	return `nothing at ${host} accepted a TCP connection on port ${port}`;
}

export class NetError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "NetError";
	}
}

/* How the runtime says that a TLS connection could not be made. */
const REFUSED = new RegExp("stream was cancelled|network connection lost|" +
    "refused|cannot connect to the specified address", "i");

function errorText(e: unknown): string {
	/* "Stream was cancelled." already ends in a full stop. */
	return (e instanceof Error ? e.message : String(e))
	    .replace(/^jsg\.Error: /, "").replace(/\.$/, "");
}

/*
 * The error for a connection that failed. Once it is open, the runtime's
 * own words are all there is to say. Before, connect() says the same for
 * a port where nothing listens as for an address a Worker may not reach
 * (Cloudflare's own), so connectHint() says which it is likely to be.
 * Over TLS, only the messages that a refusal gives get the hint, since a
 * failed handshake also stops the socket opening.
 */
export function failed(e: unknown, secure: boolean, host: string,
    port: number, where: string, open: boolean): NetError {
	const msg = errorText(e);
	const head = `${secure ? "TLS" : "TCP"} to ${where} failed: ${msg}`;
	if (open || (secure && !REFUSED.test(msg)))
		return new NetError(head);
	return new NetError(`${head}. ${connectHint(host, port)}`);
}

export function timedOut(where: string, ms: number, open: boolean):
    NetError {
	return new NetError(open ? `no answer from ${where} within ${ms} ms` :
	    `no TCP connection to ${where} within ${ms} ms`);
}
