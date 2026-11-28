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

/* The Transport for the Workers runtime: fetch() for DoH, connect() for TCP. */

import { connect } from "cloudflare:sockets";
import type { Transport } from "./query.ts";

export class NetError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "NetError";
	}
}

const MAX_MESSAGE = 65535;

/*
 * connect() refuses Cloudflare's own addresses, which include the name
 * servers of every zone hosted on Cloudflare, and says only "Stream
 * was cancelled" or similar.
 */
const HINT = "Workers cannot open TCP connections to Cloudflare's own " +
    "addresses, which include Cloudflare-hosted name servers; ask " +
    "through a resolver instead";

async function doh(url: string, query: Uint8Array, timeoutMs: number):
    Promise<Uint8Array> {
	let res: Response;
	try {
		res = await fetch(url, {
			method: "POST",
			headers: {
				"content-type": "application/dns-message",
				"accept": "application/dns-message",
			},
			body: query,
			signal: AbortSignal.timeout(timeoutMs),
		});
	} catch (e) {
		throw new NetError(`DoH request to ${url} failed: ` +
		    (e instanceof Error ? e.message : String(e)));
	}
	if (res.status !== 200)
		throw new NetError(`DoH server ${url} answered HTTP ${res.status}`);
	const ct = res.headers.get("content-type") ?? "";
	if (!ct.toLowerCase().startsWith("application/dns-message"))
		throw new NetError(`DoH server ${url} answered with ${ct}`);
	const body = new Uint8Array(await res.arrayBuffer());
	if (body.length > MAX_MESSAGE)
		throw new NetError(`DoH answer of ${body.length} octets`);
	return body;
}

async function stream(address: string, port: number, query: Uint8Array,
    timeoutMs: number, secure: boolean): Promise<Uint8Array> {
	const hostname = address.includes(":") ? `[${address}]` : address;
	const where = address.includes(":") ? `[${address}]:${port}` :
	    `${address}:${port}`;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const socket = connect({ hostname, port },
	    { secureTransport: secure ? "on" : "off", allowHalfOpen: false });
	const work = (async () => {
		const framed = new Uint8Array(query.length + 2);
		framed[0] = query.length >> 8;
		framed[1] = query.length & 0xff;
		framed.set(query, 2);
		const writer = socket.writable.getWriter();
		await writer.write(framed);
		writer.releaseLock();

		const reader = socket.readable.getReader();
		let buf = new Uint8Array(0);
		let want = -1;
		for (;;) {
			if (want < 0 && buf.length >= 2)
				want = ((buf[0] << 8) | buf[1]) + 2;
			if (want >= 0 && buf.length >= want)
				return buf.slice(2, want);
			const { value, done } = await reader.read();
			if (done)
				throw new NetError(`${where} closed the connection ` +
				    `after ${buf.length} octets`);
			const next = new Uint8Array(buf.length + value.length);
			next.set(buf);
			next.set(value, buf.length);
			buf = next;
			if (buf.length > MAX_MESSAGE + 2)
				throw new NetError(`${where} sent too much`);
		}
	})();
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(new NetError(
		    `no answer from ${where} within ${timeoutMs} ms`)),
		    timeoutMs);
	});
	try {
		return await Promise.race([work, timeout]);
	} catch (e) {
		if (e instanceof NetError)
			throw e;
		const msg = (e instanceof Error ? e.message : String(e))
		    .replace(/^jsg\.Error: /, "");
		throw new NetError(`${secure ? "TLS" : "TCP"} to ${where} ` +
		    `failed: ${msg}. ` + HINT);
	} finally {
		clearTimeout(timer);
		work.catch(() => {});
		socket.close().catch(() => {});
	}
}

export const workersTransport: Transport = {
	doh,
	tcp: (a, p, q, t) => stream(a, p, q, t, false),
	tls: (a, p, q, t) => stream(a, p, q, t, true),
	random16: () => crypto.getRandomValues(new Uint16Array(1))[0],
	now: () => Date.now(),
};
