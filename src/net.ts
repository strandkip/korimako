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

/* The Transport for the Workers runtime: fetch() for DoH, connect() for TCP. */

import { connect } from "cloudflare:sockets";
import { Frames } from "./frames.ts";
import type { Transport } from "./query.ts";
import { NetError, failed, timedOut } from "./reach.ts";

const MAX_MESSAGE = 65535;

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
			/*
			 * A redirect is an answer, not to be followed: the URL was
			 * held to https on port 443, and where it points may not be.
			 */
			redirect: "manual",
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
	let open = false;
	const work = (async () => {
		await socket.opened;
		open = true;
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
		timer = setTimeout(() => reject(timedOut(where, timeoutMs, open)),
		    timeoutMs);
	});
	try {
		return await Promise.race([work, timeout]);
	} catch (e) {
		if (e instanceof NetError)
			throw e;
		throw failed(e, secure, address, port, where, open);
	} finally {
		clearTimeout(timer);
		work.catch(() => {});
		socket.close().catch(() => {});
	}
}

/*
 * Pipelined queries on one TCP connection (RFC 7766 section 6.2.1.1),
 * matched to their answers by ID. Queries the server did not answer
 * before closing are retried on fresh connections, one at a time.
 */
async function pipelined(address: string, port: number,
    queries: Uint8Array[], timeoutMs: number):
    Promise<(Uint8Array | Error)[]> {
	const hostname = address.includes(":") ? `[${address}]` : address;
	const where = address.includes(":") ? `[${address}]:${port}` :
	    `${address}:${port}`;
	const idOf = (b: Uint8Array) => (b[0] << 8) | b[1];
	const out: (Uint8Array | Error | undefined)[] = queries.map(
	    () => undefined);
	const wanted = new Map(queries.map((q, i) => [idOf(q), i]));
	let timer: ReturnType<typeof setTimeout> | undefined;
	const socket = connect({ hostname, port },
	    { secureTransport: "off", allowHalfOpen: false });
	let failure: Error | null = null;
	let open = false;
	const work = (async () => {
		await socket.opened;
		open = true;
		let n = 0;
		for (const q of queries)
			n += q.length + 2;
		const framed = new Uint8Array(n);
		n = 0;
		for (const q of queries) {
			framed[n] = q.length >> 8;
			framed[n + 1] = q.length & 0xff;
			framed.set(q, n + 2);
			n += q.length + 2;
		}
		const writer = socket.writable.getWriter();
		await writer.write(framed);
		writer.releaseLock();
		const reader = socket.readable.getReader();
		let buf = new Uint8Array(0);
		let got = 0;
		while (got < queries.length) {
			if (buf.length >= 2) {
				const want = ((buf[0] << 8) | buf[1]) + 2;
				if (buf.length >= want) {
					const msg = buf.slice(2, want);
					buf = buf.slice(want);
					const i = msg.length >= 2 ? wanted.get(idOf(msg)) :
					    undefined;
					if (i !== undefined && out[i] === undefined) {
						out[i] = msg;
						got++;
					}
					continue;
				}
			}
			const { value, done } = await reader.read();
			if (done)
				return;
			const next = new Uint8Array(buf.length + value.length);
			next.set(buf);
			next.set(value, buf.length);
			buf = next;
			if (buf.length > MAX_MESSAGE + 2)
				throw new NetError(`${where} sent too much`);
		}
	})();
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(timedOut(where, timeoutMs, open)),
		    timeoutMs);
	});
	try {
		await Promise.race([work, timeout]);
	} catch (e) {
		failure = e instanceof NetError ? e :
		    failed(e, false, address, port, where, open);
	} finally {
		clearTimeout(timer);
		work.catch(() => {});
		socket.close().catch(() => {});
	}
	const answered = out.some((x) => x !== undefined);
	for (let i = 0; i < queries.length; i++) {
		if (out[i] !== undefined)
			continue;
		if (failure !== null && !answered) {
			out[i] = failure;
			continue;
		}
		try {
			out[i] = await stream(address, port, queries[i], timeoutMs,
			    false);
		} catch (e) {
			out[i] = e instanceof Error ? e : new NetError(String(e));
		}
	}
	return out as (Uint8Array | Error)[];
}

/* One query, and every message that answers it (Transport.tcpMessages). */
async function* messages(address: string, port: number, query: Uint8Array,
    timeoutMs: number): AsyncGenerator<Uint8Array> {
	const hostname = address.includes(":") ? `[${address}]` : address;
	const where = `${hostname}:${port}`;
	const socket = connect({ hostname, port },
	    { secureTransport: "off", allowHalfOpen: false });
	let open = false;
	const within = async <T>(work: Promise<T>): Promise<T> => {
		let timer: ReturnType<typeof setTimeout> | undefined;
		const timeout = new Promise<never>((_, reject) => {
			timer = setTimeout(() => reject(timedOut(where, timeoutMs,
			    open)), timeoutMs);
		});
		work.catch(() => {});
		try {
			return await Promise.race([work, timeout]);
		} catch (e) {
			throw e instanceof NetError ? e :
			    failed(e, false, address, port, where, open);
		} finally {
			clearTimeout(timer);
		}
	};
	try {
		await within((async () => {
			await socket.opened;
			open = true;
			const framed = new Uint8Array(query.length + 2);
			framed[0] = query.length >> 8;
			framed[1] = query.length & 0xff;
			framed.set(query, 2);
			const writer = socket.writable.getWriter();
			await writer.write(framed);
			writer.releaseLock();
		})());
		const reader = socket.readable.getReader();
		const frames = new Frames();
		for (;;) {
			/* The time is for the whole message, not for each read. */
			const msg = await within((async () => {
				for (;;) {
					const m = frames.next();
					if (m !== undefined)
						return m;
					const { value, done } = await reader.read();
					if (done)
						return null;
					frames.push(value);
				}
			})());
			if (msg === null)
				return;
			yield msg;
		}
	} finally {
		socket.close().catch(() => {});
	}
}

export const workersTransport: Transport = {
	doh,
	tcp: (a, p, q, t) => stream(a, p, q, t, false),
	tcpMany: pipelined,
	tcpMessages: messages,
	tls: (a, p, q, t) => stream(a, p, q, t, true),
	random16: () => crypto.getRandomValues(new Uint16Array(1))[0],
	now: () => Date.now(),
};
