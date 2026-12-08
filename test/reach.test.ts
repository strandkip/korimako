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
 * What a failed connection says: that nothing listens, unless the
 * address is one a Worker cannot reach.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { failed, isCloudflare, timedOut } from "../src/reach.ts";

const cancelled = new Error("jsg.Error: Stream was cancelled.");
const lost = new Error("Network connection lost.");

test("a refused connection off Cloudflare says nothing is listening", () => {
	for (const [a, w] of [["192.0.2.53", "192.0.2.53:53"],
	    ["2001:db8::53", "[2001:db8::53]:53"]])
		for (const e of [cancelled, lost]) {
			const m = failed(e, false, a, 53, w, false).message;
			assert.match(m, new RegExp(`^TCP to ${w.replace(/[[\]]/g,
			    "\\$&")} failed: `));
			assert.match(m, new RegExp(`nothing at ${a} accepted a TCP ` +
			    "connection on port 53$"));
			assert.doesNotMatch(m, /Cloudflare/);
			assert.doesNotMatch(m, /\.\./);
		}
});

test("a refused connection says the port it was on", () => {
	const m = failed(cancelled, false, "192.0.2.53", 5353,
	    "192.0.2.53:5353", false).message;
	assert.match(m, /on port 5353$/);
});

test("a Cloudflare address still gets the Cloudflare explanation", () => {
	for (const a of ["172.64.33.1", "104.16.0.1", "2606:4700::1111"]) {
		assert.ok(isCloudflare(a), a);
		const m = failed(cancelled, false, a, 53, a, false).message;
		assert.match(m, /Stream was cancelled\. /);
		assert.match(m, /one of Cloudflare's own addresses/);
		assert.match(m, /ask through a resolver instead$/);
		assert.doesNotMatch(m, /nothing at/);
	}
	for (const a of ["192.0.2.53", "185.52.176.77", "2001:db8::53"])
		assert.ok(!isCloudflare(a), a);
});

test("the E and F root servers are explained with care", () => {
	for (const a of ["192.203.230.10", "192.5.5.241", "2001:500:2f::f"]) {
		const m = failed(cancelled, false, a, 53, a, false).message;
		assert.match(m, /Cloudflare provides additional infrastructure that supports the E and F root servers/);
		assert.match(m, /E is run by NASA and F by ISC/);
		assert.doesNotMatch(m, /Cloudflare (runs|operates)/);
		assert.doesNotMatch(m, /Cloudflare's own/);
		assert.doesNotMatch(m, /nothing at/);
	}
	const m = failed(cancelled, false, "199.7.83.42", 53, "199.7.83.42",
	    false).message;
	assert.match(m, /nothing at 199\.7\.83\.42 accepted/);
	assert.doesNotMatch(m, /Cloudflare/);
});

test("a failure once connected says only what the runtime said", () => {
	for (const secure of [false, true]) {
		const m = failed(lost, secure, "172.64.33.1", 53, "172.64.33.1:53",
		    true).message;
		assert.equal(m, `${secure ? "TLS" : "TCP"} to 172.64.33.1:53 ` +
		    "failed: Network connection lost");
	}
});

test("over TLS, only a refusal gets the hint", () => {
	const bad = new Error("TLS peer's certificate is not trusted");
	assert.equal(failed(bad, true, "dns.example.net", 853,
	    "dns.example.net:853", false).message, "TLS to dns.example.net:853 " +
	    "failed: TLS peer's certificate is not trusted");
	const m = failed(cancelled, true, "dns.example.net", 853,
	    "dns.example.net:853", false).message;
	assert.match(m, /nothing at dns\.example\.net accepted a TCP connection on port 853, or its addresses are Cloudflare's own/);
	assert.match(failed(cancelled, true, "192.0.2.53", 853,
	    "192.0.2.53:853", false).message, /nothing at 192\.0\.2\.53 accepted a TCP connection on port 853$/);
});

test("a timeout says whether the connection was ever made", () => {
	assert.equal(timedOut("192.0.2.53:53", 5000, false).message,
	    "no TCP connection to 192.0.2.53:53 within 5000 ms");
	assert.equal(timedOut("192.0.2.53:53", 5000, true).message,
	    "no answer from 192.0.2.53:53 within 5000 ms");
	assert.equal(timedOut("192.0.2.53:53", 5000, true).name, "NetError");
});
