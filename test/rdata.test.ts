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
 * RDATA presentation checked against an independent implementation.
 * fixtures.json holds responses built by dnspython from the zone file
 * lines in "src", with dnspython's own rendering of each RDATA. Where
 * we follow BIND's dig rather than dnspython, the expected text is
 * given here instead.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { decodeRdata, keyTag } from "../src/rdata.ts";
import { DnsParseError, decodeMessage } from "../src/wire.ts";

interface Fixture { src: string; type: number; hex: string; dnspython: string }

const fixtures: { records: Fixture[] } = JSON.parse(readFileSync(
    new URL("fixtures.json", import.meta.url), "utf8"));

const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [],
    (x) => parseInt(x, 16));

/* dig's way, where it differs from dnspython's. */
const DIG: { [src: string]: string } = {
	"LOC 52": "52 22 23.000 N 4 53 32.000 E -2.00m 1m 10000m 10m",
	"LOC 33": "33 52 0.000 S 151 12 36.123 W 100.50m 30m 5m 0.10m",
	"CERT": "1 0 0 MIIB",
	"DSYNC": "CDS 1 5359 cds-scanner.example.net.",
};

/* Types whose hex and base32hex dnspython writes in lower case. */
const CASELESS = new Set([43, 59, 50, 51, 52, 44, 63, 65280]);
/* SVCB and HTTPS: dnspython quotes every value, dig only some. */
const UNQUOTED = new Set([64, 65]);

function expected(f: Fixture): string {
	for (const [k, v] of Object.entries(DIG))
		if (f.src.includes(` ${k}`))
			return v;
	return f.dnspython;
}

test("every fixture decodes as the independent implementation says", () => {
	assert.ok(fixtures.records.length >= 40);
	for (const f of fixtures.records) {
		const m = decodeMessage(bytes(f.hex));
		assert.equal(m.answer.length, 1, f.src);
		const rr = m.answer[0];
		assert.equal(rr.type, f.type, f.src);
		assert.equal(rr.malformed, undefined, f.src);
		let got = rr.rdata, want = expected(f);
		if (CASELESS.has(f.type)) {
			got = got.toLowerCase();
			want = want.toLowerCase();
		}
		if (UNQUOTED.has(f.type)) {
			got = got.replaceAll('"', "");
			want = want.replaceAll('"', "");
		}
		assert.equal(got, want, f.src);
	}
});

function field(src: string): { [k: string]: unknown } {
	const f = fixtures.records.find((x) => x.src.includes(src));
	assert.ok(f, src);
	const rr = decodeMessage(bytes(f.hex)).answer[0];
	assert.ok(rr.fields, src);
	return rr.fields;
}

test("TXT keeps its strings apart", () => {
	assert.deepEqual(field('"first string"').strings,
	    ["first string", "second string", ""]);
});

test("DNSKEY gets its key tag and flag meanings", () => {
	const ksk = field("DNSKEY 257 3 13");
	assert.equal(ksk.key_tag, 370, "matches the DS for the same key");
	assert.equal(ksk.secure_entry_point, true);
	assert.equal(ksk.zone_key, true);
	const zsk = field("DNSKEY 256 3 8");
	assert.equal(zsk.secure_entry_point, false);
});

test("the key tag follows RFC 4034 appendix B", () => {
	/* dnspython's dns.dnssec.key_id gives 31405 for this key. */
	assert.equal(field("DNSKEY 256 3 8").key_tag, 31405);
	/* By hand: 0x0100 + 0x0300 + 0x0100 + 0x0300 + 1 + 8 + 2 + 4. */
	assert.equal(keyTag(Uint8Array.from([1, 1, 3, 8, 1, 2, 3, 4])),
	    0x080f);
	/* Algorithm 1 uses the low 16 bits of the modulus. */
	assert.equal(keyTag(Uint8Array.from([1, 0, 3, 1, 9, 9, 0xab, 0xcd,
	    0])), 0xabcd);
});

test("RRSIG times come out as dates too", () => {
	const s = field("RRSIG A 13");
	assert.equal(s.expiration, "2026-12-01T00:00:00.000Z");
	assert.equal(s.inception, "2026-11-17T00:00:00.000Z");
	assert.equal(s.signer, "example.com.");
	assert.equal(s.type_covered, "A");
});

test("NSEC3 shows its opt-out flag and type list", () => {
	const n = field("NSEC3 1 1 0 -");
	assert.equal(n.opt_out, true);
	assert.equal(n.salt, "-");
	assert.deepEqual(n.types, ["A", "RRSIG"]);
});

test("HTTPS parameters are taken apart", () => {
	const h = field('HTTPS 1 . alpn');
	assert.deepEqual(h.params, [
		{ key: "alpn", value: ["h3", "h2"] },
		{ key: "ipv4hint", value: ["192.0.2.1", "192.0.2.2"] },
		{ key: "ipv6hint", value: ["2001:db8::1"] },
	]);
});

test("a CAA tag that is not letters and digits is malformed", () => {
	const caa = (tag: string) => {
		const t = new TextEncoder().encode(tag);
		return decodeRdata(Uint8Array.from([0, t.length, ...t, 0x78]), 0,
		    3 + t.length, 257, 1);
	};
	assert.equal(caa("issue").text, '0 issue "x"');
	for (const bad of ["a\nb", "a b", "\u00e9", "a;"])
		assert.throws(() => caa(bad), DnsParseError);
});
