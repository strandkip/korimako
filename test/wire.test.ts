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

import assert from "node:assert/strict";
import { test } from "node:test";
import {
	DnsInputError, DnsParseError, decodeMessage, encodeQuery, nameText,
	parseName,
} from "../src/wire.ts";

const bytes = (h: string) => Uint8Array.from(h.match(/../g) ?? [],
    (x) => parseInt(x, 16));
const hexOf = (b: Uint8Array) => Array.from(b,
    (x) => x.toString(16).padStart(2, "0")).join("");

test("names round-trip through presentation format", () => {
	for (const [i, o] of [
		["example.com", "example.com."],
		["example.com.", "example.com."],
		["EXAMPLE.com", "EXAMPLE.com."],
		[".", "."],
		["a\\.b.example", "a\\.b.example."],
		["\\065.example", "A.example."],
		["\\000.example", "\\000.example."],
		["sp\\ ace.example", "sp\\ ace.example."],
		["_dmarc.example", "_dmarc.example."],
		["bücher.example", "xn--bcher-kva.example."],
	])
		assert.equal(nameText(parseName(i)), o, i);
});

test("bad names are refused", () => {
	for (const n of ["", "a..b", ".a", "a".repeat(64) + ".example",
	    Array(130).fill("a").join("."), "a\\", "a\\256.b", "tab\there"])
		assert.throws(() => parseName(n), DnsInputError, n);
	/* 255 octets exactly is allowed: 127 one-octet labels and root. */
	assert.equal(parseName(Array(127).fill("a").join(".")).length, 127);
});

test("queries are encoded as RFC 1035 and RFC 6891 say", () => {
	const q = encodeQuery({ id: 0x1234, name: parseName("example.com"),
	    type: 1, class: 1, rd: true, cd: false, ad: true, edns: true,
	    do: true, udpSize: 1232, nsid: false });
	assert.equal(hexOf(q),
	    "1234" + "0120" + "0001" + "0000" + "0000" + "0001" +
	    "076578616d706c6503636f6d00" + "0001" + "0001" +
	    "00" + "0029" + "04d0" + "00" + "00" + "8000" + "0000");
	const n = encodeQuery({ id: 0, name: [], type: 2, class: 1,
	    rd: false, cd: true, ad: false, edns: true, do: false,
	    udpSize: 1232, nsid: true });
	assert.equal(hexOf(n), "0000" + "0010" + "0001000000000001" + "00" +
	    "0002" + "0001" + "00002904d000000000" + "0004" + "00030000");
	const plain = encodeQuery({ id: 1, name: [], type: 6, class: 1,
	    rd: true, cd: false, ad: false, edns: false, do: false,
	    udpSize: 1232, nsid: false });
	assert.equal(hexOf(plain), "000101000001000000000000" + "00" +
	    "00060001");
});

test("a whole response decodes, EDNS included", () => {
	/* Made by dnspython; see test/fixtures.json. */
	const m = decodeMessage(bytes(
	    "000781a0000100030002000203777777076578616d706c6503636f6d0000010001" +
	    "c00c000500010000012c0002c010c010000100010000012c0004c0000202c010" +
	    "000100010000012c0004c0000201c0100002000100015180001401620c69616e" +
	    "612d73657276657273036e657400c010000200010001518000040161c05dc07b" +
	    "0001000100000e100004c72b873500002904d001008000003a00030008726573" +
	    "312e616d73000f000e00126c6f63616c20706f6c696379000a00180102030405" +
	    "060708a1a2a3a4a5a6a7a8a9aaabacadaeafb0"));
	assert.equal(m.header.id, 7);
	assert.ok(m.header.qr && m.header.rd && m.header.ra && m.header.ad);
	assert.ok(!m.header.aa && !m.header.tc && !m.header.cd);
	assert.equal(m.header.rcode, 0);
	assert.equal(m.rcode, 16, "BADVERS comes from the extended RCODE");
	assert.equal(m.question[0].name, "www.example.com.");
	assert.deepEqual(m.answer.map((r) => [r.name, r.ttl, r.rdata]), [
		["www.example.com.", 300, "example.com."],
		["example.com.", 300, "192.0.2.2"],
		["example.com.", 300, "192.0.2.1"],
	]);
	assert.deepEqual(m.authority.map((r) => r.rdata),
	    ["b.iana-servers.net.", "a.iana-servers.net."]);
	assert.deepEqual(m.additional.map((r) => [r.name, r.rdata]),
	    [["a.iana-servers.net.", "199.43.135.53"]]);
	assert.ok(m.edns);
	assert.equal(m.edns.udpSize, 1232);
	assert.equal(m.edns.version, 0);
	assert.equal(m.edns.do, true);
	assert.equal(m.edns.extRcode, 1);
	assert.deepEqual(m.edns.options.map((o) => o.code), [3, 15, 10]);
	assert.deepEqual(m.warnings, []);
});

const HDR = "000081800000000100000000";	/* one answer, nothing else */

test("compression pointers that loop or point forwards are refused", () => {
	/* Owner name is a pointer to itself. */
	assert.throws(() => decodeMessage(bytes(HDR + "c00c")),
	    DnsParseError);
	/* A label, then a pointer back to that label: a loop. */
	assert.throws(() => decodeMessage(bytes(HDR + "0161c00c")),
	    DnsParseError);
	/* A pointer forwards. */
	assert.throws(() => decodeMessage(bytes(HDR + "c01000000161" +
	    "00")), DnsParseError);
	/* Reserved label types 0x40 and 0x80. */
	assert.throws(() => decodeMessage(bytes(HDR + "4000")),
	    DnsParseError);
	assert.throws(() => decodeMessage(bytes(HDR + "8000")),
	    DnsParseError);
});

test("a name longer than 255 octets is refused", () => {
	/* 128 one-octet labels: 257 octets. */
	assert.throws(() => decodeMessage(bytes(HDR + "0161".repeat(128) +
	    "00" + "0001000100000000" + "0000")), /longer than 255/);
});

test("truncated messages are refused, not misread", () => {
	assert.throws(() => decodeMessage(bytes("0000")), DnsParseError);
	assert.throws(() => decodeMessage(bytes(HDR)), DnsParseError);
	/* RDLENGTH runs past the end. */
	assert.throws(() => decodeMessage(bytes(HDR + "00" +
	    "000100010000012c0004c000")), DnsParseError);
});

test("RDATA that does not fit its type is flagged, not fatal", () => {
	/* An AAAA with three octets of RDATA. */
	const m = decodeMessage(bytes(HDR + "00" + "001c00010000012c0003" +
	    "010203"));
	assert.equal(m.answer[0].rdata, "\\# 3 010203");
	assert.match(m.answer[0].malformed ?? "", /AAAA of length 3/);
	/* An NS whose name leaves octets over. */
	const n = decodeMessage(bytes(HDR + "00" + "000200010000012c0002" +
	    "0000"));
	assert.match(n.answer[0].malformed ?? "", /left over/);
});

test("malformed EDNS options give a warning, not a failure", () => {
	/* NSID "ab", then an option whose length runs past the RDATA. */
	const m = decodeMessage(bytes("000081800000000000000001" +
	    "00" + "0029" + "04d0" + "00000000" + "000c" + "000300026162" +
	    "000a00080102"));
	assert.ok(m.edns);
	assert.deepEqual(m.edns.options.map((o) => o.code), [3]);
	assert.match(m.warnings.join(), /run past its RDATA/);
});

test("trailing data and a second OPT record give warnings", () => {
	const m = decodeMessage(bytes("000081800000000000000002" +
	    "00002904d0000000000000" + "00002904d0000000000000" + "ff"));
	assert.equal(m.warnings.length, 2);
	assert.ok(m.edns);
});
