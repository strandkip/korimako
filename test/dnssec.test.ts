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
 * The DNSSEC arithmetic: real root zone data, the RFC 5155 test
 * vectors, canonical forms, and the registry snapshot.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
	KeyCache, dsDigest, lowerName, nsec3Hash, parseDNSKEY, parseRRSIG, rsaBits,
	serialCompare, sigWindow, signedData, verifySig,
} from "../src/dnssec.ts";
import { base32hex, canonicalRdata, nameWire } from "../src/rdata.ts";
import {
	ALGORITHMS, ALGORITHM_NAMES, DIGESTS, TRUST_ANCHORS,
} from "../src/registry.ts";
import { names, parseCSV, table } from "../src/iana.ts";
import { renderNames } from "../tools/registry.ts";
import { parseName } from "../src/wire.ts";

/*
 * The root DNSKEY RRset and its RRSIG as k.root-servers.net served
 * them on 28 November 2026, from korimako's dns_query.
 */
const ROOT_KEYS = [
	"256 3 8 AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFSKnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq/GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjEZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmRbK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44QdwJ3oKx4ek=",
	"257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
	"257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
];
const ROOT_SIG = "qt4faPrP8jrIXPyo8TbA1quqapoh9dJjMss3mUa6qNUq8Nyz87LbFFc+2JSA/3cG0jNG4ogrerhiFGwIov94c3NUYN/ZdfUejsmiay6aGNTOE0m77Jq+gFkOyrKoHf56y/ClDpRDR1to8y+pkfCQ0EUNBmSbO0+QGrCPpeO1sM/21yC/+HosrjTod50NhrAnK1onqlCX6Gjw1ZDd8GYTb0DPXPfzsxD38qMTTuaTrNr54LyhpEj6xlCV9IOAFvn4dqGbWG3dobEI+gwUc3O69IeADHYYV9isG1YQPQHflichqkYtmJg8J/QN55bGWyXfkH4oaZuWLTFFlnGbK5qsvw==";
const WHEN = Date.parse("2026-11-28T19:18:19Z");

const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const u32 = (v: number) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255,
    v & 255];
const sigTime = (s: string) => Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1,
    +s.slice(6, 8), +s.slice(8, 10)) / 1000;

function rootKeys(): Uint8Array[] {
	return ROOT_KEYS.map((l) => {
		const [f, p, a, k] = l.split(" ");
		return Uint8Array.from([+f >> 8, +f & 255, +p, +a, ...b64(k)]);
	});
}

function rootSig() {
	return parseRRSIG(Uint8Array.from([0, 48, 8, 0, ...u32(172800),
	    ...u32(sigTime("20261211000000")), ...u32(sigTime("20261120000000")),
	    38696 >> 8, 38696 & 255, 0, ...b64(ROOT_SIG)]))!;
}

test("the root DNSKEY RRset verifies with KSK-2024 and nothing else", async () => {
	const keys = rootKeys();
	const sig = rootSig();
	const cache = new KeyCache();
	const data = signedData(sig, [], 48, 1, keys);
	const verdicts = await Promise.all(keys.map((k) =>
	    verifySig(cache, parseDNSKEY(k)!, sig, data)));
	assert.deepEqual(keys.map((k) => parseDNSKEY(k)!.tag),
	    [8763, 38696, 20326]);
	assert.deepEqual(verdicts, ["invalid", "valid", "invalid"]);
	/* Order and duplicates do not matter; a changed byte does. */
	const again = signedData(sig, [], 48, 1, [keys[2], keys[0], keys[1],
	    keys[0]]);
	assert.equal(await verifySig(cache, parseDNSKEY(keys[1])!, sig, again),
	    "valid");
	const bad = keys.map((k) => Uint8Array.from(k));
	bad[0][40] ^= 1;
	assert.equal(await verifySig(cache, parseDNSKEY(keys[1])!, sig,
	    signedData(sig, [], 48, 1, bad)), "invalid");
	assert.equal(rsaBits(parseDNSKEY(keys[1])!.key), 2048);
});

test("an ML-DSA-44 signature from the live DNS verifies", async (t) => {
	const f = JSON.parse(readFileSync(new URL("mldsa44.json",
	    import.meta.url), "utf8")) as { dnskey: string[]; rrsig: string };
	const keys = f.dnskey.map((l) => {
		const [fl, p, a, k] = l.split(" ");
		return Uint8Array.from([+fl >> 8, +fl & 255, +p, +a, ...b64(k)]);
	});
	const owner = lowerName(parseName("valid.alg18.dnstest.dev."));
	const secs = (s: string) => sigTime(s) + +s.slice(10, 12) * 60 +
	    +s.slice(12, 14);
	const [, alg, labels, ttl, exp, inc, tag, , signature] =
	    f.rrsig.split(" ");
	const sig = parseRRSIG(Uint8Array.from([0, 48, +alg, +labels,
	    ...u32(+ttl), ...u32(secs(exp)), ...u32(secs(inc)), +tag >> 8,
	    +tag & 255, ...nameWire(owner, true), ...b64(signature)]))!;
	const k = parseDNSKEY(keys[0])!;
	assert.equal(k.tag, 23176);
	const cache = new KeyCache();
	const data = signedData(sig, owner, 48, 1, keys);
	/* A key of the wrong length is refused before WebCrypto sees it. */
	assert.equal(await verifySig(cache, { ...k, key: k.key.subarray(1) },
	    sig, data), "invalid");
	const v = await verifySig(cache, k, sig, data);
	if (v === "unsupported") {
		t.skip("no ML-DSA in this Node.js");
		return;
	}
	assert.equal(v, "valid");
	data[data.length - 1] ^= 1;
	assert.equal(await verifySig(cache, k, sig, data), "invalid");
});

test("the trust anchor snapshot matches the root KSKs", async () => {
	const keys = rootKeys().map((k) => parseDNSKEY(k)!);
	for (const a of TRUST_ANCHORS.filter((x) => x.validUntil === undefined)) {
		const k = keys.find((x) => x.tag === a.keyTag)!;
		assert.ok(k, `no root key ${a.keyTag}`);
		const d = await dsDigest([], k, a.digestType);
		assert.equal([...d!].map((b) => b.toString(16).padStart(2, "0"))
		    .join("").toUpperCase(), a.digest);
	}
});

test("signature windows use serial number arithmetic", () => {
	const sig = rootSig();
	assert.ok((sigWindow(sig, WHEN) as number) > 0);
	assert.equal(sigWindow(sig, Date.parse("2026-11-19T00:00:00Z")), null);
	assert.ok((sigWindow(sig, Date.parse("2026-12-12T00:00:00Z")) as
	    number) < 0);
	assert.equal(serialCompare(1, 2), -1);
	assert.equal(serialCompare(0xffffffff, 1), -1);
	assert.equal(serialCompare(2026112803, 2026112801), 1);
});

test("NSEC3 hashes match RFC 5155 appendix A", async () => {
	const salt = Uint8Array.of(0xaa, 0xbb, 0xcc, 0xdd);
	for (const [n, h] of [
		["example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"],
		["a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"],
		["ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"],
		["x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"],
	])
		assert.equal(base32hex(await nsec3Hash(parseName(n), salt, 12))
		    .toLowerCase(), h);
});

test("canonical RDATA expands and lowercases names, but not in NSEC", () => {
	/* A message holding "Example.TEST" at offset 12, then RDATA. */
	const msg = Uint8Array.from([...new Array(12).fill(0),
	    7, ...new TextEncoder().encode("Example"),
	    4, ...new TextEncoder().encode("TEST"), 0,
	    0, 10, 3, ...new TextEncoder().encode("Mx1"), 0xc0, 12,
	    3, ...new TextEncoder().encode("NeX"), 0xc0, 12, 0, 1, 0x40]);
	const mx = canonicalRdata(msg, 26, 8, 15);
	assert.deepEqual([...mx], [0, 10, 3, 109, 120, 49, 7, 101, 120, 97, 109,
	    112, 108, 101, 4, 116, 101, 115, 116, 0]);
	const nsec = canonicalRdata(msg, 34, 9, 47);
	assert.equal(new TextDecoder().decode(nsec.subarray(1, 4)), "NeX");
	assert.equal(new TextDecoder().decode(nsec.subarray(5, 12)), "Example");
});

const big = (b: Uint8Array) => BigInt(`0x${Buffer.from(b).toString("hex")}`);

function power(b: bigint, e: bigint, n: bigint): bigint {
	let r = 1n;
	for (; e > 0n; e >>= 1n, b = b * b % n)
		if (e & 1n)
			r = r * b % n;
	return r;
}

/* The inverse of a modulo m; null if there is none. */
function inverse(a: bigint, m: bigint): bigint | null {
	let [r, s, x, y] = [m, a % m, 0n, 1n];
	while (s > 0n)
		[r, s, x, y] = [s, r % s, y, x - r / s * y];
	return r === 1n ? (x + m) % m : null;
}

/*
 * A DNSKEY with this exponent, and a signature with it over data. Node.js
 * makes no key with an exponent past 2^32, so it signs with 65537, and
 * that signature is turned into the one that the other exponent makes: what
 * is signed, padding and all, is Node's work and not ours.
 */
async function rsaSigned(a: number, bits: number, e: number[],
    data: Uint8Array): Promise<{ n: Uint8Array; signature: Uint8Array;
    key: ReturnType<typeof rsaDnskey> }> {
	const hash = { 5: "SHA-1", 8: "SHA-256", 10: "SHA-512" }[a] as string;
	const k = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5",
	    modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1), hash },
	    true, ["sign", "verify"]) as CryptoKeyPair;
	const j = await crypto.subtle.exportKey("jwk", k.privateKey) as
	    { n: string; p: string; q: string };
	const [n, p, q] = [j.n, j.p, j.q].map((x) =>
	    Uint8Array.from(Buffer.from(x, "base64url")));
	const d = inverse(big(Uint8Array.from(e)), (big(p) - 1n) *
	    (big(q) - 1n));
	if (d === null)		/* they share a factor: another key */
		return rsaSigned(a, bits, e, data);
	const theirs = new Uint8Array(await crypto.subtle.sign(
	    "RSASSA-PKCS1-v1_5", k.privateKey, data));
	const s = power(power(big(theirs), 65537n, big(n)), d, big(n));
	const signature = Uint8Array.from(Buffer.from(s.toString(16)
	    .padStart(2 * n.length, "0"), "hex"));
	return { n, signature, key: rsaDnskey(a, e, n) };
}

const rsaDnskey = (a: number, e: number[], n: Uint8Array) =>
    parseDNSKEY(Uint8Array.from([1, 1, 3, a, e.length, ...e, ...n]))!;

test("RSA keys with an exponent that Workers refuses are checked",
    async () => {
	const data = new TextEncoder().encode("signed");
	const F5 = [1, 0, 0, 0, 1];
	const verify = (key: ReturnType<typeof rsaDnskey>,
	    signature: Uint8Array, over = data) => verifySig(new KeyCache(), key,
	    { ...rootSig(), algorithm: key.algorithm, signature }, over);
	for (const [a, bits, e] of [[5, 1024, F5], [8, 1024, F5],
	    [8, 1032, [17]], [8, 4096, F5], [10, 2048, F5]] as
	    [number, number, number[]][]) {
		const { key, signature, n } = await rsaSigned(a, bits, e, data);
		assert.equal(await verify(key, signature), "valid", `${a} ${bits}`);
		/* Zeros before either number change nothing. */
		assert.equal(await verify(rsaDnskey(a, [0, ...e],
		    Uint8Array.from([0, ...n])), signature), "valid");
		assert.equal(await verify(key, signature, new Uint8Array(6)),
		    "invalid");
		for (const at of [0, 9, signature.length - 1]) {
			const s = Uint8Array.from(signature);
			s[at] ^= 1;
			assert.equal(await verify(key, s), "invalid");
		}
		assert.equal(await verify(key, signature.subarray(1)), "invalid");
		assert.equal(await verify(key, Uint8Array.from([0,
		    ...signature])), "invalid");
		assert.equal(await verify(key, new Uint8Array(0)), "invalid");
		/* The same number plus the modulus, if that fits. */
		const over = (big(signature) + big(n)).toString(16);
		if (over.length === 2 * n.length)
			assert.equal(await verify(key, Uint8Array.from(
			    Buffer.from(over, "hex"))), "invalid");
	}
	const { n, signature } = await rsaSigned(8, 1024, F5, data);
	/* With an exponent of 1, what should come out is the signature. */
	const info = [...Buffer.from("3031300d060960864801650304020105000420",
	    "hex"), ...new Uint8Array(await crypto.subtle.digest("SHA-256",
	    data))];
	const padded = (length: number) => Uint8Array.from([0, 1,
	    ...new Array(length - 3 - 51).fill(255), 0, ...info]);
	assert.equal(await verify(rsaDnskey(8, [1], n), padded(128)), "invalid");
	for (const e of [[0], [2], [1, 0, 0, 0, 0]])
		assert.equal(await verify(rsaDnskey(8, e, n), signature),
		    "invalid", `${e}`);
	/* A signature that holds, but by a key whose modulus is even. */
	const octets = (x: bigint) => Uint8Array.from(Buffer.from(
	    x.toString(16).padStart(258, "0"), "hex"));
	let two = 0n, d: bigint | null = null;
	while (d === null) {
		const k = await crypto.subtle.generateKey({
		    name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
		    publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" }, true,
		    ["sign"]) as CryptoKeyPair;
		const { p } = await crypto.subtle.exportKey("jwk",
		    k.privateKey) as { p: string };
		const prime = big(Uint8Array.from(Buffer.from(p, "base64url")));
		two = 2n * prime;
		d = inverse(big(Uint8Array.from(F5)), prime - 1n);
	}
	assert.equal(await verify(rsaDnskey(8, F5, octets(two)),
	    octets(power(big(padded(129)), d, two))), "invalid");
	/* More than we care to work out. */
	for (const huge of [rsaDnskey(8, [1, 0, 0, 0, 0, 0, 0, 0, 1], n),
	    rsaDnskey(8, F5, new Uint8Array(513).fill(255))])
		assert.equal(await verify(huge, signature), "unsupported");
});

test("the registry snapshot holds only RFC 9904 levels", () => {
	const levels = ["MUST", "MUST NOT", "RECOMMENDED", "NOT RECOMMENDED",
	    "MAY"];
	for (const p of [...Object.values(ALGORITHMS),
	    ...Object.values(DIGESTS)])
		for (const v of [...p.use, ...p.implement])
			assert.ok(levels.includes(v), `${p.name}: ${v}`);
	/* RFC 9904 section 2.2: MUST is not allowed in the Use columns. */
	for (const p of Object.values(ALGORITHMS))
		assert.ok(!p.use.includes("MUST"));
	for (const [n, p] of Object.entries(ALGORITHMS))
		assert.equal(ALGORITHM_NAMES[Number(n)][0], p.name);
	assert.equal(ALGORITHMS[13].use[0], "RECOMMENDED");
	assert.equal(ALGORITHMS[5].use[0], "MUST NOT");
	assert.equal(DIGESTS[2].use[0], "RECOMMENDED");
});

test("the generator reads quoted CSV", () => {
	assert.deepEqual(parseCSV('Number,Description\r\n8,"RSA, SHA-256"\r\n' +
	    '9,"a ""quoted"" word"\n'), [["Number", "Description"],
	    ["8", "RSA, SHA-256"], ["9", 'a "quoted" word']]);
});

test("the generator reads headers that wrap inside their quotes", () => {
	/* The shape of IANA's dns-sec-alg-numbers-1.csv in November 2026. */
	const csv = 'Number,Description,Mnemonic,"Zone\nSigning","Trans.\nSec.",' +
	    '"Use for\nDNSSEC Signing","Use for\nDNSSEC Validation",' +
	    '"Implement for\nDNSSEC Signing","Implement for\nDNSSEC Validation",' +
	    'Reference\n' +
	    '13,ECDSA Curve P-256 with SHA-256,ECDSAP256SHA256,Y,*,MUST,MUST,' +
	    'MUST,MUST,[RFC6605]\n' +
	    '19-122,Unassigned,,,,,,,,\n';
	assert.deepEqual(table(csv, "Mnemonic", "Signing", "Signing"), [{
	    number: 13, name: "ECDSAP256SHA256", use: ["MUST", "MUST"],
	    implement: ["MUST", "MUST"] }]);
	/* An entry with no levels, or no mnemonic, still has a name. */
	const n = names(csv + '2,Diffie-Hellman,DH,N,Y,,,,,[RFC2539]\n' +
	    '4,"Reser""ved",,,,,,,,[RFC6725]\n');
	assert.deepEqual(n.map((x) => [x[0], x[1]]),
	    [[13, "ECDSAP256SHA256"], [2, "DH"], [4, 'Reser"ved']]);
	assert.match(renderNames(n), /\t2: \["DH", "Diffie-Hellman"\],\n/);
	assert.match(renderNames(n), /\["Reser\\"ved", "Reser\\"ved"\]/);
});
