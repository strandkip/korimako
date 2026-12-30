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
 * dns_audit against a small world of zones signed by the test itself:
 * a root, test., and example.test., each on two servers. Each test
 * breaks one thing and checks that the audit says so, and only so.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { AUDITS_PER_HOUR, type Env, handleRequest } from "../src/app.ts";
import { type AuditResult, auditText, compact, runAudit } from "../src/audit.ts";
import {
	type Key, type RR, type Server, T, type ZoneSpec, Zone, dsFor, encodeResponse,
	bitmap, genKey, rd, sign, world,
} from "./world.ts";
import { typeName } from "../src/constants.ts";
import { COMPILED } from "../src/iana.ts";
import type { Level } from "../src/registry.ts";
import { keyTag } from "../src/rdata.ts";
import {
	KeyCache, type NSEC, type NSEC3, TypeMap, base32hex, lowerName,
	nsec3Hash, proveNSEC, proveNSEC3,
} from "../src/dnssec.ts";
import { type Record, decodeMessage, parseName } from "../src/wire.ts";

interface Opts {
	/* The servers of test. also serve example.test. */
	shared?: boolean;
	testAddrs?: [string, string];
	exampleV6?: boolean;
	exampleKeys?: Key[] | null;	/* null: unsigned */
	exampleDS?: Uint8Array[];	/* override the DS at test. */
	example?: Partial<ZoneSpec>;
	exampleServers?: { [a: string]: Partial<Server> };
	extra?: [string, number, number, Uint8Array][];
	testExtra?: [string, number, number, Uint8Array][];
	testNsec3?: ZoneSpec["nsec3"];
	exampleAddrs?: [string, string];
	/* More zones on test.'s servers, and more servers, by address. */
	testAlso?: ZoneSpec[];
	moreServers?: { [a: string]: ZoneSpec[] };
}

const keys = {
	root: await genKey(13), test: await genKey(13),
	example: await genKey(13), other: await genKey(13),
	rsa1: await genKey(5), ed: await genKey(15), ed448: await genKey(16),
};

async function build(o: Opts = {}) {
	const [e1, e2] = o.exampleAddrs ?? ["192.0.2.21", "198.51.100.22"];
	const [t1, t2] = o.testAddrs ?? ["192.0.2.11", "198.51.100.12"];
	const exKeys = o.exampleKeys === null ? [] : o.exampleKeys ??
	    [keys.example];
	const exSpec: ZoneSpec = {
		apex: "example.test.",
		keys: exKeys,
		records: [
			["example.test.", T.SOA, 3600, rd.SOA("ns1.example.test.",
			    2026112801)],
			["example.test.", T.NS, 3600, rd.NS("ns1.example.test.")],
			["example.test.", T.NS, 3600, rd.NS("ns2.example.test.")],
			["ns1.example.test.", T.A, 3600, rd.A(e1)],
			["ns2.example.test.", T.A, 3600, rd.A(e2)],
			...(o.exampleV6 ? [["ns1.example.test.", T.AAAA, 3600,
			    rd.AAAA("2001:db8::21")] as [string, number, number,
			    Uint8Array]] : []),
			["www.example.test.", T.A, 300, rd.A("198.51.100.80")],
			...(o.extra ?? []),
		],
		...o.example,
	};
	const example = await new Zone(exSpec).sign(exSpec);
	const ds = o.exampleDS ?? await Promise.all(exKeys.filter((k) =>
	    k.flags & 1).map((k) => dsFor("example.test.", k)));
	const testSpec: ZoneSpec = {
		apex: "test.",
		keys: [keys.test],
		nsec3: o.testNsec3,
		records: [
			["test.", T.SOA, 3600, rd.SOA("ns1.nic.test.", 7)],
			["test.", T.NS, 3600, rd.NS("ns1.nic.test.")],
			["test.", T.NS, 3600, rd.NS("ns2.nic.test.")],
			["ns1.nic.test.", T.A, 3600, rd.A(t1)],
			["ns2.nic.test.", T.A, 3600, rd.A(t2)],
			["root-ns1.test.", T.A, 3600, rd.A("192.0.2.1")],
			["root-ns2.test.", T.A, 3600, rd.A("198.51.100.2")],
			["example.test.", T.NS, 3600, rd.NS("ns1.example.test.")],
			["example.test.", T.NS, 3600, rd.NS("ns2.example.test.")],
			["ns1.example.test.", T.A, 3600, rd.A(e1)],
			["ns2.example.test.", T.A, 3600, rd.A(e2)],
			...(o.exampleV6 ? [["ns1.example.test.", T.AAAA, 3600,
			    rd.AAAA("2001:db8::21")] as [string, number, number,
			    Uint8Array]] : []),
			...ds.map((d): [string, number, number, Uint8Array] =>
			    ["example.test.", T.DS, 3600, d]),
			...(o.testExtra ?? []),
		],
	};
	const tz = await new Zone(testSpec).sign(testSpec);
	const rootSpec: ZoneSpec = {
		apex: ".",
		keys: [keys.root],
		records: [
			[".", T.SOA, 86400, rd.SOA("root-ns1.test.", 2026112800)],
			[".", T.NS, 518400, rd.NS("root-ns1.test.")],
			[".", T.NS, 518400, rd.NS("root-ns2.test.")],
			["test.", T.NS, 172800, rd.NS("ns1.nic.test.")],
			["test.", T.NS, 172800, rd.NS("ns2.nic.test.")],
			["ns1.nic.test.", T.A, 172800, rd.A(t1)],
			["ns2.nic.test.", T.A, 172800, rd.A(t2)],
			["root-ns1.test.", T.A, 172800, rd.A("192.0.2.1")],
			["root-ns2.test.", T.A, 172800, rd.A("198.51.100.2")],
			["test.", T.DS, 86400, await dsFor("test.", keys.test)],
		],
	};
	const root = await new Zone(rootSpec).sign(rootSpec);
	const also = await Promise.all((o.testAlso ?? []).map((x) =>
	    new Zone(x).sign(x)));
	const servers: { [a: string]: Server } = {
		"192.0.2.1": { zones: [root], nsid: "root1" },
		"198.51.100.2": { zones: [root] },
		[t1]: { zones: [tz, ...(o.shared ? [example] : []), ...also] },
		[t2]: { zones: [tz, ...(o.shared ? [example] : []), ...also] },
		[e1]: { zones: [example], ...o.exampleServers?.[e1] },
		[e2]: { zones: [example], ...o.exampleServers?.[e2] },
	};
	for (const [a, s] of Object.entries(o.exampleServers ?? {}))
		if (servers[a] === undefined)
			servers[a] = { zones: [example], ...s };
	const more: Zone[] = [];
	for (const [a, specs] of Object.entries(o.moreServers ?? {})) {
		const zs = await Promise.all(specs.map((x) => new Zone(x).sign(x)));
		more.push(...zs);
		servers[a] = { zones: zs };
	}
	const w = world(servers, [root, tz, example, ...also, ...more]);
	const rootDS = await dsFor(".", keys.root);
	const hex = [...rootDS.subarray(4)].map((b) => b.toString(16)
	    .padStart(2, "0")).join("").toUpperCase();
	return {
		...w, example, tz, servers,
		opts: {
			hints: [
				{ name: "root-ns1.test.", addresses: ["192.0.2.1"] },
				{ name: "root-ns2.test.", addresses: ["198.51.100.2"] },
			],
			anchors: [{ keyTag: keys.root.tag, algorithm: 13,
			    digestType: 2, digest: hex }],
		},
	};
}

async function audit(o: Opts = {}, args: { [k: string]: unknown } = {}):
    Promise<AuditResult & { sent: unknown[] }> {
	const w = await build(o);
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"], ...args }, w.opts);
	return { ...r, sent: w.sent };
}

const sigs = (r: AuditResult, zone: number) => (r.zones[zone] as
    { signatures: { [k: string]: unknown }[] }).signatures;

const codes = (r: AuditResult) => r.findings
    .filter((f) => f.severity !== "notice").map((f) => f.code).sort();

test("a healthy signed delegation is secure with nothing to report", async () => {
	const r = await audit();
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
	assert.deepEqual(r.zones.map((z) => (z as { zone: string }).zone),
	    [".", "test.", "example.test."]);
	const ex = r.zones[2] as { mode: string; validation: string };
	assert.equal(ex.mode, "full");
	assert.equal(ex.validation, "secure");
	const leaf = r.queries.filter((q) => q.zone === "example.test." &&
	    q.qname === "www.example.test." && q.qtype === "A");
	assert.equal(leaf.length, 2);
	assert.ok(r.queries.some((q) => q.nsid === "root1"));
	if (process.env.KORIMAKO_SHOW)
		(await import("node:fs")).writeFileSync(process.env.KORIMAKO_SHOW,
		    JSON.stringify(r, null, 1));
});

test("a serial skew between child servers is a warning", async () => {
	const stale = await new Zone({ apex: "example.test.", keys:
	    [keys.example], records: [
		["example.test.", T.SOA, 3600, rd.SOA("ns1.example.test.",
		    2026112700)],
		["example.test.", T.NS, 3600, rd.NS("ns1.example.test.")],
		["example.test.", T.NS, 3600, rd.NS("ns2.example.test.")],
		["ns1.example.test.", T.A, 3600, rd.A("192.0.2.21")],
		["ns2.example.test.", T.A, 3600, rd.A("198.51.100.22")],
		["www.example.test.", T.A, 300, rd.A("198.51.100.81")],
	    ] }).sign({ apex: "example.test.", records: [] });
	const r = await audit({ exampleServers: { "198.51.100.22":
	    { zones: [stale] } } });
	const f = r.findings.find((x) => x.code === "serial-skew");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, /2026112700 from ns2\.example\.test\..*2026112801/);
	assert.ok(codes(r).includes("answer-disagree"));
	assert.equal(r.summary.validation, "secure");
});

test("a server that refuses the child zone is lame", async () => {
	const r = await audit({ exampleServers: { "198.51.100.22":
	    { refuse: true } } });
	const f = r.findings.find((x) => x.code === "lame");
	assert.ok(f);
	assert.ok(f.servers.every((s) => s.address === "198.51.100.22"));
	assert.equal(r.summary.validation, "secure");
});

test("a server that does not answer is reported, not fatal", async () => {
	const r = await audit({ exampleServers: { "198.51.100.22":
	    { silent: true } } });
	assert.ok(codes(r).includes("no-response"));
	assert.equal(r.summary.validation, "secure");
});

test("a DS that matches no key makes the zone bogus", async () => {
	const r = await audit({ exampleDS: [await dsFor("example.test.",
	    keys.other)] });
	assert.equal(r.summary.validation, "bogus");
	const f = r.findings.find((x) => x.code === "ds-no-key");
	assert.ok(f);
	assert.equal(f.severity, "error");
	assert.ok(codes(r).includes("dnskey-unsigned"));
});

test("a stale DS beside a good one is only a notice", async () => {
	const r = await audit({ exampleDS: [await dsFor("example.test.",
	    keys.other), await dsFor("example.test.", keys.example)] });
	assert.equal(r.summary.validation, "secure");
	const f = r.findings.find((x) => x.code === "ds-no-key");
	assert.equal(f?.severity, "notice");
});

test("expired signatures are errors", async () => {
	const now = Math.floor(Date.now() / 1000);
	const r = await audit({ example: { inception: now - 40 * 86400,
	    expiration: now - 86400 } });
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("dnskey-unsigned"));
});

test("a bogus zone's own signatures are still checked", async () => {
	const now = Math.floor(Date.now() / 1000);
	const ds = [await dsFor("example.test.", keys.other)];
	const old = await audit({ exampleDS: ds, example: {
	    inception: now - 40 * 86400, expiration: now - 86400 } });
	assert.ok(old.findings.some((f) => f.code === "sig-expired" &&
	    f.severity === "error" && /www\.example\.test\. A /.test(f.message)),
	    JSON.stringify(old.findings, null, 1));
	const soon = await audit({ exampleDS: ds, example: {
	    inception: now - 20 * 86400, expiration: now + 2 * 86400 } });
	assert.ok(codes(soon).includes("sig-expiring"));
	/* Good signatures by keys that nothing vouches for change nothing. */
	const good = await audit({ exampleDS: ds });
	assert.deepEqual(codes(good), ["dnskey-unsigned", "ds-no-key"]);
	for (const r of [old, soon, good]) {
		assert.equal(r.summary.validation, "bogus");
		assert.deepEqual(r.proofs, []);
	}
});

test("a KSK's expired RRSIG beside a ZSK's good one is reported", async () => {
	/* As at dnssec-failed.org on 30 December 2026. */
	const now = Math.floor(Date.now() / 1000);
	const ksk = await genKey(13, 257), zsk = await genKey(13, 256);
	const pair = { exampleKeys: [ksk, zsk] };
	const past = await build({ ...pair, example: { signWith: [ksk],
	    inception: now - 40 * 86400, expiration: now - 86400 } });
	const s = past.example.withSigs("example.test.", T.DNSKEY, true)
	    .find((x) => x.type === T.RRSIG) as RR;
	const w = await build({ ...pair, example: { signWith: [zsk] },
	    exampleDS: [await dsFor("example.test.", keys.other)] });
	for (const a of ["192.0.2.21", "198.51.100.22"])
		w.servers[a].mangle = (b, n, t) => n === "example.test." &&
		    t === T.DNSKEY ? rebuild(b, (o) => { o.answer.push(s); }) : b;
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, w.opts);
	assert.equal(r.summary.validation, "bogus");
	assert.deepEqual(codes(r), ["dnskey-unsigned", "ds-no-key",
	    "sig-expired"], JSON.stringify(r.findings, null, 1));
	const f = r.findings.find((x) => x.code === "sig-expired");
	assert.equal(f?.severity, "warning");
	assert.match(f.message, new RegExp(`DNSKEY .* by key ${ksk.tag} on `));
	/* The list has both, and who made each. */
	const l = sigs(r, 2).filter((x) => x.type === "DNSKEY");
	assert.deepEqual(l.map((x) => [x.key_tag, x.result]).sort(),
	    [[ksk.tag, "expired"], [zsk.tag, "valid"]].sort());
	assert.equal(l.find((x) => x.key_tag === ksk.tag)?.expiration,
	    new Date((now - 86400) * 1000).toISOString());
	assert.match(auditText(r), new RegExp(
	    `RRSIG:.*${ksk.tag} expired over DNSKEY`));
});

test("each zone lists its signatures and what became of them", async () => {
	const now = Math.floor(Date.now() / 1000);
	const r = await audit({ example: { inception: now - 5 * 86400,
	    expiration: now + 20 * 86400 } });
	assert.deepEqual(r.zones.map((_, i) => sigs(r, i).every((x) =>
	    x.result === "valid")), [true, true, true]);
	assert.ok(sigs(r, 1).some((x) => x.owner === "example.test." &&
	    x.type === "DS" && x.key_tag === keys.test.tag));
	const a = sigs(r, 2).filter((x) => x.owner === "www.example.test." &&
	    x.type === "A");
	/* Two servers sent it; it is listed once, with both responses. */
	assert.equal(a.length, 1);
	assert.equal(a[0].algorithm, 13);
	assert.equal(a[0].inception, new Date((now - 5 * 86400) * 1000)
	    .toISOString());
	assert.ok((a[0].responses as string[]).every((x) => x in r.responses));
	assert.ok((a[0].responses as string[]).length > 0);
	/* Without the evidence, its response ids would lead nowhere. */
	assert.ok(sigs(compact(r), 2).every((x) => x.responses === undefined));
	assert.equal(sigs(compact(r), 2).length, sigs(r, 2).length);
});

test("a signed zone with no DS lists no signatures", async () => {
	const r = await audit({ exampleDS: [] });
	assert.equal(r.summary.validation, "insecure");
	assert.deepEqual(sigs(r, 2), []);
});

test("a signature by a key the zone does not publish is no-key", async () => {
	const r = await audit({ exampleDS: [await dsFor("example.test.",
	    keys.other)], example: { signWith: [keys.other] } });
	assert.ok(sigs(r, 2).length > 0);
	assert.ok(sigs(r, 2).every((x) => x.result === "no-key" &&
	    x.key_tag === keys.other.tag));
});

test("a zone lists only so many signatures", async () => {
	const w = await build();
	const s = w.example.withSigs("www.example.test.", T.A, true)
	    .find((x) => x.type === T.RRSIG) as RR;
	/* The inception is the 12th to 15th octets of the RDATA. */
	const r = await changed((o) => { o.answer.push(...[...Array(300).keys()]
	    .map((i) => { const rdata = Uint8Array.from(s.rdata);
		rdata[14] = i >> 8; rdata[15] = i; return { ...s, rdata }; })); });
	assert.equal(sigs(r, 2).length, 200);
	assert.equal((r.zones[2] as { more_signatures?: boolean })
	    .more_signatures, true);
	assert.match(auditText(r), /RRSIG: .*, and more/);
});

test("a zone with a DS and no keys has no signatures to miss", async () => {
	const r = await audit({ exampleKeys: null,
	    exampleDS: [await dsFor("example.test.", keys.other)] });
	assert.ok(!codes(r).includes("do-ignored"),
	    JSON.stringify(r.findings, null, 1));
});

test("an expired RRSIG beside one that holds is a warning", async () => {
	const now = Math.floor(Date.now() / 1000);
	const past = await build({ example: { inception: now - 40 * 86400,
	    expiration: now - 86400 } });
	const s = past.example.withSigs("www.example.test.", T.A, true)
	    .find((x) => x.type === T.RRSIG) as RR;
	const r = await changed((o) => { o.answer.push(s); });
	assert.equal(r.summary.validation, "secure");
	const f = r.findings.filter((x) => x.code === "sig-expired");
	assert.equal(f.length, 1, JSON.stringify(r.findings, null, 1));
	assert.equal(f[0].severity, "warning");
	assert.ok(f[0].message.includes(`by key ${keys.example.tag} on ` +
	    new Date((now - 86400) * 1000).toISOString().slice(0, 10)));
});

test("signatures about to expire are warnings", async () => {
	const now = Math.floor(Date.now() / 1000);
	const r = await audit({ example: { inception: now - 20 * 86400,
	    expiration: now + 2 * 86400 } });
	assert.equal(r.summary.validation, "secure");
	assert.ok(codes(r).includes("sig-expiring"));
	assert.ok(!codes(r).includes("sig-expired"));
});

test("short-lived signatures are judged by their own lifetime", async () => {
	const now = Math.floor(Date.now() / 1000);
	/* As Cloudflare signs: valid for about 26 hours, 24 of them left. */
	const fresh = await audit({ example: { inception: now - 2 * 3600,
	    expiration: now + 24 * 3600 } });
	assert.ok(!codes(fresh).includes("sig-expiring"),
	    JSON.stringify(fresh.findings, null, 1));
	/* Less than a quarter of 26 hours left. */
	const stale = await audit({ example: { inception: now - 22 * 3600,
	    expiration: now + 4 * 3600 } });
	assert.ok(codes(stale).includes("sig-expiring"));
});

test("an unsigned child with an NSEC proof is insecure, and fine", async () => {
	const r = await audit({ exampleKeys: null });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "insecure");
	assert.deepEqual(sigs(r, 2), []);
});

test("an unsigned child with an NSEC3 proof is insecure, and fine", async () => {
	const r = await audit({ exampleKeys: null, testNsec3: { iterations: 0,
	    salt: [] } });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "insecure");
	const f = r.findings.find((x) => x.code === "nsec3-no-opt-out");
	assert.equal(f?.zone, "test.", JSON.stringify(r.findings, null, 1));
});

test("NSEC3 opt-out proves an insecure delegation", async () => {
	const r = await audit({ exampleKeys: null, testNsec3: { iterations: 0,
	    salt: [], optOut: true } });
	assert.equal(r.summary.validation, "insecure");
	assert.ok(r.findings.some((f) => f.code === "nsec3-opt-out"));
	assert.ok(!r.findings.some((f) => f.code === "nsec3-no-opt-out"));
});

test("NSEC3 with iterations and salt draws the RFC 9276 warning", async () => {
	const r = await audit({ exampleKeys: null, testNsec3: { iterations: 5,
	    salt: [0xab, 0xcd] } });
	assert.equal(r.summary.validation, "insecure");
	assert.ok(codes(r).includes("nsec3-iterations") &&
	    codes(r).includes("nsec3-salt"));
});

/* Drop the index'th RRset of a type from the authority section. */
function dropAuthority(type: number, index: number) {
	return (b: Uint8Array): Uint8Array => {
		const m = decodeMessage(b);
		const owners = [...new Set(m.authority.filter((x) => x.type ===
		    type).map((x) => x.name.toLowerCase()))];
		const gone = owners[index];
		const rr = (x: Record) => ({ name: x.name, type: x.type,
		    ttl: x.ttl, rdata: x.wire as Uint8Array });
		const keep = m.authority.filter((x) => !(x.name.toLowerCase() ===
		    gone && (x.type === type || (x.type === T.RRSIG &&
		    x.rdata.startsWith(typeName(type) + " ")))));
		return encodeResponse({ id: m.header.id, name: m.question[0].name,
		    type: m.question[0].type }, { aa: m.header.aa, rcode: m.rcode,
		    answer: m.answer.map(rr), authority: keep.map(rr), d: true });
	};
}

test("NXDOMAIN with NSEC3 is secure, and the proof is spelt out", async () => {
	const r = await audit({ example: { nsec3: { iterations: 0,
	    salt: [] } } }, { name: "nope.example.test" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
	const p = r.proofs.find((x) => x.zone === "example.test." &&
	    x.claim === "nxdomain");
	assert.ok(p, JSON.stringify(r.proofs, null, 1));
	assert.equal(p.result, "holds");
	assert.equal(p.method, "NSEC3");
	assert.deepEqual(p.steps.map((s) => [s.role, s.name, s.relation]), [
		["closest encloser", "example.test.", "matches"],
		["next closer", "nope.example.test.", "covers"],
		["wildcard", "*.example.test.", "covers"],
	]);
	assert.equal(p.responses.length, 2);
	assert.match(auditText(r), /;; PROOFS\nexample\.test\.: nope\.example\.test\. does not exist; NSEC3, SHA-1, 0 iterations, salt -; holds/);
});

test("NXDOMAIN under NSEC3 opt-out holds but is not authenticated", async () => {
	const r = await audit({ example: { nsec3: { iterations: 0, salt: [],
	    optOut: true } } }, { name: "nope.example.test" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "insecure");
	assert.ok(r.findings.some((f) => f.code === "nsec3-opt-out-answer"));
	assert.ok(r.proofs.some((x) => x.claim === "nxdomain" &&
	    x.result === "holds, opt-out"));
});

test("an NSEC3 proof that does not hold is shown failing", async () => {
	const r = await audit({ example: { nsec3: { iterations: 0,
	    salt: [] } }, exampleServers: { "192.0.2.21": {
	    mangle: dropAuthority(T.NSEC3, 1) } } }, { name: "nope.example.test" });
	assert.ok(codes(r).includes("denial-invalid"));
	assert.equal(r.summary.validation, "bogus");
	assert.ok(r.proofs.some((x) => x.result === "fails"));
});

/* Rebuild a response with its sections, or its RCODE, changed. */
function rebuild(b: Uint8Array, f: (o: { rcode: number; answer: RR[];
    authority: RR[]; additional: RR[] }) => void): Uint8Array {
	const m = decodeMessage(b);
	const rr = (x: Record): RR => ({ name: x.name, type: x.type,
	    ttl: x.ttl, rdata: x.wire as Uint8Array });
	const o = { rcode: m.rcode, answer: m.answer.map(rr),
	    authority: m.authority.map(rr), additional: m.additional.map(rr) };
	f(o);
	return encodeResponse({ id: m.header.id, name: m.question[0].name,
	    type: m.question[0].type }, { ...o, aa: m.header.aa, d: true });
}

/* Audit example.test. with both its servers' answers for www changed. */
async function changed(f: Parameters<typeof rebuild>[1], o: Opts = {},
    args = {}) {
	const mangle = (b: Uint8Array, name: string, type: number) =>
	    name === "www.example.test." && type !== T.DS ? rebuild(b, f) : b;
	return audit({ ...o, exampleServers: { "192.0.2.21": { mangle },
	    "198.51.100.22": { mangle } } }, args);
}

test("a signed answer sent with NXDOMAIN is not secure", async () => {
	const r = await changed((o) => { o.rcode = 3; });
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("answer-mismatch"));
	assert.match(r.summary.answer, /198\.51\.100\.80.*with NXDOMAIN \(not validated\)/);
});

test("a signed RRset of another type is no answer", async () => {
	const other = await new Zone({ apex: "example.test.", keys:
	    [keys.example], records: [
		["example.test.", T.SOA, 3600, rd.SOA("ns1.example.test.", 1)],
		["www.example.test.", T.AAAA, 300, rd.AAAA("2001:db8::80")],
	    ] }).sign({ apex: "example.test.", records: [] });
	const r = await changed((o) => {
		o.answer = other.withSigs("www.example.test.", T.AAAA, true);
	});
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("answer-mismatch"));
});

test("unsigned records beside a signed CNAME are marked", async () => {
	const extra: Opts["extra"] = [["alias.example.test.", T.CNAME, 300,
	    rd.CNAME("www.elsewhere.test.")]];
	const mangle = (b: Uint8Array, name: string) =>
	    name === "alias.example.test." ? rebuild(b, (o) => {
		if (o.answer.length > 0)
			o.answer.push({ name: "www.elsewhere.test.", type: T.A,
			    ttl: 300, rdata: rd.A("203.0.113.9") });
	    }) : b;
	const r = await audit({ extra, exampleServers: { "192.0.2.21":
	    { mangle }, "198.51.100.22": { mangle } } },
	    { name: "alias.example.test" });
	assert.equal(r.summary.validation, "secure",
	    JSON.stringify(r.findings, null, 1));
	assert.match(r.summary.answer, /CNAME www\.elsewhere\.test\.; www/);
	assert.match(r.summary.answer, /A 203\.0\.113\.9 \(not validated\)/);
});

test("records for another name are no answer", async () => {
	const r = await changed((o) => {
		o.answer = [];
		o.answer.push({ name: "x.example.test.", type: T.A, ttl: 300,
		    rdata: rd.A("203.0.113.9") });
	});
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("answer-mismatch"));
});

test("a DS of another class is not trusted", async () => {
	const w = await build({ exampleKeys: [keys.other], exampleDS:
	    [await dsFor("example.test.", keys.example)] });
	const ds = await dsFor("example.test.", keys.other);
	const mangle = (b: Uint8Array) => {
		if (!decodeMessage(b).authority.some((x) => x.type === T.DS) &&
		    !decodeMessage(b).answer.some((x) => x.type === T.DS))
			return b;
		const out = rebuild(b, (o) => {
			const s = o.answer.some((x) => x.type === T.DS) ?
			    o.answer : o.authority;
			s.push({ name: "example.test.", type: T.DS, ttl: 3600,
			    rdata: ds });
		});
		/* The class is 8 octets before the RDATA. */
		const at = Buffer.from(out).indexOf(Buffer.from(ds));
		assert.equal(out[at - 7], 1);
		out[at - 7] = 3;
		return out;
	};
	for (const a of ["192.0.2.11", "198.51.100.12"])
		w.servers[a].mangle = mangle;
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, w.opts);
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("ds-no-key"));
});

test("NXDOMAIN with an NSEC proof is secure", async () => {
	const r = await audit({}, { name: "nope.example.test" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("NODATA with an NSEC proof is secure", async () => {
	const r = await audit({}, { type: "TXT" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

const only = (o: Opts, name: string, args = {}) => audit(o, { name,
    ...args });
const both = (mangle: Server["mangle"]) => ({ exampleServers: {
    "192.0.2.21": { mangle }, "198.51.100.22": { mangle } } });
const DEEP: Opts["extra"] = [["a.ent.example.test.", T.A, 300,
    rd.A("198.51.100.81")]];

test("NODATA for an empty non-terminal is secure", async () => {
	const r = await only({ extra: DEEP }, "ent.example.test");
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
	assert.match(r.summary.answer, /^NODATA/);
});

test("NXDOMAIN for an empty non-terminal is bogus", async () => {
	const r = await only({ extra: DEEP, ...both((b, n) =>
	    n === "ent.example.test." ? rebuild(b, (o) => { o.rcode = 3; }) :
	    b) }, "ent.example.test");
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("denial-invalid"));
});

test("a wildcard asked for by its own name needs no denial", async () => {
	const r = await only({ extra: [["*.example.test.", T.A, 300,
	    rd.A("198.51.100.82")]] }, "*.example.test");
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

/* What a server that synthesises from *.example.test. sends for name. */
async function expanded(name: string, extra: Opts["extra"] = [],
    first: (rrs: RR[]) => RR[] = (x) => x) {
	const all: NonNullable<Opts["extra"]> = [["*.example.test.", T.A, 300,
	    rd.A("198.51.100.82")], ...(extra ?? [])];
	const w = await build({ extra: all });
	const an = first(w.example.withSigs("*.example.test.", T.A, true)
	    .map((x) => ({ ...x, name })));
	const mangle = async () => w.example.denial(name, true);
	const den = await mangle();
	for (const a of ["192.0.2.21", "198.51.100.22"])
		w.servers[a].mangle = (b, n, t) => n === name && t === T.A ?
		    rebuild(b, (o) => { o.rcode = 0; o.answer = an;
			o.authority = den; }) : b;
	return runAudit(w.t, { name, families: ["ipv4"] }, w.opts);
}

test("an answer from a wildcard is secure where it applies", async () => {
	const r = await expanded("nope.example.test.");
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("a wildcard does not apply below a name that exists", async () => {
	const r = await expanded("x.www.example.test.");
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("denial-invalid"));
});

test("the label count comes from an RRSIG that verified", async () => {
	/* An RRSIG in front, claiming a wildcard one label further down. */
	const r = await expanded("x.www.example.test.", [], (rrs) => {
		const s = rrs.find((x) => x.type === T.RRSIG) as RR;
		const rdata = Uint8Array.from(s.rdata);
		rdata[3] = 3;
		return [{ ...s, rdata }, ...rrs];
	});
	assert.equal(r.summary.validation, "bogus");
	assert.ok(codes(r).includes("denial-invalid"));
});

test("an NSEC expanded from a wildcard denies nothing", async () => {
	const o: Opts = { extra: [["*.example.test.", T.A, 300,
	    rd.A("198.51.100.82")]] };
	const w = await build(o);
	const nsec = w.example.withSigs("*.example.test.", T.NSEC, true)
	    .map((x) => ({ ...x, name: "www.example.test." }));
	const r = await changed((m) => { m.answer = []; m.authority = nsec; },
	    o, { type: "TXT" });
	assert.equal(r.summary.validation, "bogus");
});

test("a CDS that does not validate asks for nothing", async () => {
	for (const signer of [null, "other.test."]) {
		const del: RR = { name: "example.test.", type: T.CDS, ttl: 3600,
		    rdata: Uint8Array.from([0, 0, 0, 0, 0]) };
		const now = Math.floor(Date.now() / 1000);
		const sig = signer === null ? [] : [await sign(keys.other,
		    "example.test.", T.CDS, [del], signer, now - 9999,
		    now + 9999999)];
		const r = await audit(both((b, _n, t) => t === T.CDS ?
		    rebuild(b, (o) => { o.answer = [del, ...sig]; }) : b));
		assert.ok(!r.findings.some((x) => x.code === "cds-delete"));
		assert.ok(r.findings.some((x) => x.code === "cds-not-validated"),
		    JSON.stringify(r.findings, null, 1));
	}
});

test("a zone whose signatures keep failing is not checked for ever", async () => {
	const w = await build();
	const s = w.example.withSigs("www.example.test.", T.A, true)
	    .find((x) => x.type === T.RRSIG) as RR;
	const bad = (i: number) => {
		const rdata = Uint8Array.from(s.rdata);
		rdata[rdata.length - 1] ^= i + 1;
		return { ...s, rdata };
	};
	const r = await changed((o) => {
		o.answer.unshift(...[...Array(200).keys()].map(bad));
	});
	assert.equal(r.summary.validation, "secure");
	assert.ok(!codes(r).includes("too-many-failures"));
	const w2 = await build();
	for (const a of ["192.0.2.21", "198.51.100.22"])
		w2.servers[a].mangle = (b, n) => n === "www.example.test." ?
		    rebuild(b, (o) => { o.answer.unshift(
		    ...[...Array(200).keys()].map(bad)); }) : b;
	const x = await runAudit(w2.t, { name: "www.example.test",
	    families: ["ipv4"] }, { ...w2.opts, limits: { failedChecks: 50 } });
	assert.equal(codes(x).filter((c) => c === "too-many-failures").length, 1);
	assert.equal(x.summary.validation, "bogus");
});

/* NSEC and NSEC3 records straight to the proofs. */
const nm = (s: string) => lowerName(parseName(s));
const nsec = (owner: string, next: string, types: number[]): NSEC =>
    ({ owner: nm(owner), next: nm(next),
    types: new TypeMap(Uint8Array.from(bitmap(types))) });

test("an NSEC at a zone cut or a DNAME says nothing of names below", () => {
	const z = nm("test."), q = nm("www.example.test.");
	const apex = nsec("test.", "example.test.", [T.NS, T.SOA]);
	for (const types of [[T.NS], [T.NS, T.DS], [39]]) {
		const n = nsec("example.test.", "zz.test.", types);
		assert.equal(proveNSEC([n, apex], z, q, T.A, "nxdomain").ok, false);
		assert.equal(proveNSEC([n, apex], z, q, T.A, "nodata").ok, false);
	}
	/* Beside the cut, or below a name of another sort, it does. */
	const n = nsec("example.test.", "zz.test.", [T.NS]);
	assert.equal(proveNSEC([n, apex], z, nm("f.test."), T.A,
	    "nxdomain").ok, true);
	assert.equal(proveNSEC([nsec("example.test.", "zz.test.", [T.A])],
	    z, q, T.A, "nxdomain").ok, true);
});

test("a parent's NSEC or NSEC3 for a delegation speaks only for DS", async () => {
	const z = nm("test."), q = nm("example.test.");
	const n = nsec("example.test.", "zz.test.", [T.NS]);
	assert.equal(proveNSEC([n], z, q, T.A, "nodata").ok, false);
	assert.equal(proveNSEC([n], z, q, T.DS, "nodata").ok, true);
	const hash = await nsec3Hash(q, new Uint8Array(), 0);
	const n3 = (types: number[]): NSEC3 => ({ owner: [new TextEncoder()
	    .encode(base32hex(hash)), ...z], hash, algorithm: 1, flags: 0,
	    iterations: 0, salt: new Uint8Array(), next: hash,
	    types: new TypeMap(Uint8Array.from(bitmap(types))) });
	const p = async (types: number[], t: number) =>
	    (await proveNSEC3([n3(types)], z, q, t, "nodata")).ok;
	assert.equal(await p([T.NS], T.A), false);
	assert.equal(await p([T.NS], T.DS), true);
	assert.equal(await p([T.NS, T.SOA], T.A), true);
});

test("a wildcard may be an empty non-terminal", () => {
	const z = nm("test."), q = nm("q.test.");
	const recs = [nsec("test.", "a.*.test.", [T.NS, T.SOA]),
	    nsec("a.*.test.", "test.", [T.A])];
	assert.equal(proveNSEC(recs, z, q, T.A, "nodata").ok, true);
	assert.equal(proveNSEC(recs, z, q, T.A, "nxdomain").ok, false);
});

test("RSASHA1 draws the registry's MUST NOT for signing", async () => {
	const r = await audit({ exampleKeys: [keys.rsa1] });
	assert.equal(r.summary.validation, "secure");
	const f = r.findings.find((x) => x.code === "algorithm-must-not-sign");
	assert.ok(f);
	assert.equal(f.zone, "example.test.");
	assert.equal(f.severity, "warning");
	assert.ok(r.findings.some((x) => x.code === "rsa-key-size"));
});

test("Ed25519 validates", async () => {
	const r = await audit({ exampleKeys: [keys.ed] });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("Ed448 validates where WebCrypto has it", async () => {
	const r = await audit({ exampleKeys: [keys.ed448] });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("Ed448 without WebCrypto support, as in Workers, is no error", async () => {
	const imp = crypto.subtle.importKey;
	crypto.subtle.importKey = function (this: SubtleCrypto,
	    ...a: Parameters<SubtleCrypto["importKey"]>) {
		if ((a[2] as { name?: string }).name === "Ed448")
			return Promise.reject(new DOMException("Ed448",
			    "NotSupportedError"));
		return imp.apply(this, a);
	} as SubtleCrypto["importKey"];
	try {
		const r = await audit({ exampleKeys: [keys.ed448] });
		assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null,
		    1));
		assert.ok(r.findings.some((f) => f.code ===
		    "unsupported-by-tool"));
		assert.equal(r.summary.validation, "indeterminate");
		/* Signed, and the list says so. */
		assert.ok(sigs(r, 2).length > 3);
		assert.ok(sigs(r, 2).every((s) => s.result === "unsupported"));
	} finally {
		crypto.subtle.importKey = imp;
	}
});

/* A key of an algorithm that nothing can check yet. */
async function strange(): Promise<Key> {
	const k = await genKey(13);
	const rdata = Uint8Array.from(k.rdata);
	rdata[3] = 23;
	return { ...k, alg: 23, signAs: 13, rdata, tag: keyTag(rdata) };
}

test("an algorithm the tool does not know leaves a zone unjudged", async () => {
	/* As alg18.dnstest.dev was, on 30 December 2026. */
	const k = await strange();
	const r = await audit({ exampleKeys: [k] });
	assert.equal(r.summary.validation, "indeterminate");
	assert.deepEqual(codes(r), ["algorithm-validation-optional"],
	    JSON.stringify(r.findings, null, 1));
	assert.equal(r.findings.filter((f) => f.code ===
	    "unsupported-by-tool").length, 1);
	const l = sigs(r, 2);
	assert.ok(l.some((s) => s.type === "DNSKEY" && s.key_tag === k.tag));
	assert.ok(l.every((s) => s.result === "unsupported"));
	/* What can be seen without the algorithm is still a fault. */
	const now = Math.floor(Date.now() / 1000);
	const old = await audit({ exampleKeys: [k], example: {
	    inception: now - 40 * 86400, expiration: now - 86400 } });
	assert.equal(old.summary.validation, "indeterminate");
	assert.ok(codes(old).includes("dnskey-unsigned"));
	/*
	 * No key for the DS, as TLDs have for algorithms 23 and 253: unsigned to
	 * a validator without the algorithm, and bogus to one with it.
	 */
	const other = await dsFor("example.test.", await strange());
	for (const exampleKeys of [[k], [keys.example]]) {
		const lost = await audit({ exampleKeys, exampleDS: [other] });
		assert.equal(lost.summary.validation, "indeterminate");
		assert.ok(codes(lost).includes("ds-no-key"));
		assert.equal(lost.findings.filter((f) => f.code ===
		    "unsupported-by-tool").length, 1);
	}
	/* Beside a DS that can be checked and matches nothing, it is bogus. */
	const both = await audit({ exampleKeys: [keys.example], exampleDS:
	    [other, await dsFor("example.test.", await genKey(13))] });
	assert.equal(both.summary.validation, "bogus");
});

test("what the runtime can check is asked of the runtime", async () => {
	const c = new KeyCache();
	for (const a of [5, 7, 8, 10, 13, 14, 15, 16])
		assert.equal(await c.supports(a), true, `${a}`);
	for (const a of [1, 12, 17, 23, 253])
		assert.equal(await c.supports(a), false, `${a}`);
	const imp = crypto.subtle.importKey;
	crypto.subtle.importKey = () => Promise.reject(new DOMException("no",
	    "NotSupportedError"));
	try {
		assert.equal(await new KeyCache().supports(16), false);
	} finally {
		crypto.subtle.importKey = imp;
	}
	/* As in production, where there is no Ed448 and the rest works. */
	const other = await dsFor("example.test.", await genKey(16));
	const lost = () => audit({ exampleKeys: [keys.example],
	    exampleDS: [other] });
	assert.equal((await lost()).summary.validation, "bogus");
	crypto.subtle.importKey = ((f: "raw", k: ArrayBuffer,
	    a: { name: string }, ...rest: [boolean, "verify"[]]) =>
	    a.name === "Ed448" ? Promise.reject(new DOMException("no",
	    "NotSupportedError")) : imp.call(crypto.subtle, f, k, a, ...rest)
	) as typeof imp;
	try {
		assert.equal(await new KeyCache().supports(16), false);
		assert.equal(await new KeyCache().supports(15), true);
		const r = await lost();
		assert.equal(r.summary.validation, "indeterminate");
		assert.ok(codes(r).includes("ds-no-key"));
	} finally {
		crypto.subtle.importKey = imp;
	}
});

test("a DS digest the tool cannot compute is no error", async () => {
	const ds = await dsFor("example.test.", keys.example);
	ds[3] = 5;
	const r = await audit({ exampleDS: [ds] });
	assert.equal(r.summary.validation, "indeterminate");
	assert.ok(!codes(r).includes("dnskey-unsigned") &&
	    !codes(r).includes("ds-no-key"), JSON.stringify(r.findings, null, 1));
	/* Its signatures can be checked, though nothing vouches for them. */
	assert.ok(sigs(r, 2).every((s) => s.result === "valid"));
});

test("algorithms not for signing zones leave a zone unsigned", async () => {
	/* DS for algorithms 2 and 4 are published in several TLDs. */
	for (const [alg, code] of [[2, "algorithm-not-for-zones"],
	    [4, "algorithm-not-for-zones"], [200, "algorithm-unassigned"]] as
	    [number, string][]) {
		const ds = await dsFor("example.test.", keys.example);
		ds[2] = alg;
		const r = await audit({ exampleDS: [ds] });
		assert.equal(r.summary.validation, "insecure", `${alg}`);
		assert.deepEqual(codes(r), [code, "digest-treated-insecure"]);
	}
	const ds = await dsFor("example.test.", keys.example);
	ds[3] = 13;
	const r = await audit({ exampleDS: [ds] });
	assert.equal(r.summary.validation, "insecure");
	assert.ok(codes(r).includes("digest-unassigned"));
});

test("an audit goes by the registries it is given", async () => {
	const w = await build();
	const { algorithms, digests } = COMPILED;
	const registries = {
		algorithms: { ...algorithms, updated: "2027-02-01",
		    fetched: "2027-02-02T00:00:00.000Z",
		    policy: { ...algorithms.policy, 13: {
		    ...algorithms.policy[13], use: ["MUST NOT", "RECOMMENDED"] as
		    [Level, Level] } } },
		digests,
		anchors: { updated: "", fetched: null, anchors: w.opts.anchors },
	};
	const { anchors: _, ...opts } = w.opts;
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, { ...opts, registries });
	assert.equal(r.summary.validation, "secure");
	assert.ok(codes(r).includes("algorithm-must-not-sign"));
	const p = r.policy as { dns_sec_alg_numbers: string; fetched: object };
	assert.equal(p.dns_sec_alg_numbers, "2027-02-01");
	assert.deepEqual(p.fetched, { algorithms: "2027-02-02T00:00:00.000Z",
	    digests: null, trust_anchors: null });
});

test("each audit says what the registry said of what it saw", async () => {
	const ds = await dsFor("example.test.", keys.example);
	const dh = Uint8Array.from(ds), none = Uint8Array.from(ds);
	dh[2] = 2;
	none[2] = 200;
	const r = await audit({ exampleDS: [ds, dh, none,
	    await dsFor("example.test.", keys.example, 1)] });
	const p = r.policy as { algorithms: object; digests: object };
	assert.deepEqual(p.algorithms, {
		2: { name: "DH", description: "Diffie-Hellman", signing: null,
		    validation: null },
		13: { name: "ECDSAP256SHA256",
		    description: "ECDSA Curve P-256 with SHA-256",
		    signing: "RECOMMENDED", validation: "RECOMMENDED" },
		200: { name: null, description: null, signing: null,
		    validation: null },
	});
	assert.deepEqual(p.digests, {
		1: { name: "SHA-1", delegation: "MUST NOT",
		    validation: "RECOMMENDED" },
		2: { name: "SHA-256", delegation: "RECOMMENDED",
		    validation: "RECOMMENDED" },
	});
});

const mldsa = await crypto.subtle.generateKey({ name: "ML-DSA-44" }, true,
    ["sign", "verify"]).then(() => true, () => false);

test("ML-DSA-44 validates where WebCrypto has it", { skip: !mldsa &&
    "no ML-DSA in this Node.js" }, async () => {
	const k = await genKey(18);
	const r = await audit({ exampleKeys: [k] });
	assert.equal(r.summary.validation, "secure",
	    JSON.stringify(r.findings, null, 1));
	assert.deepEqual(codes(r), ["algorithm-validation-optional"]);
	const bad = await audit({ exampleKeys: [k], example: {
	    signWith: [{ ...await genKey(18), tag: k.tag }] } });
	assert.equal(bad.summary.validation, "bogus");
});

test("MTL-ML-DSA-44, with its ladders shared in every way", { skip: !mldsa &&
    "no ML-DSA in this Node.js" }, async () => {
	const k = await genKey(19), z = await genKey(19, 256);
	const run = (example: Partial<ZoneSpec>, extra: Opts = {}) =>
	    audit({ exampleKeys: [k, z], ...extra, example });
	for (const ladders of ["all", "first", "last"] as const) {
		const r = await run({ ladders });
		assert.equal(r.summary.validation, "secure", ladders);
		assert.deepEqual(codes(r), ["algorithm-validation-optional"],
		    JSON.stringify(r.findings, null, 1));
		assert.ok(sigs(r, 2).every((s) => s.result === "valid"));
		/* A denial has several RRSIGs, which one ladder can serve. */
		const no = await audit({ exampleKeys: [k, z], example:
		    { ladders } }, { name: "no.example.test." });
		assert.equal(no.summary.validation, "secure", ladders);
	}
	/* A server must send the ladder, and only other keys have signed. */
	assert.equal((await run({ ladders: "none" })).summary.validation,
	    "bogus");
	const alter = { mangle: (r: Uint8Array) => {
		const at = r.findIndex((_, i) => [198, 51, 100, 80].every((b, j) =>
		    r[i + j] === b));
		if (at >= 0)
			r[at + 3]++;
		return r;
	} };
	assert.equal((await run({}, { exampleServers: { "192.0.2.21": alter,
	    "198.51.100.22": alter } })).summary.validation, "bogus");
	/* But a resolver may have parted it from the RRSIG since. */
	const cancel = { "192.0.2.21": { cancel: true },
	    "198.51.100.22": { cancel: true } };
	for (const [ladders, state] of [["first", "secure"],
	    ["none", "indeterminate"]] as const) {
		const r = await run({ ladders }, { exampleServers: cancel });
		assert.equal((r.zones[2] as { via_resolver?: boolean })
		    .via_resolver, true);
		assert.equal(r.summary.validation, state);
	}
	assert.equal((await run({ signWith: [{ ...await genKey(19),
	    tag: k.tag }] })).summary.validation, "bogus");
});

test("a SHA-1 DS draws the registry's MUST NOT for delegation", async () => {
	const r = await audit({ exampleDS: [await dsFor("example.test.",
	    keys.example, 1)] });
	assert.equal(r.summary.validation, "secure");
	assert.ok(codes(r).includes("digest-must-not-delegate"));
});

test("a child NS set that differs from the referral is a warning", async () => {
	const r = await audit({ extra: [["example.test.", T.NS, 3600,
	    rd.NS("ns3.example.test.")], ["ns3.example.test.", T.A, 3600,
	    rd.A("192.0.2.23")]], exampleServers: { "192.0.2.23": {} } });
	const f = r.findings.find((x) => x.code === "parent-child-ns-differ");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.equal(f.severity, "warning");
	assert.match(f.message, /only the child lists ns3\.example\.test\./);
	/* The extra server is audited too. */
	assert.ok(r.queries.some((q) => q.address === "192.0.2.23"));
});

test("glue that differs from the child's own address is a warning", async () => {
	const r = await audit({ testExtra: [] , extra: [] ,
	    example: { records: [
		["example.test.", T.SOA, 3600, rd.SOA("ns1.example.test.", 1)],
		["example.test.", T.NS, 3600, rd.NS("ns1.example.test.")],
		["example.test.", T.NS, 3600, rd.NS("ns2.example.test.")],
		["ns1.example.test.", T.A, 3600, rd.A("192.0.2.21")],
		["ns2.example.test.", T.A, 3600, rd.A("192.0.2.99")],
		["www.example.test.", T.A, 300, rd.A("198.51.100.80")],
	    ] } });
	const f = r.findings.find((x) => x.code === "glue-child-differ");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, /198\.51\.100\.22.*192\.0\.2\.99/);
});

test("the query budget is honoured and reported", async () => {
	const r = await audit({}, { max_queries: 12 });
	assert.ok(r.budget.queries <= 12);
	assert.ok(r.findings.some((f) => f.code === "budget-exhausted"));
	assert.ok(r.sent.length <= 12);
});

test("a zone on Cloudflare addresses falls back to the resolver", async () => {
	const r = await audit({ exampleAddrs: ["172.64.33.1", "172.64.32.1"] });
	const ex = r.zones[2] as { via_resolver?: boolean };
	assert.equal(ex.via_resolver, true);
	assert.ok(r.findings.some((f) => f.code === "via-resolver"));
	assert.ok(!r.sent.some((s) => (s as { to: string }).to
	    .startsWith("172.64.")));
	assert.equal(r.summary.validation, "secure");
	/* The same NS set, without aa from the resolver, is no difference. */
	assert.ok(!r.findings.some((f) => f.code === "parent-child-ns-differ"),
	    JSON.stringify(r.findings, null, 1));
});

test("an IPv6 blackout at the vantage point is one notice", async () => {
	const r = await audit({ exampleV6: true }, { families: ["ipv4",
	    "ipv6"] });
	assert.ok(r.findings.some((f) => f.code ===
	    "ipv6-unreachable-from-vantage"));
	assert.ok(!codes(r).includes("no-response"),
	    JSON.stringify(r.findings, null, 1));
	assert.ok(r.queries.some((q) => q.address === "2001:db8::21"));
	assert.equal(r.summary.validation, "secure");
});

test("a cut served by the parent's own servers is found", async () => {
	const r = await audit({ shared: true });
	assert.equal(r.summary.validation, "secure",
	    JSON.stringify(r.findings, null, 1));
	assert.ok(r.findings.some((f) => f.code === "hidden-cut"));
	assert.deepEqual(r.zones.map((z) => (z as { zone: string }).zone),
	    [".", "test.", "example.test."]);
});

test("a cut that the resolver's answer skips is found from the DS", async () => {
	/*
	 * As valid.alg18.dnstest.dev, on 30 December 2026: read through the
	 * resolver, the answer names only the lowest zone, whose DS is
	 * signed by a zone in between, not by the last one seen.
	 */
	const on = "172.64.33.1";
	const zone = async (apex: string, below?: string, k?: Key):
	    Promise<ZoneSpec> => ({ apex, keys: apex.startsWith("open.") ? [] :
	    [keys.other], records: [
		[apex, T.SOA, 3600, rd.SOA("ns1.example.test.", 1)],
		[apex, T.NS, 3600, rd.NS("ns1.example.test.")],
		[apex, T.A, 300, rd.A("198.51.100.81")],
		...(below === undefined ? [] : [
			[below, T.NS, 3600, rd.NS("ns1.example.test.")],
			...(k ? [[below, T.DS, 3600, await dsFor(below, k)]] : []),
		] as ZoneSpec["records"]),
	    ] });
	const run = async (mid: string, ds = mid === "a") => {
		const chain = ["example.test.", `${mid}.example.test.`,
		    `b.${mid}.example.test.`, `c.b.${mid}.example.test.`];
		const signed = mid === "a";
		const r = await audit({ exampleAddrs: [on, "172.64.32.1"],
		    extra: [[chain[1], T.NS, 3600, rd.NS("ns1.example.test.")],
			...(signed ? [[chain[1], T.DS, 3600, await dsFor(chain[1],
			keys.other)]] as ZoneSpec["records"] : [])],
		    moreServers: { [on]: [
			await zone(chain[1], chain[2], ds ? keys.other :
			undefined), await zone(chain[2], chain[3], keys.other),
			await zone(chain[3])] } }, { name: chain[3] });
		assert.deepEqual(r.zones.map((z) => (z as { zone: string }).zone),
		    [".", "test.", ...chain], JSON.stringify(r.findings, null, 1));
		return r;
	};
	const r = await run("a");
	assert.equal(r.summary.validation, "secure",
	    JSON.stringify(r.findings, null, 1));
	assert.deepEqual(codes(r).filter((c) => c !== "few-servers"), []);
	assert.equal((await run("open")).summary.validation, "insecure");
	/* An unsigned zone's DS has no signer to tell whose it is. */
	assert.equal((await run("open", true)).summary.validation, "insecure");
});

/* nic.test., unsigned, as the test below says. */
async function apart(mangle?: Server["mangle"]): Promise<AuditResult> {
	const nic: ZoneSpec = {
		apex: "nic.test.",
		records: [
			["nic.test.", T.SOA, 3600, rd.SOA("ns1.nic.test.", 1)],
			["nic.test.", T.NS, 3600, rd.NS("ns1.nic.test.")],
			["nic.test.", T.NS, 3600, rd.NS("ns2.nic.test.")],
			["ns1.nic.test.", T.A, 300, rd.A("192.0.2.11")],
			["ns2.nic.test.", T.A, 300, rd.A("198.51.100.12")],
		],
	};
	const w = await build({ testExtra: [
		["nic.test.", T.NS, 3600, rd.NS("ns1.nic.test.")],
		["nic.test.", T.NS, 3600, rd.NS("ns2.nic.test.")],
	], testAlso: [nic] });
	if (mangle !== undefined)
		for (const a of ["192.0.2.11", "198.51.100.12"])
			w.servers[a].mangle = mangle;
	return runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, w.opts);
}

/* An answer with nothing in it. */
const empty = (b: Uint8Array, name: string, type: number, rcode = 0) =>
	encodeResponse({ id: decodeMessage(b).header.id, name, type },
	    { aa: true, d: true, rcode });

test("name servers in a separate unsigned zone are not do-ignored", async () => {
	/*
	 * nic.test. is its own unsigned zone, delegated insecurely from
	 * test. and served by test.'s own servers, as nic.io. is under io.
	 * Their answers for ns1.nic.test. carry no RRSIG, rightly.
	 */
	const r = await apart();
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("without an SOA, no name server's name is do-ignored", async () => {
	/* As for nz., where the per-address limit skips the SOA queries. */
	const r = await apart((b, name, type) => type === T.SOA &&
	    /^ns\d\.nic\./.test(name) ? empty(b, name, type, 2) : b);
	assert.ok(!codes(r).includes("do-ignored"),
	    JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("a signed zone is still held to its RRSIGs", async () => {
	/* The same names, but in test. itself, with the RRSIGs stripped. */
	const strip = (resp: Uint8Array, qname: string, qtype: number) => {
		if (!qname.startsWith("ns1.nic.") || qtype !== T.A)
			return resp;
		const m = decodeMessage(resp);
		const id = m.header.id;
		return encodeResponse({ id, name: qname, type: qtype }, { aa: true,
		    d: true, answer: m.answer.filter((x) => x.type !== T.RRSIG)
		    .map((x) => ({ name: x.name, type: x.type, ttl: x.ttl,
		    rdata: x.wire as Uint8Array })) });
	};
	const w = await build();
	for (const a of ["192.0.2.11", "198.51.100.12"])
		w.servers[a].mangle = strip;
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, w.opts);
	assert.ok(r.findings.some((f) => f.code === "do-ignored"),
	    JSON.stringify(r.findings, null, 1));
});

test("a zone with a DS and no DNSKEY RRset is bogus", async () => {
	/* As servfail.sidnlabs.nl. is, on purpose. */
	const none = (rcode: number) => audit(both((b, name, type) =>
	    type === T.DNSKEY ? empty(b, name, type, rcode) : b));
	const r = await none(0);
	assert.equal(r.summary.validation, "bogus");
	assert.ok(r.findings.some((f) => f.code === "ds-no-key" &&
	    f.severity === "error" && f.evidence.length === 2),
	    JSON.stringify(r.findings, null, 1));
	/* Servers that fail say nothing about the keys. */
	assert.equal((await none(2)).summary.validation, "indeterminate");
});

test("an SOA for one name server says nothing of another's zone", async () => {
	/*
	 * Both names are in test. itself, without RRSIGs. The SOA shows that
	 * for ns1.nic.test., and is not had for ns2.nic.test.
	 */
	const w = await build();
	for (const a of ["192.0.2.11", "198.51.100.12"])
		w.servers[a].mangle = (b, name, type) => {
			if (type === T.SOA && name === "ns2.nic.test.")
				return empty(b, name, type, 2);
			if (type !== T.A || !/^ns\d\.nic\./.test(name))
				return b;
			const m = decodeMessage(b);
			return encodeResponse({ id: m.header.id, name, type },
			    { aa: true, d: true, answer: m.answer.filter((x) =>
			    x.type !== T.RRSIG).map((x) => ({ name: x.name,
			    type: x.type, ttl: x.ttl,
			    rdata: x.wire as Uint8Array })) });
		};
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, w.opts);
	const about = r.findings.filter((f) => f.code === "do-ignored")
	    .map((f) => f.message).join("\n");
	assert.match(about, /ns1\.nic\.test\. A/);
	assert.doesNotMatch(about, /ns2\.nic\.test\./);
});

test("an answer without its RRSIGs needs no SOA to be do-ignored", async () => {
	const r = await audit(both((b, name, type) => {
		if (name !== "www.example.test." || type !== T.A)
			return b;
		const m = decodeMessage(b);
		return encodeResponse({ id: m.header.id, name, type }, { aa: true,
		    d: true, answer: m.answer.filter((x) => x.type !== T.RRSIG)
		    .map((x) => ({ name: x.name, type: x.type, ttl: x.ttl,
		    rdata: x.wire as Uint8Array })) });
	}));
	assert.ok(codes(r).includes("do-ignored"),
	    JSON.stringify(r.findings, null, 1));
});

test("a signed cut below a referral's parent is found", async () => {
	/*
	 * example.test. is on test.'s servers, and delegates sub.example.test.
	 * insecurely elsewhere, as net.nz. sits on nz.'s servers and
	 * delegates internetnz.net.nz. Asked for www.sub.example.test.,
	 * test.'s servers refer straight to sub.example.test., with
	 * example.test.'s NSEC proof.
	 */
	const sub: ZoneSpec = {
		apex: "sub.example.test.",
		records: [
			["sub.example.test.", T.SOA, 3600, rd.SOA("ns.sub.example.test.",
			    1)],
			["sub.example.test.", T.NS, 3600, rd.NS("ns.sub.example.test.")],
			["sub.example.test.", T.NS, 3600, rd.NS("ns2.sub.example.test.")],
			["ns.sub.example.test.", T.A, 3600, rd.A("203.0.113.30")],
			["ns2.sub.example.test.", T.A, 3600, rd.A("198.51.100.31")],
			["www.sub.example.test.", T.A, 300, rd.A("203.0.113.80")],
		],
	};
	const r = await audit({ shared: true, extra: [
		["sub.example.test.", T.NS, 3600, rd.NS("ns.sub.example.test.")],
		["sub.example.test.", T.NS, 3600, rd.NS("ns2.sub.example.test.")],
		["ns.sub.example.test.", T.A, 3600, rd.A("203.0.113.30")],
		["ns2.sub.example.test.", T.A, 3600, rd.A("198.51.100.31")],
	], moreServers: { "203.0.113.30": [sub], "198.51.100.31": [sub] } },
	    { name: "www.sub.example.test" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "insecure");
	assert.deepEqual(r.zones.map((z) => (z as { zone: string }).zone),
	    [".", "test.", "example.test.", "sub.example.test."]);
});

test("an apex question is still asked as the walk query", async () => {
	const r = await audit({}, { name: "example.test", type: "SOA" });
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("thorough audits every cut at every address", async () => {
	const r = await audit({}, { thorough: true });
	assert.ok(r.zones.every((z) => (z as { mode: string }).mode ===
	    "full"));
	assert.equal(r.summary.validation, "secure");
});

test("below a Cloudflare-hosted parent, cuts come from the resolver", async () => {
	const r = await audit({ testAddrs: ["172.64.1.1", "104.16.1.1"] });
	assert.deepEqual(r.zones.map((z) => (z as { zone: string }).zone),
	    [".", "test.", "example.test."]);
	assert.equal((r.zones[1] as { via_resolver?: boolean }).via_resolver,
	    true);
	/* example.test. is reachable, so it is audited directly. */
	assert.ok(r.queries.some((q) => q.address === "192.0.2.21"));
	assert.ok(r.queries.some((q) => q.zone === "test." &&
	    q.qtype === "DS" && q.transport === "doh"));
	assert.equal(r.summary.validation, "secure",
	    JSON.stringify(r.findings, null, 1));
});

test("an address a Worker cannot reach, off Cloudflare, is a notice", async () => {
	const r = await audit({ exampleServers: { "198.51.100.22":
	    { cancel: true } } });
	const f = r.findings.find((x) => x.code === "unreachable-from-vantage");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, /fails at once/);
	assert.ok(!codes(r).includes("no-response"),
	    JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
	const z = r.zones[2] as { servers: { addresses: { address: string;
	    reach: string }[] }[] };
	assert.ok(z.servers.some((s) => s.addresses.some((a) =>
	    a.address === "198.51.100.22" &&
	    a.reach === "unreachable-from-vantage")));
});

test("the E and F root servers are explained with care", async () => {
	const w = await build();
	w.servers["192.203.230.10"] = { zones: [], cancel: true };
	const hints = [...w.opts.hints, { name: "e.root-servers.net.",
	    addresses: ["192.203.230.10"] }];
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, { ...w.opts, hints });
	const f = r.findings.find((x) => x.code === "unreachable-from-vantage");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, /Cloudflare provides additional infrastructure that supports the E and F root servers/);
	assert.match(f.message, /E is run by NASA and F by ISC/);
	assert.doesNotMatch(f.message, /Cloudflare (runs|operates)/);
	assert.ok(!codes(r).includes("no-response"));
});

test("each way the runtime says that it may not connect is known", async () => {
	for (const why of ["Stream was cancelled.", "Network connection lost.",
	    "proxy request failed, cannot connect to the specified address"]) {
		const w = await build({ exampleServers: { "198.51.100.22":
		    { cancel: why } } });
		const r = await runAudit(w.t, { name: "www.example.test",
		    families: ["ipv4"] }, w.opts);
		assert.ok(!codes(r).includes("no-response"), why);
		assert.ok(r.findings.some((f) => f.code ===
		    "unreachable-from-vantage"), why);
	}
});

test("a zone read through the resolver says where its referral came from", async () => {
	const r = await audit({ exampleAddrs: ["172.64.33.1", "172.64.32.1"] });
	const f = r.findings.find((x) => x.code === "via-resolver");
	assert.ok(f);
	assert.match(f.message, /referral to it came from the servers of test\., asked directly/);
	assert.doesNotMatch(f.message, /not seen/);
	const walk = r.queries.filter((q) => q.transport === "doh" &&
	    q.qname === "www.example.test.");
	assert.ok(walk.length > 0 && walk.every((q) => q.role === "resolver"));
});

test("glue for a name in a zone further down is checked there", async () => {
	/*
	 * ns1.nic.test. is in nic.test., delegated from test. to a server of
	 * its own, as pch.nic.ht. is in nic.ht. under ht. nic.test. has
	 * another address for it than the glue.
	 */
	const nic: ZoneSpec = {
		apex: "nic.test.",
		records: [
			["nic.test.", T.SOA, 3600, rd.SOA("ns.nic.test.", 1)],
			["nic.test.", T.NS, 3600, rd.NS("ns.nic.test.")],
			["ns.nic.test.", T.A, 3600, rd.A("203.0.113.40")],
			["ns1.nic.test.", T.A, 3600, rd.A("192.0.2.99")],
			["ns2.nic.test.", T.A, 3600, rd.A("198.51.100.12")],
		],
	};
	const r = await audit({ testExtra: [
		["nic.test.", T.NS, 3600, rd.NS("ns.nic.test.")],
		["ns.nic.test.", T.A, 3600, rd.A("203.0.113.40")],
	], moreServers: { "203.0.113.40": [nic] } });
	const f = r.findings.filter((x) => x.code === "glue-child-differ");
	assert.equal(f.length, 1, JSON.stringify(r.findings, null, 1));
	assert.match(f[0].message, /ns1\.nic\.test\. A is 192\.0\.2\.11 but its own zone serves 192\.0\.2\.99/);
	assert.ok(!codes(r).includes("do-ignored"),
	    JSON.stringify(r.findings, null, 1));
	assert.equal(r.summary.validation, "secure");
});

test("a KSK with no DS is a notice", async () => {
	const spare = await genKey(13, 257);
	const r = await audit({ exampleKeys: [keys.example, spare],
	    exampleDS: [await dsFor("example.test.", keys.example)] });
	const f = r.findings.find((x) => x.code === "ksk-no-ds");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, new RegExp(`key ${spare.tag} `));
	assert.equal(r.findings.filter((x) => x.code === "ksk-no-ds").length, 1);
	assert.deepEqual(codes(r), []);
	assert.equal(r.summary.validation, "secure");
});

test("a Unix-time serial that moves during the audit is not skew", async () => {
	const now = Math.floor(Date.now() / 1000);
	const zone = async (serial: number) => {
		const spec: ZoneSpec = { apex: "example.test.", keys:
		    [keys.example], records: [
			["example.test.", T.SOA, 3600, rd.SOA("ns1.example.test.",
			    serial)],
			["example.test.", T.NS, 3600, rd.NS("ns1.example.test.")],
			["example.test.", T.NS, 3600, rd.NS("ns2.example.test.")],
			["ns1.example.test.", T.A, 3600, rd.A("192.0.2.21")],
			["ns2.example.test.", T.A, 3600, rd.A("198.51.100.22")],
			["www.example.test.", T.A, 300, rd.A("198.51.100.80")],
		] };
		return new Zone(spec).sign(spec);
	};
	const r = await audit({ exampleServers: {
	    "192.0.2.21": { zones: [await zone(now)] },
	    "198.51.100.22": { zones: [await zone(now + 4)] } } });
	assert.ok(!codes(r).includes("serial-skew"),
	    JSON.stringify(r.findings, null, 1));
	assert.ok(r.findings.some((x) => x.code === "serial-moved"));
});

test("a CDS asking for a new DS is reported as pending", async () => {
	const r = await audit({ extra: [["example.test.", T.CDS, 3600,
	    await dsFor("example.test.", keys.other)]] });
	const f = r.findings.find((x) => x.code === "cds-pending");
	assert.ok(f, JSON.stringify(r.findings, null, 1));
	assert.match(f.message, new RegExp(`add key ${keys.other.tag}; ` +
	    `remove key ${keys.example.tag}`));
	assert.deepEqual(codes(r), [], JSON.stringify(r.findings, null, 1));
});

test("a CDS that matches the DS asks for nothing", async () => {
	const r = await audit({ extra: [["example.test.", T.CDS, 3600,
	    await dsFor("example.test.", keys.example)]] });
	assert.ok(!r.findings.some((x) => x.code.startsWith("cds-")),
	    JSON.stringify(r.findings, null, 1));
});

test("the CDS delete form is a notice", async () => {
	const r = await audit({ extra: [["example.test.", T.CDS, 3600,
	    Uint8Array.from([0, 0, 0, 0, 0])]] });
	assert.ok(r.findings.some((x) => x.code === "cds-delete"),
	    JSON.stringify(r.findings, null, 1));
});

test("CDS and CDNSKEY that differ are a warning", async () => {
	const r = await audit({ extra: [
		["example.test.", T.CDS, 3600, await dsFor("example.test.",
		    keys.example)],
		["example.test.", T.CDNSKEY, 3600, keys.other.rdata],
	] });
	assert.ok(codes(r).includes("cds-cdnskey-differ"),
	    JSON.stringify(r.findings, null, 1));
});

test("the answer is given in one line", async () => {
	let r = await audit();
	assert.equal(r.summary.answer, "www.example.test. 300 A " +
	    "198.51.100.80 (from 2 server addresses)");
	r = await audit({}, { name: "nope.example.test" });
	assert.match(r.summary.answer, /^NXDOMAIN: nope\.example\.test\. does not exist/);
	r = await audit({}, { name: "www.example.test", type: "TXT" });
	assert.match(r.summary.answer, /^NODATA: www\.example\.test\. exists but has no TXT/);
	assert.match(auditText(r), /^;; ANSWER: NODATA/m);
});

test("arguments are checked", async () => {
	const w = await build();
	await assert.rejects(runAudit(w.t, {}, w.opts), /name is required/);
	for (const type of ["AXFR", "ANY", "OPT", "RRSIG", "TYPE0", "TYPE128"])
		await assert.rejects(runAudit(w.t, { name: "x.", type }, w.opts),
		    /cannot be audited/, type);
	for (const type of ["TYPE127", "URI", "NSEC"])
		assert.ok(await runAudit(w.t, { name: "test.", type }, w.opts));
	await assert.rejects(runAudit(w.t, { name: "x.", max_queries: 5000 },
	    w.opts), /at most 1000/);
	await assert.rejects(runAudit(w.t, { name: "x.", families: ["ipv5"] },
	    w.opts), /families/);
});

test("hostile responses never throw", async () => {
	let seed = 1;
	const rand = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
	const mangle = (b: Uint8Array) => {
		const c = Uint8Array.from(b);
		for (let i = 0; i < 1 + rand() % 4; i++)
			c[12 + rand() % Math.max(1, c.length - 12)] = rand() & 0xff;
		return rand() % 5 === 0 ? c.subarray(0, rand() % c.length) : c;
	};
	for (let i = 0; i < 40; i++) {
		const r = await audit({ exampleServers: {
		    "192.0.2.21": { mangle }, "198.51.100.22": { mangle } } });
		assert.ok(r.summary);
	}
});

/* Through the MCP endpoint, with stand-ins for the Workers bindings. */
async function mcp(env: Env, body: unknown) {
	const w = await build();
	const res = await handleRequest(new Request("https://k.test/mcp", {
		method: "POST", headers: { "content-type": "application/json",
		    "cf-connecting-ip": "192.0.2.200" },
		body: JSON.stringify(body),
	}), env, w.t);
	return await res.json() as { result: { isError: boolean;
	    content: { text: string }[] } }[] & { result: { isError: boolean;
	    content: { text: string }[] } };
}

test("a trust anchor past its validUntil is not used", async () => {
	const w = await build();
	const anchors = w.opts.anchors.map((a) => ({ ...a,
	    validUntil: "2019-01-11T00:00:00+00:00" }));
	const r = await runAudit(w.t, { name: "www.example.test",
	    families: ["ipv4"] }, { ...w.opts, anchors });
	assert.notEqual(r.summary.validation, "secure");
	assert.deepEqual((r.policy as { trust_anchors: number[] })
	    .trust_anchors, []);
});

const auditCall = (id: number, args: unknown = { name: "example.test",
    families: ["ipv4"], max_queries: 5 }) => ({ jsonrpc: "2.0", id,
    method: "tools/call", params: { name: "dns_audit", arguments: args } });

test("dns_audit runs through MCP and answers in text", async () => {
	const j = await mcp({}, auditCall(1));
	assert.equal(j.result.isError, false);
	assert.match(j.result.content[0].text, /^; korimako dns_audit example\.test\. A/);
	assert.match(j.result.content[0].text, /;; FINDINGS/);
	assert.match(j.result.content[0].text, /^;; ANSWER: /m);
	/* The evidence nobody cites is left out unless asked for. */
	assert.doesNotMatch(j.result.content[0].text, /;; RESPONSES/);
	assert.match(j.result.content[0].text, /evidence true to see them all/);
	const all = await mcp({}, auditCall(2, { name: "example.test",
	    families: ["ipv4"], max_queries: 5, evidence: true }));
	assert.match(all.result.content[0].text, /;; RESPONSES/);
	const bad = await mcp({}, auditCall(3, { name: "example.test",
	    evidence: "yes" }));
	assert.equal(bad.result.isError, true);
});

test("only one dns_audit per request", async () => {
	const j = await mcp({}, [auditCall(1), auditCall(2)]);
	assert.equal(j[0].result.isError, false);
	assert.equal(j[1].result.isError, true);
	assert.match(j[1].result.content[0].text, /one dns_audit, dns_query_many or dns_transfer per request/);
});

test("the per-client and service-wide audit limits refuse", async () => {
	const no = { limit: async () => ({ success: false }) };
	let j = await mcp({ AUDIT_LIMITER: no }, auditCall(1));
	assert.equal(j.result.isError, true);
	assert.match(j.result.content[0].text, /6 a minute/);
	let n = 0;
	const audits = { idFromName: (x: string) => x, get: () => ({
	    admit: async (limit: number) => {
		assert.equal(limit, AUDITS_PER_HOUR);
		return ++n <= 1;
	    } }) };
	j = await mcp({ AUDITS: audits }, auditCall(1));
	assert.equal(j.result.isError, false);
	j = await mcp({ AUDITS: audits }, auditCall(2));
	assert.equal(j.result.isError, true);
	assert.match(j.result.content[0].text, /service-wide/);
});

test("bad dns_audit arguments do not use up an admission", async () => {
	let n = 0;
	const audits = { idFromName: (x: string) => x, get: () => ({
	    admit: async () => (n++, true) }) };
	const j = await mcp({ AUDITS: audits }, auditCall(1, {}));
	assert.equal(j.result.isError, true);
	assert.equal(n, 0);
});
