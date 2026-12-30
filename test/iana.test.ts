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
 * Fetching IANA's registries and the trust anchors. test/anchors has
 * IANA's own files, as they were on 30 December 2026.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { CmsError, ICANN_CAS, verifyCms } from "../src/cms.ts";
import {
	ALG_CSV, ALG_XML, ANCHORS, ANCHORS_P7S, COMPILED, DS_CSV, DS_XML,
	IanaError, Keeper, type Registries, inForce, newest, readAnchors,
	refresh,
} from "../src/iana.ts";
import { TRUST_ANCHORS } from "../src/registry.ts";

const NOW = Date.UTC(2026, 11, 30, 19);
const DAY = 86_400_000;
const file = (name: string) => Uint8Array.from(readFileSync(
    new URL(`anchors/${name}`, import.meta.url)));
const xml = file("root-anchors.xml"), p7s = file("root-anchors.p7s");
const text = new TextDecoder().decode(xml);
const ours = JSON.parse(new TextDecoder().decode(file("test-ca.json")));
const octets = (b64: string) => Uint8Array.from(atob(b64),
    (c) => c.charCodeAt(0));

const refused = (why: RegExp) => (e: unknown) => {
	assert.ok(e instanceof CmsError || e instanceof IanaError, String(e));
	assert.match(e.message, why);
	return true;
};

test("IANA's signature over the trust anchors holds", async () => {
	assert.equal(await verifyCms(p7s, xml, NOW),
	    Date.UTC(2025, 2, 25, 20, 25, 2));
	assert.deepEqual(await readAnchors(text), TRUST_ANCHORS);
});

test("a signature that should not hold does not", async () => {
	const other = Uint8Array.from(xml);
	other[900] ^= 1;
	await assert.rejects(verifyCms(p7s, other, NOW),
	    refused(/over something else/));
	await assert.rejects(verifyCms(p7s, xml, Date.UTC(2029, 5, 1)),
	    refused(/certificate is out of date/));
	await assert.rejects(verifyCms(p7s, xml, Date.UTC(2030, 0, 1)),
	    refused(/not from the ICANN CA/));
	await assert.rejects(verifyCms(p7s, xml, NOW, [ICANN_CAS[1]]),
	    refused(/not from the ICANN CA/));
	/* Someone else's CA, by whatever name. */
	await assert.rejects(verifyCms(octets(ours.good), xml, NOW + 2 * DAY),
	    refused(/not from the ICANN CA/));
	/* Our CA, but not the signer of trust anchors. */
	const later = NOW + 2 * DAY;
	await verifyCms(octets(ours.good), xml, later, [ours.ca]);
	await assert.rejects(verifyCms(octets(ours.other), xml, later,
	    [ours.ca]), refused(/not for dnssec@iana.org/));
});

test("no changed octet of what counts is let through", async () => {
	/*
	 * Up to 951 are the wrapping and the CA's own certificate, which we
	 * have already and do not read from there. Past that, five octets
	 * say nothing that is used: the empty parameters of three algorithms,
	 * and the tag and value of the signer's version number.
	 */
	const idle = [1628, 1899, 1901, 2015, 2261];
	const passed: number[] = [];
	for (let i = 0; i < p7s.length; i++) {
		const q = Uint8Array.from(p7s);
		q[i] ^= 1 << (i % 8);
		try {
			await verifyCms(q, xml, NOW);
			if (i >= 951)
				passed.push(i);
		} catch (e) {
			assert.ok(e instanceof CmsError, `${i}: ${e}`);
		}
		if (i % 7 === 0)
			await assert.rejects(verifyCms(p7s.subarray(0, i), xml,
			    NOW), CmsError);
	}
	assert.deepEqual(passed, idle);
});

test("trust anchors are read as RFC 9718 has them", async () => {
	/* Section 4.1.2: the digest has to be the key's. */
	const wrong = text.replace("<Flags>257</Flags>", "<Flags>256</Flags>");
	assert.deepEqual((await readAnchors(wrong)).map((a) => a.keyTag),
	    [19036, 38696]);
	const bare = text.replace(/<PublicKey>[^<]*<\/PublicKey>\s*/g, "")
	    .replace(/<Flags>257<\/Flags>/g, "");
	assert.deepEqual(await readAnchors(bare), TRUST_ANCHORS);
	const hidden = text.replace(/<KeyDigest id="Kmyv6jo[^]*?<\/KeyDigest>/,
	    (s) => `<!-- ${s} -->`);
	assert.deepEqual((await readAnchors(hidden)).map((a) => a.keyTag),
	    [19036, 20326]);
	for (const [from, to] of [["<Zone>.<", "<Zone>nl.<"],
	    ["<KeyTag>20326<", "<KeyTag>70000<"],
	    ["<Algorithm>8<", "<Algorithm>eight<"],
	    ["<Digest>49AA", "<Digest>4"], [/<KeyDigest/g, "<Digested"],
	    ['validFrom="2017', 'validFrom="soon'],
	    ['validFrom="2017', 'from="2017']] as [string | RegExp, string][])
		await assert.rejects(readAnchors(text.replace(from, to)),
		    IanaError, String(from));
	assert.deepEqual(TRUST_ANCHORS.filter((a) => inForce(a,
	    Date.UTC(2018, 0, 1))).map((a) => a.keyTag), [19036, 20326]);
});

/* IANA, serving what registry.ts has, unless a test says otherwise. */
function iana(change: { [url: string]: string | Uint8Array | number } = {}) {
	const levels = "Use for DNSSEC $,Use for DNSSEC Validation," +
	    "Implement for DNSSEC $,Implement for DNSSEC Validation\n";
	const { algorithms, digests } = COMPILED;
	const cells = (p?: { use: string[]; implement: string[] }) =>
	    p === undefined ? ",,," : [...p.use, ...p.implement].join(",");
	const pages: typeof change = {
		[ALG_CSV]: "Number,Description,Mnemonic," +
		    levels.replaceAll("$", "Signing") +
		    Object.entries(algorithms.names).map(([n, [name, about]]) =>
		    `${n},"${about}",${name},` +
		    `${cells(algorithms.policy[Number(n)])}\n`).join(""),
		[ALG_XML]: `<updated>${algorithms.updated}</updated>`,
		[DS_CSV]: "Value,Description," +
		    levels.replaceAll("$", "Delegation") +
		    Object.entries(digests.policy).map(([n, p]) =>
		    `${n},${p.name},${cells(p)}\n`).join(""),
		[DS_XML]: `<updated>${digests.updated}</updated>`,
		[ANCHORS]: xml, [ANCHORS_P7S]: p7s,
	};
	const asked: string[] = [];
	const get = async (url: string): Promise<Response> => {
		asked.push(url);
		const p = change[url] ?? pages[url];
		return typeof p === "number" ? new Response("", { status: p,
		    ...(p === 302 ? { headers: { location: ALG_CSV } } : {}) }) :
		    new Response(p as string);
	};
	return { get, asked, pages };
}

test("all three parts are fetched", async () => {
	const { errors, ...r } = await refresh(iana().get, COMPILED, NOW);
	assert.deepEqual(errors, []);
	const fetched = "2026-12-30T19:00:00.000Z";
	assert.deepEqual(r, {
		algorithms: { ...COMPILED.algorithms, fetched },
		digests: { ...COMPILED.digests, fetched },
		anchors: { anchors: TRUST_ANCHORS, fetched,
		    updated: "2025-03-25T20:25:02.000Z" },
	});
});

test("a change of level comes through", async () => {
	const { pages } = iana();
	const csv = (pages[ALG_CSV] as string).replace(
	    "RSASHA256,RECOMMENDED,", "RSASHA256,MUST NOT,") +
	    '20,"New, and better",NEW,MAY,MAY,MAY,MAY\n';
	const r = await refresh(iana({ [ALG_CSV]: csv,
	    [ALG_XML]: "<updated>2027-02-01</updated>" }).get, COMPILED, NOW);
	assert.deepEqual(r.errors, []);
	assert.equal(r.algorithms.updated, "2027-02-01");
	assert.equal(r.algorithms.policy[8].use[0], "MUST NOT");
	assert.deepEqual(r.algorithms.names[20], ["NEW", "New, and better"]);
});

test("what is not as it should be is left as held, on its own", async () => {
	const { pages } = iana();
	const csv = pages[ALG_CSV] as string;
	for (const [url, page, why] of [
		[ALG_CSV, 503, /HTTP 503/],
		[ALG_CSV, 302, /HTTP 302/],
		[ALG_CSV, "<html>Sorry</html>", /no column/],
		[ALG_CSV, csv.replace(/^13,.*\n/m, ""), /13 has gone/],
		[ALG_CSV, csv.replace("RSASHA256,RECOMMENDED",
		    "RSASHA256,PERHAPS"), /unknown level/],
		[ALG_CSV, csv + " ".repeat(300_000), /more than/],
		[ALG_XML, "<updated>2020-01-01</updated>", /older than/],
		[ALG_XML, "", /no <updated>/],
	] as [string, string | number, RegExp][]) {
		const r = await refresh(iana({ [url]: page }).get, COMPILED, NOW);
		assert.equal(r.errors.length, 1, r.errors.join("; "));
		assert.match(r.errors[0], why);
		assert.equal(r.algorithms, COMPILED.algorithms);
		assert.notEqual(r.digests.fetched, null);
		assert.notEqual(r.anchors.fetched, null);
	}
	for (const [url, page] of [[ANCHORS, text.replace("38696", "38697")],
	    [ANCHORS_P7S, ""], [ANCHORS_P7S, 404]] as
	    [string, string | number][]) {
		const r = await refresh(iana({ [url]: page }).get, COMPILED, NOW);
		assert.equal(r.errors.length, 1);
		assert.equal(r.anchors, COMPILED.anchors);
		assert.notEqual(r.algorithms.fetched, null);
	}
	/* Signed before what is held: an old file, put back. */
	const held = { ...COMPILED, anchors: { ...COMPILED.anchors,
	    updated: "2026-06-01T00:00:00.000Z" } };
	const r = await refresh(iana().get, held, NOW);
	assert.match(r.errors[0], /signed before/);
	assert.equal(r.anchors, held.anchors);
});

test("a compiled copy newer than the one kept is used", () => {
	assert.equal(newest(undefined), COMPILED);
	const kept: Registries = {
		algorithms: { ...COMPILED.algorithms, updated: "2020-01-01" },
		digests: { ...COMPILED.digests, updated: "2099-01-01" },
		anchors: { ...COMPILED.anchors, updated: "x" },
	};
	const n = newest(kept);
	assert.equal(n.algorithms, COMPILED.algorithms);
	assert.equal(n.digests, kept.digests);
	assert.equal(n.anchors, kept.anchors);
});

test("the keeper asks once a day, and nobody waits for it", async () => {
	const kept = new Map<string, unknown>();
	const storage = {
		get: async <T>(k: string) => kept.get(k) as T | undefined,
		put: async (k: string, v: unknown) => { kept.set(k, v); },
	};
	const pending: Promise<void>[] = [];
	const source = iana();
	let get = source.get;
	const make = () => new Keeper(storage, (u) => get(u),
	    (p) => { pending.push(p); });
	const settle = () => Promise.all(pending);
	let k = make();
	/* Many at once start one fetch, and are given the compiled copy. */
	const first = await Promise.all([1, 2, 3].map(() => k.current(NOW)));
	assert.ok(first.every((r) => r.algorithms.fetched === null));
	await settle();
	assert.equal(source.asked.length, 6);
	assert.equal((await k.current(NOW + 1000)).algorithms.fetched,
	    "2026-12-30T19:00:00.000Z");
	/* So it is after the object has been put away. */
	k = make();
	await k.current(NOW + DAY - 1000);
	await settle();
	assert.equal(source.asked.length, 6);
	/* A day on it asks again; a failure keeps the copy for an hour. */
	get = async () => { throw new Error("no route"); };
	await k.current(NOW + DAY);
	await settle();
	get = source.get;
	const held = await k.current(NOW + DAY + 60_000);
	await settle();
	assert.equal(held.anchors.fetched, "2026-12-30T19:00:00.000Z");
	assert.equal(source.asked.length, 6);
	await k.current(NOW + DAY + 3_600_000);
	await settle();
	assert.equal(source.asked.length, 12);
	assert.equal((await k.current(NOW + DAY + 3_700_000)).anchors.fetched,
	    "2026-12-31T20:00:00.000Z");
});
