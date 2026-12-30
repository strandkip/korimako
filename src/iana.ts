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
 * IANA's registries of DNSSEC algorithms and digest types, and the root
 * zone's trust anchors, fetched once a day and kept (decision 0008). The
 * copies in registry.ts are the spares: for the tests, for a new Worker,
 * and for when IANA cannot be reached or gives us something odd.
 */

import { verifyCms } from "./cms.ts";
import { digestSupported, dsMatches, parseDNSKEY } from "./dnssec.ts";
import {
	ALGORITHMS, ALGORITHMS_UPDATED, ALGORITHM_NAMES, DIGESTS,
	DIGESTS_UPDATED, type Policy, TRUST_ANCHORS, type TrustAnchor,
} from "./registry.ts";

const ASSIGNMENTS = "https://www.iana.org/assignments/";
export const ALG_CSV = ASSIGNMENTS +
    "dns-sec-alg-numbers/dns-sec-alg-numbers-1.csv";
export const ALG_XML = ASSIGNMENTS +
    "dns-sec-alg-numbers/dns-sec-alg-numbers.xml";
export const DS_CSV = ASSIGNMENTS + "ds-rr-types/ds-rr-types-1.csv";
export const DS_XML = ASSIGNMENTS + "ds-rr-types/ds-rr-types.xml";
/* RFC 9718 sections 3.1 and 3.2. */
export const ANCHORS = "https://data.iana.org/root-anchors/root-anchors.xml";
export const ANCHORS_P7S =
    "https://data.iana.org/root-anchors/root-anchors.p7s";

export class IanaError extends Error {}

/* RFC 4180 CSV, quoted fields and all. */
export function parseCSV(text: string): string[][] {
	const rows: string[][] = [];
	let row: string[] = [], field = "", quoted = false;
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (quoted) {
			if (c === '"' && text[i + 1] === '"') {
				field += '"';
				i++;
			} else if (c === '"')
				quoted = false;
			else
				field += c;
		} else if (c === '"')
			quoted = true;
		else if (c === ",") {
			row.push(field);
			field = "";
		} else if (c === "\n" || c === "\r") {
			if (c === "\r" && text[i + 1] === "\n")
				i++;
			row.push(field);
			rows.push(row);
			row = [];
			field = "";
		} else
			field += c;
	}
	if (field !== "" || row.length > 0) {
		row.push(field);
		rows.push(row);
	}
	return rows.filter((r) => r.some((f) => f.trim() !== ""));
}

const LEVELS: string[] = ["MUST", "MUST NOT", "RECOMMENDED",
    "NOT RECOMMENDED", "MAY"];

export interface Entry {
	number: number;
	name: string;
	use: [string, string];		/* signing or delegation, validation */
	implement: [string, string];
}

const flat = (s: string) => s.replace(/\s+/g, " ").trim();

export function table(csv: string, nameCol: string, use: string,
    impl: string): Entry[] {
	const rows = parseCSV(csv);
	/* IANA's headers wrap across lines inside their quotes. */
	const norm = (h: string) => flat(h).toLowerCase();
	const head = rows[0].map(norm);
	const col = (h: string) => {
		const i = head.indexOf(norm(h));
		if (i < 0)
			throw new IanaError(`no column "${h}" in ${head.join(", ")}`);
		return i;
	};
	const num = head.indexOf("number") >= 0 ? col("number") : col("value");
	const nm = col(nameCol);
	const cols = [col(`Use for DNSSEC ${use}`),
	    col("Use for DNSSEC Validation"),
	    col(`Implement for DNSSEC ${impl}`),
	    col("Implement for DNSSEC Validation")];
	const out: Entry[] = [];
	for (const r of rows.slice(1)) {
		if (!/^[0-9]+$/.test(r[num].trim()))
			continue;		/* a range: unassigned or reserved */
		const v = cols.map((c) => flat(r[c] ?? ""));
		if (v.every((x) => x === ""))
			continue;
		for (const x of v)
			if (!LEVELS.includes(x))
				throw new IanaError(`row ${r[num]}: unknown level "${x}"`);
		out.push({ number: Number(r[num]), name: flat(r[nm]),
		    use: [v[0], v[1]], implement: [v[2], v[3]] });
	}
	return out;
}

/*
 * Every number the algorithm registry lists, zone signing or not: DH has
 * no levels, and still has a name.
 */
export function names(csv: string): [number, string, string][] {
	const rows = parseCSV(csv);
	const head = rows[0].map((h) => flat(h).toLowerCase());
	const [n, m, d] = ["number", "mnemonic", "description"].map((h) => {
		const i = head.indexOf(h);
		if (i < 0)
			throw new IanaError(`no column "${h}" in ${head.join(", ")}`);
		return i;
	});
	return rows.slice(1).filter((r) => /^[0-9]+$/.test(r[n].trim()))
	    .map((r) => [Number(r[n]), flat(r[m] ?? "") || flat(r[d]),
	    flat(r[d])]);
}

export function updated(xml: string): string {
	const m = /<updated>([0-9]{4}-[0-9]{2}-[0-9]{2})<\/updated>/.exec(xml);
	if (m === null)
		throw new IanaError("no <updated> date");
	return m[1];
}

/*
 * The trust anchors in IANA's XML (RFC 9718 section 2), past ones and all.
 * One whose digest is not that of the public key beside it is left out, as
 * section 4.1.2 requires.
 */
export async function readAnchors(xml: string): Promise<TrustAnchor[]> {
	const s = xml.replace(/<!--[\s\S]*?-->/g, "");
	const element = (within: string, name: string) =>
	    new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`)
	    .exec(within)?.[1];
	if (element(s, "Zone") !== ".")
		throw new IanaError("trust anchors that are not the root zone's");
	const out: TrustAnchor[] = [];
	for (const [, attrs, body] of
	    s.matchAll(/<KeyDigest\b([^>]*)>([\s\S]*?)<\/KeyDigest>/g)) {
		const number = (name: string, max: number) => {
			const v = element(body, name) ?? "";
			if (!/^\d{1,5}$/.test(v) || Number(v) > max)
				throw new IanaError(`a KeyDigest with no ${name}`);
			return Number(v);
		};
		const date = (name: string) => {
			const v = new RegExp(`\\b${name}="([^"]*)"`)
			    .exec(attrs)?.[1];
			if (v !== undefined && !Number.isFinite(Date.parse(v)))
				throw new IanaError(`a ${name} that is no date`);
			return v;
		};
		const digest = (element(body, "Digest") ?? "")
		    .replace(/\s+/g, "").toUpperCase();
		if (!/^([0-9A-F]{2}){20,64}$/.test(digest))
			throw new IanaError("a KeyDigest with no Digest");
		const from = date("validFrom"), until = date("validUntil");
		if (from === undefined)
			throw new IanaError("a KeyDigest with no validFrom");
		const a: TrustAnchor = { keyTag: number("KeyTag", 65535),
		    algorithm: number("Algorithm", 255),
		    digestType: number("DigestType", 255), digest,
		    validFrom: from,
		    ...(until === undefined ? {} : { validUntil: until }) };
		const key = element(body, "PublicKey");
		if (key === undefined || await isFor(a, key,
		    number("Flags", 65535)))
			out.push(a);
	}
	if (out.length === 0)
		throw new IanaError("no trust anchors");
	return out;
}

async function isFor(a: TrustAnchor, key: string, flags: number):
    Promise<boolean> {
	let octets: string;
	try {
		octets = atob(key.replace(/\s+/g, ""));
	} catch {
		return false;
	}
	const k = parseDNSKEY(Uint8Array.from([flags >> 8, flags & 255, 3,
	    a.algorithm, ...[...octets].map((c) => c.charCodeAt(0))]));
	return k !== null && dsMatches([], { keyTag: a.keyTag,
	    algorithm: a.algorithm, digestType: a.digestType,
	    digest: Uint8Array.from(a.digest.match(/../g) as string[],
	    (h) => parseInt(h, 16)) }, k);
}

/* Each part as it stood when we last had it from IANA. */
interface Part {
	/* When IANA last changed or signed it: a date, or a time. */
	updated: string;
	/* When we fetched it; null for the copy in registry.ts. */
	fetched: string | null;
}

export interface AlgorithmPart extends Part {
	policy: { [n: number]: Policy };
	/* Mnemonic and description, of those not for signing zones too. */
	names: { [n: number]: [string, string] };
}

export interface DigestPart extends Part {
	policy: { [n: number]: Policy };
}

export interface AnchorPart extends Part {
	anchors: TrustAnchor[];
}

export interface Registries {
	algorithms: AlgorithmPart;
	digests: DigestPart;
	anchors: AnchorPart;
}

export const COMPILED: Registries = {
	algorithms: { updated: ALGORITHMS_UPDATED, fetched: null,
	    policy: ALGORITHMS, names: ALGORITHM_NAMES },
	digests: { updated: DIGESTS_UPDATED, fetched: null, policy: DIGESTS },
	anchors: { updated: "", fetched: null, anchors: TRUST_ANCHORS },
};

const MAX = 256 * 1024;		/* the largest is 16 KB now */

type Get = (url: string) => Promise<Response>;

/* What is at url, whole; a redirect is not followed. */
async function fetched(get: Get, url: string): Promise<Uint8Array> {
	const res = await get(url);
	if (res.status !== 200 || res.body === null)
		throw new IanaError(`${url}: HTTP ${res.status}`);
	const parts: Uint8Array[] = [];
	let n = 0;
	for await (const p of res.body as unknown as
	    AsyncIterable<Uint8Array>) {
		n += p.length;
		if (n > MAX)
			throw new IanaError(`${url}: more than ${MAX} octets`);
		parts.push(p);
	}
	const out = new Uint8Array(n);
	n = 0;
	for (const p of parts) {
		out.set(p, n);
		n += p.length;
	}
	return out;
}

const text = (b: Uint8Array) => new TextDecoder().decode(b);

const byNumber = (e: Entry[]) => Object.fromEntries(e.map((x) => [x.number,
    { name: x.name, use: x.use, implement: x.implement } as Policy]));

/*
 * IANA changes what a registry says of a number, and adds numbers, but
 * takes none out. A table that lacks one that we knew was not read
 * rightly, and nor was one older than ours.
 */
function check(what: string, now: Part & { policy: object },
    held: Part & { policy: object }): void {
	for (const n of Object.keys(held.policy))
		if (!Object.hasOwn(now.policy, n))
			throw new IanaError(`${what}: ${n} has gone`);
	if (now.updated < held.updated)
		throw new IanaError(`${what}: older than the one held`);
}

export type Fetched = Registries & { errors: string[] };

/*
 * The three parts afresh, each on its own: one that cannot be had, or is
 * not as it should be, stays as held.
 */
export async function refresh(get: Get, held: Registries, now: number):
    Promise<Fetched> {
	const at = new Date(now).toISOString();
	const errors: string[] = [];
	const part = async <T extends Part>(old: T, f: () => Promise<T>) => {
		try {
			return await f();
		} catch (e) {
			errors.push(e instanceof Error ? e.message : String(e));
			return old;
		}
	};
	const [algorithms, digests, anchors] = await Promise.all([
		part(held.algorithms, async () => {
			const [csv, xml] = (await Promise.all([ALG_CSV, ALG_XML]
			    .map((u) => fetched(get, u)))).map(text);
			const p = { updated: updated(xml), fetched: at,
			    policy: byNumber(table(csv, "Mnemonic", "Signing",
			    "Signing")), names: Object.fromEntries(names(csv)
			    .map(([n, name, about]) => [n, [name, about] as
			    [string, string]])) };
			check("algorithms", p, held.algorithms);
			return p;
		}),
		part(held.digests, async () => {
			const [csv, xml] = (await Promise.all([DS_CSV, DS_XML]
			    .map((u) => fetched(get, u)))).map(text);
			const p = { updated: updated(xml), fetched: at,
			    policy: byNumber(table(csv, "Description",
			    "Delegation", "Delegation")) };
			check("digest types", p, held.digests);
			return p;
		}),
		part(held.anchors, async () => {
			const [xml, p7s] = await Promise.all([ANCHORS, ANCHORS_P7S]
			    .map((u) => fetched(get, u)));
			const signed = new Date(await verifyCms(p7s, xml, now))
			    .toISOString();
			/* An old file put back would have an old signature. */
			if (signed < held.anchors.updated)
				throw new IanaError("trust anchors: signed before " +
				    "the ones held");
			const list = await readAnchors(text(xml));
			if (!list.some((a) => inForce(a, now) &&
			    digestSupported(a.digestType)))
				throw new IanaError("no trust anchor is in force");
			return { updated: signed, fetched: at, anchors: list };
		}),
	]);
	return { algorithms, digests, anchors, errors };
}

/* RFC 9718 section 4.1.1. */
export function inForce(a: TrustAnchor, now: number): boolean {
	return (a.validFrom === undefined || Date.parse(a.validFrom) <= now) &&
	    (a.validUntil === undefined || Date.parse(a.validUntil) > now);
}

/* What was kept, or the compiled copy of a part that is newer. */
export function newest(kept: Registries | undefined): Registries {
	if (kept === undefined)
		return COMPILED;
	const pick = <T extends Part>(a: T, b: T) =>
	    a.updated >= b.updated ? a : b;
	return { algorithms: pick(kept.algorithms, COMPILED.algorithms),
	    digests: pick(kept.digests, COMPILED.digests),
	    anchors: kept.anchors };
}

const HOUR = 3_600_000;

/* The parts of a Durable Object's storage that Keeper needs. */
export interface Storage {
	get<T>(key: string): Promise<T | undefined>;
	put(key: string, value: unknown): Promise<void>;
}

/*
 * Keeps the registries, and fetches them again when they are asked for and
 * a day old. Whoever asks is given what is held, and never waits for IANA;
 * so after a quiet week, the first audit goes by a week-old copy.
 */
export class Keeper {
	private readonly storage: Storage;
	private readonly get: Get;
	/* Lets a refresh go on after the answer. */
	private readonly later: (p: Promise<void>) => void;
	private due: number | undefined;

	constructor(storage: Storage, get: Get,
	    later: (p: Promise<void>) => void) {
		this.storage = storage;
		this.get = get;
		this.later = later;
	}

	async current(now: number): Promise<Registries> {
		const held = newest(await this.storage.get<Registries>("held"));
		const due = await this.storage.get<number>("due") ?? 0;
		/* Someone else may have begun while this was read. */
		if (now >= (this.due ?? due)) {
			/* Set first, so that only one goes, and a failure waits. */
			this.due = now + HOUR;
			this.later(this.renew(held, now));
		}
		return held;
	}

	private async renew(held: Registries, now: number): Promise<void> {
		await this.storage.put("due", now + HOUR);
		const { errors, ...got } = await refresh(this.get, held, now);
		await this.storage.put("held", got);
		if (errors.length > 0)
			return;
		this.due = now + 24 * HOUR;
		await this.storage.put("due", this.due);
	}
}
