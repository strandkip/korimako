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
 * Writes src/registry.ts, the snapshot of outside data that dns_audit
 * relies on: the IANA DNSSEC algorithm and digest registries with the
 * recommendation columns of RFC 9904, the root trust anchors, and the
 * root hints. Run by `make registry`, and weekly by CI to notice when
 * IANA's copy has moved on. Needs network access, so it is not part of
 * `make test`.
 *
 *	node --experimental-strip-types tools/registry.ts > src/registry.ts
 */

const ALG_CSV =
    "https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers-1.csv";
const ALG_XML =
    "https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xml";
const DS_CSV =
    "https://www.iana.org/assignments/ds-rr-types/ds-rr-types-1.csv";
const DS_XML =
    "https://www.iana.org/assignments/ds-rr-types/ds-rr-types.xml";
const ANCHORS = "https://data.iana.org/root-anchors/root-anchors.xml";
const HINTS = "https://www.internic.net/domain/named.root";
const CF4 = "https://www.cloudflare.com/ips-v4/";
const CF6 = "https://www.cloudflare.com/ips-v6/";

async function get(url: string): Promise<string> {
	const res = await fetch(url);
	if (!res.ok)
		throw new Error(`${url}: HTTP ${res.status}`);
	return await res.text();
}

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

const LEVELS = ["MUST", "MUST NOT", "RECOMMENDED", "NOT RECOMMENDED",
    "MAY"];

interface Entry {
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
			throw new Error(`no column "${h}" in ${head.join(", ")}`);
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
				throw new Error(`row ${r[num]}: unknown level "${x}"`);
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
			throw new Error(`no column "${h}" in ${head.join(", ")}`);
		return i;
	});
	return rows.slice(1).filter((r) => /^[0-9]+$/.test(r[n].trim()))
	    .map((r) => [Number(r[n]), flat(r[m] ?? "") || flat(r[d]),
	    flat(r[d])]);
}

export function renderNames(e: [number, string, string][]): string {
	return e.map(([n, name, description]) => `\t${n}: ` +
	    `[${JSON.stringify(name)}, ${JSON.stringify(description)}],\n`)
	    .join("");
}

function updated(xml: string): string {
	const m = /<updated>([0-9]{4}-[0-9]{2}-[0-9]{2})<\/updated>/.exec(xml);
	if (m === null)
		throw new Error("no <updated> date");
	return m[1];
}

interface Anchor {
	keyTag: number;
	algorithm: number;
	digestType: number;
	digest: string;
	validFrom?: string;
	validUntil?: string;
}

function anchors(xml: string): Anchor[] {
	const out: Anchor[] = [];
	const re = /<KeyDigest\b([^>]*)>([\s\S]*?)<\/KeyDigest>/g;
	for (let m = re.exec(xml); m !== null; m = re.exec(xml)) {
		const attr = (a: string) => new RegExp(`${a}="([^"]*)"`)
		    .exec(m[1])?.[1];
		const el = (e: string) => {
			const v = new RegExp(`<${e}>\\s*([^<]*?)\\s*</${e}>`)
			    .exec(m[2])?.[1];
			if (v === undefined)
				throw new Error(`KeyDigest without ${e}`);
			return v;
		};
		const a: Anchor = {
			keyTag: Number(el("KeyTag")),
			algorithm: Number(el("Algorithm")),
			digestType: Number(el("DigestType")),
			digest: el("Digest").toUpperCase(),
		};
		const from = attr("validFrom");
		if (from !== undefined)
			a.validFrom = from;
		const until = attr("validUntil");
		if (until !== undefined)
			a.validUntil = until;
		out.push(a);
	}
	if (out.length === 0)
		throw new Error("no KeyDigest elements");
	return out;
}

interface Hint {
	name: string;
	addresses: string[];
}

function hints(text: string): { version: string; servers: Hint[] } {
	const version = /related version of root zone:\s*([0-9]+)/
	    .exec(text)?.[1];
	if (version === undefined)
		throw new Error("no root zone version in the hints");
	const servers = new Map<string, string[]>();
	for (const line of text.split("\n")) {
		if (line.startsWith(";"))
			continue;
		const f = line.trim().split(/\s+/);
		if (f.length !== 4)
			continue;
		const owner = f[0].toLowerCase();
		if (f[2] === "NS")
			servers.set(f[3].toLowerCase(), servers.get(
			    f[3].toLowerCase()) ?? []);
		else if (f[2] === "A" || f[2] === "AAAA")
			servers.set(owner, [...(servers.get(owner) ?? []),
			    f[3].toLowerCase()]);
	}
	const list = [...servers].map(([name, addresses]) =>
	    ({ name, addresses })).sort((a, b) => a.name < b.name ? -1 : 1);
	if (list.length !== 13 || list.some((s) => s.addresses.length !== 2))
		throw new Error("the hints do not hold 13 servers with " +
		    "one A and one AAAA each");
	return { version, servers: list };
}

function render(e: Entry[]): string {
	return e.map((x) => `\t${x.number}: { name: ${JSON.stringify(x.name)}` +
	    `, use: ${JSON.stringify(x.use)}, implement: ` +
	    `${JSON.stringify(x.implement)} },\n`).join("");
}

async function main(): Promise<void> {
	const [algCsv, algXml, dsCsv, dsXml, anc, hin, cf4, cf6] =
	    await Promise.all([ALG_CSV, ALG_XML, DS_CSV, DS_XML, ANCHORS,
	    HINTS, CF4, CF6].map(get));
	const prefixes = (cf4 + "\n" + cf6).split(/\s+/).filter((x) => x);
	for (const p of prefixes)
		if (!/^[0-9a-f.:]+\/[0-9]+$/.test(p))
			throw new Error(`odd Cloudflare prefix ${p}`);
	const algs = table(algCsv, "Mnemonic", "Signing", "Signing");
	const digests = table(dsCsv, "Description", "Delegation",
	    "Delegation");
	const ta = anchors(anc);
	const h = hints(hin);
	/* query.ts's licence header, to the end of its comment. */
	const src = (await import("node:fs")).readFileSync(
	    new URL("../src/query.ts", import.meta.url), "utf8").split("\n");
	const lic = src.slice(0, src.indexOf(" */") + 1).join("\n");
	process.stdout.write(`${lic}

/*
 * GENERATED by tools/registry.ts from IANA and InterNIC data; do not
 * edit by hand. Run \`make registry\` to refresh it.
 */

/* A recommendation level from RFC 9904 section 2.2. */
export type Level = "MUST" | "MUST NOT" | "RECOMMENDED" |
    "NOT RECOMMENDED" | "MAY";

export interface Policy {
	name: string;
	/* [Use for Signing or Delegation, Use for Validation] */
	use: [Level, Level];
	/* [Implement for Signing or Delegation, Implement for Validation] */
	implement: [Level, Level];
}

/* DNS Security Algorithm Numbers, ${ALG_XML} */
export const ALGORITHMS_UPDATED = "${updated(algXml)}";
export const ALGORITHMS: { [n: number]: Policy } = {
${render(algs)}};

/* Mnemonic and description, of those not for signing zones too. */
export const ALGORITHM_NAMES: { [n: number]: [string, string] } = {
${renderNames(names(algCsv))}};

/* Digest Algorithms, ${DS_XML} */
export const DIGESTS_UPDATED = "${updated(dsXml)}";
export const DIGESTS: { [n: number]: Policy } = {
${render(digests)}};

export interface TrustAnchor {
	keyTag: number;
	algorithm: number;
	digestType: number;
	digest: string;		/* hex, upper case */
	validFrom?: string;
	validUntil?: string;
}

/* ${ANCHORS} */
export const TRUST_ANCHORS: TrustAnchor[] = [
${ta.map((a) => `\t${JSON.stringify(a)},\n`).join("")}];

/* ${HINTS}, root zone version ${h.version} */
export const ROOT_HINTS_VERSION = "${h.version}";
export const ROOT_HINTS: { name: string; addresses: string[] }[] = [
${h.servers.map((s) => `\t${JSON.stringify(s)},\n`).join("")}];

/*
 * ${CF4} and ${CF6}: addresses a Worker cannot reach with connect().
 */
export const CLOUDFLARE_PREFIXES: string[] = [
${prefixes.map((p) => `\t${JSON.stringify(p)},\n`).join("")}];
`);
}

if (import.meta.url === `file://${process.argv[1]}`)
	await main();
