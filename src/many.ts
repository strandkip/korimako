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
 * dns_query_many: a list of questions asked of a public resolver, a few
 * at a time, and answered together. What a limit stops is handed back
 * as the arguments of the next call, with how long to wait and a guess
 * at how long it will take, so nothing is kept between calls.
 */

import type { Grant } from "./allowance.ts";
import { rcodeName, typeName, typeNumber } from "./constants.ts";
import { MANY } from "./limits.ts";
import { recordLine } from "./present.ts";
import { DEFAULT_RESOLVER, type QueryResult, RESOLVERS, Room,
    type Transport, ednsOption, headerFlags, recordJSON, runQuery } from
    "./query.ts";
import { DnsInputError, DnsParseError, type Message, nameText, parseName }
    from "./wire.ts";

interface Question {
	name: string;
	type: string;
}

export interface ManyArgs {
	questions: Question[];
	/* Names that are not names, and why: never asked, nor charged. */
	bad: { name: string; error: string }[];
	resolver: string;
	dnssec: boolean;
	cd: boolean;
}

/* An answer, written out as it arrived: the messages are not kept. */
interface Answer extends Question {
	/* The RCODE, or "failed". */
	outcome: string;
	shown: string;
}

type Format = "text" | "json";

/* The arguments of a call that would ask some of what is left. */
interface Next {
	names: string[];
	types: string[];
}

export interface ManyResult {
	format: Format;
	resolver: string;
	total: number;
	asked: number;
	elapsedMs: number;
	answers: Answer[];
	bad: { name: string; error: string }[];
	/* Questions not asked, and what stopped them. */
	left: Question[];
	why?: "client" | "service" | "time";
	retryMs: number;
	grant?: Grant;
}

function strings(v: unknown, what: string): string[] {
	if (!Array.isArray(v) || v.length === 0 ||
	    v.some((x) => typeof x !== "string"))
		throw new DnsInputError(`${what} must be a list of strings, ` +
		    `with at least one`);
	return v as string[];
}

function flag(v: unknown, what: string): boolean {
	if (v !== undefined && typeof v !== "boolean")
		throw new DnsInputError(`${what} must be true or false`);
	return v === true;
}

export function manyArgs(args: { [k: string]: unknown }): ManyArgs {
	const names = strings(args.names, "names");
	const types = new Set<string>();
	for (const s of args.types === undefined ? ["A"] :
	    strings(args.types, "types")) {
		const n = typeNumber(s);
		if (n === undefined)
			throw new DnsInputError(`unknown type ${s}`);
		if (n === 251 || n === 252)
			throw new DnsInputError(
			    "zone transfers do not go through a resolver; use " +
			    "dns_transfer for AXFR");
		types.add(typeName(n));
	}
	const resolver = args.resolver ?? DEFAULT_RESOLVER;
	if (typeof resolver !== "string" ||
	    !Object.hasOwn(RESOLVERS, resolver.toLowerCase()))
		throw new DnsInputError(`unknown resolver ${resolver}; try one ` +
		    `of ${Object.keys(RESOLVERS).join(", ")}`);
	const dnssec = flag(args.dnssec, "dnssec");
	const cd = flag(args.cd, "cd");

	const bad: ManyArgs["bad"] = [];
	const wanted = new Map<string, string>();
	for (const given of names) {
		try {
			const name = nameText(parseName(given));
			const key = name.toLowerCase();
			if (!wanted.has(key))
				wanted.set(key, name);
		} catch (e) {
			if (!(e instanceof DnsInputError))
				throw e;
			bad.push({ name: given, error: e.message });
		}
	}
	const n = wanted.size * types.size;
	if (n > MANY.questions)
		throw new DnsInputError(`${n} questions (${wanted.size} names, ` +
		    `${types.size} types) is too many: at most ` +
		    `${MANY.questions} in a call, so split the list into ` +
		    `${Math.ceil(n / MANY.questions)} calls or more`);
	const questions: Question[] = [];
	for (const name of wanted.values())
		for (const type of types)
			questions.push({ name, type });
	return { questions, bad, resolver: resolver.toLowerCase(), dnssec, cd };
}

export async function runMany(t: Transport, a: ManyArgs, format: Format,
    grant?: Grant): Promise<ManyResult> {
	const total = a.questions.length;
	const allowed = grant === undefined ? total : grant.granted;
	const answers: Answer[] = [];
	const start = t.now();
	let next = 0;
	const worker = async () => {
		while (next < allowed && t.now() - start < MANY.timeMs) {
			const i = next++;
			const q = a.questions[i];
			try {
				answers[i] = answered(q, await runQuery(t, { ...q,
				    resolver: a.resolver, dnssec: a.dnssec,
				    cd: a.cd }), format);
			} catch (e) {
				if (e instanceof DnsParseError)
					answers[i] = failed(q, "could not parse the " +
					    `response: ${e.message}`, format);
				else if (e instanceof DnsInputError ||
				    (e instanceof Error && e.name === "NetError"))
					answers[i] = failed(q, e.message, format);
				else
					throw e;
			}
		}
	};
	await Promise.all(Array.from({ length: MANY.atOnce }, worker));
	const r: ManyResult = { format, resolver: a.resolver, total, asked: next,
	    elapsedMs: t.now() - start, answers, bad: a.bad,
	    left: a.questions.slice(next), retryMs: 0, grant };
	if (next < allowed)
		r.why = "time";
	else if (next < total) {
		r.why = grant?.by;
		r.retryMs = grant?.retryMs ?? 0;
	}
	return r;
}

/* Questions as calls: the types that want the same names go together. */
export function nextCalls(left: Question[]): Next[] {
	const byType = new Map<string, string[]>();
	for (const q of left) {
		const names = byType.get(q.type);
		if (names === undefined)
			byType.set(q.type, [q.name]);
		else
			names.push(q.name);
	}
	const calls = new Map<string, Next>();
	for (const [type, names] of byType) {
		const key = names.join(" ");
		const c = calls.get(key);
		if (c === undefined)
			calls.set(key, { names, types: [type] });
		else
			c.types.push(type);
	}
	return [...calls.values()];
}

/* Text from the network, kept to its own line. */
export function oneLine(s: string): string {
	return s.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g, " ");
}

export function edes(m: Message): string[] {
	const out: string[] = [];
	for (const o of m.edns?.options ?? []) {
		if (o.code !== 15)
			continue;
		const e = ednsOption(o.code, o.data);
		out.push(e.info_code === undefined ? `EDE ${e.hex}` :
		    `EDE ${e.info_code} (${e.purpose})` +
		    (e.extra_text === undefined ? "" :
		    `: ${oneLine(String(e.extra_text))}`));
	}
	return out;
}

function errorText(q: Question, error: string, format: Format,
    lead = ""): string {
	return format === "json" ? JSON.stringify({ name: q.name,
	    type: q.type, error }) :
	    `; ${q.name} ${q.type}: ${lead}${oneLine(error)}`;
}

function failed(q: Question, error: string, format: Format): Answer {
	return { ...q, outcome: "failed",
	    shown: errorText(q, error, format, "failed: ") };
}

/*
 * One too long for any list says so, or it would be left for ever. Its
 * records are written out only until they are too long.
 */
export function answered(q: Question, r: QueryResult, format: Format):
    Answer {
	const room = new Room(MANY.answerChars);
	let shown = format === "json" ? JSON.stringify(answerJSON(q, r, room)) :
	    answerText(q, r, room);
	if (room.leftOut > 0 || shown.length > MANY.answerChars)
		shown = errorText(q, `the answer is over ${MANY.answerChars} ` +
		    "characters, too long for a list; ask for it with dns_query",
		    format);
	return { ...q, outcome: rcodeName(r.message.rcode), shown };
}

function answerText(q: Question, r: QueryResult, room: Room): string {
	const m = r.message;
	const head = [rcodeName(m.rcode) + (m.header.ad ? " ad" : ""),
	    ...(m.answer.length === 0 ? ["no answer records"] : []),
	    ...edes(m),
	    ...r.warnings.map((w) => `WARNING: ${oneLine(w)}`)];
	return [`; ${q.name} ${q.type}: ${head.join("; ")}`,
	    ...room.fit(m.answer, recordLine)].join("\n");
}

function answerJSON(q: Question, r: QueryResult, room: Room): unknown {
	const m = r.message;
	const ede = edes(m);
	return {
		name: q.name, type: q.type, rcode: rcodeName(m.rcode),
		flags: headerFlags(m), answer: room.fit(m.answer, recordJSON),
		...(ede.length ? { ede } : {}),
		...(r.warnings.length ? { warnings: r.warnings } : {}),
	};
}

function seconds(ms: number): number {
	return Math.max(1, Math.ceil(ms / 1000));
}

/* "131 NOERROR, 6 NXDOMAIN, 3 failed" */
function outcomes(r: ManyResult): Map<string, number> {
	const n = new Map<string, number>();
	for (const { outcome } of r.answers)
		n.set(outcome, (n.get(outcome) ?? 0) + 1);
	return n;
}

/* Why something is left, in words. */
function reason(r: ManyResult): string {
	switch (r.why) {
	case "client":
		return `the limit of ${MANY.perMinute} questions a minute for ` +
		    "your client address, which you may share with others, is " +
		    "used up";
	case "service":
		return `the limit of ${MANY.perHour} questions an hour for the ` +
		    "whole service is used up";
	default:
		return `the time limit of ${MANY.timeMs / 1000} s was reached`;
	}
}

/*
 * The result as text or JSON. Answers stop at MANY.chars characters;
 * those that did not fit are left to ask again, since the resolver will
 * have them cached.
 */
export function renderMany(r: ManyResult): string {
	const json = r.format === "json";
	const shown: string[] = [];
	const unshown: Question[] = [];
	let size = 0;
	for (const a of r.answers) {
		const s = a.shown;
		if (unshown.length > 0 || size + s.length + 1 > MANY.chars) {
			unshown.push({ name: a.name, type: a.type });
			continue;
		}
		size += s.length + 1;
		shown.push(s);
	}
	const left = [...unshown, ...r.left];
	const next = nextCalls(left);
	const wait = r.left.length > 0 && r.retryMs > 0 ? seconds(r.retryMs) : 0;
	const estimate = left.length > 0 && r.asked > 0 ?
	    seconds(r.elapsedMs * left.length / r.asked) : undefined;
	const tally = outcomes(r);
	const url = RESOLVERS[r.resolver];

	if (json) {
		const status = {
			questions: r.total, asked: r.asked,
			elapsed_ms: r.elapsedMs, outcomes: Object.fromEntries(tally),
			not_asked: r.left.length, not_shown: unshown.length,
			...(r.left.length ? { reason: reason(r) } : {}),
			...(unshown.length ? { reason_not_shown: "the answers " +
			    `passed ${MANY.chars} characters` } : {}),
			...(left.length ? { retry_after_s: wait } : {}),
			...(estimate !== undefined ? { estimate_s: estimate } : {}),
			...(r.grant ? { client_left_this_minute: r.grant.minuteLeft,
			    service_left_this_hour: r.grant.hourLeft } : {}),
		};
		return `{"status":${JSON.stringify(status)},\n"resolver":` +
		    `${JSON.stringify({ name: r.resolver, url })},\n` +
		    `"answers":[${shown.join(",\n")}],\n` +
		    `"bad_names":${JSON.stringify(r.bad)},\n` +
		    `"next":${JSON.stringify(next)}}`;
	}

	const out = [`;; asked ${r.asked} of ${r.total} questions in ` +
	    `${(r.elapsedMs / 1000).toFixed(1)} s` + (tally.size ? ": " +
	    [...tally].map(([k, n]) => `${n} ${k}`).join(", ") : "")];
	if (r.left.length > 0)
		out.push(`;; ${r.left.length} not asked: ${reason(r)}`);
	if (unshown.length > 0)
		out.push(`;; ${unshown.length} asked but not shown: the answers ` +
		    `passed ${MANY.chars} characters`);
	if (left.length > 0)
		out.push(`;; ask again ${wait ? `in ${wait} s` : "now"}, with ` +
		    "the calls at the end" + (estimate === undefined ? "" :
		    `; the ${left.length} left should take about ` +
		    `${estimate} s`));
	if (r.grant)
		out.push(`;; allowance left: ${r.grant.minuteLeft} questions ` +
		    "this minute for your client address, " +
		    `${r.grant.hourLeft} this hour for the whole service`);
	out.push(`;; SERVER: ${r.resolver} (${url}) over DoH`);
	for (const b of r.bad)
		out.push(`;; not a name: ${JSON.stringify(b.name)}: ` +
		    oneLine(b.error));
	if (shown.length > 0)
		out.push("", ...shown);
	if (next.length > 0)
		out.push("", ";; LEFT TO ASK, as arguments for dns_query_many " +
		    "(add any others you gave):",
		    ...next.map((c) => JSON.stringify(c)));
	return out.join("\n") + "\n";
}
