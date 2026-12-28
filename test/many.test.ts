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

/* dns_query_many: the allowance, the list, and what is left of it. */

import assert from "node:assert/strict";
import { test } from "node:test";
import { Allowance, type Grant } from "../src/allowance.ts";
import { type Env, handleRequest } from "../src/app.ts";
import { MANY } from "../src/limits.ts";
import { nextCalls } from "../src/many.ts";
import type { Transport } from "../src/query.ts";

const T0 = Date.UTC(2026, 11, 23, 22, 0, 0);

interface World {
	t: Transport;
	asked: string[];
	most: () => number;
}

/*
 * A resolver that answers A with 192.0.2.1 and anything else with TXT
 * data of the size asked for. nx.* does not exist, dead.* fails, and
 * bogus.* is SERVFAIL with an EDE whose text has a line break in it.
 */
function world(ms = 20, txt = 10): World {
	let clock = T0;
	let now = 0, most = 0;
	const asked: string[] = [];
	const t: Transport = {
		async doh(_url, q) {
			let p = 12;
			const labels: string[] = [];
			while (q[p] !== 0) {
				labels.push(new TextDecoder().decode(
				    q.subarray(p + 1, p + 1 + q[p])));
				p += q[p] + 1;
			}
			p += 5;
			const type = (q[p - 4] << 8) | q[p - 3];
			asked.push(`${labels.join(".")}/${type}`);
			most = Math.max(most, ++now);
			await new Promise((r) => setImmediate(r));
			now--;
			clock += ms;
			if (labels[0] === "dead")
				throw Object.assign(new Error("no answer"),
				    { name: "NetError" });
			const head = [...q.subarray(0, p)];
			head[2] |= 0x80;
			head[3] |= 0xa0;
			head[10] = head[11] = 0;
			if (labels[0] === "nx") {
				head[3] |= 3;
				return Uint8Array.from(head);
			}
			if (labels[0] === "bogus") {
				head[3] = 0x82;
				head[11] = 1;
				const text = [...new TextEncoder().encode("bad\n; x")];
				return Uint8Array.from([...head, 0, 0, 41, 4, 208, 0, 0,
				    0, 0, 0, text.length + 6, 0, 15, 0, text.length + 2,
				    0, 6, ...text]);
			}
			const data: number[] = [];
			if (type === 1)
				data.push(192, 0, 2, 1);
			else
				for (let n = txt; n > 0; n -= 255) {
					const k = Math.min(n, 255);
					data.push(k, ...new Array(k).fill(120));
				}
			head[7] = 1;
			return Uint8Array.from([...head, 0xc0, 12, type >> 8,
			    type & 255, 0, 1, 0, 0, 1, 44, data.length >> 8,
			    data.length & 255, ...data]);
		},
		tcp: () => assert.fail("no TCP"),
		tls: () => assert.fail("no TLS"),
		random16: () => 1,
		now: () => clock,
	};
	return { t, asked, most: () => most };
}

/* The Durable Object's stand-in, over the real Allowance. */
function counter(now: () => number, clip = Infinity) {
	const a = new Allowance();
	const taken: [string, number][] = [];
	const back: number[] = [];
	const env: Env = { QUESTIONS: { idFromName: (x) => x, get: () => ({
		async take(client: string, want: number, m: number, h: number) {
			taken.push([client, want]);
			return a.take(now(), client, want, Math.min(m, clip), h);
		},
		async giveBack(at: number, client: string, n: number) {
			back.push(n);
			a.giveBack(now(), at, client, n);
		},
	}) } };
	return { env, taken, back };
}

const message = (args: unknown, id = 1) => ({ jsonrpc: "2.0", id,
    method: "tools/call", params: { name: "dns_query_many",
    arguments: args } });

interface Reply {
	result: { isError: boolean; content: { text: string }[] };
}

async function post(w: World, env: Env, body: unknown): Promise<unknown> {
	const res = await handleRequest(new Request("https://k.test/mcp", {
		method: "POST", headers: { "content-type": "application/json",
		    "cf-connecting-ip": "192.0.2.9" },
		body: JSON.stringify(body) }), env, w.t);
	return await res.json();
}

async function many(w: World, args: unknown,
    env: Env = counter(w.t.now).env) {
	const j = await post(w, env, message(args)) as Reply;
	return { error: j.result.isError, text: j.result.content[0].text };
}

const names = (n: number) => Array.from({ length: n },
    (_, i) => `n${i}.example`);

test("an allowance grants part of a list and says when to return", () => {
	const a = new Allowance();
	const now = T0 + 20000;
	assert.deepEqual(a.take(now, "a", 200, 300, 1000), { granted: 200,
	    at: now, minuteLeft: 100, hourLeft: 800 });
	assert.deepEqual(a.take(now, "a", 200, 300, 1000), { granted: 100,
	    at: now, minuteLeft: 0, hourLeft: 700, by: "client",
	    retryMs: 40000 });
	assert.equal(a.take(now, "a", 1, 300, 1000).granted, 0);
	/* Another client has its own minute, but the same hour. */
	assert.equal(a.take(now, "b", 300, 300, 1000).granted, 300);
	const g = a.take(T0 + 60000, "a", 300, 300, 600);
	assert.deepEqual([g.granted, g.by, g.retryMs], [0, "service",
	    3540000]);
	assert.equal(a.take(T0 + 60000, "a", 300, 300, 1000).granted, 300);
	/* The next hour starts afresh. */
	assert.equal(a.take(T0 + 3600000, "a", 9, 300, 9).granted, 9);
});

test("the hour's total outlives the object, and client counts do not",
    () => {
	const a = new Allowance();
	a.take(T0, "a", 5, 10, 10);
	const b = new Allowance();
	b.restore(a.total());
	const g = b.take(T0, "a", 10, 10, 10);
	assert.deepEqual([g.granted, g.by], [5, "service"]);
});

test("client addresses are forgotten when their minute ends", () => {
	const timers: { f: () => void; ms: number }[] = [];
	const a = new Allowance((f, ms) => timers.push({ f, ms }));
	/* One timer a minute, however many ask, set as soon as one does. */
	a.take(T0 + 20000, "a", 1, 10, 100);
	a.take(T0 + 30000, "b", 1, 10, 100);
	assert.deepEqual(timers.map((x) => x.ms), [40000]);
	assert.equal(a.held(), 2);
	timers[0].f();
	assert.equal(a.held(), 0);
	assert.equal(a.total().count, 2);
	/* And another in the next minute. */
	a.take(T0 + 70000, "a", 1, 10, 100);
	assert.deepEqual(timers.map((x) => x.ms), [40000, 50000]);
	timers[1].f();
	assert.equal(a.held(), 0);
});

test("questions given back can be asked again, in their own window", () => {
	const a = new Allowance();
	a.take(T0, "a", 10, 10, 100);
	a.giveBack(T0 + 1000, T0, "a", 4);
	assert.equal(a.take(T0 + 1000, "a", 10, 10, 100).granted, 4);
	/* A minute later there is nothing of that minute to correct. */
	a.take(T0 + 60000, "a", 10, 10, 100);
	a.giveBack(T0 + 61000, T0, "a", 10);
	assert.equal(a.take(T0 + 61000, "a", 1, 10, 100).granted, 0);
	assert.equal(a.total().count, 10);
});

test("a list is asked once per name and type, six at a time", async () => {
	const w = world();
	const r = await many(w, { names: ["a.example", "A.EXAMPLE.",
	    ...names(30)], types: ["A", "txt", "TYPE1"] });
	assert.equal(r.error, false);
	assert.equal(w.asked.length, 62);
	assert.equal(new Set(w.asked).size, 62);
	assert.equal(w.most(), 6);
	assert.match(r.text, /^;; asked 62 of 62 questions in 1\.2 s: 62 NOERROR\n/);
	assert.match(r.text, /^; a\.example\. A: NOERROR ad\na\.example\. +300 +IN +A +192\.0\.2\.1$/m);
	assert.doesNotMatch(r.text, /LEFT TO ASK|not asked|ask again/);
	/* In the order given, whatever order the answers came in. */
	const order = [...r.text.matchAll(/^; (\S+) A:/gm)].map((m) => m[1]);
	assert.deepEqual(order, ["a.example.",
	    ...names(30).map((n) => `${n}.`)]);
});

test("failures and bad names keep to their own question", async () => {
	const w = world();
	const args = { names: ["dead.example", "nx.example", "bogus.example",
	    "a..b", "ok.example"] };
	const r = await many(w, args);
	assert.equal(r.error, false);
	assert.match(r.text, /^;; asked 4 of 4 .*: 1 failed, 1 NXDOMAIN, 1 SERVFAIL, 1 NOERROR$/m);
	assert.match(r.text, /^;; not a name: "a\.\.b": /m);
	assert.match(r.text, /^; dead\.example\. A: failed: no answer$/m);
	assert.match(r.text, /^; nx\.example\. A: NXDOMAIN ad; no answer records$/m);
	/* The line break in the EDE text cannot start a line of its own. */
	assert.match(r.text, /^; bogus\.example\. A: SERVFAIL; no answer records; EDE 6 \(DNSSEC Bogus\): bad ; x$/m);
	const j = JSON.parse((await many(w, { ...args, format: "json" })).text);
	assert.deepEqual(j.status.outcomes, { failed: 1, NXDOMAIN: 1,
	    SERVFAIL: 1, NOERROR: 1 });
	assert.equal(j.answers[0].error, "no answer");
	assert.equal(j.answers[3].answer[0].rdata, "192.0.2.1");
	assert.equal(j.bad_names[0].name, "a..b");
	assert.deepEqual(j.next, []);
});

test("bad arguments are refused before anything is charged", async () => {
	const w = world();
	const c = counter(w.t.now);
	for (const [args, why] of [
		[{}, /names must be a list/], [{ names: [] }, /at least one/],
		[{ names: "a.example" }, /names must be a list/],
		[{ names: [1] }, /list of strings/],
		[{ names: ["a"], types: [] }, /types must be a list/],
		[{ names: ["a"], types: ["NOPE"] }, /unknown type NOPE/],
		[{ names: ["a"], types: ["AXFR"] }, /zone transfers/],
		[{ names: ["a"], resolver: "toString" }, /unknown resolver/],
		[{ names: ["a"], dnssec: 1 }, /dnssec must be/],
		[{ names: ["a"], server: "192.0.2.1" }, /unknown argument/],
		[{ names: ["a"], format: "dig" }, /text or json/],
		[{ names: names(101), types: ["A", "MX"] },
		    /202 questions \(101 names, 2 types\).*at most 200.*2 calls/],
	] as [unknown, RegExp][]) {
		const r = await many(w, args, c.env);
		assert.equal(r.error, true);
		assert.match(r.text, why);
	}
	assert.equal(w.asked.length, 0);
	assert.equal(c.taken.length, 0);
	/* Names that are not names are not charged for either. */
	await many(w, { names: ["a..b", "a.example"] }, c.env);
	assert.deepEqual(c.taken, [["192.0.2.9", 1]]);
});

test("a spent allowance leaves the rest, ready to ask again", async () => {
	const w = world();
	const c = counter(w.t.now, 9);
	const r = await many(w, { names: names(6), types: ["A", "TXT"] },
	    c.env);
	assert.equal(r.error, false);
	assert.equal(w.asked.length, 9);
	assert.match(r.text, /^;; 3 not asked: the limit of 400 questions a minute/m);
	assert.match(r.text, /^;; ask again in 60 s, .* 3 left should take about 1 s$/m);
	assert.match(r.text, /^;; allowance left: 0 questions this minute .* 19991 this hour/m);
	const next = r.text.trimEnd().split("\n").filter((l) =>
	    l.startsWith("{")).map((l) => JSON.parse(l));
	assert.deepEqual(next, [{ names: ["n4.example.", "n5.example."],
	    types: ["TXT"] }, { names: ["n5.example."], types: ["A"] }]);
	/* Nothing at all left: an error, but the way back is still there. */
	const none = await many(w, { names: ["a.example"], format: "json" },
	    c.env);
	assert.equal(none.error, true);
	const j = JSON.parse(none.text);
	assert.equal(j.status.not_asked, 1);
	assert.equal(j.status.retry_after_s, 60);
	assert.deepEqual(j.next, [{ names: ["a.example."], types: ["A"] }]);
	assert.equal(w.asked.length, 9);
});

test("a slow list stops in time and gives back what it did not ask",
    async () => {
	const w = world(1000);
	const c = counter(w.t.now);
	const r = await many(w, { names: names(200) }, c.env);
	assert.ok(w.asked.length >= 25 && w.asked.length <= 31,
	    String(w.asked.length));
	assert.deepEqual(c.back, [200 - w.asked.length]);
	assert.match(r.text, /not asked: the time limit of 25 s was reached$/m);
	assert.match(r.text, /^;; ask again now, with the calls at the end; the \d+ left should take about 1\d\d s$/m);
	assert.match(r.text, new RegExp(
	    `allowance left: ${400 - w.asked.length} questions`));
});

test("answers that do not fit are left, and one too long is named",
    async () => {
	for (const format of ["text", "json"]) {
		const w = world(20, 4000);
		const r = await many(w, { names: names(40), types: ["TXT"],
		    format });
		assert.equal(w.asked.length, 40);
		assert.ok(r.text.length < MANY.chars + 3000);
		if (format === "json") {
			const j = JSON.parse(r.text);
			assert.equal(j.status.not_asked, 0);
			assert.ok(j.status.not_shown > 0);
			assert.match(j.status.reason_not_shown, /passed 50000/);
			assert.equal(j.answers.length + j.next[0].names.length, 40);
			/* What is left can be sent as it is. */
			assert.equal((await many(world(), j.next[0])).error, false);
		} else
			assert.match(r.text, /asked but not shown: the answers passed 50000/);
		const long = await many(world(20, 12000), { names: ["a.example"],
		    types: ["TXT"], format });
		assert.match(long.text, /too long for a list; ask for it with dns_query/);
		assert.ok(long.text.length < 1000);
	}
});

test("one list per request, and none when the counter is away", async () => {
	const w = world();
	const two = await post(w, counter(w.t.now).env, [message({ names: ["a.example"] }, 1),
	    message({ names: ["b.example"] }, 2)]) as Reply[];
	assert.equal(two[0].result.isError, false);
	assert.equal(two[1].result.isError, true);
	assert.match(two[1].result.content[0].text, /only one dns_audit, dns_query_many or dns_transfer/);
	assert.deepEqual(w.asked, ["a.example/1"]);
	const away: Env = { QUESTIONS: { idFromName: (x) => x, get: () => ({
		take: (): Promise<Grant> => Promise.reject(new Error("away")),
		giveBack: async () => {},
	}) } };
	for (const env of [away, {}]) {
		const r = await many(w, { names: ["c.example"] }, env);
		assert.equal(r.error, true);
		assert.match(r.text, /cannot be checked/);
	}
	assert.equal(w.asked.length, 1);
});

test("what is left is grouped into as few calls as it can be", () => {
	assert.deepEqual(nextCalls([{ name: "a.", type: "A" },
	    { name: "a.", type: "MX" }, { name: "b.", type: "A" },
	    { name: "b.", type: "MX" }]), [{ names: ["a.", "b."],
	    types: ["A", "MX"] }]);
	assert.deepEqual(nextCalls([]), []);
});
