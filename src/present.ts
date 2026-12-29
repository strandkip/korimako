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

/* A query result laid out the way dig(1) lays it out. */

import { className, opcodeName, rcodeName, typeName } from "./constants.ts";
import { type QueryResult, Room, ednsOption, headerFlags } from "./query.ts";
import type { Record } from "./wire.ts";

function pad(s: string, w: number): string {
	return s.length >= w ? s + " " : s + " ".repeat(w - s.length);
}

export function recordLine(rr: Record): string {
	return pad(rr.name, 24) + pad(String(rr.ttl), 8) +
	    pad(className(rr.class), 4) + pad(typeName(rr.type), 8) +
	    rr.rdata + (rr.malformed ? `\t; malformed: ${rr.malformed}` : "");
}

function option(code: number, data: Uint8Array): string {
	const o = ednsOption(code, data);
	switch (code) {
	case 3:
		return `; NSID: ${o.hex}` + (o.text !== undefined ?
		    ` ("${o.text}")` : "");
	case 8:
		return `; CLIENT-SUBNET: ` + (o.address !== undefined ?
		    `${o.address}/${o.source_prefix}/${o.scope_prefix}` :
		    String(o.hex));
	case 10:
		return `; COOKIE: ${o.client}` +
		    (o.server !== undefined ? ` ${o.server}` : "");
	case 11:
		return `; KEEPALIVE: ${o.timeout_ms ?? "-"} ms`;
	case 12:
		return `; PADDING: ${o.length} octets`;
	case 15:
		return o.info_code !== undefined ?
		    `; EDE: ${o.info_code} (${o.purpose})` +
		    (o.extra_text !== undefined ? `: (${o.extra_text})` : "") :
		    `; EDE: ${o.hex}`;
	default:
		return `; ${o.name}: ${o.hex}`;
	}
}

export function digText(r: QueryResult): string {
	const m = r.message;
	const out: string[] = [];
	const q = r.query;
	const room = new Room();
	out.push(`; <<>> korimako <<>> ${q.name} ${q.class} ${q.type} ` +
	    `+flags=${q.flags.join(",")}` +
	    (q.edns ? `${q.edns.do ? " +dnssec" : ""}` +
	    `${q.edns.nsid ? " +nsid" : ""}` : " +noedns"));
	out.push(`;; ->>HEADER<<- opcode: ${opcodeName(m.header.opcode)}, ` +
	    `status: ${rcodeName(m.rcode)}, id: ${m.header.id}`);
	out.push(`;; flags: ${headerFlags(m).join(" ")}; ` +
	    `QUERY: ${m.question.length}, ANSWER: ${m.answer.length}, ` +
	    `AUTHORITY: ${m.authority.length}, ` +
	    `ADDITIONAL: ${m.additional.length + (m.edns ? 1 : 0)}`);
	for (const w of r.warnings)
		out.push(`;; WARNING: ${w}`);
	if (m.edns) {
		const e = m.edns;
		const fl = [e.do ? "do" : ""].filter(Boolean);
		const rest = e.flags & 0x7fff;
		out.push("", ";; OPT PSEUDOSECTION:");
		out.push(`; EDNS: version: ${e.version}, flags:` +
		    (fl.length ? ` ${fl.join(" ")}` : "") +
		    (rest ? `; MBZ: 0x${rest.toString(16).padStart(4, "0")}` :
		    "") + `; udp: ${e.udpSize}`);
		out.push(...room.fit(e.options, (o) => option(o.code, o.data)));
	}
	out.push("", ";; QUESTION SECTION:");
	out.push(...room.fit(m.question, (x) => ";" + pad(x.name, 31) +
	    pad(className(x.class), 4) + typeName(x.type)));
	const section = (title: string, rrs: Record[]) => {
		if (rrs.length === 0)
			return;
		out.push("", `;; ${title} SECTION:`, ...room.fit(rrs, recordLine));
	};
	section("ANSWER", m.answer);
	section("AUTHORITY", m.authority);
	section("ADDITIONAL", m.additional);
	out.push("");
	const note = room.note();
	if (note !== undefined)
		out.push(`;; WARNING: ${note}`);
	out.push(`;; Query time: ${r.elapsedMs} msec`);
	const s = r.server;
	if (s.transport === "DoH")
		out.push(";; SERVER: " + (s.resolver ? `${s.resolver} (${s.url})` :
		    s.url) + " over DoH");
	else
		out.push(`;; SERVER: ${s.address ?? s.name}#${s.port}` +
		    (s.address && s.name ? ` (${s.name})` : "") +
		    ` over ${s.transport}`);
	out.push(`;; WHEN: ${r.when}`);
	out.push(`;; MSG SIZE  rcvd: ${m.size}`);
	return out.join("\n") + "\n";
}
