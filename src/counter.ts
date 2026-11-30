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
 * The service-wide dns_audit counter: one Durable Object, one fixed
 * hourly window, holding the hour and a count and nothing else. Like
 * net.ts, this is the only file that imports its runtime module, so
 * the tests never load it.
 */

import { DurableObject } from "cloudflare:workers";

interface Window {
	hour: number;
	count: number;
}

export class AuditCounter extends DurableObject {
	async admit(limit: number): Promise<boolean> {
		const hour = Math.floor(Date.now() / 3600000);
		const saved = await this.ctx.storage.get<Window>("window");
		const w = saved !== undefined && saved.hour === hour ? saved :
		    { hour, count: 0 };
		if (w.count >= limit)
			return false;
		w.count++;
		await this.ctx.storage.put("window", w);
		return true;
	}
}
