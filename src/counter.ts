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
 * The Durable Objects. AuditCounter counts dns_audit for the whole
 * service: one object, one fixed hourly window, holding the hour and a
 * count and nothing else. QuestionCounter does the same for the
 * questions of dns_query_many, and counts them for each client address
 * by the minute, in memory only. Like net.ts, this is the only file that imports its runtime module, so
 * the tests never load it.
 */

import { DurableObject } from "cloudflare:workers";
import { Allowance, type Grant, type Hour } from "./allowance.ts";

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

export class QuestionCounter extends DurableObject {
	private allowance = new Allowance();
	private timer: ReturnType<typeof setTimeout> | undefined;

	constructor(ctx: DurableObjectState, env: unknown) {
		super(ctx, env as never);
		ctx.blockConcurrencyWhile(async () => {
			const saved = await ctx.storage.get<Hour>("hour");
			if (saved !== undefined)
				this.allowance.restore(saved);
		});
	}

	async take(client: string, want: number, perMinute: number,
	    perHour: number): Promise<Grant> {
		const now = Date.now();
		const g = this.allowance.take(now, client, want, perMinute,
		    perHour);
		this.forgetLater(now);
		if (g.granted > 0)
			await this.ctx.storage.put("hour", this.allowance.total());
		return g;
	}

	async giveBack(taken: number, client: string, n: number):
	    Promise<void> {
		this.allowance.giveBack(Date.now(), taken, client, n);
		await this.ctx.storage.put("hour", this.allowance.total());
	}

	/*
	 * Forgets the client addresses when the minute ends. The timer also
	 * keeps the object in memory until then: without one it could be
	 * hibernated after ten quiet seconds, and every client's count
	 * would start again.
	 */
	private forgetLater(now: number): void {
		if (this.timer !== undefined)
			return;
		this.timer = setTimeout(() => {
			this.timer = undefined;
			this.allowance.expire(Date.now());
		}, 60000 - now % 60000 + 10);
	}
}
