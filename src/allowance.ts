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
 * How many questions dns_query_many may ask: so many a minute for each
 * client address, and so many an hour for the whole service. The Durable
 * Object in counter.ts keeps one of these; the clock is passed in, so
 * that the tests can turn it.
 */

export interface Hour {
	hour: number;
	count: number;
}

export interface Grant {
	/* How many of the questions wanted may be asked now. */
	granted: number;
	/* When, by the counter's clock: giveBack needs it. */
	at: number;
	/* What is left after them, for the client and for the service. */
	minuteLeft: number;
	hourLeft: number;
	/* If fewer were granted than wanted: whose limit, and the wait. */
	by?: "client" | "service";
	retryMs?: number;
}

const MINUTE_MS = 60000;
const HOUR_MS = 3600000;

export class Allowance {
	private later: ((f: () => void, ms: number) => void) | undefined;
	private waiting = false;
	private minute = 0;
	private clients = new Map<string, number>();
	private hour: Hour = { hour: 0, count: 0 };

	/*
	 * later is setTimeout, or a stand-in. With it, client addresses are
	 * forgotten when their minute ends, whether or not anyone calls
	 * again. A Durable Object needs that timer for another reason too:
	 * with none set it can be hibernated after ten quiet seconds, and
	 * every client's count would start again.
	 */
	constructor(later?: (f: () => void, ms: number) => void) {
		this.later = later;
	}

	/* How many client addresses are held. */
	held(): number {
		return this.clients.size;
	}

	private forgetLater(now: number): void {
		if (this.later === undefined || this.waiting)
			return;
		this.waiting = true;
		const ms = MINUTE_MS - now % MINUTE_MS;
		this.later(() => {
			this.waiting = false;
			this.expire(now + ms);
		}, ms);
	}

	/* The hour's total as last stored, so that it outlives the object. */
	restore(saved: Hour): void {
		this.hour = { ...saved };
	}

	total(): Hour {
		return { ...this.hour };
	}

	/* Forgets client addresses once their minute is over. */
	expire(now: number): void {
		const minute = Math.floor(now / MINUTE_MS);
		if (minute !== this.minute) {
			this.minute = minute;
			this.clients.clear();
		}
		const hour = Math.floor(now / HOUR_MS);
		if (hour !== this.hour.hour)
			this.hour = { hour, count: 0 };
	}

	take(now: number, client: string, want: number, perMinute: number,
	    perHour: number): Grant {
		this.expire(now);
		const used = this.clients.get(client) ?? 0;
		const minuteLeft = Math.max(0, perMinute - used);
		const hourLeft = Math.max(0, perHour - this.hour.count);
		const granted = Math.min(want, minuteLeft, hourLeft);
		if (granted > 0) {
			this.clients.set(client, used + granted);
			this.hour.count += granted;
			this.forgetLater(now);
		}
		const g: Grant = { granted, at: now, minuteLeft: minuteLeft -
		    granted, hourLeft: hourLeft - granted };
		if (granted < want) {
			/* The service's wait is the longer, so it comes first. */
			g.by = hourLeft < want && hourLeft <= minuteLeft ?
			    "service" : "client";
			const w = g.by === "service" ? HOUR_MS : MINUTE_MS;
			g.retryMs = w - now % w;
		}
		return g;
	}

	/*
	 * Takes back questions granted but not asked. taken is when they
	 * were granted: a window that has ended since has nothing to
	 * correct.
	 */
	giveBack(now: number, taken: number, client: string, n: number):
	    void {
		this.expire(now);
		if (Math.floor(taken / MINUTE_MS) === this.minute) {
			const used = this.clients.get(client) ?? 0;
			this.clients.set(client, Math.max(0, used - n));
		}
		if (Math.floor(taken / HOUR_MS) === this.hour.hour)
			this.hour.count = Math.max(0, this.hour.count - n);
	}
}
