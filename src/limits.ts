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
 * The service's limits, in one place for the front page and the error
 * messages. The per-client ones are enforced by the rate limiting
 * bindings in wrangler.jsonc, which must agree with these numbers.
 */

/* Requests to /mcp per client address, per minute (LIMITER). */
export const REQUESTS_PER_MINUTE = 120;

/*
 * Messages in one JSON-RPC batch. Each counts as a request against
 * REQUESTS_PER_MINUTE.
 */
export const BATCH_MAX = 20;

/*
 * Characters of questions, options and records in a dns_query answer.
 * Format wire gives the whole of a message, however long.
 */
export const ANSWER_CHARS = 250000;

/* dns_audit calls per client address, per minute (AUDIT_LIMITER). */
export const AUDITS_PER_MINUTE = 6;

/* dns_audit calls for the whole service, per hour (counter.ts). */
export const AUDITS_PER_HOUR = 500;

/* dns_query_many (many.ts, allowance.ts). A question is a name and type. */
export const MANY = {
	/* Questions in a call. */
	questions: 200,
	/* Asked at once: what a Worker may have waiting for headers. */
	atOnce: 6,
	/* No question starts later than this; each has 5 s of its own. */
	timeMs: 25000,
	/* Questions per client address, per minute. */
	perMinute: 400,
	/* Questions for the whole service, per hour. */
	perHour: 20000,
	/* Characters of answers in a reply, and in any one of them. */
	chars: 50000,
	answerChars: 10000,
};

/* dns_transfer calls per client address, per minute (TRANSFER_LIMITER). */
export const TRANSFERS_PER_MINUTE = 6;

/* dns_transfer calls for the whole service, per hour (counter.ts). */
export const TRANSFERS_PER_HOUR = 300;

/* One dns_transfer (transfer.ts). */
export const TRANSFER = {
	/* Reading stops after the message that passes either of these. */
	octets: 16 * 1024 * 1024,
	timeMs: 25000,
	/* The longest wait for a connection, and for each whole message. */
	messageMs: 10000,
	/* Extended DNS Errors kept, from all the messages together. */
	edes: 20,
	/* Characters of records in a reply, unless max_chars says more. */
	chars: 50000,
	charsMax: 5000000,
};
