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
 * DNS messages out of a TCP stream, where each is preceded by its length
 * (RFC 1035 section 4.2.2). It lives apart from net.ts so that the tests
 * can load it.
 */

export class Frames {
	private buf = new Uint8Array(0);
	private pos = 0;

	push(chunk: Uint8Array): void {
		const rest = this.buf.subarray(this.pos);
		const next = new Uint8Array(rest.length + chunk.length);
		next.set(rest);
		next.set(chunk, rest.length);
		this.buf = next;
		this.pos = 0;
	}

	/* The next whole message, or undefined until more has arrived. */
	next(): Uint8Array | undefined {
		const { buf, pos } = this;
		if (buf.length - pos < 2)
			return undefined;
		const end = pos + 2 + ((buf[pos] << 8) | buf[pos + 1]);
		if (buf.length < end)
			return undefined;
		this.pos = end;
		return buf.slice(pos + 2, end);
	}
}
