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
 * Who a request is counted against: an IPv4 address, or the /64 an
 * IPv6 address is in, since one host can have all of a /64.
 */
export function clientKey(address: string | null): string {
	if (address === null)
		return "unknown";
	if (!address.includes(":"))
		return address;
	/* A mapped IPv4 address is that address; other quads are two groups. */
	const mapped = /^::ffff:([0-9.]+)$/i.exec(address);
	if (mapped !== null && mapped[1].includes("."))
		return mapped[1];
	const [head, tail] = address.toLowerCase()
	    .replace(/:[0-9]+\.[0-9.]+$/, ":0:0").split("::");
	const groups = head === "" ? [] : head.split(":");
	if (tail !== undefined) {
		const after = tail === "" ? 0 : tail.split(":").length;
		while (groups.length + after < 8)
			groups.push("0");
	}
	return groups.concat(tail ? tail.split(":") : []).slice(0, 4)
	    .map((g) => g.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}
