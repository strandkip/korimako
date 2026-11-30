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
 * Mnemonics from the IANA DNS parameters registry. Anything not listed
 * is shown in the RFC 3597 form, TYPEnnn or CLASSnnn.
 */

export const TYPES: Record<number, string> = {
	1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB",
	8: "MG", 9: "MR", 10: "NULL", 11: "WKS", 12: "PTR", 13: "HINFO",
	14: "MINFO", 15: "MX", 16: "TXT", 17: "RP", 18: "AFSDB", 19: "X25",
	20: "ISDN", 21: "RT", 22: "NSAP", 23: "NSAP-PTR", 24: "SIG",
	25: "KEY", 26: "PX", 27: "GPOS", 28: "AAAA", 29: "LOC", 30: "NXT",
	31: "EID", 32: "NIMLOC", 33: "SRV", 34: "ATMA", 35: "NAPTR",
	36: "KX", 37: "CERT", 38: "A6", 39: "DNAME", 40: "SINK", 41: "OPT",
	42: "APL", 43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG",
	47: "NSEC", 48: "DNSKEY", 49: "DHCID", 50: "NSEC3",
	51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP", 56: "NINFO",
	57: "RKEY", 58: "TALINK", 59: "CDS", 60: "CDNSKEY",
	61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD", 64: "SVCB",
	65: "HTTPS", 66: "DSYNC", 99: "SPF", 104: "NID", 105: "L32",
	106: "L64", 107: "LP", 108: "EUI48", 109: "EUI64", 249: "TKEY",
	250: "TSIG", 251: "IXFR", 252: "AXFR", 253: "MAILB", 254: "MAILA",
	255: "ANY", 256: "URI", 257: "CAA", 258: "AVC", 259: "DOA",
	260: "AMTRELAY", 261: "RESINFO", 262: "WALLET", 32768: "TA",
	32769: "DLV",
};

export const CLASSES: Record<number, string> = {
	1: "IN", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY",
};

export const OPCODES: Record<number, string> = {
	0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE",
	6: "DSO",
};

/* Extended RCODEs, the full 12 bits once EDNS is taken into account. */
export const RCODES: Record<number, string> = {
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
	4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET",
	8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 11: "DSOTYPENI",
	16: "BADVERS", 17: "BADKEY", 18: "BADTIME", 19: "BADMODE",
	20: "BADNAME", 21: "BADALG", 22: "BADTRUNC", 23: "BADCOOKIE",
};

export const EDNS_OPTIONS: Record<number, string> = {
	1: "LLQ", 2: "UL", 3: "NSID", 5: "DAU", 6: "DHU", 7: "N3U",
	8: "CLIENT-SUBNET", 9: "EXPIRE", 10: "COOKIE", 11: "KEEPALIVE",
	12: "PADDING", 13: "CHAIN", 14: "KEY-TAG", 15: "EDE",
	16: "CLIENT-TAG", 17: "SERVER-TAG", 18: "REPORT-CHANNEL",
	19: "ZONEVERSION",
};

/* RFC 8914 and later registrations. */
export const EDE_CODES: Record<number, string> = {
	0: "Other Error", 1: "Unsupported DNSKEY Algorithm",
	2: "Unsupported DS Digest Type", 3: "Stale Answer",
	4: "Forged Answer", 5: "DNSSEC Indeterminate", 6: "DNSSEC Bogus",
	7: "Signature Expired", 8: "Signature Not Yet Valid",
	9: "DNSKEY Missing", 10: "RRSIGs Missing",
	11: "No Zone Key Bit Set", 12: "NSEC Missing", 13: "Cached Error",
	14: "Not Ready", 15: "Blocked", 16: "Censored", 17: "Filtered",
	18: "Prohibited", 19: "Stale NXDOMAIN Answer",
	20: "Not Authoritative", 21: "Not Supported",
	22: "No Reachable Authority", 23: "Network Error",
	24: "Invalid Data", 25: "Signature Expired before Valid",
	26: "Too Early", 27: "Unsupported NSEC3 Iterations Value",
	28: "Unable to conform to policy", 29: "Synthesized",
	30: "Invalid Query Type",
};

export const SVC_PARAMS: Record<number, string> = {
	0: "mandatory", 1: "alpn", 2: "no-default-alpn", 3: "port",
	4: "ipv4hint", 5: "ech", 6: "ipv6hint", 7: "dohpath", 8: "ohttp",
	9: "tls-supported-groups",
};

export function typeName(t: number): string {
	return TYPES[t] ?? `TYPE${t}`;
}

export function className(c: number): string {
	return CLASSES[c] ?? `CLASS${c}`;
}

export function rcodeName(r: number): string {
	return RCODES[r] ?? `RCODE${r}`;
}

export function opcodeName(o: number): string {
	return OPCODES[o] ?? `OPCODE${o}`;
}

function lookup(table: Record<number, string>, prefix: string,
    s: string): number | undefined {
	const u = s.toUpperCase();
	for (const [k, v] of Object.entries(table))
		if (v === u)
			return Number(k);
	if (u.startsWith(prefix)) {
		const rest = u.slice(prefix.length);
		if (/^[0-9]{1,5}$/.test(rest)) {
			const n = Number(rest);
			if (n <= 65535)
				return n;
		}
	}
	return undefined;
}

export function typeNumber(s: string): number | undefined {
	return lookup(TYPES, "TYPE", s);
}

export function classNumber(s: string): number | undefined {
	return lookup(CLASSES, "CLASS", s);
}
