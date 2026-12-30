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
 * A detached CMS signature (RFC 5652) by the ICANN CA, which is how IANA
 * signs the root zone's trust anchors (RFC 9718 section 3.2). It reads the
 * one shape IANA makes, and refuses anything else: one signer, RSA with
 * SHA-2, signed attributes, and a certificate issued by one of the CAs
 * below with nothing in between.
 */

import { cmpBytes, sha } from "./dnssec.ts";

/*
 * The ICANN CA, from https://data.iana.org/root-anchors/icannbundle.pem on
 * 30 December 2026: ICANN Root CA, until December 2029, and ICANN Root CA
 * v2, until March 2045. They are what we trust, so they are not fetched.
 */
export const ICANN_CAS = [
	"MIIDdzCCAl+gAwIBAgIBATANBgkqhkiG9w0BAQsFADBdMQ4wDAYDVQQKEwVJQ0FOTj" +
	    "EmMCQGA1UECxMdSUNBTk4gQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMT" +
	    "DUlDQU5OIFJvb3QgQ0ExCzAJBgNVBAYTAlVTMB4XDTA5MTIyMzA0MTkxMloXDTI5MT" +
	    "IxODA0MTkxMlowXTEOMAwGA1UEChMFSUNBTk4xJjAkBgNVBAsTHUlDQU5OIENlcnRp" +
	    "ZmljYXRpb24gQXV0aG9yaXR5MRYwFAYDVQQDEw1JQ0FOTiBSb290IENBMQswCQYDVQ" +
	    "QGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKDbcLhPNNqc1NB+" +
	    "u+oVvOnJESofYS9qub0/PXagmgr37pNublVThIzyLPGCJ8gPms9SG1TaKNIsMI7d+5" +
	    "IgMy3WyPEOECGIcfqEIktdR1YWfJufXcMReZwU4v/AdKzdOdfgONiwc6r70duEr1Ii" +
	    "qPbVm5T05l1e6D+HkAvHGnf1LtOPGs4CHQdpIUcy2kauAEy2paKcOcHASvbTHK7Tbb" +
	    "vHGPB+7faAztABLoneErruEcumetcNfPMIjXKdv1V1E3C7MSJKy+jAqqQJqjZoQGB0" +
	    "necZgUMiUv7JK1IPQRM2CXJllcyJrm9WFxY0c1KjBO29iIKK69fcglKcBuFShUECAw" +
	    "EAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAf4wHQYDVR0OBBYE" +
	    "FLpS6UmDJIZSL8eZzfyNa2kITcBQMA0GCSqGSIb3DQEBCwUAA4IBAQAP8emCogqHny" +
	    "2UYFqywEuhLys7R9UKmYY4suzGO4nkbgfPFMfH6M+Zj6owwxlwueZt1j/IaCayoKU3" +
	    "QsrYYoDRolpILh+FPwx7wseUEV8ZKpWsoDoD2JFbLg2cfB8u/OlE4RYmcxxFSmXBg0" +
	    "yQ8/IoQt/bxOcEEhhiQ168H2yE5rxJMt9h15nu5JBSewrCkYqYYmaxyOC3WrVGfHZx" +
	    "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" +
	    "sIgn6CpMnwChV9468oRE20bdqq9+Go7g4E",
];

/* Whom the signing certificate has to be for: the CA has issued others. */
const SIGNER = "dnssec@iana.org";

export class CmsError extends Error {}

const fail = (why: string): never => {
	throw new CmsError(why);
};

/* One DER element: its tag, its contents, and the whole of it. */
interface Der {
	tag: number;
	body: Uint8Array;
	raw: Uint8Array;
}

/* The elements that fill b, one after another. */
function elements(b: Uint8Array): Der[] {
	const out: Der[] = [];
	for (let p = 0; p < b.length;) {
		const start = p;
		const tag = b[p++];
		if ((tag & 0x1f) === 0x1f || p >= b.length)
			fail("DER that is not as expected");
		let n = b[p++];
		if (n >= 0x80) {
			const k = n & 0x7f;
			if (k === 0 || k > 3 || p + k > b.length)
				fail("a DER length that is not as expected");
			n = 0;
			for (let i = 0; i < k; i++)
				n = n * 256 + b[p++];
		}
		if (p + n > b.length)
			fail("DER that is cut short");
		out.push({ tag, body: b.subarray(p, p + n),
		    raw: b.subarray(start, p + n) });
		p += n;
	}
	return out;
}

const SEQUENCE = 0x30, SET = 0x31, INTEGER = 0x02, OCTETS = 0x04;
const BITS = 0x03, OID = 0x06, CONTEXT0 = 0xa0;

/* The contents of d, which has to have this tag. */
function inside(d: Der | undefined, tag: number): Der[] {
	return elements(bytes(d, tag));
}

function bytes(d: Der | undefined, tag: number): Uint8Array {
	return d !== undefined && d.tag === tag ? d.body :
	    fail("a structure that is not as expected");
}

const hexOf = (b: Uint8Array) => [...b].map((x) =>
    x.toString(16).padStart(2, "0")).join("");
const oid = (d: Der | undefined) => hexOf(bytes(d, OID));

const SIGNED_DATA = "2a864886f70d010702", DATA = "2a864886f70d010701";
const CONTENT_TYPE = "2a864886f70d010903";
const MESSAGE_DIGEST = "2a864886f70d010904";
const SIGNING_TIME = "2a864886f70d010905";
const EMAIL = "2a864886f70d010901", RSA = "2a864886f70d010101";
/* Digests, and RSA (PKCS #1 v1.5) with each. */
const HASHES: { [oid: string]: string } = {
	"608648016503040201": "SHA-256", "2a864886f70d01010b": "SHA-256",
	"608648016503040202": "SHA-384", "2a864886f70d01010c": "SHA-384",
	"608648016503040203": "SHA-512", "2a864886f70d01010d": "SHA-512",
};

const hash = (alg: Der | undefined): string => HASHES[oid(
    inside(alg, SEQUENCE)[0])] ?? fail("a hash that is not SHA-2");

/* UTCTime or GeneralizedTime, in seconds and UTC, as DER has them. */
function time(d: Der | undefined): number {
	const s = new TextDecoder().decode(d?.body);
	const full = d?.tag === 0x17 ? (Number(s.slice(0, 2)) < 50 ? "20" :
	    "19") + s : d?.tag === 0x18 ? s : "";
	const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(full);
	return m === null ? fail("a time that is not as expected") :
	    Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]),
	    Number(m[4]), Number(m[5]), Number(m[6]));
}

interface Cert {
	tbs: Uint8Array;
	serial: Uint8Array;
	issuer: Uint8Array;
	subject: Der;
	from: number;
	until: number;
	spki: Uint8Array;
	hash: string;
	signature: Uint8Array;
}

function bitString(d: Der | undefined): Uint8Array {
	const b = bytes(d, BITS);
	return b[0] === 0 ? b.subarray(1) : fail("a signature of odd bits");
}

function certificate(d: Der | undefined): Cert {
	const [tbs, alg, sig] = inside(d, SEQUENCE);
	const f = inside(tbs, SEQUENCE);
	if (f[0]?.tag === CONTEXT0)
		f.shift();		/* the version */
	const [serial, , issuer, validity, subject, spki] = f;
	const [from, until] = inside(validity, SEQUENCE);
	bytes(issuer, SEQUENCE);
	bytes(subject, SEQUENCE);
	bytes(spki, SEQUENCE);
	return { tbs: tbs.raw, serial: bytes(serial, INTEGER),
	    issuer: issuer.raw, subject, from: time(from), until: time(until),
	    spki: spki.raw, hash: hash(alg), signature: bitString(sig) };
}

/* The e-mail addresses in a name. */
function emails(name: Der): string[] {
	return inside(name, SEQUENCE).flatMap((rdn) => inside(rdn, SET))
	    .map((a) => inside(a, SEQUENCE)).filter((a) => oid(a[0]) === EMAIL)
	    .map((a) => new TextDecoder().decode(a[1]?.body));
}

async function rsa(spki: Uint8Array, hashName: string, sig: Uint8Array,
    over: Uint8Array): Promise<boolean> {
	const name = "RSASSA-PKCS1-v1_5";
	const key = await crypto.subtle.importKey("spki", spki,
	    { name, hash: hashName }, false, ["verify"]);
	return crypto.subtle.verify({ name }, key, sig, over);
}

const same = (a: Uint8Array, b: Uint8Array) => cmpBytes(a, b) === 0;

/*
 * When content was signed, by a signature that holds; throws CmsError if
 * p7s is not one. now is when the certificates have to be in date.
 */
export async function verifyCms(p7s: Uint8Array, content: Uint8Array,
    now: number, cas: string[] = ICANN_CAS): Promise<number> {
	try {
		return await verify(p7s, content, now, cas);
	} catch (e) {
		if (e instanceof CmsError)
			throw e;
		/* WebCrypto refuses a key or signature it cannot read. */
		throw new CmsError("a key or signature that cannot be used");
	}
}

async function verify(p7s: Uint8Array, content: Uint8Array, now: number,
    cas: string[]): Promise<number> {
	const top = inside(elements(p7s)[0], SEQUENCE);
	if (oid(top[0]) !== SIGNED_DATA)
		fail("not signed data");
	const sd = inside(inside(top[1], CONTEXT0)[0], SEQUENCE);
	/* version, digest algorithms, content, certificates, CRLs?, signers */
	const certs = inside(sd[3], CONTEXT0).map(certificate);
	const signers = inside(sd[sd.length - 1], SET);
	if (signers.length !== 1)
		fail(`${signers.length} signers, not one`);
	const [, sid, digestAlg, attrs, sigAlg, sig] =
	    inside(signers[0], SEQUENCE);
	const [issuer, serial] = inside(sid, SEQUENCE);
	const cert = certs.find((c) => same(c.issuer, issuer.raw) &&
	    same(c.serial, bytes(serial, INTEGER))) ??
	    fail("no certificate for the signer");

	/* The certificate, from one of our CAs and for this. */
	let trusted = false;
	for (const c of cas) {
		const ca = certificate(elements(Uint8Array.from(atob(c),
		    (x) => x.charCodeAt(0)))[0]);
		if (same(ca.subject.raw, cert.issuer) && ca.from <= now &&
		    now <= ca.until && await rsa(ca.spki, cert.hash,
		    cert.signature, cert.tbs))
			trusted = true;
	}
	if (!trusted)
		fail("the signer's certificate is not from the ICANN CA");
	if (now < cert.from || now > cert.until)
		fail("the signer's certificate is out of date");
	if (!emails(cert.subject).includes(SIGNER))
		fail(`the signer's certificate is not for ${SIGNER}`);

	/* What is signed is the attributes, and one of those is the digest. */
	const signed = new Map<string, Der>();
	for (const a of inside(attrs, CONTEXT0)) {
		const [type, values] = inside(a, SEQUENCE);
		const v = inside(values, SET);
		if (signed.has(oid(type)) || v.length !== 1)
			fail("an attribute that is given twice");
		signed.set(oid(type), v[0]);
	}
	const hashName = hash(digestAlg);
	if (oid(signed.get(CONTENT_TYPE)) !== DATA)
		fail("signed as something other than data");
	if (!same(bytes(signed.get(MESSAGE_DIGEST), OCTETS),
	    await sha(hashName, content)))
		fail("the signature is over something else");
	/* The algorithm is RSA alone, or RSA with the same hash. */
	const alg = oid(inside(sigAlg, SEQUENCE)[0]);
	if (alg !== RSA && (!alg.startsWith("2a864886f70d0101") ||
	    HASHES[alg] !== hashName))
		fail("a signature that is not RSA");
	/* RFC 5652 section 5.4: signed with the tag of a SET. */
	const over = Uint8Array.from(attrs.raw);
	over[0] = SET;
	if (!await rsa(cert.spki, hashName, bytes(sig, OCTETS), over))
		fail("the signature does not verify");
	return time(signed.get(SIGNING_TIME));
}
