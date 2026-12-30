# 0008. IANA's registries and trust anchors, fetched daily

- **Status:** Accepted
- **Recorded:** 30 December 2026

## Decision

korimako fetches IANA's registries of DNSSEC algorithms and digest types,
and the root zone's trust anchors, by itself, and keeps them in a Durable
Object. An audit asks that object for them. If what it holds is a day old,
the object fetches them again after answering, so no audit waits for IANA,
and korimako asks nothing of IANA while nobody asks anything of it.

The trust anchors are IANA's XML file, as RFC 9718 describes, and are used
only if the detached signature beside it holds. That has to chain to the
ICANN CA, whose two root certificates are in `src/cms.ts`.

The copies in `src/registry.ts` stay, as spares: for a new Worker's first
audit, for the tests, and for a part that has never been fetched.

## Reason

The maintainer asked for it on 30 December 2026. The registries were
compiled in, so a change by IANA waited for somebody to notice a failed
workflow and make a pull request.

## What is refused

Each of the three parts is taken or refused on its own. A part that is
refused stays as it was, and is tried again an hour later:

- anything but an HTTP 200, redirects included, or over 256 KB;
- a table without the columns we read, or with a level that RFC 9904 does
  not define;
- a table that lacks a number we had, since IANA takes none out, or that is
  dated before the one we had;
- trust anchors whose signature does not hold, whose signer's certificate
  is out of date or not for dnssec@iana.org, or that were signed before the
  ones we had;
- a trust anchor whose digest is not that of the key given with it, as RFC
  9718 section 4.1.2 requires. The others are still used;
- a file with no trust anchor in force.

## What follows

- `policy.fetched` in each audit says when each part was fetched, or null
  for a compiled copy. Nothing is logged, so that is where to see that
  IANA cannot be reached.
- ICANN Root CA runs out in December 2029 and ICANN Root CA v2 in March
  2045. A CA after those needs a change to `src/cms.ts`. Until it is made,
  the trust anchors stay as last fetched.
- The root hints and Cloudflare's prefixes are still compiled in, and the
  weekly workflow still says when they, or the trust anchors, have changed.
