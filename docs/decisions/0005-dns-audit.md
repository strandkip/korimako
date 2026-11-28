# 0005. A delegation audit, with policy from the IANA registries

- **Status:** Proposed
- **Recorded:** 28 November 2026

## Decision

korimako gets a second tool, `dns_audit`. It is not a `dig +trace`
clone. From the root down to the name asked about, it asks every
parent and child server at every address, over TCP with the queries
pipelined, and compares what they say:

- the referral (NS, glue, DS) against the child's apex (SOA, NS,
  DNSKEY, CDS, CDNSKEY);
- each server against the others, for the apex and for the answer;
- the DNSSEC chain, validated in the tool with WebCrypto from the root
  trust anchors.

It reports findings, each with a severity, the servers concerned and
the ids of the responses that show it, over a grid of the raw
responses. Name servers on Cloudflare's own addresses cannot be
reached from a Worker, so for those zones the tool asks 1.1.1.1 over
DoH with CD set, and labels the result as not authoritative.

Algorithm and digest policy comes only from the IANA registries that
RFC 9904 set up, as snapshotted in `src/registry.ts`. If the registry
does not say enough to judge something an RFC says, the fix is to the
registry, through an Internet-Draft, not a special case in the tool.

## Limits

An audit can fan out, so it has four limits, each tighter than the
one after it:

1. Each audit has a budget: 300 queries and 25 seconds by default, at
   most 1,000 and 60 seconds, six connections at a time.
2. wrangler's `limits` caps each request at 1,100 subrequests and
   10 seconds of CPU.
3. A client gets six audits a minute, and one per request.
4. The whole service gets 500 audits an hour, counted by one Durable
   Object.

## Other choices

- Full names are asked at every cut, not minimised.
- Addresses of out-of-bailiwick name servers come from 1.1.1.1. That
  misses some failure modes, which is acceptable.
- A parent and child NS set that differ are a warning, not an error.
- A signature is a warning when less than four days are left, or less
  than a quarter of its own validity if that is shorter, or less than
  its original TTL. One that has expired is an error. The quarter keeps
  short-lived signatures, such as Cloudflare's, from being warned about
  all the time.
- The registry snapshot is made by `tools/registry.ts`, in TypeScript
  like the rest, and a weekly workflow fails if IANA has changed it.

## Future work

Compare the checks with those of DNSViz and Zonemaster.
