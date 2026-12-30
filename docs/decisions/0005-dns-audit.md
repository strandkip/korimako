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
RFC 9904 set up, as last fetched (decision 0008). If the registry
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

Added 29 December 2026: limits on what an audit keeps in memory, since
the servers of a zone choose what they send, and a Worker has 128 MB
for all the requests in it. An audit takes 40 server names and 80
addresses for a zone, three times what the root has. Past that it says
so in a notice, `too-many-servers`, and does not check the zone's glue,
which would find faults in what was only left out.
It stops asking when the responses come to 12 million octets, expanded
and written out, reported like the query budget. A finding is cut at
4,000 characters, and the evidence at two million.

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
- A bogus zone's signatures are checked against the keys it publishes,
  so that mending the first break does not uncover a second. They are
  reported on, and never count as valid. An expired signature beside one
  that holds is a warning. Added 30 December 2026: dnssec-failed.org had
  an expired signature by its KSK, and the audit said only that its DS
  matched no key.
- A zone with a DS whose servers answer that it has no DNSKEY RRset is
  bogus, since only proof that there is no DS makes a zone unsigned
  (RFC 4035 section 5.2). If they fail to answer, it is indeterminate.
  Added 30 December 2026: servfail.sidnlabs.nl was indeterminate.
- A name server's address without an RRSIG is an error only if the SOA
  given for the name shows that it is in the signed zone. If no SOA query
  for it was answered, nothing is said. Added 30 December 2026: nz. had
  14 false errors, for names in dns.net.nz., which is unsigned.
- Each zone lists its RRSIGs, so that a program can draw the chain of
  trust from the JSON. Those with the same owner, type, key tag,
  algorithm, dates and result are one entry, however many servers sent
  them and even if their octets differ: a zone signed as it is asked
  can have a new signature in every answer. So two keys in one zone
  that share a tag and an algorithm, and sign with the same dates, are
  not told apart. At most 200 are listed for a zone, and
  `more_signatures` says when there were others. Added 30 December
  2026.
- An algorithm the runtime cannot check makes a zone indeterminate, not
  bogus, and its signatures are listed as unsupported. What needs no
  support for the algorithm is still judged: a DS that matches no DNSKEY,
  or a key with no signature in date, is an error. Added 30 December
  2026: alg18.dnstest.dev was said to have no DNSKEY matching its DS, and
  to have no signatures.
- Such an error does not make the zone bogus if none of its DS records
  names an algorithm that the runtime can check. RFC 4035 section 5.2
  (and RFC 6840 section 5.2) has a validator without the algorithms take
  the zone for unsigned, whatever its keys, while one that has them finds
  it bogus. So the zone is indeterminate, and a notice says why. Added
  30 December 2026: a zone whose only DS had algorithm 23 was said to be
  bogus.
- ML-DSA-44, algorithm 18, is verified as the document that IANA's
  registry cites says (draft-westerbaan-dnssec-mldsa-03): pure ML-DSA
  with an empty context. Workers has it behind the compatibility flag
  `webcrypto_modern_algorithms`. Added 30 December 2026.
- Algorithm 19, the same with Merkle tree ladders, is in
  [decision 0009](0009-merkle-tree-ladders.md).
- An RSA key whose exponent is not 3 or 65537 is checked by our own code,
  with BigInt, since Workers' WebCrypto refuses any exponent past 2^32.
  One of more than 64 bits, or a modulus of more than 4096, is an
  algorithm we cannot check. Added 30 December 2026:
  nic.xn--nqv7fs00ema, whose exponent is 4294967297, was indeterminate.
- An answer from a resolver can hide several cuts at once. A zone found
  from its signer has the zone that signs its DS, or denies it, for a
  parent, and that zone is walked first; if nothing says which that is,
  the SOA of each name in between is asked for. Added 30 December 2026:
  valid.alg18.dnstest.dev was said to be bogus, because its DS was
  checked with the keys of dnstest.dev, two cuts above.
- The registry snapshot is made by `tools/registry.ts`, in TypeScript
  like the rest, and a weekly workflow fails if IANA has changed it.
  Since 30 December 2026 it is the spare: korimako fetches the
  registries and the trust anchors itself (decision 0008).
- Each audit's `policy` gives IANA's name and levels for every algorithm
  and digest type it saw, so that whoever shows an audit needs no table
  of their own, and one that is kept says what the registry said that day
  (Joe, 30 December 2026).
- An algorithm the registry lists but gives no levels, such as DH, or
  does not list, is one no validator uses. A DS RRset with nothing else
  leaves the zone unsigned (RFC 4035 section 5.2), as MUST NOT does.

## Denial proofs

Every NSEC and NSEC3 proof the audit relies on is listed in its own
section, step by step, so that a broken one can be read rather than
reconstructed: for NSEC3 the closest encloser, the next closer name
and the wildcard at the closest encloser, each with its hash, the
record that matches or covers it, and what that record must show.
Identical proofs from different servers are listed once.

The checks are those of RFC 5155 section 8, with erratum 3441 for
NODATA below an opt-out span. NSEC3 records with an unknown hash
algorithm, flags other than 0 or 1, or an owner not directly below the
apex are ignored and named. A closest encloser whose NSEC3 shows DNAME,
or NS without SOA, proves nothing below it. A proof that rests on an
opt-out NSEC3 covering the next closer name holds, but the answer is
insecure, not secure, as RFC 5155 section 9.2 says.

With NSEC, a name that only has names below it (an empty non-terminal)
exists, so it is shown by the NSEC whose next name is below it: that
proves NODATA, and disproves NXDOMAIN. An NSEC at a zone cut or a DNAME
proves nothing below it, an NSEC or NSEC3 at a zone cut speaks for the
name itself only about DS (RFC 6840 section 4.1), and one expanded from
a wildcard proves nothing. An answer from a wildcard holds only if the
wildcard is at the closest encloser, counted from an RRSIG that verified.

CDS and CDNSKEY in a secure zone count only if they validate.

A zone can be built to need a great many signature checks. So at most
four keys with the same tag and algorithm are tried for one RRSIG, and
after 1000 failed checks in a zone no more are made there: the rest
count as failures, and a finding says so. An RRSIG that only a fifth
such key would verify is reported as invalid, which no honest zone
should meet, since signers avoid keys whose tags collide.

Non-zero iterations (RFC 9276 MUST) and a salt (SHOULD NOT) are
separate warnings. Opt-out is a notice, and NSEC never draws a
finding.

## Future work

Compare the checks with those of DNSViz and Zonemaster.
