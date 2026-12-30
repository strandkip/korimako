# 0009. Algorithm 19: Merkle tree ladders

- **Status:** Accepted
- **Recorded:** 30 December 2026

## Decision

`dns_audit` verifies MTL-ML-DSA-44, DNSSEC algorithm 19, as
draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07 has it. The maintainer asked for
it on 30 December 2026.

The signer hashes many RRsets into trees and signs the trees' roots, the
rungs of a ladder, once with ML-DSA-44. An RRSIG holds a path of hashes
from its RRset to a rung, and may hold the signed ladder. `src/mtl.ts` does
the paths and ladders, `src/cshake.ts` the hash, and WebCrypto the ML-DSA.

- **The hash is ours.** It is cSHAKE128 with a customisation string, and
  WebCrypto's cSHAKE128 takes none, on Workers or on Node.js. It hashes
  some 20 MB a second. Nothing it handles is secret, so its timing does not
  matter.
- **A signature is judged with its response.** A server may leave a ladder
  out of all but the first RRSIG that needs it. We look for it anywhere in
  the same response, and in no other: a server has to send it (section
  5.4). We do not object if it comes later than the first. An RRSIG that
  has a ladder is a full signature, which has to hold by itself, so it is
  judged by its own ladder alone.
- **Except through a resolver.** One that does not know the algorithm
  caches RRSIGs apart from each other, and can lose the ladder. That is not
  the zone's fault, so such a signature is `unsupported`, not `invalid`.
- **Hashes before signatures**, as the draft's appendix C advises, and
  before the hashes, whether the path can lead to its rung at all, which
  takes only arithmetic.
- **An audit hashes at most 32 MB this way.** Past that the signatures are
  `unsupported`. An RRset of 60 KB with hundreds of short RRSIGs, from
  each of 80 addresses, would otherwise cost more than a Worker's CPU time.

## What could change

It is an individual draft, not a working group's, and its revisions have
changed the format. The revision is named in `src/mtl.ts`; when a new one
appears, compare it with that one. IANA's registry has the number and the
levels, all MAY, and cites the draft without a revision.

Verisign has disclosed patent applications on it, with their licensing
terms: IPR disclosures [7388](https://datatracker.ietf.org/ipr/7388/),
[7389](https://datatracker.ietf.org/ipr/7389/),
[7390](https://datatracker.ietf.org/ipr/7390/),
[7391](https://datatracker.ietf.org/ipr/7391/) and
[7392](https://datatracker.ietf.org/ipr/7392/). Our licence, ISC, covers
our code and says nothing of anybody's patents.

## How it was checked

- cSHAKE128 against NIST's two samples, and against pycryptodome's around
  the edges of a block.
- The paths against `test/mtl.json`, which was made from the draft's text
  with pycryptodome and none of our code.
- Every signature by algorithm 19 over the DNSKEY, SOA, A and NS RRsets of
  the three zones known to use it, on 30 December 2026: all held, and none
  did with one bit of the data changed.
