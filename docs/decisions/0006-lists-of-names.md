# 0006. Lists of names, limited by the question

- **Status:** Accepted
- **Recorded:** 23 December 2026

## Decision

korimako gets a third tool, `dns_query_many`, which asks a public
resolver up to 200 questions in one call, a question being a name and a
type. If a limit stops it early it returns the answers it has, says how
long to wait and about how long the rest will take, and gives the
arguments for the next call. Nothing is kept between calls.

## Reason

An agent with a list of names had to make a call for each, which is slow
for the agent and tells it nothing about the rate limit until it hits it.
The maintainer asked for a list lookup that says where it stands.

Progress is told through partial answers, not MCP's progress
notifications or tasks. A list this long takes a few seconds: 30 queries
one after another took one second on 23 December 2026. Notifications need
a streamed reply, and not every client asks for them. Tasks need protocol
revision 2026-07-28 and results kept for an hour, against decision 0003.
If lists of thousands turn out to matter, tasks are the thing to look at
again.

## Limits

1. A call asks at most 200 questions, six at a time, and starts none
   after 25 seconds.
2. A request holds one `dns_query_many` or one `dns_audit`, not both.
3. A client address may ask 400 questions a minute.
4. The whole service asks at most 20,000 questions an hour this way,
   under six a second.

A Durable Object counts 3 and 4, rather than a rate limiting binding,
which says only yes or no and counts separately in each Cloudflare
location. The object can grant part of a list and say what is left.
Questions granted but not asked, because time ran out, are given back.
If the object cannot be reached, or is not there, the list is refused.

## What is kept

This changes decision 0003's "nothing is written anywhere" a little
further than the audit counter did. The hour's count is stored. Client
addresses are held in the object's memory until the minute ends, and are
never stored.

## Other choices

- Lists go to public resolvers only. A list sent to a server of the
  caller's choosing is the easiest way to misuse this.
- Answers stop at 50,000 characters, since some clients take no more than
  25,000 tokens. Questions whose answers did not fit are left for the
  next call, and count against the limits again. An answer over 10,000
  characters is named but not shown.
