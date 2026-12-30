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
 * The front page, in two forms: plain text for programs, and HTML for
 * people with browsers. The HTML uses only files from public/, which
 * Workers serves as static assets: the Strandkip icon, the favicons and
 * Poppins. Nothing is loaded from anywhere else, and there is no script.
 */

import { AUDITS_PER_MINUTE, AUDITS_PER_HOUR, MANY, REQUESTS_PER_MINUTE,
    TRANSFER, TRANSFERS_PER_HOUR, TRANSFERS_PER_MINUTE } from "./limits.ts";

const SOURCE = "https://github.com/strandkip/korimako";
const ISSUES = `${SOURCE}/issues`;
/* Algorithm 19, and Verisign's terms for it (decision 0009). */
const MTL = "https://datatracker.ietf.org/doc/" +
    "draft-kaizer-dnsop-ml-dsa-mtl-dnssec/";
const MTL_TERMS = "https://datatracker.ietf.org/ipr/7392/";
const CONTACT = "jabley@strandkip.nl";

/*
 * Strandkip's MCP servers, listed on each one's front page in place
 * of a central index. Keep this list, and the page's layout, the same
 * in each of them (whēkau's src/page.ts has the other copy).
 */
export const SERVERS: { name: string; host: string; about: string }[] = [
	{ name: "korimako", host: "korimako.mcp.strandkip.nl",
	    about: "DNS for agents: queries like dig, and delegation audits" },
	{ name: "whēkau", host: "whekau.mcp.strandkip.nl",
	    about: "the IETF and IANA, for agents" },
	{ name: "tīeke", host: "tieke.mcp.strandkip.nl",
	    about: "DNS mailing lists, for agents" },
];

function serversText(self: string): string {
	return SERVERS.map((x) => `  ${x.name}${x.name === self ?
	    " (this one)" : ""}: ${x.about}\n    https://${x.host}/mcp`)
	    .join("\n");
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function serversHtml(self: string): string {
	return SERVERS.map((x) => x.name === self ?
	    `<li><strong>${esc(x.name)}</strong> (this one): ${esc(x.about)}` +
	    "</li>" : `<li><a href="https://${esc(x.host)}/">${esc(x.name)}</a>: ` +
	    `${esc(x.about)}</li>`).join("\n");
}

export function aboutText(version: string): string {
	return `korimako ${version}

A remote MCP server that makes DNS queries for agents that cannot send
DNS packets themselves.

Endpoint:  POST /mcp on this host
Protocol:  MCP Streamable HTTP, stateless, JSON responses
Auth:      none

Tools:
  dns_query  one query, like dig: any type and class, the DO, CD and
             RD bits, NSID, EDNS; to a public validating resolver over
             DoH, or straight to a name server over TCP, DoT or DoH;
             the answer as dig-style text, as JSON, or as the message
             itself in base64
  dns_query_many
             a list of names, up to ${MANY.questions} questions a call, asked
             of a public validating resolver; if a limit stops it, the
             answers so far, what is left and when to ask again
  dns_audit  a delegation audit from the root down: every server at
             every address, DNSSEC validated from the root trust
             anchor, algorithm policy from the IANA registries
  dns_transfer
             a whole zone by AXFR from a server that allows it, with
             TSIG if it asks for a key; up to ${TRANSFER.octets / 1048576} MB

Limits, per client address, or /64 for IPv6: ${REQUESTS_PER_MINUTE} requests a minute; ${AUDITS_PER_MINUTE} audits a minute;
${MANY.perMinute} dns_query_many questions a minute; ${TRANSFERS_PER_MINUTE} transfers a minute.
Limits, for the whole service: ${AUDITS_PER_HOUR} audits an hour; ${MANY.perHour}
dns_query_many questions an hour; ${TRANSFERS_PER_HOUR} transfers an hour.
Privacy: queries, answers and TSIG secrets are never logged or kept. To count its
questions, dns_query_many holds client addresses (the /64 for IPv6) in
memory, for the current minute only.

Caveats: one vantage point; TCP only, because Workers cannot send UDP;
name servers on Cloudflare's own addresses cannot be reached, so
dns_audit reads those zones through 1.1.1.1 and marks them as not
authoritative.

Strandkip's MCP servers:
${serversText("korimako")}

Problems and suggestions: if it doesn't seem to work, or you have an
idea, open an issue or a pull request at ${ISSUES},
or send e-mail to ${CONTACT}.

Source, licence (ISC) and the AI-assistance disclosure:
${SOURCE}

MTL (DNSSEC algorithm 19) is implemented under the free licence in
Verisign's published terms:
${MTL_TERMS}
`;
}

export function aboutHtml(version: string, host: string): string {
	const endpoint = `https://${host}/mcp`;
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>korimako: DNS for agents</title>
<meta name="description" content="A remote MCP server that makes DNS queries for agents that cannot send DNS packets themselves.">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon-32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="alternate" type="text/plain" href="/" title="Plain text, for programs">
<style>
@font-face { font-family: Poppins; font-weight: 700; font-display: swap;
  src: url(/poppins-bold.woff2) format("woff2"); }
@font-face { font-family: Poppins; font-weight: 600; font-display: swap;
  src: url(/poppins-semibold.woff2) format("woff2"); }
:root {
  --navy: #2B4459; --slate: #3F6079; --coral: #FF7A5C;
  --coral-dark: #E8593C; --gull: #EEF3F6;
  --bg: #FFFFFF; --text: #22323F; --muted: #5C7C93; --heading: var(--navy);
  --card: var(--gull); --rule: var(--coral); --accent: var(--coral-dark);
  --code-bg: var(--navy); --code-text: var(--gull);
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #17242F; --text: #DCE5EB; --muted: #93A9B9;
    --heading: var(--gull); --card: #213342; --accent: var(--coral);
    --code-bg: #0F1820; }
}
* { box-sizing: border-box; }
html { background: var(--bg); }
body { margin: 0 auto; max-width: 46rem; padding: 2.5rem 1rem 3rem;
  color: var(--text); background: var(--bg);
  font: 17px/1.6 system-ui, -apple-system, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, sans-serif; }
header { display: flex; align-items: center; gap: 1.25rem; }
header img { width: 132px; height: auto; flex: none; }
h1, h2 { font-family: Poppins, system-ui, sans-serif; color: var(--heading);
  line-height: 1.2; }
h1 { font-size: 3rem; font-weight: 700; margin: 0;
  padding-bottom: .3rem; border-bottom: 3px solid var(--rule);
  display: inline-block; }
.tagline { margin: .5rem 0 0; font-family: Poppins, system-ui, sans-serif;
  font-weight: 600; font-size: .85rem; letter-spacing: .1em;
  text-transform: uppercase; color: var(--accent); }
h2 { font-size: 1.3rem; font-weight: 600; margin: 2.5rem 0 .75rem; }
p { margin: 0 0 1rem; }
a { color: var(--accent); text-underline-offset: 2px; }
code { font: .92em/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas,
  monospace; }
.endpoint { display: block; padding: .9rem 1.1rem; border-radius: 10px;
  background: var(--code-bg); color: var(--code-text);
  overflow-wrap: anywhere; user-select: all; font-size: 1rem; }
.tools { display: grid; gap: 1rem;
  grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr)); }
.tool { background: var(--card); border-radius: 12px; padding: 1.1rem 1.2rem;
  border-top: 4px solid var(--coral); }
.tool h3 { margin: 0 0 .4rem; font-size: 1.05rem; color: var(--heading); }
.tool p { margin: 0; font-size: .95rem; }
ul { padding-left: 1.2rem; margin: 0 0 1rem; }
li { margin: .25rem 0; }
.small { font-size: .9rem; color: var(--muted); }
footer { margin-top: 3rem; padding-top: 1rem;
  border-top: 1px solid color-mix(in srgb, var(--muted) 35%, transparent);
  font-size: .9rem; color: var(--muted); }
@media (max-width: 30rem) {
  header { flex-direction: column; align-items: flex-start; gap: .5rem; }
  header img { width: 96px; }
  h1 { font-size: 2.4rem; }
}
</style>
</head>
<body>
<header>
<img src="/strandkip.svg" alt="The Strandkip gull in a straw hat, herding three small robots" width="240" height="220">
<div>
<h1>korimako</h1>
<p class="tagline">DNS for agents</p>
</div>
</header>

<h2>What it is</h2>
<p>A remote <a href="https://modelcontextprotocol.io">MCP</a> server that
makes DNS queries for agents that cannot send DNS packets themselves.
Agents in cloud sandboxes often have no port 53 and a proxy that refuses
DNS over HTTPS, so they end up asking a person to run <code>dig</code>.
korimako asks on their behalf and hands back the whole answer.</p>

<h2>Connect</h2>
<p>Add this URL to your MCP client as a remote server. It speaks
Streamable HTTP and needs no authentication.</p>
<code class="endpoint">${endpoint}</code>

<h2>Tools</h2>
<div class="tools">
<div class="tool">
<h3><code>dns_query</code></h3>
<p>One query, like dig: any type and class, the DO, CD and RD bits, NSID
and EDNS. It goes to a public validating resolver over DoH, or straight
to a name server over TCP, DoT or DoH, and the whole response comes
back: as dig-style text, as JSON, or as the message itself in base64.</p>
</div>
<div class="tool">
<h3><code>dns_query_many</code></h3>
<p>A list of names in one call, up to ${MANY.questions} questions, asked of a
public validating resolver. If a limit stops it early, you get the answers
so far, what is left, and when to ask again.</p>
</div>
<div class="tool">
<h3><code>dns_audit</code></h3>
<p>Walks a delegation from the root down, asking every server at every
address. It validates DNSSEC from the root trust anchor, takes its
algorithm policy from the IANA registries, and says what is broken or
inconsistent.</p>
</div>
<div class="tool">
<h3><code>dns_transfer</code></h3>
<p>A whole zone by AXFR, from a name server that allows it. If the server
wants a TSIG key, give one: the query is signed, and the answer's
signatures are checked before any of it is shown.</p>
</div>
</div>

<h2>Limits and privacy</h2>
<ul>
<li>${REQUESTS_PER_MINUTE} requests a minute, and ${AUDITS_PER_MINUTE} audits a minute, per client address (per /64 for IPv6).</li>
<li>${AUDITS_PER_HOUR} audits an hour for the whole service.</li>
<li>For <code>dns_query_many</code>, ${MANY.perMinute} questions a minute per client address, and ${MANY.perHour} an hour for the whole service.</li>
<li>For <code>dns_transfer</code>, ${TRANSFERS_PER_MINUTE} transfers a minute per client address, and ${TRANSFERS_PER_HOUR} an hour for the whole service, each of at most ${TRANSFER.octets / 1048576} MB.</li>
<li>Queries, answers and TSIG secrets are never logged or kept. To count its questions, <code>dns_query_many</code> holds client addresses, or the /64 of an IPv6 one, in memory, for the current minute only.</li>
</ul>
<p class="small">One vantage point, and TCP only, because Workers cannot
send UDP. Name servers on Cloudflare's own addresses cannot be reached
from a Worker, so <code>dns_audit</code> reads those zones through 1.1.1.1
and marks them as not authoritative.</p>

<h2>Problems and suggestions</h2>
<p>If it doesn't seem to work, or you have an idea, open an
<a href="${ISSUES}">issue</a> or a pull request on GitHub, or send
e-mail to <a href="mailto:${CONTACT}">${CONTACT}</a>.</p>

<h2>Strandkip's MCP servers</h2>
<ul>
${serversHtml("korimako")}
</ul>

<footer>
<p>korimako ${version}. The korimako, or bellbird, is a New Zealand bird:
one calls and others answer.</p>
<p>Written mostly by AI coding agents, with a human herding them.
<a href="${SOURCE}">Source, ISC licence and the AI-assistance
disclosure</a>. A Strandkip Robot Herding project; the Strandkip
artwork is &copy; Joe Abley, all rights reserved.</p>
<p><a href="${MTL}">MTL</a> (DNSSEC algorithm 19) is implemented under the
free licence in <a href="${MTL_TERMS}">Verisign's published terms</a>.</p>
</footer>
</body>
</html>
`;
}

/*
 * Whether the client would rather have HTML than text. Browsers ask for
 * text/html by name; curl, fetch() and most agents send a bare wildcard
 * or ask for text. A client that names text/plain or text/markdown at least as
 * highly as text/html gets text. A wildcard never counts for HTML.
 */
export function wantsHtml(accept: string | null): boolean {
	if (accept === null)
		return false;
	let html = 0, text = 0;
	for (const part of accept.split(",")) {
		const [type, ...params] = part.trim().toLowerCase().split(";");
		let q = 1;
		for (const p of params) {
			const [k, v] = p.trim().split("=");
			if (k === "q") {
				const n = Number(v);
				q = Number.isFinite(n) ? Math.min(Math.max(n, 0), 1) :
				    0;
			}
		}
		if (type === "text/html" || type === "application/xhtml+xml")
			html = Math.max(html, q);
		else if (type === "text/plain" || type === "text/markdown")
			text = Math.max(text, q);
	}
	return html > 0 && html > text;
}
