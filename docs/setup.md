# Deploying korimako

This takes korimako from a fresh Cloudflare account to a working MCP
connector. It is done once. After that, every push to `main` that passes
the tests is deployed by GitHub Actions on its own.

You need a Cloudflare account, admin rights on github.com/strandkip, and
about fifteen minutes. Nothing here needs wrangler on your own machine.
These steps were checked against Cloudflare's dashboard on 28 November
2026; it changes often, so expect the odd menu to have moved.

## 1. Create a placeholder Worker called korimako

Cloudflare offers a deploy token limited to a single Worker, which is
the narrowest token there is, but only once that Worker exists. So make
a placeholder first; the first deploy from GitHub replaces its code.

1. Sign in at https://dash.cloudflare.com and open **Compute**, then
   **Workers & Pages**.
2. Click **Create application**. Asked to select a method, choose
   **Start with Hello World!** (not **Connect GitHub**: that would have
   Cloudflare deploy from the repository itself, beside GitHub Actions
   and without the tests).
3. Name it exactly `korimako` and deploy it. Decline any offer of a
   custom domain for now: wrangler deploys from `wrangler.jsonc`, so a
   domain belongs there, as a `routes` entry, not in the dashboard.

The Worker's **Overview** tab lists its **Domains**; the one under
**workers.dev** is `korimako.<subdomain>.workers.dev`, which is where
korimako will answer. For the maintainer's account the subdomain is
`strandkip`.

## 2. Copy the account ID

With any page of the account open, the address bar reads
`https://dash.cloudflare.com/<account-id>/...`: the 32 hexadecimal
digits after the first slash are the account ID. Copy them for step 4.
The ID is not secret, but it is not worth publishing either.

## 3. Create the deploy token

1. In the `korimako` Worker, open **Settings**, then **Builds**.
2. Under **API token for external CI/CD**, click **Create token**.
3. Name it something that says what it is for, such as `korimako
   GitHub Actions deploy`. Leave the scope as `korimako` and the
   permissions as they are. No IP filtering, since GitHub's runners
   have no fixed addresses. No expiry is fine; if you set one, the
   token must be renewed here and in step 4 when it runs out.
4. Create it, and copy the token now. Cloudflare shows it only once. If
   it is lost, make another the same way and update step 4.

## 4. Give the token to GitHub

1. Open https://github.com/strandkip/korimako/settings/environments. (The
   long way: the repository's **Settings** tab, then **Environments** on
   the left.)
2. Click **New environment**, name it `production`, and click **Configure
   environment**.
3. Under **Deployment branches and tags**, choose **Selected branches and
   tags**, click **Add deployment branch or tag rule**, leave the type as
   **Branch**, enter `main`, and click **Add rule**. Without it, a
   workflow on any branch could use the token.
4. Under **Environment secrets**, click **Add environment secret**. Name
   it `CLOUDFLARE_API_TOKEN`, paste the token from step 3 into the value,
   and click **Add secret**.
5. Click **Add environment secret** again. Name it
   `CLOUDFLARE_ACCOUNT_ID`, paste the account ID from step 2, and click
   **Add secret**.

If https://github.com/strandkip/korimako/settings/secrets/actions still
has repository secrets with these names, delete them once a deploy has
worked: a workflow on any branch can use those.

While you are in **Settings**, open **Actions**, then **General**, and
check that **Actions permissions** allows actions from GitHub itself.
CI uses only `actions/checkout` and `actions/setup-node`. If the
strandkip organisation restricts actions, the same setting is under the
organisation's **Settings**, **Actions**, **General**.

## 5. Merge, and watch it deploy

1. Merge the pull request that adds korimako.
2. Open the repository's **Actions** tab. A run named **CI** starts for
   the merge commit. Its **test** job runs first, then its **deploy**
   job.
3. Click the run, then **deploy**, then the **Run npx wrangler deploy**
   step. Near the end it prints the URL it deployed to.

If **deploy** fails with an authentication error, check the two
secrets of the `production` environment. If it complains about the `ratelimits` binding, tell the
agent working on korimako, which can deploy without it for now.

## 6. Check that it answers

From any shell, substituting your subdomain:

    curl https://korimako.SUBDOMAIN.workers.dev/

That prints a short description. Then make a real query:

    curl -s -H 'content-type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dns_query","arguments":{"name":"example.com","type":"SOA","dnssec":true}}}' \
        https://korimako.SUBDOMAIN.workers.dev/mcp

The answer is JSON, with dig-style text in `result.content[0].text`.

## 7. Add it to Claude

1. In claude.ai, open **Settings**, then **Connectors**.
2. Click **Add custom connector**.
3. Name it `korimako`, and give the URL
   `https://korimako.SUBDOMAIN.workers.dev/mcp`. Leave the OAuth fields
   empty: korimako has no authentication.
4. Click **Add**. Then, in a chat or project, turn korimako on from the
   connectors menu, and ask something that needs DNS.

## Later

- Each push to `main` deploys again. A failing test stops the deploy.
- **Workers & Pages**, then **korimako**, shows request counts and
  errors. Workers Logs are off on purpose; see
  [decision 0003](decisions/0003-public-rate-limited-nothing-kept.md).
- To take korimako offline, open it under **Workers & Pages**: its
  **Overview** tab lists its domains, where the workers.dev one can be
  turned off, and **Settings**, **Danger zone** deletes the Worker.
  Either way, the next push to `main` deploys it again unless the
  `deploy` job is removed first.
