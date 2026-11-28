# Deploying korimako

This takes korimako from a fresh Cloudflare account to a working MCP
connector. It is done once. After that, every push to `main` that passes
the tests is deployed by GitHub Actions on its own.

You need a Cloudflare account, admin rights on github.com/strandkip, and
about fifteen minutes. Nothing here needs wrangler on your own machine.

## 1. Find the workers.dev subdomain, or don't

Every Cloudflare account has one subdomain of workers.dev, and each
Worker is served under it as `<worker>.<subdomain>.workers.dev`. You do
not need to find it before deploying: the deploy in step 5 prints
korimako's full address. If the account already has a Worker, open
it under **Compute**, **Workers & Pages**: its **Overview** tab lists
its **Domains**, and the one under **workers.dev** ends in the
subdomain. (As of November 2026 this is not on the **Settings** tab.)

If the account has never had a subdomain, the first deploy fails and
says so. Running `npx wrangler deploy` once by hand from a clone, after
`npx wrangler login`, asks for one interactively.

## 2. Copy the account ID

Sign in at https://dash.cloudflare.com and open anything in the
account. The address bar then reads
`https://dash.cloudflare.com/<account-id>/...`: the 32 hexadecimal
digits after the first slash are the account ID. Copy them for step 4.
The ID is not secret, but it is not worth publishing either.

## 3. Create an API token for GitHub Actions

1. Click the person icon at the top right and choose **Profile**.
2. Choose **API Tokens** on the left, then **Create Token**.
3. Find the **Edit Cloudflare Workers** template and click **Use
   template**.
4. Under **Account Resources**, set **Include** to the account from
   step 1.
5. Under **Zone Resources**, set **Include** to **All zones from an
   account** and the same account. korimako uses no zones, but the
   template asks for this.
6. Leave **Client IP Address Filtering** empty, since GitHub's runners
   have no fixed addresses. You may set a **TTL** if you would rather
   the token expired; then it must be renewed here and in step 4.
7. Click **Continue to summary**, then **Create Token**.
8. Copy the token now. Cloudflare shows it only once. If you lose it,
   roll it from the API Tokens page and update step 4.

## 4. Give the token to GitHub

1. Open https://github.com/strandkip/korimako and click **Settings**
   (the tab at the right of the repository's menu bar).
2. In the left-hand menu, open **Secrets and variables**, then
   **Actions**.
3. On the **Secrets** tab, click **New repository secret**. Name it
   `CLOUDFLARE_API_TOKEN`, paste the token from step 3 into **Secret**,
   and click **Add secret**.
4. Click **New repository secret** again. Name it
   `CLOUDFLARE_ACCOUNT_ID`, paste the account ID from step 2, and click
   **Add secret**.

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
secrets. If it says the account has no workers.dev subdomain, see
step 1. If it complains about the `ratelimits` binding, tell the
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
- To take korimako offline, open it under **Workers & Pages**, then
  **Settings**, and either turn off the workers.dev route under
  **Domains & Routes** or delete the Worker at the bottom of the page.
