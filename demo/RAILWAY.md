# Deploying the demo to Railway

Two services from this repository, both built from the repository root with their own
Dockerfile under `demo/`. The **operator** is the only component that talks to the node (and the only
place the node URL and the operator keys live); the **frontend** talks to the operator.

```
browser ── https ──> frontend (server.mjs: static page + /rpc, /rpc/domain/<id>, /api proxies)
                         │  private network
                         ▼
                     operator (validators and relayer of both domains, faucet,
                               /api, RPC gateway)
                         │  https, with the node's route tokens
                         ▼
                     node RPC  https://<node>/rpc/<L1 token>  and  https://<node>/domainA|domainB/<token>/
```

## 0. Prerequisites

- The node publishes its L1 route **and** one route per domain RPC (`deployments/testnet.md`;
  check a domain route with
  `curl https://<node>/domainA/<token>/ -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["0x0000000000000000000000000000000000000000","latest"]}'`
  -> error `-32006`: the domain RPC is reached and asks for an access token).
- The demo contracts are deployed and recorded in `deployments/testnet.json` (done for
  Monad testnet).
- The operator key is the domains' validator and a privileged account of both domain RPCs,
  and holds MON on the L1 (it pays for attestations, relays, registry entries and, unless
  `FAUCET_KEY` is set, faucet drips).
- The `domains-demo` branch is pushed to a repository Railway can read (this one).

## 1. Create one project with two services

In Railway: **New Project -> Deploy from GitHub repo**, pick this repository
(`category-labs/monad-domains`) and the `domains-demo` branch. Railway creates the project with one service in it. Then, **inside the
same project**, add the second service from the same repo (**+ New -> GitHub Repo**, same
repository and branch). Both services must live in one project (and one environment):
the frontend reaches the operator over Railway's private network
(`operator.railway.internal`), which does not cross projects. If you ever split them, give
the operator a public domain and set the frontend's `OPERATOR_URL` to that `https://` URL.

## 2. Operator service

Settings:

| Setting | Value |
|---|---|
| Name | `operator` |
| Root directory | `/` (the build needs `deployments/`) |
| Build | Dockerfile, path `demo/Dockerfile.operator` (set **Variables -> `RAILWAY_DOCKERFILE_PATH=demo/Dockerfile.operator`** if the UI does not offer a Dockerfile path field) |
| Watch paths (optional) | `offchain/**`, `demo/operator/**`, `deployments/**`, `demo/Dockerfile.operator` |
| Networking | nothing public is required; the frontend reaches it over the private network. Add a public domain only if you want `/api/status` reachable from outside. |
| Health check (optional) | `/api/health` |

Variables (required):

```
L1_RPC_URL=https://<node>/rpc/<L1 token>
DOMAIN_A_RPC_URL=https://<node>/domainA/<token>/
DOMAIN_B_RPC_URL=https://<node>/domainB/<token>/
DEPLOYMENT=testnet
OPERATOR_KEY=0x<validator / RPC privileged account / bank operator key>
```

Optional, with their defaults:

```
VALIDATOR_KEYS=            # comma-separated; default OPERATOR_KEY
SUBMITTER_KEY=             # pays submitStateSignature / relayDomainMessage; default OPERATOR_KEY
BANK_KEY=                  # BANK on both L2Banks (registry entries); default OPERATOR_KEY
FAUCET_KEY=                # funds drips and mints demo EUR; give it a funded key of its own:
                           # the faucet sends while the relayer does, so they must not share an account
FAUCET_DRIP_WEI=500000000000000000           # 0.5 MON per onboarding
FAUCET_DRIP_BELOW_WEI=300000000000000000
FAUCET_MINT_EUR_WEI=1000000000000000000000   # 1000 demo EUR
FAUCET_TIER_A=1                              # KYC tier at Bank A (2000 € a day)
FAUCET_TIER_B=2                              # KYC tier at Bank B (25000 $ a day)
FAUCET_COOLDOWN_MS=600000                    # per address
FAUCET_PER_IP_LIMIT=10                       # per cooldown window
POLL_INTERVAL_MS=500                         # delay between operator passes
```

`PORT` is injected by Railway; the service listens on it. Deploy, then open the service
logs: you should see `operator: faucet ..., bank operator ...` and `operator: API listening
on :<port>`, then a `relayer: domain ... checkpoint ... anchors messages [..)` and a
`relayer: domain ... message ... to chain ...` line for every message a bank or a bridge
sends. `GET /api/status` reports per domain the L1 height the hub holds an attestation for
(`attestedHeight`, which follows the domain's inputs) and `lastError: null`. The first pass
scans the hub's logs from each domain's registration block, 1000 blocks a request.

## 3. Frontend service

| Setting | Value |
|---|---|
| Name | `frontend` |
| Root directory | `/` |
| Build | Dockerfile, path `demo/Dockerfile.frontend` (`RAILWAY_DOCKERFILE_PATH=demo/Dockerfile.frontend`) |
| Watch paths (optional) | `demo/frontend/**`, `deployments/**`, `demo/Dockerfile.frontend` |
| Networking | **Generate Domain** (this is the shareable URL) |

Variables:

```
OPERATOR_URL=http://operator.railway.internal:<operator PORT>   # or the operator's public https URL
```

The page is public: anyone with the URL can open it and use its `/rpc` and `/api` proxies.

Finding that URL: the operator's hostname is under its **Settings -> Networking ->
Private Networking** (`<service-name>.railway.internal`, where the name is the one you
gave the service - the default is the repository name). Railway shows no port for private
networking because it does not proxy that traffic: use the port the operator listens on,
8787 when `PORT` is set to that or left unset. The safest form is a reference variable,
which Railway autocompletes and keeps valid if you rename the service:

```
OPERATOR_URL=http://${{<service-name>.RAILWAY_PRIVATE_DOMAIN}}:8787
```

Both services must be in the same project and environment (private networking does not
cross them). The operator listens dual-stack, so it is reachable over IPv4 or IPv6
inside the private network. If you gave the operator a public domain (Generate Domain,
port 8787) you can use that `https://...` URL instead. Nothing else is needed: the page proxies `/rpc`,
`/rpc/domain/<id>` and `/api` to the operator, so the node URL never reaches the browser.

## 4. Verify

```sh
# page up and proxies working
curl -s https://<frontend-domain>/api/health                       # {"ok":true}
curl -s https://<frontend-domain>/api/status | jq '.relayer[] | {chainId, attestedHeight, lastError}'
curl -s -X POST https://<frontend-domain>/rpc/domain/2257886470480705 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'   # 0x8058929042341

# the real flow, from any machine with the repo checked out
cd demo/frontend && npm install
OPERATOR_URL=https://<frontend-domain> npm run e2e                 # settlement path
EXPIRE_LOCK=1 OPERATOR_URL=https://<frontend-domain> npm run e2e   # refund path
OPERATOR_URL=https://<frontend-domain> npm run e2e:routes          # the two-wallet page's routes, both directions
DEMO_URL=https://<frontend-domain> npm run e2e:browser             # drives the page in Chromium
```

Then open the page: **Get test funds**, **Deposit**, **Send $**.

## 5. Operating notes

- **Redeploys**: pushing to `domains-demo` rebuilds whichever service's watch paths changed.
  The operator is stateless: on restart it re-indexes and recognises every batch already
  on the hub, so a redeploy in the middle of a visitor's flow only delays it. While it is
  down nobody attests the domains: after 50 unattested checkpoint periods (about 75 seconds)
  the hub refuses new inputs for a domain until the operator is back.
- **New demo deployment** (fresh contracts): run `npm run deploy` from `demo/operator`
  with `forge build` artifacts, commit the updated `deployments/testnet.json`, push. Both
  services pick the file up at build time (the frontend bakes the addresses into the bundle).
- **Funds**: the faucet drips from `FAUCET_KEY`; watch its MON balance. Visitors' browser
  keys keep their test funds; nothing is reclaimed.
- **Abuse**: the faucet limits are per address and per client IP, in memory; the RPC
  gateway relays any JSON-RPC call to the node, as the old vite proxy did. Put the frontend
  behind Railway's rate limiting or an edge proxy if the link is widely shared.
- **Alternative node access**: the operator can open its own ssh port-forward to the node's
  L1 RPC (`RPC_SSH_*` variables, see `demo/operator/.env.example`), with a key the node
  restricts to that forward. Each domain's RPC is a port of its own and still needs a URL.
