# Testnet deployment

The bank demo on Monad testnet (chain id `10143`), on two private domains served beside a
testnet full node. Protocol contracts from the `domains-testnet-2` branch of this repository
(`7f6726b`); domain clients from the `domains-testnet-2` branch of `monad` (`f2369143a`) and
domain RPCs from the `domains-testnet-2` branch of `monad-services` (`b771f84`).

`deployments/testnet.json` is the machine-readable version, read by the operator service
(`demo/operator`) and baked into the page (`demo/frontend`) at build time.

## Protocol

| | |
|---|---|
| DomainHub | `0x74eE444D0957B8A9058b64cf0d223B8F9c6D6f43` (implementation `0x89BB7CeF2EC114ebcff7faa1d1Aae1bf8b16dC81`) |
| Owner, validator (quorum 1 of 1), fee recipient, privileged account of both domain RPCs | `0xBfa09e90FEfB59BDe8041c415bd0FF712Ea8c72b` |
| DomainSpoke, on every domain | `0x000000000000000000446f6d61696E53706f6B65` (in the domain's genesis) |
| Checkpoint interval | 5 L1 blocks, at most 50 unattested periods |

| | Domain A (Bank A, EUR) | Domain B (Bank B, USD) |
|---|---|---|
| Chain id | `2257886470480705` (salt 1) | `2306448804619248` (salt 2) |
| Registered in L1 block | 88883109 | 88883137 |
| Encryption public key | `0x61ca23a729a2b2d5b9056db02330f37ff8149497bfd2454667d3f9d2e7cd9a5b` | `0xea02936db6922123032eec7fcc809f5556d81f5fb874852c2220c5f9a197a506` |

Each spoke holds the other domain's encryption public key, which the banks' messages to
each other are sealed to. The hub takes no new input for a domain whose oldest unattested
input is 50 periods old (about 75 seconds): the demo works only while the operator service,
which runs the validator, is up.

## Demo contracts

| | |
|---|---|
| EUR ledger (L1) | `0x5c6d019390ef64743cf317a840992e65f3389e76` |
| USD ledger (L1) | `0xb13ee5ed7f3355e336170b0657f72503a2eaa346` |
| LockingLiquidityPool € → $ (L1), 1 EUR = 1.2 USD, Bank A pays through it | `0xc46a1b80a8f971217abfbe989275583434a6d294` |
| LockingLiquidityPool $ → € (L1), the same rate, Bank B pays through it | `0x6a34db8fda3fde02cbf8a232f61ed6890e106691` |
| DemoL1Bridge A / B (L1) | `0x8d978166883e6f1b34b3f965b7201356c247fa4c` / `0xb9dd3900a47924372f3ca5758f9285d55a47b6c7` |
| DemoDomainBridge, on both domains | `0x135fe33f6564613E56E2D73FD8313e5C1eAB643F` |
| L2Bank, on both domains | `0x08B46FA7C0c23eE2E29e9d08b92813D3283C0Ac3` |
| Bank operator | `0xBfa09e90FEfB59BDe8041c415bd0FF712Ea8c72b` |

Each pool was seeded with 1,000,000 of the currency it pays out and 25 MON, from which it
pays the delivery fees of the messages it sends into the domains (about 0.15 MON each).

## The node

Each domain is two user-level systemd services of the `monad` user on the node, next to the
node's own services, which they do not change:

| Service | What it runs | Listens on |
|---|---|---|
| `monad-domain@2257886470480705`, `monad-domain@2306448804619248` | `monad-domain`, reading the node's L1 db read-only | - |
| `monad-domain-rpc@2257886470480705` | `monad-rpc --domain-chain-id` | `127.0.0.1:8181` |
| `monad-domain-rpc@2306448804619248` | `monad-rpc --domain-chain-id` | `127.0.0.1:8182` |

Binaries, settings and dbs are in `~/domains-testnet-2`, unit files in
`~/.config/systemd/user`. `systemctl --user status 'monad-domain@*' 'monad-domain-rpc@*'`
shows them.

## Reaching the RPCs from outside

nginx on the node publishes each domain RPC under a route token:

```sh
curl -s https://<node>/domainA/<token>/ \
  -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
curl -s https://<node>/domainB/<token>/ \
  -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
```

Past the route token a domain RPC still asks for an access token (error `-32006` without
one), which the operator signs with its key. The node's L1 route is
`https://<node>/rpc/<token>`, with a token of its own. The operator takes

```
L1_RPC_URL=https://<node>/rpc/<L1 token>
DOMAIN_A_RPC_URL=https://<node>/domainA/<token>/
DOMAIN_B_RPC_URL=https://<node>/domainB/<token>/
```

The public `https://testnet-rpc.monad.xyz` does not serve as `L1_RPC_URL`: it rejects the
1000-block `eth_getLogs` windows the relayer scans the hub with.
