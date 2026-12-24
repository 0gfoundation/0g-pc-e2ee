# Gateway external dependencies and their caches

What the deployed gateway talks to, when, and what stands between each of those calls and
a user's request. Written for operations: "the chain RPC is down — how long do we have?"
should be answerable from this page without reading ten files.

Every number here is a constant in code; the table links to it. **The code is the source of
truth** — if a constant changes, change this page in the same PR.

## The short version

1. **Only two outbound calls sit on the request path with no cache in front of them**: the
   router's route preview (every sealed request) and the provider's response signature
   (every sealed response). Both are uncached by design — the ranking must reflect the live
   fleet, and a signature is unique per response — so a blip on either is a failed request.
   They are what to alert on first.
2. **Everything else is behind a cache, a background warmer, or a grace window**, so its
   outage degrades slowly rather than failing requests at once.
3. **All caches are per process.** Nothing is shared between replicas, between the two
   sides of a blue/green pair, or between Phala and tapp. Each instance cold-starts against
   PCCS, the chain RPC and the router on its own, and per-instance savings (the catalog
   cache in particular) multiply by the instance count.
4. **The tapp deployment has fewer dependencies than Phala** because several features are
   off there (see [Phala vs tapp](#phala-vs-tapp)).

## Picture

```mermaid
flowchart LR
    U["client"] --> TLS["TLS terminator<br/>(dstack-ingress / haproxy)"] --> GW["gateway"]

    subgraph REQ["on the request path"]
        PREV["router<br/>POST /v1/routing/preview"]:::nocache
        SIG["provider broker<br/>/v1/proxy/signature"]:::nocache
        PT["router passthrough<br/>(cleartext)"]
        PK["provider broker<br/>/v1/e2ee/pubkey"]
        RPC1["0G chain RPC<br/>teeSignerAddress"]
    end

    subgraph BG["background (warmer / judges)"]
        Q["provider broker /v1/quote<br/>+ DCAP verify"]
        PCCS["PCCS + Intel root CRL"]
        LIST["router /v1/providers"]
        RPC2["0G chain RPC<br/>ServiceInfo, provider registry"]
        REL["ghcr.io referrers<br/>+ Sigstore TUF"]
        GH["GitHub releases API<br/>(/identity)"]
    end

    subgraph BOOT["boot / deploy only"]
        AGENT["dstack guest agent / tapp KMS socket"]
        ACME["Cloudflare DNS + Let's Encrypt"]
        REG["ghcr.io images"]
    end

    GW --> PREV & SIG & PT & PK & RPC1
    GW -.-> Q & LIST & RPC2 & REL & GH
    Q -.-> PCCS
    TLS -.-> AGENT & ACME

    classDef nocache fill:#fdd,stroke:#c00,color:#000
```

Red: on the request path, no cache.

## Gateway process

| Dependency | Used for | On the request path? | Cache / degradation | Defined at |
|---|---|---|---|---|
| **Router `POST /v1/routing/preview`** | ranking candidate providers for each sealed request | **yes, every request** | **none, by design.** 3 attempts; worst case about 2 × 30 s. Down ⇒ sealed requests fail. More previews (up to 4) when SPML providers not known yet, or nobody that can be sealed to, are offered; these are given 3 s and ignored on failure, unless SPML providers were offered and nobody that can be sealed to: then the request fails, or goes on without one only if the router said it has no other | [`route/route.go`](../../client/route/route.go) `previewAttempts`, `previewRetryBudget`; [`route/sealable.go`](../../client/route/sealable.go) `maxMorePreviews` |
| Router passthrough, catalog GETs (`/v1/models`, `/v1/providers`, …) | discovery through the gateway's origin | yes | **10 s** TTL, single-flight; only allowlisted paths, only GET, only complete 200s. No stale-on-error. Exists because the router rate-limits these per IP and the gateway is one IP | [`cmd/gateway/catalogcache.go`](../../client/cmd/gateway/catalogcache.go) `defaultCatalogCacheTTL` |
| Router passthrough, everything else (unsealed models, other endpoints) | cleartext proxying | yes | none (must not be cached) | [`cmd/gateway/routerproxy.go`](../../client/cmd/gateway/routerproxy.go) |
| Router `/v1/providers?service_type=` | warmer enumerates provider addresses | no | none. If no service type can be enumerated, `/readyz` reports not ready | [`route/warmer.go`](../../client/route/warmer.go) |
| `0g/auto` classifier + preview | picking a model for `0g/auto` and its tiers (`0g/auto-*`) | yes | classification cached **24 h** (failure remembered as `general` for **1 h**), 10 000 entries; the preview calls themselves are uncached. Up to 3 more when the model chosen has nobody to seal to and the request must be sealed; if one fails the choice before it stands. With `-auto-retry`, one more preview after a refusal; if it fails the caller gets the refusal | [`cmd/gateway/autoroute.go`](../../client/cmd/gateway/autoroute.go) `autoCacheTTL`, `autoFailureTTL` |
| **Provider broker `/v1/e2ee/pubkey`** | the HPKE key to seal to | on a miss | **5 min** TTL | [`route/route.go`](../../client/route/route.go) `defaultPubkeyTTL` |
| **Provider broker `/v1/quote`** + DCAP verification | proving the provider runs in a TDX enclave | mostly not: the warmer keeps it hot | **5 min** TTL, refreshed every **4 min** by the warmer; a failed re-verification is retried after 30 s | `defaultQuoteTTL`, `reverifyFailureBackoff` in `route.go`; `defaultWarmInterval` in [`proxycli.go`](../../client/cmd/internal/proxycli/proxycli.go) |
| **Provider broker `/v1/proxy/signature`** | §8 response signature (fetched direct, the router does not proxy it) | **yes, every response** | **none** (unique per response). ~600 ms of retries for the broker not having written it yet; verification is fail-closed | [`route/sigfetch.go`](../../client/route/sigfetch.go) `sigFetchBackoff` |
| **PCCS** (`pccs.phala.network`) + Intel root CRL | DCAP collateral (TCB info, QE identity, CRLs) | no | **1 h**, memoized by URL. This is also the accepted revocation lag | `defaultCollateralTTL` in `proxycli.go` |
| **0G chain RPC** — InferenceServing `teeSignerAddress` | grounding a provider's signer on chain | on a miss | **5 min** TTL, usable for a further **30 min** while the RPC fails; a failed lookup is not retried for 30 s; a disagreement may force one live re-read per minute | `onchainCacheTTL`, `onchainCacheGrace` in `proxycli.go`; `FailureCooldown` in [`chain/cache.go`](../../client/chain/cache.go); `signerRevalidateWindow` in `route.go` |
| 0G chain RPC — `ServiceInfo` | warmer resolves each provider's endpoint | no | none: one call per provider per sweep | [`route/warmer.go`](../../client/route/warmer.go) |
| 0G chain RPC — `Services` | which providers are checked for requests that are not sealed | no | one call per 50 services, every sweep of that check (4 min), and every 30 s while enforce refuses a provider. While it fails, the providers already known stay checked | [`route/cleartext.go`](../../client/route/cleartext.go) |
| Provider registry on chain — compose records | does the provider's compose have a record in force | no (background judge) | re-checked every **5 min**; an answer outlives read failures by **1 h** | [`route/providerrecord.go`](../../client/route/providerrecord.go) `recordRecheckPass`, `recordGrace` |
| Provider registry on chain — OS-image records | hop 3, which OS images a provider may boot | no | an answer outlives read failures by **24 h**, because under `ATTEST_ENFORCE` an unreadable registry would refuse every provider | [`route/provideros.go`](../../client/route/provideros.go) `osRecordGrace` |
| **ghcr.io referrers + Sigstore TUF** (`tuf-repo-cdn.sigstore.dev`) | is the provider's running broker build a signed release (runtime release check) | no (background) | verdict cache: accepted forever, rejected **1 h**, unavailable **5 min**, 1024 entries. TUF root refreshed every **24 h**, embedded snapshot as fallback | [`provenance/provenance.go`](../../client/provenance/provenance.go) `rejectedTTL`, `unavailableTTL`; [`provenance/trust.go`](../../client/provenance/trust.go) `trustRefresh` |
| GitHub releases API | `/identity` compares the deployed compose with published releases | no (background) | result held in memory; failures back off 15 s → 10 min | [`cmd/gateway/identity.go`](../../client/cmd/gateway/identity.go) `identityRetryMax` |
| quoter (`GET /evidence?nonce=`) | a fresh quote bound to the caller's nonce | yes, for that endpoint only | none (a nonce quote cannot be cached) | [`cmd/gateway/freshevidence.go`](../../client/cmd/gateway/freshevidence.go) |

## CVM platform (boot and deploy)

These are not on the request path. They matter when a CVM boots, restarts or redeploys.

| Dependency | Who uses it | When | Persistence |
|---|---|---|---|
| dstack guest agent (`/var/run/dstack.sock`) — Phala | `cvm-identity`, dstack-ingress, quoter | `cvm-identity` once per boot; ingress at certificate issuance; quoter per nonce request | identity written to the `identity` volume |
| Cloudflare DNS API + Let's Encrypt ACME — Phala | dstack-ingress | first issuance and renewal | certificate and ACME key in the `cert-data` volume |
| tapp socket / KMS — tapp | `tls-init` | once per `start-app` | TLS key in tmpfs, valid for the boot |
| GCS certificate bucket, Secret Manager, TappRegistry, IAP — tapp | `0g-pc-deploy` scripts | deploy only | — |
| ghcr.io (images) | Docker | image pull | pinned by digest (gateway digest substituted at release) |
| Prometheus remote_write — Phala | prometheus-agent | continuous | the agent's WAL buffers an outage |

## Phala vs tapp

The tapp compose ([`deploy/tapp/docker-compose.yml`](../../deploy/tapp/docker-compose.yml))
turns off everything that reads dstack's guest agent, so on tapp there is:

- no quoter, so no `GET /evidence?nonce=`;
- no evidence bundle under `/evidences/`;
- no identity file or app-compose file, so `/identity` has nothing to assemble;
- no prometheus-agent.

The request-path dependencies (router, provider brokers, PCCS, chain RPC) are the same on
both.

## When adding a dependency

Add a row here in the same PR, and answer the columns: is it on the request path, what is
cached and for how long, and what a user sees when it is down. A new uncached call on the
request path deserves a sentence on why it cannot be cached.
