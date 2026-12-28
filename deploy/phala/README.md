# Phala Cloud deployment (cloud-TEE gateway)

Deploys the [`gateway`](../../client/cmd/gateway) to [Phala Cloud](https://phala.com)
via [dstack](https://docs.phala.com), on **our own domain**. This is the
server-run, 0G-operated, cloud-TEE form of the client core — see
[`docs/design/cloud-gateway.md`](../../docs/design/cloud-gateway.md) for the trust
model (tier 2.5: confidential by default, cheating publicly detectable).

## How it works

One CVM, one measured compose file, five containers — the two on the request path
plus three that only support them:

```
client ──TLS──> platform host front end ──> dstack gateway ──passthrough──┐
                                             (L4, no decryption)          │
                                                                          v
                                       ┌──────────────── this CVM ────────────────┐
                                       │ dstack-ingress ──plaintext──> gateway    │
                                       │                                          │
                                       │ cvm-identity (init, exits)               │
                                       │ quoter ◀── gateway (GET /evidence only)  │
                                       │ prometheus-agent ──metrics out──▶        │
                                       └──────────────────────────────────────────┘
```

The support containers are covered below: [`cvm-identity`](#telling-replicas-apart)
writes this replica's `instance_id`/`app_id` once at boot and exits, and
[`prometheus-agent`](#metrics-prometheus) ships telemetry out. `quoter` holds the
dstack guest-agent socket and mints the per-request quote the gateway relays at
`GET /evidence?nonce=` (see [docs/verifying-the-gateway.md](../../docs/verifying-the-gateway.md#nonce-bound-quote-get-evidence));
the gateway itself never holds that socket.

- [dstack-ingress](https://github.com/Dstack-TEE/dstack-examples/tree/main/custom-domain)
  terminates TLS **inside this CVM**: it generates the key in the enclave, gets a
  Let's Encrypt certificate for our hostname, and forwards plaintext to the
  gateway over the compose network. The dstack gateway only passes the encrypted
  TCP through, so **plaintext never exists outside our own enclave**.
- The gateway therefore serves **plaintext HTTP** on `:8443` and does no TLS. It
  is not published to the host — only dstack-ingress is reachable from outside.
- The gateway has a Docker **healthcheck** (`gateway -health`, which probes its
  own `/healthz` — the image is distroless, so the binary is its own probe), and
  dstack-ingress `depends_on` it with `condition: service_healthy`. So ingress
  only comes up once the gateway is actually serving, closing the first-boot race
  where HAProxy resolves the `gateway` backend before it exists. (A *later*
  recreation of the gateway with a new address still needs an ingress restart —
  `depends_on` covers startup only.)
- dstack-ingress **produces** the evidence bundle (`quote.json`, `cert-<DOMAIN>.pem`,
  `acme-account.json`, `sha256sum.txt`) onto the shared `evidences` volume, and the
  **gateway serves it** at `/evidences/` from a read-only mount of that volume
  (`EVIDENCE_SERVER=false` / `ZG_GATEWAY_EVIDENCE_DIR` in the compose). Same path,
  same bytes, plus the `Access-Control-Allow-Origin: *` that the upstream image had no
  way to send — see [Public evidence bundle](#public-evidence-bundle-evidences) below.
  The quote's `report_data` holds
  `SHA-256(sha256sum.txt)`, and `sha256sum.txt` covers the served certificate; its
  `mr_config_id` commits to `compose_hash`, the SHA-256 of the app-compose manifest
  that embeds this compose file verbatim. So one
  quote proves *"a CVM running exactly this app-compose obtained this certificate
  inside the TEE"*, covering every container. See [Verify](#verify) for the steps
  the quote cannot do for you.
- The gateway also **describes itself** at `/v1/gateway/identity` — the `app_id`,
  OS image, container list and matching release read out of the same quote and
  manifest — so a browser panel can display what it is connected to. That endpoint
  is convenience, not proof: see
  [Gateway self-description](#gateway-self-description-v1gatewayidentity) below.
- And it reports what it **verified about the provider** it sealed to at
  `/v1/providers/{address}/identity` — the DCAP verdict on that provider's quote, the
  on-chain signer comparison, its `compose_hash`. Those are real verifications, made
  by this gateway on your behalf rather than by you: see
  [Provider identity](#provider-identity-v1providersaddressidentity) below.

## Serving domain

Set these in the CVM's **encrypted environment** (the Phala Cloud dashboard's
secrets field, or `-e KEY=VAL` / an env file passed to the CLI at deploy time).
The Cloudflare token is a secret: never commit it, and scope it to the delegation
zone alone — it needs no access to the served domain's own zone.

| Variable | Example | Notes |
|---|---|---|
| `DOMAIN` | `pc-gateway.example.com` | the hostname we serve |
| `DELEGATION_ZONE` | `delegation.example.net` | zone the container writes into; **empty** = [no delegation](#without-delegation-single-instance) |
| `CLOUDFLARE_API_TOKEN` | — | DNS edit permission, **`DELEGATION_ZONE` only** (the served domain's zone without delegation) |

All three are required by the compose file, so a missing one fails the deploy
immediately instead of silently degrading. `DOMAIN` and `CLOUDFLARE_API_TOKEN` are
`${VAR:?…}`, which also refuses an empty value; `DELEGATION_ZONE` is `${VAR?…}`, which
refuses only an unset one, because empty is how the direct mode below is chosen. They must also be listed in the
app's `allowed_envs` — dstack drops any encrypted variable that is not, and the
only symptom is an interpolation error at boot.

**`GATEWAY_DOMAIN` is not one of them — you do not set it.** dstack-ingress needs
it, but it names the cluster the CVM booted in, so the compose takes that from the
platform: `GATEWAY_DOMAIN=_.${DSTACK_GATEWAY_DOMAIN}`, Phala's own recipe. It
arrives from the pre-launch script rather than the encrypted env, so it needs no
`allowed_envs` entry, and setting a `GATEWAY_DOMAIN` secret does nothing. The
`docker-compose.yml` comment has the reasoning, including why that line has no
`:?` when its neighbours do.

Worth knowing: the pre-launch script reads the value from `/dstack/user_config`,
which is **not measured**, so a hostile host could change which gateway this CVM's
CNAME names. Since December 2026 Phala's init script keeps only a `user_config` that
Phala signed for this app_id, and replaces any other with `{}`; a CVM created before
that takes whatever the host gives. Routing only — TLS terminates in this CVM and the gateway passes SNI
through at L4 — and a host bent on denying service can simply not run the CVM.

**Check the published record after the first deploy**, against the cluster the
platform reports for the CVM (`phala cvms get <app_id> --json`). Under blue/green
`deploy-side.sh` checks the form for you, and the scripts then take the side's
cluster from this record (blue-green.md, "Where each side's cluster comes from"):

```
gateway.base_domain         dstack-pha-prod5.phala.network
<DOMAIN>.<DELEGATION_ZONE>  CNAME → _.dstack-pha-prod5.phala.network      ✅
                            CNAME → _._.dstack-pha-prod5.phala.network    ❌ doubled prefix
                            CNAME → _.dstack-pha-in2.phala.network        ❌ wrong cluster
```

Under blue/green this record is not on any client's path (the serving alias is
`switch.sh`'s, `gw.<base>`), so its `_.` does no harm there. **In a
single-instance deployment it is the served name's last hop**, and Android's resolver rejects
the `_` label: the name does not resolve on Android
([0gfoundation/0g-router#1178](https://github.com/0gfoundation/0g-router/issues/1178)).
A single-instance deployment that serves browsers on Android needs
`GATEWAY_DOMAIN=gw.${DSTACK_GATEWAY_DOMAIN}` in the compose instead.

Nothing in the compose catches either wrong shape, and under blue/green neither
has any symptom ([blue-green.md](./blue-green.md), "Where `GATEWAY_DOMAIN` does
and does not matter") — this check is what stands between a wrong value and a
silent one.

Left unchecked, a doubled prefix reproduces exactly the failure mode this
arrangement exists to kill: a record written into DNS, read by nobody under
blue/green, with no symptom anywhere.

Only variables the compose file actually references reach the container. Setting
anything else in the CVM environment does nothing; changing what the compose
references means editing the file, which changes `compose_hash`. Two optional
dstack-ingress variables are therefore handled differently from the three above.
`ACME_EMAIL` is **not declared at all** in the compose — a variable absent from the
env block is never passed to the container. It is optional, and it is published in
the evidence bundle, so any address there would be world-readable at
`https://<DOMAIN>/evidences/acme-account.json`. `ACME_STAGING` **is** referenced
(`${ACME_STAGING:-false}`), precisely so it can be switched by value without editing the
measured text — see [Deploy](#deploy).

Whoever runs the served zone's DNS creates three CNAMEs **once, before the first
boot**. They all point into the delegation zone, so they never change again — not
even when the app id changes, because the container keeps the delegated records
up to date itself:

```
pc-gateway.example.com                      CNAME  pc-gateway.example.com.<DELEGATION_ZONE>
_dstack-app-address.pc-gateway.example.com  CNAME  _dstack-app-address.pc-gateway.example.com.<DELEGATION_ZONE>
_acme-challenge.pc-gateway.example.com      CNAME  _acme-challenge.pc-gateway.example.com.<DELEGATION_ZONE>
```

The first is the serving alias (the container republishes it to `GATEWAY_DOMAIN`,
and attaches a CAA record pinning issuance to its own ACME account, which stops a
*third party* getting a cert for the name — it does not constrain whoever holds
the DNS token); the second is how the dstack gateway learns which app to route to;
the third delegates certificate issuance. That is the point of the delegation: the
enclave's DNS token never needs access to the served domain's own zone.

The three CNAMEs must exist before the container starts, and missing them fails in
a way the logs do not explain: it waits for them (`DNS_SETUP_MODE=wait`) but gives
up after `DNS_SETUP_TIMEOUT`, 30 minutes by default, and then exits without a
certificate.

> ⚠️ **Under blue/green, three CNAMEs are not enough.** The paragraph above is the
> single-instance layout, where the container owns every hop below the served zone.
> Blue/green puts each side in its own sub-zone, so two records in the BASE
> delegation zone sit between your CNAMEs and the per-side records the container
> writes — and **neither `switch.sh setup` nor the container creates them**:
>
> ```
> _acme-challenge.<DOMAIN>                        CNAME → ….<DZ>        you, once
> _acme-challenge.<DOMAIN>.<DZ>                   CNAME → ….<side>.<DZ>  ./switch.sh acme <side>
> _acme-challenge.<DOMAIN>.<side>.<DZ>            TXT   = <token>        the container
> ```
>
> `_dstack-app-address` has the same three-hop shape, and its middle hop is
> `./switch.sh switch <side>`. `setup` writes only the serving alias.
>
> Miss the `acme` hop on a new hostname and Let's Encrypt cannot reach the token:
> certbot retries, gives up, dstack-ingress exits without a certificate, and
> `restart: unless-stopped` brings it back — a crash loop, while **everything an
> operator would think to check looks fine**: the token IS published, the
> Cloudflare token DOES have access, `GATEWAY_DOMAIN` IS correct, and the gateway
> container is healthy. That cost about an hour the first time.
>
> So for a new hostname: `setup` → `acme <side>` → wait for the certificate →
> `switch <side>`. [blue-green.md](./blue-green.md)'s release fast path already
> puts `acme` first for the same reason; this note is for the first deployment,
> which does not go through that path.

### Without delegation (single instance)

Set `DELEGATION_ZONE` to the **empty string** — set, not omitted; an omitted one
still fails the deploy — and dstack-ingress writes the served domain's own zone
directly, as its upstream default does: the serving CNAME to `GATEWAY_DOMAIN`, the
`_dstack-app-address` TXT, the `_acme-challenge` TXT (through certbot's Cloudflare
plugin), and the CAA record (`SET_CAA=true` in the compose; delegation publishes it
regardless). Nobody creates any record by hand, and the CNAMEs above are not needed.

```
DOMAIN=router-api-testnet-tee.integratenetwork.work
DELEGATION_ZONE=
CLOUDFLARE_API_TOKEN=<DNS edit on integratenetwork.work>
```

What it costs:

- **The token can edit the served domain's whole zone**, from inside the CVM — every
  record in it, not just this hostname's. That is the privilege delegation exists to
  avoid, so use the direct mode where the zone holds nothing a less-guarded
  deployment should reach. In particular, a zone that also carries another
  deployment's switch layer (blue/green's `<DOMAIN>.<DZ>` records live in
  `integratenetwork.work`) hands that deployment's traffic switch to this CVM's token.
- **Single instance only.** Blue/green ([blue-green.md](./blue-green.md)) and
  `switch.sh` are built on delegation: two sides writing the served name directly
  would overwrite each other's records.
- The [published-record check](#serving-domain) above applies to `<DOMAIN>` itself
  rather than `<DOMAIN>.<DELEGATION_ZONE>`.

Switching an existing deployment between the modes is a DNS migration, not a
setting: delegation's three CNAMEs sit on exactly the names the direct mode writes,
so remove them before booting a direct-mode CVM, and create them before going back.

## Deploy

Reference [`docker-compose.yml`](./docker-compose.yml) from the Phala Cloud
dashboard, or via the CLI, passing the environment above:

```sh
phala cvm create --compose deploy/phala/docker-compose.yml
```

For a blue/green side, use [`deploy-side.sh`](./deploy-side.sh) or the **Phala
deploy** workflow instead: it deploys a release's digest-pinned compose as a new
app, fixes the env key set, and checks the side before you switch to it
([blue-green.md](./blue-green.md#deploying-a-side-from-github-actions)).

### CVM shape — and the one setting that depends on it

> The intended mainnet shape is **16 vCPU / 32 GiB**. The shape is chosen at
> `cvm create` time, not declared in the compose, so read it off the deployment —
> the evidence bundle carries the `vm_config` the CVM booted with:
>
> ```sh
> curl -s https://<DOMAIN>/evidences/quote.json \
>   | jq '.vm_config | fromjson | {cpu_count, GiB: (.memory_size/1073741824), image}'
> ```
>
> On 2026-10-20 that read:
>
> | deployment | vCPU | memory | against `GOMEMLIMIT=24GiB` |
> |---|---|---|---|
> | mainnet (`router-api.0g.ai`) | 16 | 32 GiB | as intended |
> | staging (`router-api-staging.0g.ai`) | 1 | 2 GiB | **limit above RAM** — see "On resize" below |
> | testnet (`router-api-testnet-tee.integratenetwork.work`) | 1 | 2 GiB | **limit above RAM** |
>
> `vm_config` is what the host reports, from the boot that wrote the bundle (see
> "The bundle is only as fresh as the certificate"); RTMR0 measures the same shape,
> but nothing pins RTMR0, so treat this as a reading, not a proof.

| Setting | Value | Depends on the shape? |
|---|---|---|
| `GOMEMLIMIT` | `${GOMEMLIMIT:-24GiB}` | **Yes — set it per shape.** The default is for 32 GiB: less ~2 for guest OS/kernel, ~1 for `dstack-ingress` + the metrics agent, ~5 of slack so the *host* never reaches an OOM kill (which takes the whole CVM, not just one container). |
| in-flight cap | `${ZG_GATEWAY_MAX_INFLIGHT:-}`; empty = derived, **~409** at the default | Indirectly: derived as `GOMEMLIMIT / 2 / ~30 MiB`, never above 512. Printed as `max_inflight` on the gateway's startup line and published as `zg_gateway_inflight_limit`. |
| `GOMAXPROCS` | unset | No. A CVM is a VM, so the guest sees its own vCPUs and Go reads them correctly. Only a *container CPU quota* would need it pinned. |

Both are read from the CVM's encrypted environment (list them in `allowed_envs` to
set them), so once a release carrying this compose is deployed, a resize needs no
compose edit and no further release. That is acceptable for
these two and not for, say, the chain RPC: they decide only availability — the most
a wrong or hostile value does is shed traffic or exhaust memory, which a host can
do anyway by not running the CVM.

The two bound different things and neither replaces the other. The in-flight cap
refuses admission, so it bounds **live** memory: past the ceiling a request is
shed with 503 + `Retry-After` and never allocates. `GOMEMLIMIT` is **soft** — it
makes the collector work harder as the heap approaches the limit, but it cannot
refuse an allocation, so on its own it answers a memory spike with CPU rather
than with backpressure.

**The derived cap stops at 512**, however large `GOMEMLIMIT` is, and it prices a
request at 3 × 10 MiB — about a quarter of what one was measured at
(`client/cmd/gateway/inflight.go`: roughly 7-8x its body for a sealed chat request,
10-13x for speech). On a larger CVM, set `ZG_GATEWAY_MAX_INFLIGHT` explicitly and
price it at the measured cost. For a 64 vCPU / 128 GiB CVM, for example:

```
GOMEMLIMIT=110GiB              # 128 less OS, ingress, agent and slack
ZG_GATEWAY_MAX_INFLIGHT=800    # 800 sealed chat requests at the 10 MiB cap ≈ 62 GiB at ~8x
```

That is the worst case — every request a full-size body. Ordinary chat bodies are
kilobytes, and a cleartext request (a model the gateway does not seal, up to
20 MiB) costs one or two copies of its body rather than ~8x (an "0g/auto" one costs
more: below). An L3 run
([`../../loadtest/`](../../loadtest/)) is what replaces this arithmetic with a
measurement. Either way the signal to watch is
`zg_gateway_requests_shed_total`: any sustained non-zero rate means real traffic
is being turned away. The dashboard's Overview row has it on its own, beside
`zg_gateway_body_read_timeouts_total` (below).

**The "0g/auto" retry** (`ZG_GATEWAY_AUTO_RETRY`) keeps the caller's body until the
answer starts or the second attempt is prepared from it, about one body more per auto
request, and a request that is retried costs a few more during that preparation. With all 409 default slots on
full-size sealed auto requests (10 MiB), from the means and ranges in
`client/cmd/gateway/autoretry_peak_test.go`:

| | per body | 409 slots |
|---|---|---|
| retry off | ~8.4x | ~34 GiB |
| on, not refused | ~9.5x | ~38 GiB |
| on, every request refused and retried | 9.6-15.4x | 38-62 GiB |

Cleartext auto requests (up to 20 MiB) are measured at 4-8x, retried or not: 32-64 GiB.
All of these are over the 24 GiB limit, with the retry off too, so what
holds is that real bodies are small: at 100 KB, 409 retried requests take ~0.6 GiB.
Turning the retry on therefore changes neither `GOMEMLIMIT` nor the cap.

**Body sizes.** A sealed request's body is capped at **10 MiB**
(`MaxRequestBytes`). A cleartext one — a model outside `ZG_GATEWAY_SEAL_MODELS`,
e.g. a chat turn carrying a video to a model without E2EE — at **20 MiB**: the
model dispatcher buffers it to read the model, so it is admitted under the cap,
and it costs one or two copies of the body ("0g/auto": see above). The router applies its own per-route caps
after that (`chatBodyCap` on `/v1/chat/completions` and `/v1/messages`), so a body
the router refuses is refused with its 413 whatever the gateway admits.

A slot is held from admission until the response ends, and the request body is
read inside it. So a body is given **60 s** to
arrive once admitted; past it the request is answered 408 and the slot freed.
Without that bound a client could send its headers and trickle the body,
holding a slot indefinitely — the credential check in front only looks at a
credential's shape, so it would cost no account, and dstack-ingress is a TCP proxy
with a 24 h idle timeout. The bound covers the inference routes (sealed and
cleartext alike) and lifts when the body has been read, so it never cuts a
streamed response. 60 s covers a 20 MiB body at about 2.8 Mbit/s; it is a
constant in the binary (`defaultBodyReadTimeout`), so changing it is a gateway
release. (All of this assumes sealing is on, as deployed. With
an empty `ZG_GATEWAY_SEAL_MODELS` the inference routes are a plain passthrough: outside
the in-flight cap, unbuffered, and bounded only by the backstop below.)

Every other route — the catch-all to the router, which streams bodies through
unbuffered and holds no slot — is bounded by the listener's **90 s `ReadTimeout`**
instead: loose enough for router uploads (`POST /v1/files`, up to 5 × 50 MB) and
above the router's own 60 s, so it is a backstop that does not depend on the
router's setting rather than a limit an upload meets first. A slow body there
costs a connection (dstack-ingress allows 4096 in all), not a slot.

**On resize, `GOMEMLIMIT` must be re-derived by hand** — set it in the encrypted
environment. It is the one number here that does not scale itself, and getting it
wrong is quiet in both directions:

- **Set above physical RAM** (e.g. `24GiB` left in place on a 16 GiB CVM) and it
  stops existing — the runtime never reaches a limit it cannot allocate up to, so
  the OOM killer arrives first, and the derived in-flight cap stays sized for
  memory the CVM does not have. Both defences fail together, and the compose still
  *reads* as if they were configured.
- **Set too low** and the gateway sheds traffic it could have served, since the
  cap is derived from it.

Neither shows up as an error — the first surfaces as the container disappearing
under load, the second as `zg_gateway_requests_shed_total` climbing while the CPU
is idle. Check both after any resize.

When bringing up a **new** hostname, do the first round trips against Let's
Encrypt's staging CA by setting `ACME_STAGING=true` in the CVM's encrypted
environment (with [`deploy-side.sh`](./deploy-side.sh), add `ACME_STAGING=true`
as `CVM_ENV_ACME_STAGING=true` to the deployment's `env/<target>.env`). To switch a *running* CVM between staging and real in place,
keep the key listed in `allowed_envs` and change the **value**, not the key:
`allowed_envs` is part of the measured app-compose, so editing the list changes
`compose_hash`. Under blue/green, where each change is a new side, leaving the key
out until a deploy needs it is fine (its default is `false`). Every *successful* issuance for the same
hostname counts against the 5-duplicate-certificates-per-week limit, and each
fresh CVM issues again from an empty `cert-data` volume, so iterating on
production directly can leave the hostname uncertifiable for days
(`deploy-side.sh` warns before creating a side when it looks spent;
[blue-green.md](./blue-green.md#certificates-the-issuance-switch-and-rate-limits)). Staging's
limits are far higher, and its certs are untrusted, so use them for smoke tests
only. A staging run and the production run share `app_id`, and the served cert's
issuer (LE staging vs real) is what tells them apart.

> ⚠️ **Going from the staging CA to the real one is NOT a value flip.** An earlier
> version of this section said to "set `ACME_STAGING=false` for the real
> certificate", and then explained, one sentence later, exactly why that cannot
> work: only the *value* changes, so the measured compose is identical — **same
> CVM, same `cert-data` volume**. The container runs `certbot renew`, which is
> driven by EXPIRY, finds a certificate with months left, prints `No certificates
> need renewal`, and exits before it ever contacts a CA. Dropping `--staging` from
> the command line changes nothing, because nothing is issued at all. Measured on
> a live deployment, twice:
>
> ```
> change SEAL_MODELS (power cycle) → certbot renew … --staging → No certificates need renewal
> change ACME_STAGING=false        → certbot renew …           → No certificates need renewal
>                                                  ↑ flag gone, so the value DID take effect
> ```
>
> You keep serving the staging certificate, and nothing in the logs says so. In a
> browser that is a full-page interstitial; in an SDK it is a verification failure.
>
> **To actually get the production certificate, `cert-data` has to be empty**, and
> it is a named volume — only a fresh CVM gets an empty one. That means a
> `compose_hash` change: edit any byte of `docker-compose.yml`, or add/remove an
> `allowed_envs` key. Set `ACME_STAGING=false` FIRST, then make that change, so the
> new CVM issues once, against the real CA, instead of twice.
>
> Two things that do NOT change across it, so nothing downstream needs redoing:
> `app_id` (an in-place upgrade keeps it), and therefore the `_dstack-app-address`
> TXT and any traffic switch already pointed at this side.
>
> This is also why "pre-issue the certificate before moving traffic" is a deploy
> step and not a config step: the pre-issued certificate must come from the real CA
> on the CVM that will serve it.

## Verify

Liveness — does traffic reach the gateway at all:

```sh
curl https://<DOMAIN>/healthz
```

> ⚠️ **Before `<DOMAIN>` points here, every check has to pin the address — and a
> local proxy will quietly defeat that.** Pre-cutover you reach the CVM with
> `curl --resolve <DOMAIN>:443:<gateway ip>` or `openssl s_client -connect <gateway
> ip>:443 -servername <DOMAIN>`, taking the address from the serving alias
> (`<DOMAIN>.<DELEGATION_ZONE>`).
>
> A proxy that routes by SNI ignores the address you gave. Clash in its default
> fake-ip mode with sniffing is the case we hit: names resolved to its synthetic
> `198.18.0.0/16` pool, and connections to the real gateway IP were re-routed by
> the hostname in the SNI. **The symptom is the ORIGIN's certificate coming back**
> — which reads as "the deployment is wrong" rather than "the test never left the
> laptop". `curl` also drops `--resolve` outright when `http_proxy`/`https_proxy`
> is set, since the name is then resolved at the proxy.
>
> Check `env | grep -i proxy`, exempt the served and delegation zones from the
> proxy, or run the check from a clean network — mobile data with Termux works.
> Only address-pinning breaks; once `<DOMAIN>` resolves here, ordinary checks are
> fine through a proxy.

Attestation — this is the part that actually proves something. Fetching the
bundle is not enough; the load-bearing step is comparing the **served**
certificate with the one the quote commits to.

> This section is the operator's view. The **user-facing** version — what each check
> proves, which trust assumptions remain, and the by-hand procedure — is
> [`docs/verifying-the-gateway.md`](../../docs/verifying-the-gateway.md). Point beta
> users at that, not at this file.

`pcverify -gateway` does all of that in one command — bundle integrity, DCAP
verification of `quote.json`, the `report_data` binding, the served-certificate
comparison, code identity, and the OS image the compose binding rests on — and exits
non-zero on any failed check, so it drops into a deploy gate:

```sh
# The whole chain, no extra arguments: it derives the platform base domain from the
# served domain's CNAME chain, fetches app-compose.json for the app_id the quote
# names, and matches the compose text against the newest 5 published releases.
cd client/cmd/pcverify && go run . -gateway <DOMAIN> -pccs-url https://pccs.phala.network
```

The last step defaults to `-releases 5`: the `docker-compose.release.yml` asset from
the newest 5 published releases of this repo (`-repo` / `-release-asset` to override;
drafts and prereleases are skipped). It reports **which** release is live, and its
interesting answer is "none of them". The repo is public, so no credentials are
needed — set `GITHUB_TOKEN` only for a private repo or to lift the unauthenticated
rate limit.

Two ways to change what the compose text is compared against:

```sh
# a gate: it must be exactly the manifest you deployed
… -expect-compose-file docker-compose.release.yml

# no comparison at all (offline, or GitHub deliberately out of the loop)
… -releases 0
```

Because `-releases` has a default, its failure mode depends on whether you asked for
it: an unreachable or rate-limited GitHub on a **default** run is reported as
advisory (`-`) and does not fail, since it says nothing about the deployment, while an
explicit `-releases N` that cannot be satisfied is fatal — exit **1**, a check that could
not be made, not exit 2, which is reserved for a mistake in the invocation. Passing
`-expect-compose-file` simply overrides the default; passing it *and* an explicit
`-releases` is rejected, since they answer different questions.

An advisory skip is not a clean pass, though, and the exit code says so: **0** every
check ran and passed, **1** a check failed, **2** caller mistake, **3** nothing failed
but something did not run. A `3` prints `PASS (INCOMPLETE)` and names the gap. Use
`-strict` in a gate to make every check mandatory — it turns a `3` into a `1` and
demands the checks without demanding their inputs, so DNS and release discovery still
supply them. `-strict` with `-releases 0` is rejected as a contradiction.

Nothing about the app-compose lookup has to be typed in: the base domain comes from
DNS (`-base-domain` overrides it, `-no-dns-discovery` turns it off) and the `app_id`
comes from **the quote**, never from you or from DNS. That last part matters under
blue/green, where both sides are live under different `app_id`s and picking one by
hand is how you end up verifying the standby. Use `-app-compose <file>` when the
guest agent is unreachable or the app's `public_tcbinfo` is off; the bytes are
anchored by the quote's `compose_hash`, so their source does not have to be trusted.

`-no-dns-discovery` with no `-app-compose` / `-base-domain` leaves the app-compose
stage with nothing to run on, so code identity is reported as **not checked** — the run
can still pass on endpoint identity (declining a check is not a failure), exiting 3
rather than 0, and the closing note says which case it is in. Combining it with an
explicit `-expect-compose-file` / `-releases N` — or with `-strict` — is a contradiction
and fails: a comparison was demanded that cannot be performed.

Add `-allow-untrusted-cert` when checking a hostname brought up against the ACME
staging CA (`ACME_STAGING=true`): its certificate is correctly bound by the quote but
deliberately signed by an untrusted CA, so the chain-trust step fails on purpose. Every
other check runs without the flag; what it decides is whether that one failure blocks
the verdict.

It relaxes no attestation check, but it is **not** free: chain trust is what ties
the connection to the domain you named, so waiving it lets an interceptor running
its *own* attested CVM satisfy every other check — its own quote, its own
consistent bundle, its own certificate, which then matches that bundle because it
controls both. The claim narrows to "a genuine TEE minted the certificate served on
this connection". Fine for smoke-testing a deployment you operate; never for
auditing an endpoint you do not control, and never on the production hostname. The
tool prints this caveat on any run that uses the flag.

The equivalent by hand, for reference or when the tool is unavailable:

```bash
# 1. the cert the endpoint actually serves
openssl s_client -servername <DOMAIN> -connect <DOMAIN>:443 </dev/null 2>/dev/null \
  | openssl x509 -outform pem > served.pem

# 2. the whole evidence bundle (all of it — sha256sum.txt covers acme-account.json
#    too, so omitting that file fails the check). ONE curl call, not a loop: it reuses
#    a single connection, and dstack picks a CVM per connection — separate requests can
#    land on different replicas, each with its own cert, sha256sum.txt and quote, which
#    fails the check below on a perfectly healthy deployment.
curl -s --remote-name-all \
  "https://<DOMAIN>/evidences/"{quote.json,sha256sum.txt,acme-account.json,cert-<DOMAIN>.pem}
sha256sum -c sha256sum.txt

# 3. the served cert must be the one in the bundle. Compare the WHOLE certificate (the
#    bundle carries the full chain, `s_client` gives the leaf). A renewal can change the
#    bytes while the two sides are briefly out of step, which is a half-applied renewal
#    rather than a match.
diff <(openssl x509 -in served.pem -noout -fingerprint -sha256) \
     <(openssl x509 -in cert-<DOMAIN>.pem -noout -fingerprint -sha256) && echo "cert matches evidence"

# If that differs, re-run rather than reading the public keys: the ingress regenerates
# the evidence BEFORE reloading haproxy (scripts/dns01.sh run_pass), so mid-renewal the
# SERVED cert is the stale side — and whether a renewal reuses the key depends on an
# unpinned certbot default, so a key comparison proves nothing either way. A replica
# split (the curl above and the s_client here are two connections) also clears on a
# re-run; a foreign certificate does not. If it survives ten minutes, haproxy_reload is
# failing — check the ingress log. pcverify avoids the replica half by keeping the whole
# run on one connection.
```

Then DCAP-verify `quote.json` and check its `report_data` — the first 32 bytes are
`SHA-256(sha256sum.txt)`, right-padded to 64.

Then code identity. `compose_hash` is in the verified quote's **`mr_config_id`** —
`0x01 ‖ SHA-256(app-compose.json) ‖ zero padding` — so it is read straight out of
the signed TD report, with no event-log replay (the `compose-hash` runtime event in
RTMR3 carries the same value if you want a cross-check).

`app_id` is a **different value**. dstack assigns it when the app is *created* — from
the app registry for a KMS-enabled app, or `truncate(compose_hash, 20)` only when
nothing assigned one — and then keeps it across compose upgrades, so
`compose_hash[:20]` names the app only until its first upgrade, if ever. Get this
wrong and the platform has no such app, so the lookup does not 404: it hangs until
your timeout. Take it from the record the platform routes this domain by:

```bash
APP=$(dig +short TXT _dstack-app-address.<DOMAIN> | tr -d '"' | cut -d: -f1)

# app-compose.json from the gateway itself (GET /v1/gateway/app-compose), verbatim.
# No trust needed: the sha256 check below compares it with the quote's compose_hash.
curl -s "https://<DOMAIN>/v1/gateway/app-compose" > app-compose.json

# Older gateways do not serve it (404). The platform paths were the only sources
# before that — and since 2026-11 both refuse anonymous callers (the API answers 401,
# the guest agent drops the connection). For a deployment where they still answer:
# Phala Cloud's attestations API; several instances is normal (blue/green), so take
# the one whose app_compose hashes to the quote's compose_hash.
#   curl -s "https://cloud-api.phala.com/api/v1/apps/$APP/attestations" > attestations.json
#   jq -j '.instances[0].tcb_info.app_compose' attestations.json > app-compose.json  # -j: no trailing newline

# Same document from the CVM's own guest agent, when 8090 is routed (public_tcbinfo
# defaults on):
#   curl -s "https://$APP-8090.<cluster>.phala.network/prpc/Info" \
#     | jq -r '.tcb_info' | jq -j '.app_compose' > app-compose.json

# it must hash to the quote's compose_hash — this is what makes the bytes trustworthy
shasum -a 256 app-compose.json

# then its embedded compose text must be the manifest you deployed
jq -j '.docker_compose_file' app-compose.json > deployed-compose.yml
diff deployed-compose.yml docker-compose.release.yml
```

Finally the OS image, which is what makes the step above mean anything: `mr_config_id`
is written by the untrusted host, and the compose hash is truthful only because the
guest OS refuses to boot when that register disagrees with the app-compose it actually
received (dstack `config_id_verifier.rs`). So the OS doing that check is part of the
chain, and the quote's `MRTD` + `RTMR1` + `RTMR2` are what identify it — the virtual
firmware, the kernel, and the cmdline (carrying the rootfs verity hash) plus initrd,
i.e. every piece of code that performs that boot-time check. Compute them from the
published guest-OS release and compare:

```bash
# the release must be the one this CVM runs: vm_config.os_image_hash IS digest.txt.
# Run this INSIDE the unpacked image directory — the evidence bundle has a sha256sum.txt
# too, and comparing that one against the image's digest.txt fails every time.
cd dstack-<version>/
test "$(sha256sum sha256sum.txt | awk '{print $1}')" = "$(cat digest.txt)"

# from github.com/Dstack-TEE/dstack: tdx::tdx_measurements_for_image_dir_without_rtmr0,
# which needs no QEMU. The `measure` subcommand also computes RTMR0 and so shells out
# to dstack-acpi-tables.
```

Two traps: `MRTD` depends on the host's page-add mode (the deployment is **two-pass**;
`vm_config.qemu_single_pass_add_pages` is false), and the Go `dstack-mr` models no
page-add mode so it returns the single-pass value. `-c`/`-m` only affect RTMR0.

> **Where the artifact lives depends on flavour and version**, which is easy to get
> wrong — `meta-dstack` publishes no `dstack-nvidia` asset below v0.5.6, and it is
> tempting to conclude the image is unpublished. It is not: nvidia images **before
> v0.5.6** come from
> [`nearai/private-ml-sdk`](https://github.com/nearai/private-ml-sdk/releases). That is
> the split Phala's own verifier encodes (`trust-center`
> `packages/verifier/src/utils/imageDownloader.ts`, `getNvidiaRepo`). Base and dev
> flavours below 0.6.0 come from `meta-dstack`; 0.6.0 and later from dstack's own
> `guest-os-*` releases. Each entry in `osimages.json` records the exact source it was
> computed from, so a reviewer can fetch the same artifact without rediscovering this.

Two registers are deliberately excluded. `RTMR3` holds the per-app and per-instance
events, which `compose_hash` already covers more precisely. `RTMR0` records the **VM
shape** (vCPU, RAM, ACPI/device layout), which this check does not need to establish —
so an entry is **one per image**, not one per (image, shape) pair, and the `-c`/`-m`
values above do not affect the result. Once the three values are derived and confirmed
against a live quote they belong in
[`client/evidence/osimages.json`](../../client/evidence/osimages.json), which
`pcverify` embeds so no user ever supplies it.

The [`docker-compose.yml`](./docker-compose.yml) checked in here carries the floating
`:latest` gateway tag for development and will **not** match a production deployment
— the Release asset is the attested artifact. And note what a floating tag costs even
when every check above passes: `compose_hash` stays identical while the image behind
the tag changes, so code identity is only ever as strong as the pinning in the compose
text it authenticates.

Skip step 3 and the quote only proves *some* CVM obtained *some* certificate — it
says nothing about the endpoint you are talking to. Skip the `app-compose.json`
comparison and you have proven the CVM is a genuine TEE without knowing what it
runs.

Point an OpenAI-compatible client's `base_url` at `https://<DOMAIN>`.

#### Async image generation

`POST /v1/async/images/generations` is sealed like `POST /v1/images/generations`,
for models listed in `ZG_GATEWAY_SEAL_MODELS` (SPEC §7.5):

- The `202` carries a `jobId` of the form `<job id>.<key>`. **That id is a
  credential:** the key segment is what opens the result, and this gateway keeps
  no copy. Do not log or share it. The router never sees the key segment; the
  router's operator could decrypt a job whose full id leaked to them.
- Poll `GET /v1/async/jobs/<that jobId>?provider_address=<from the 202>`. A
  pending job answers with its status only; a completed one with the images, in
  the same shape as the router's own poll, with `jobId` the id
  you polled with. A result that fails
  verification is refused (`502`, `e2ee_verification_failed`), never returned.
- A failed job reports a fixed code in `errorMessage` (`upstream_error:<status>`,
  `timeout`, `broker_error`, otherwise `job_failed`), never the upstream's text.
- `response_format: "url"` is **not** sealed. It is forwarded to the router in the
  clear, marked `X-0G-Encrypted-Transit-Status: plaintext` and
  `X-0G-Encrypted-Transit-Reason: response_format=url`, unless `encrypted_transit` is
  `required` — from the caller's own `X-0G-Encrypted-Transit` header or from the
  router's route-preview — and then it is refused with
  `400 encrypted_transit_unsupported_feature` (send `b64_json` instead). Only the
  caller's header can permit plaintext for a request the gateway would seal (`off`:
  forwarded at once; `preferred`: forwarded only when nothing could be sealed, and
  never after the gateway's own verification refused a candidate); the router's value
  can only make the requirement stricter (and since 0g-router #1296 an account or key
  can only set `required`). That holds for the router's *value* only: under
  `preferred` the router decides whether anything can be sealed (it chooses the
  candidates), so `preferred` gives no confidentiality from the router — see
  `docs/design/router-e2e.md`. `X-0G-E2EE: none` is still sent alongside, for now.
  None of this covers model "0g/auto", where the router picks the model: it may pick,
  or with `-auto-retry` retry with, one the gateway does not seal, and the request
  then goes out in the clear unless `encrypted_transit` is `required`. The retry is
  off unless `ZG_GATEWAY_AUTO_RETRY` is `true` in the encrypted environment
  (`CVM_ENV_ZG_GATEWAY_AUTO_RETRY` in `env/<target>.env`). The compose and
  `allowed_envs` name it either way, so the measured compose does not say whether it
  is on.
- With `ZG_GATEWAY_CONTEXT_FALLBACK=true` (`CVM_ENV_ZG_GATEWAY_CONTEXT_FALLBACK` in
  `env/<target>.env`; off by default) a sealed request its provider refused as longer
  than its context window is sealed again to the next provider of the same model with a
  larger one, never in the clear. The windows come from the router's `GET /v1/providers`,
  so a provider's broker must declare its real `contextLength`. For a refusal that comes
  as an HTTP status the router must tag it (`error.metadata.refusal_reason`, 0g-router
  2d974d194); an older router's `400` is returned as it came, with no log line. The
  variable is in the compose and in `allowed_envs`, so the release that adds it needs its
  own GATEWAY record ([blue-green.md](./blue-green.md)); its value is not measured. To
  turn it off, set the value to `false` and redeploy.
- A job id without a key segment is polled in the clear, as before. Async image
  edits and video are not sealed.

`POST /v1/images/generations` (sync) refuses `response_format: "url"` with `400`
unless the caller's own `X-0G-Encrypted-Transit` header permits plaintext: `off`
forwards it at once; `preferred` forwards it in the clear like the async submit above
(marked `X-0G-Encrypted-Transit-Reason: response_format=url`, refused with
`400 encrypted_transit_unsupported_feature` when the router says `required`). With no
header the request stays sealed by default, and the `400` says which header to send.

### Without a domain (dev / smoke test)

To boot a build in a CVM without owning a zone, deploy the gateway *alone* — drop
the `dstack-ingress` service entirely (its `${VAR:?…}` guards would otherwise
fail the deploy) and publish the port, so the platform hostname serves it:

```yaml
# dev only — a complete compose, not an override
services:
  gateway:
    image: ghcr.io/0gfoundation/0g-pc-e2ee-gateway@sha256:18e78717954d02f821d91292d86e611fe5cd31836360fe2fce233369cf987072
    restart: unless-stopped
    ports:
      - "8443:8443" # reachable at https://<app-id>-8443.<base_domain>
    environment:
      - "ZG_GATEWAY_LISTEN=0.0.0.0:8443"
      - "ZG_GATEWAY_ATTEST=true"
      - "ZG_GATEWAY_PCCS_URL=https://pccs.phala.network"
```

Keep this in step with the real compose when the gateway's own variables change,
or a smoke test exercises a different code path than production does.

TLS then terminates in the Phala-operated dstack gateway under a shared cluster
wildcard certificate, so there is **no binding to our app** and none of the
attestation above applies. Development only.

## Public evidence bundle (`/evidences/`)

The four files are **produced by dstack-ingress** and **served by the gateway**. Two
compose settings make that split:

| Setting | Container | Effect |
|---|---|---|
| `EVIDENCE_SERVER=false` | dstack-ingress | stops its built-in `mini_httpd` **and** the HAProxy path ACL in front of it. Bundle *generation* is unconditional upstream, so the volume's contents are unchanged. |
| `ZG_GATEWAY_EVIDENCE_DIR=/evidences` | gateway | serves that volume (mounted `:ro`) at `/evidences/`, with `Access-Control-Allow-Origin: *`. |

**Why.** The upstream ingress image sends no CORS header on those responses and
exposes no knob to add one — it is a pinned digest — so no web page could read the
bundle whose entire purpose is public verification ([#73](https://github.com/0gfoundation/0g-pc-e2ee/issues/73)).
`curl` and `pcverify` were unaffected, which is why it stayed invisible. The move
also drops a connection-level routing quirk: the HAProxy ACL matched on the **first
16 bytes of a connection**, so on a reused keep-alive connection a bundle fetch and
an API call could not both be served.

**Why the wildcard is safe, and why it is separate from `ZG_GATEWAY_ALLOWED_ORIGINS`.**
The bundle is static public data with no cookie, no credential, and no per-caller
variation; `*` is mutually exclusive with `Access-Control-Allow-Credentials`, so
browsers send these requests without ambient credentials. Anyone can already `curl`
the same bytes. The origin allowlist, by contrast, governs *who may drive sealed
inference through the enclave* — a narrower, trust-relevant decision — so the two
policies are deliberately not the same list, and the evidence route is wired ahead of
the CORS middleware rather than through it.

**Why serving it from the gateway is not a trust regression.** The bundle is
self-authenticating: the quote is TDX-signed, its `report_data` commits to
`sha256sum.txt`, which covers the certificate and the ACME account, and the
endpoint-binding step compares the published certificate against the one the
caller's *own* TLS session negotiated. Tampering fails verification and withholding
fails closed, so which container hands over the bytes is not part of what is proven.
The mount is read-only: the container that serves the bundle cannot rewrite what the
ingress attested to.

**Operationally:** files are read per request, so a certificate renewal is picked up
with no restart. `pcverify` and every published `curl` recipe are unchanged — the path
is `/evidences/` and must stay there; it is hardcoded in `client/evidence` and in
third-party verifiers.

**What a first deploy looks like.** The gateway comes up before dstack-ingress has
finished its first ACME run (it must — the ingress gates on the gateway's health), so
for the first minutes the bundle is empty. In that window:

| request | answer |
|---|---|
| `/evidences/` | **200** with an empty directory index — *not* a 404 |
| `/evidences/quote.json` | 404, and likewise for the other three files |

(Previously HAProxy answered 503 here, because the ingress does not start its evidence
server until the bundle is finalized.) A file that exists but the gateway cannot read
answers **403**, not 404 — so the access log separates "not written yet" from "written
and unreachable" without anyone having to guess.

**Fail-loud on a bad mount.** A `ZG_GATEWAY_EVIDENCE_DIR` that is missing, not a
directory, or unreadable **fails the gateway's boot** rather than serving 404s quietly:
an unreachable bundle has no signal otherwise, which is how #73 survived as long as it
did. The check also opens `quote.json` and `sha256sum.txt` when they exist, because
upstream chmods 644 onto `acme-account.json` and `cert-<DOMAIN>.pem` but writes those
two with a bare shell redirect — their mode rides the ingress container's umask, so
they are the two the gateway's `nonroot` uid could lose access to without anything else
changing, and they are the two that matter most (the quote, and the manifest its
`report_data` commits to). Absent files are skipped, so the empty and partially-written
states above still pass; it is presence and readability only, never contents. Note it
is a *boot*-time check: a renewal rewrites both files under the same umask, so a mode
regression at ~60 days shows up as 403s rather than a failed boot. Note also the blast
radius — the gateway exiting takes the endpoint down entirely, not just this route,
which is the right trade for a path that sits in the measured compose next to the
volume it names (a mismatch is a deploy error, caught on the first staging boot), but
it is why the check stays that narrow.

**The bundle is only as fresh as the certificate.** dstack-ingress writes it when a
pass issues or renews a certificate, and at no other time (`dns01.sh`:
`collect_evidence` runs only when a certificate changed). A CVM that boots with its
`cert-data` and `evidences` volumes intact finds a valid certificate, issues nothing,
and goes on publishing the **previous** bundle — whose quote describes the boot that
wrote it, `compose_hash` included.

That is harmless when nothing measured changed — a restart, a power cycle, a
value-only env change: the old quote's `compose_hash` is still the running one. It is
not harmless when the **compose changed and the volumes survived**. Then `pcverify
-gateway` verifies the OLD compose while the NEW one runs, and endpoint binding still
passes, because the TLS key lives on the same surviving volume. Every check is green
and the claim is about a configuration that is no longer deployed.

Whether a compose change keeps the volumes is the platform's choice, not ours. The
staging-to-real note under [Deploy](#deploy) measured an upgrade that came up with an
empty `cert-data`; the testnet gateway on `dstack-pha-in2` (2026-10-20) is the other
case — after an in-place compose edit its bundle was byte-identical to the first
boot's, with the first boot's certificate. So do not assume either: **after every
compose change, confirm the bundle moved with it.**

```sh
curl -s https://<DOMAIN>/v1/gateway/identity | jq '{compose_hash, containers: (.containers|length)}'
sha256sum app-compose.json   # the app-compose you just deployed
```

`compose_hash` must equal the new app-compose's sha256, and `containers` must be a
list. The gateway checks the second for you: it reads the RUNNING app-compose and
admits it only when it hashes to the bundle quote's `compose_hash`, so a stale bundle
shows up as `containers: null` here (and `app-compose does not match the quote's
compose_hash` in its log). A stale bundle is fixed by a fresh issuance — a CVM with
an empty `cert-data`, i.e. recreated rather than updated in place — which spends one
of the 5 duplicate certificates per hostname per week.

**Still browser-unreachable:** endpoint binding. JS cannot read the peer certificate
of its own TLS connection — no API exposes it — so a web page can establish *code*
identity from the bundle but not *endpoint* identity. `pcverify` remains the only
complete check.

Neither variable is a `${…}` reference, so **`allowed_envs` is unchanged** and blue /
green stay identical on that axis (`blue-green.md`). Both sides do need the same
compose, as always. Smoke-test after deploying:

```sh
# the header must be present, and identical from any origin (or none)
curl -sSI -H 'Origin: https://example.invalid' "https://<DOMAIN>/evidences/quote.json" \
  | grep -i access-control-allow-origin      # expect: access-control-allow-origin: *

# and the unchanged command-line path must still work end to end
pcverify -gateway <DOMAIN>
```

## Client address (PROXY protocol)

The gateway sees each client's real address as `r.RemoteAddr`. Without help it would
see HAProxy's: the client's TCP connection ends at the dstack gateway (an L4 relay)
and again at dstack-ingress, which terminates TLS here and opens a new connection to
the gateway. Three switches carry the address across both hops, and **they go
together or not at all**: a PROXY header one end does not expect, or one it expects
and does not get, fails every connection.

| Where | Setting | Effect |
|---|---|---|
| app-compose (`provision.cjs`) | `port_policy: {ports: [{port: 443, pp: true}], restrict_mode: false}` | The dstack gateway prepends a PROXY header to what it relays to 443. Needs dstack-gateway and guest OS 0.5.9+. `restrict_mode` must stay `false`: `true` forwards only the listed ports and cuts off the guest agent (`<app_id>-8090`) that `pcverify` falls back to. |
| dstack-ingress | `ACCEPT_PROXY_PROTOCOL=true` | HAProxy reads that header; refuses a connection without one. |
| dstack-ingress | `SEND_PROXY_PROTOCOL=true` | HAProxy writes a v2 header with the same address onto its connection to `gateway:8443`. |
| gateway | `ZG_GATEWAY_PROXY_PROTOCOL=true` | Every non-loopback connection to 8443 must open with a v2 header; `r.RemoteAddr` is the address it names. Loopback (the `-health` probe) is exempt. |

**Why the header is believed.** The gateway believes it because nothing but
dstack-ingress can reach 8443 (`expose:`, never `ports:`); dstack-ingress believes the
one in front of it because 443 is meant to be reached only through the dstack gateway.
Publishing 8443, adding a container that dials it, or any path to 443 that bypasses
the dstack gateway would let that peer name any client address it likes. If the
dstack gateway itself sits behind an L4 load balancer, its operator must enable
`inbound_pp_enabled` there, or the address relayed is the load balancer's.

The address is also only as honest as the dstack gateway, which is outside the TEE.
Use it for abuse controls and operations, not for anything the attestation is meant
to guarantee.

**The address stays out of this CVM's logs, because they can become public.** This is
not a promise that 0G never learns or logs the address, and it must not be described as
one: the router is told every gateway caller's address and may record it ("Telling the
router" below), and the dstack gateway sees it as a relay. Users are told so in
[`docs/why-this-is-private.md`](../../docs/why-this-is-private.md), "What we can still
see", and [`docs/verifying-the-gateway.md`](../../docs/verifying-the-gateway.md),
"Current limits". What the rule prevents is publishing the address. This CVM runs with
`public_logs`, which makes the guest agent serve every container's docker logs. Treat
them as public, so:

- the gateway never writes a client address to them; a refused connection is logged
  with the *peer's* address, which is the ingress's. A handler panic is recovered
  before net/http's own recovery, which would log `http: panic serving <RemoteAddr>`
  (`recoverWithoutAddress`, cmd/gateway/recover.go);
- dstack-ingress runs with `logging: driver: none`. Its HAProxy logs one `tcplog` line
  per connection to stdout, with no knob in the pinned image, and once it accepts the
  PROXY header the source on that line is the client's real address. The cost is the
  ingress's own diagnostics (ACME, DNS setup, its version line); see Rollout for what
  is left to check it by.

Turning `public_logs` off instead is not a substitute: the guest agent then registers
no log route at all, and a scoped token cannot unlock one (dstack
`guest-agent/src/http_routes.rs`), so the owner loses the logs too. The Phala console
reads logs through that agent, so expect it to show none either. Anything
that starts using the client address must keep it out of logs and metric labels for
the same reason.

**Reading the logs.** Use the Phala Cloud console (team login, the CVM's page). The
anonymous route, `https://<app_id>-8090.<cluster>.phala.network/logs/<container>`,
stopped answering in 2026-11, on every node: the connection is dropped during the
TLS handshake (`SSL_ERROR_SYSCALL`), the same change that made the attestations API
answer 401 (see the verification steps above, and `/v1/gateway/app-compose`). Do
not rely on that route coming back.

That does not relax the rule above. Phala closed the route and can reopen it without
telling us, and everyone with console access to the team reads these logs. The
`public_logs` flag is also what gives the console a log route at all.

Each request is one access-log line: request id (`X-Request-Id`), method, path,
status, latency, bytes, whether a provider was pinned, whether it streamed
(`openaiproxy.LogRequests`). Where the gateway knows them it adds the model, the
transit verdict (`transit`, `transit_reason`, `transit_requested`), the last
provider sealed to and the number of `attempts`, the router's `upstream_status` and
`router_request_id`, and the error `code` and `error_source` the client was
answered with; that is what tells why a request failed, and `router_request_id`
finds the same request in the router's logs. An "0g/auto" refusal that `-auto-retry`
acted on adds `auto_retry` (`<reason>:<result>`). If it was sent again, `transit`
covers both attempts and the other fields the one answered with; the "auto retry"
line with the same `request_id` names both models and, if the second failed, its
status and router request id. For counts, and the reasons the
metrics label, use what `prometheus-agent` remote-writes.

**Retention.** In the CVM: plain docker logs, capped per container
(`logging:` in the compose; the gateway keeps 5 × 100 MB), so the console shows only
the newest of them. A release recreates the containers and drops their logs. So
does a blue/green switch, which moves traffic to a new CVM, and so does a CVM that
is lost or moved. An outside poller is not an option: the only remaining route is
the console's, and the only API key the deploy has (`PHALA_CLOUD_API_KEY`) has full
rights over the team's CVMs.

So the gateway ships its own. With `ZG_LOG_PUSH_URL` and `ZG_LOG_PUSH_TOKEN` set it
copies every line it logs, batched (up to 1 MiB or 2 s), to the log receiver in
0g-router (`ops/gwlog`), which keeps them in Cloud Logging for 90 days. Each batch
names its source: `app_id` (which side), `app_name`, `instance_id` (which CVM) and
`release` (the release this compose matched, once the identity lookup has found
it). Search there by `request_id` or `router_request_id`.

- **Same lines as stdout.** The copy is taken at the logger, after every rule above
  has applied, so it carries nothing the console does not. A new log field goes
  out to the receiver too: the rule against client addresses and content covers it.
  What the Go runtime writes to stderr by itself (a crash trace) does not pass the
  logger and stays in the CVM.
- **Never in the request path.** Lines wait in a bounded queue (32 MiB) and are
  sent by one background goroutine; a full queue drops lines instead of blocking.
  A receiver error is retried (network, 5xx, 408, 429, backing off up to a minute);
  any other refusal (400, 413) drops the batch; 401 drops it and logs, at most once
  a minute, that the token is wrong. A line over 8 KiB is dropped (the receiver
  would). On shutdown it gets up to 5 s, after the server's own drain, to send what
  is queued; a container killed before that loses what is still queued (normally
  the last 2 s).
- **Watch it** in the metrics: `zg_gateway_log_push_batches_total{outcome}` (`ok`,
  `retry`, `rejected`, `unauthorized`) and
  `zg_gateway_log_push_dropped_entries_total{reason}` (`queue_full`, `too_large`,
  `rejected`, `unauthorized`, `shutdown`, and `receiver` for lines the receiver
  dropped). The pusher's own complaints go to stdout only, never into the push,
  and name neither the token nor the receiver's address.
- **Setup.** The `ZG_LOG_PUSH_URL` (`https://…/v1/logs`) and `ZG_LOG_PUSH_TOKEN`
  secrets of the deploy target's Environment (locally, `CVM_ENV_ZG_LOG_PUSH_*` in
  `secrets.env`), the token being the one the receiver holds for that environment.
  Both or neither: the gateway refuses to start with only one, and the deploy then
  fails its readiness check rather than going live without logs. The workflow
  passes both keys even while the secrets are unset, so turning the push on or
  off changes values only and the key list stays the one the GATEWAY record was
  made for. The flip side: from the workflow change on, every deploy carries the
  two keys, an older release included, so its app-compose is new and needs a
  GATEWAY record of its own ([blue-green.md](./blue-green.md), "Publish the
  gateway record first").

**Telling the router (`X-0G-Client-IP`).** By default the router sees every request
through the gateway as coming from this CVM's egress address, so its per-IP limits put
every gateway user in one bucket. With `ZG_GATEWAY_CLIENT_IP_KEY` set, each
router-bound request carries the client's address in three headers, authenticated with
an HMAC key the gateway and the router share (`client/clientip`):

```
X-0G-Client-IP:     203.0.113.7
X-0G-Client-IP-Ts:  1762790000
X-0G-Client-IP-Sig: hex(HMAC-SHA256(key, "0g-client-ip/v1\n" + ip + "\n" + ts))
```

- The router believes the address only when the signature verifies with one of its
  keys and the timestamp is within its window; otherwise it ignores the headers. A
  forged set, sent to the gateway or straight to the router, gains nothing. The
  gateway also strips any set a client sends before forwarding.
- The headers go **only to the router**: they are signed only when the request's
  scheme, host and port match the configured router URL, so a provider's broker never
  receives a client's address.
- This is a change to what the router is told: an operator of the router learns the
  addresses of E2EE callers, as it already does for callers that reach it directly.
  The prompt is still sealed. Users are told this, along with the `X-0G-Client` name
  below, in [`docs/why-this-is-private.md`](../../docs/why-this-is-private.md) ("What
  we can still see") and
  [`docs/verifying-the-gateway.md`](../../docs/verifying-the-gateway.md) ("Current
  limits"); change those lists with this one.
- **Key.** 32 random bytes, hex (`openssl rand -hex 32`). Gateway: a
  `ZG_GATEWAY_CLIENT_IP_KEY` secret of the deploy target's Environment (locally,
  `CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY` in `secrets.env`). Router:
  its `CLIENT_IP_HMAC_KEYS` secret, which accepts a comma-separated list so a key can be
  rotated: add the new key to the router, switch the gateway, then drop the old key.
- Requires `-proxy-protocol` (the gateway refuses to start otherwise: without it every
  request would be signed as dstack-ingress's address). Off when the key is empty.
- **Required.** The router's `features_client_ip_header` is on for staging and
  mainnet, so a deploy that lost the key would fail silently: every user would fall
  back into the gateway's one bucket and, once `rate_limit_auth_ip_rpm` is on, be
  locked out together. `ZG_GATEWAY_CLIENT_IP_KEY` is therefore in `CVM_REQUIRED_KEYS`
  in both `env/*.env`: a missing secret stops the deploy. A target whose router does
  not use the header (a testnet, a self-hosted router) can leave it out of its own
  env file, and the gateway then sends nothing.
- **Which client (`X-0G-Client`).** Next to a signed address the gateway also sends
  the name of the program the caller used — `claude-code`, `codex`, `opencode`,
  `cline`, ..., `other` when no rule matches, `unknown` with no User-Agent — for the
  router's usage attribution. It is classified inside the CVM from the User-Agent,
  `X-Title` and `HTTP-Referer` (`client/clientip/client.go`, the same rules as the
  router's, held in step by a shared vector file); the raw User-Agent is not
  forwarded, since its version, OS and runtime together fingerprint a user. A
  caller-sent `X-0G-Client` is dropped first, and the router takes the header only
  on a request whose address signature verifies, so it cannot be forged from either
  side. Without the key nothing is signed and the name is not sent either.

**Rollout.** All four settings are measured (`compose_hash`), so they land as one new
side under blue/green. Check on the new side, before the switch:

- `curl https://<side host>/healthz` answers 200 — a header missing or unexpected at
  either hop drops the connection, so it shows as a TLS or empty-reply error from
  curl, never as an HTTP status;
- the gateway log has no `refused a connection without a valid PROXY protocol header`,
  and `zg_gateway_proxy_header_connections_total{result="proxied"}` rises with traffic
  while `result="refused"` stays at zero;
- dstack-ingress writes no logs (`logging: driver: none`), so check it by its effects:
  `openssl s_client -connect <side host>:443 -servername <side host>` shows a
  publicly-trusted certificate for the side (a crash-looping ingress, e.g. one that
  rejected `GATEWAY_DOMAIN`, serves nothing), and `/evidences/quote.json` is present
  and fresh. While a side is still being brought up, use `ACME_STAGING=true` as the
  README "Serving domain" describes.

## Gateway self-description (`/v1/gateway/identity`)

A public, unauthenticated route that answers "what is this CVM?" in one request, so a
browser panel can show it without reimplementing `pcverify` in JavaScript — which it
could not do anyway, since JS cannot see its own connection's peer certificate
([#78](https://github.com/0gfoundation/0g-pc-e2ee/issues/78)).

| Setting | Container | Effect |
|---|---|---|
| `-out-app-compose /run/identity/app-compose.json` | cvm-identity | publishes this CVM's `app-compose.json` verbatim on the shared `identity` volume, from the same guest-agent call that yields the identity file. |
| `ZG_GATEWAY_APP_COMPOSE_FILE=/run/identity/app-compose.json` | gateway | where the container list comes from. Spelled out here, not defaulted in the binary, because the path is a contract between containers: it appears three times in the compose, and splitting it between YAML and Go is how a renamed volume becomes a silently empty list. |

The file is the only source; a missing or stale one costs the container list and
nothing else. The route is always mounted.

`ZG_GATEWAY_IDENTITY_RELEASES` is left at its built-in default and appears in the
compose only as a commented-out line: `matched_release` compares against the last `5`
published releases, matching pcverify's own default. **A CVM with no egress to GitHub
must set it to `0`.** A failed lookup is not a settled answer — it is retried for the
life of the process (backing off to every 10 minutes, logging `identity: incomplete,
will retry`), and the document stays marked incomplete and is served no-cache. `0`
skips the lookup and reports `matched_release: null` as settled.

**It is not evidence, and the code is written to keep it that way.** The gateway signs
nothing here and does not DCAP-verify its own quote; the response carries no
`"verified"` field. Every value is independently rederivable with `pcverify -gateway
<DOMAIN>`, which is the artifact to point anyone at who asks whether it is *true*
rather than what it *is*. See `docs/verifying-the-gateway.md` and
`client/cmd/gateway/identity.go`.

**Assembled once, in the background.** Nothing blocks startup and nothing is computed
per request: the document is built after boot, cached in memory, and served with
`Cache-Control: public, max-age=300`. A source that is not available yet — the quote
appears only after dstack-ingress's first ACME run — is retried with backoff, and the
route answers 200 with `null` fields meanwhile. It never 500s, and it never consumes a
slot from the sealed path's in-flight cap.

**The container list is hash-checked before it is published.** The `app-compose.json`
must hash to the `compose_hash` in the quote; a mismatch (a stale volume, a redeploy
whose init container did not re-run) reports `containers: null` and logs an error
rather than publishing a list from unauthenticated bytes.

**CORS differs from `/evidences/` on purpose.** The bundle answers every origin (`*`)
because any verifier must be able to fetch it; this route rides
`ZG_GATEWAY_ALLOWED_ORIGINS` instead, since it is a convenience for the first-party
panel and its values are always obtainable from the bundle regardless.

`DSTACK_GATEWAY_DOMAIN` comes from the platform's pre-launch script, not the
encrypted env, so **`allowed_envs` is unchanged** by this route. Smoke-test after
deploying:

```sh
curl -s "https://<DOMAIN>/v1/gateway/identity" | jq

# the app_id it reports must be the one the platform routes by — the same value
# pcverify prints, and the same one in _dstack-app-address
pcverify -gateway <DOMAIN>
```

## Provider identity (`/v1/providers/{address}/identity`)

The provider half of the same panel: what this gateway **verified** about the provider
it sealed a request to
([#80](https://github.com/0gfoundation/0g-pc-e2ee/issues/80)). The address to ask about
is the one the response carried in `X-Provider`.

No new setting is required — the route is on by default and reads results the request
path already produced. These settings govern whether it can answer anything, and what
it can say:

| Setting | Effect |
|---|---|
| `ZG_GATEWAY_ATTEST` | **required.** Without quote verification nothing is verified, so there is no verdict to report and the route is not mounted at all. |
| `ZG_GATEWAY_ATTEST_ENFORCE` | on (as deployed), a provider on an OS image that is not approved fails the verification, so that provider gets no record and its address 404s — `verdicts.measurement` is `pass` in every record that exists. What approves an image: a `PROVIDER_OS_IMAGE` record in force in the registry `ZG_GATEWAY_PROVIDER_REGISTRY` resolves to, where that environment has one deployed (staging); the allowlist built into the gateway (`client/evidence/brokerimages.json`) where it has none (mainnet, until its registry is deployed). The startup line `provider OS image check` says which (`decided_by`). Off, the same provider is sealed to and reported as `no_match` — or `unavailable`, where the registry decides and could not be read. |
| `ZG_GATEWAY_ONCHAIN` | when off, `verdicts.onchain_signer` is `not_checked` rather than a comparison result. When on but the chain could not be read, it is `unavailable` — a chain-RPC problem is never reported as a finding against the provider. |
| `ZG_GATEWAY_ONCHAIN_ENFORCE` | on (as deployed), a provider the registry does not vouch for is skipped — but **unlike the boot-chain check above it still gets a record**, carrying the `no_match` that rejected it, because a stale earlier `pass` standing for the rest of its TTL while the gateway refuses that provider is the worse failure. So `verdicts.onchain_signer: "no_match"` stays readable under enforce, and a survey of hop 5 does not have to be taken from a warn-mode gateway the way a measurement survey does. |
| `ZG_GATEWAY_RUNTIME_RELEASES` | on by default with `ZG_GATEWAY_ATTEST`: `verdicts.runtime_release` judges the broker build the provider's CVM runs now (below). Needs egress to `ghcr.io` and `tuf-repo-cdn.sigstore.dev`; set `false` for a CVM without it, which then reports `not_checked`. On its own it changes nothing about which provider is sealed to. A commented-out line in the compose. |
| `ZG_GATEWAY_PROVIDER_REGISTRY` | `${DOMAIN}` (as deployed): which 0G Private Computer registry `verdicts.provider_record` reads (below) — an environment (`mainnet`, `staging`), or a domain pinned to one in `client/certcheck` (`router-api.0g.ai` → mainnet, `router-api-staging.0g.ai` → staging). Taken from the domain so the registry follows the certificate: a host cannot point a mainnet CVM at the staging registry without it serving the staging domain. A domain pinned to no environment leaves the check off, with a warning at startup; `provider_record` then reads `not_checked`. Reads the registry chain's public JSON-RPC (`evmrpc.0g.ai`, `evmrpc-testnet.0g.ai`) unless `ZG_GATEWAY_PROVIDER_REGISTRY_RPC_URL` names another. |
| `ZG_GATEWAY_PROVIDER_ENFORCE` | **on in staging, off in mainnet**: `CVM_ENV_ZG_GATEWAY_PROVIDER_ENFORCE` in `env/<target>.env`, off where that is not set. On, `runtime_release` and `provider_record` become a gate together (below): a candidate is sealed to only when both pass, and is skipped otherwise — including `no_baseline` and `unavailable`, fail-closed like `ZG_GATEWAY_ONCHAIN_ENFORCE`. Requires `ZG_GATEWAY_ATTEST`, `ZG_GATEWAY_ONCHAIN_ENFORCE` (the record is keyed by the router-supplied address, which only on-chain enforce binds to the enclave), `ZG_GATEWAY_RUNTIME_RELEASES`, `ZG_GATEWAY_WARM` and a registry (`ZG_GATEWAY_PROVIDER_REGISTRY` resolving to an environment); the gateway refuses to start otherwise. A refused provider still has a record, with the verdicts that refused it. It covers requests that are not sealed too (below). |

**This endpoint does report verdicts, unlike the self-description above — and that is
the intended difference.** There the gateway describes *itself*, so a verdict would be
self-vouching; here it reports a DCAP verification and an on-chain signer comparison it
genuinely performed on a *third party* before sealing a user's prompt to it. They are
still **relayed** verdicts: they are worth what the reader's verification of this
gateway is worth (`pcverify -gateway <DOMAIN>`), which is why every response carries
that caveat inline and a panel must render them as "the gateway verified this for you".

**It fetches nothing.** Only providers this gateway has checked while serving a request
are reportable, records expire after a few minutes, and no address triggers a quote fetch — so the route cannot be
turned into a quote proxy or a fleet scanner. It returns no raw quote and no
measurement registers either: anyone wanting to re-verify should fetch the quote direct
from the provider, and the `verify` field names that URL.

**`containers` lists what `compose_hash` commits to** — the provider's services in
file order, each with its image and the digest the compose pins. It is populated only
when the app-compose in the provider's quote reply hashes to the `compose_hash` in its
verified quote; a mismatch, a reply that carries no app-compose, or an unparseable
manifest all report `null` (never `[]`, which would claim the enclave runs no
containers). An entry with an **empty digest** is worth reading: that image is pinned
by tag, so `compose_hash` commits to a name whose contents can be republished under
it. Each entry also carries `source` — `0g-release` or `third-party`, the same two
values as the gateway's own list — which says **who published the image**, read off its
registry and namespace: our namespace on `ghcr.io`, the only registry we publish
through, and nothing else (our name on any other host, Docker Hub included, reads
`third-party`, since a registry we do not push to cannot vouch for the name). It is the
weaker of the two claims the gateway's list makes:
no per-provider manifest is published, so there is no release to trace an image back
to, and nothing corresponds to `matched_release`. Use it to tell which lines to ask us
about and which need an upstream answer; it says nothing about *which build* of an
image is running.

`verdicts.measurement` reads `pass` for a provider on a listed image and `no_match` for
one that is not — but on this deployment, which enforces the allowlist, only the first
of those is reachable: a provider on an unlisted image never becomes a record, so it
404s instead of being reported as `no_match` (see the table above). `no_match` is what a
gateway running that check in warn mode reports, and reading it out of a *warn-mode*
gateway is how you check whether the fleet is on listed images before enabling enforce —
an enforcing gateway cannot answer that question, because every provider it can describe
has already passed. The third value, `no_baseline`, means this build's
`client/evidence/brokerimages.json` carried no entry to compare against, so it says
nothing about the provider and a panel must render it as "observed only" rather than as
a failure; a release should never show it.

**`verdicts.runtime_release` is about what runs NOW, and it is a gate only under provider enforce.**
The boot chain and `compose_hash` say what the CVM booted; on broker v0.5.4 the
controller can swap the broker image afterwards and records each swap in RTMR3. The
gateway replays the quote reply's event log to the verified quote's RTMR3, reads the last
runtime image record (`running_broker`, repository@digest), and checks that build's
signed release provenance against `client/provenance/policy.json` — the same judgement
`pcverify -provider` makes. `pass` names the release in `running_release`; `no_match`
is a build that is not a release (on 2026-10-16, cn-19, cn-20 and cn-41 ran main-branch
builds swapped in after boot), keys that are not report_data's, or an event log that does
not replay; `unavailable` is a check that did not run — no event log, records this build
does not know, or provenance not fetched yet (it is fetched in the background, so a
provider's first record usually reads `unavailable` for a few seconds); `not_checked`
means no runtime image record, so the broker is the image `containers` lists, which this
check does not judge — `provider_record` below does. **Without provider enforce, a `no_match`
here did not stop the gateway from sealing to that provider.** Each verification is counted in
`zg_gateway_runtime_release_checks_total{verdict}`, and a `no_match` is logged at warn with
the build and the reason. The same check runs in the sidecar
(`ZG_SIDECAR_RUNTIME_RELEASES`), where it is only logged.

**`verdicts.provider_record` is whether the 0G Private Computer registry admits what the
provider's CVM booted, and it too is a gate only under provider enforce.** The gateway
looks up the `compose_hash` the verified quote binds as a `PROVIDER_COMPOSE` record for
the provider's address (`provider_record_id` is the record id it looked up) in the
registry `ZG_GATEWAY_PROVIDER_REGISTRY` names — the lookup `pcverify -provider` makes. A
record is written when a provider's compose is merged into 0g-pc-trust after review
(`registry/README.md` there). `pass` a record for this compose and address is in force;
`no_match` it exists and is not — revoked, marked compromised, retired, or still in its
timelock; `no_baseline` there is no record, or the environment has no registry deployed,
which says nothing against the provider; `unavailable` the registry could not be read, or
has not been yet (it is read in the background, so a provider's first record usually
reads `unavailable` for a moment). A pass is read again every 5 minutes, so a revocation
takes effect within that; anything else every minute, so a new record is picked up. A
failed read keeps the last answer for up to an hour, so an RPC outage does not flip a
provider's verdict back and forth. Nothing the provider wrote is parsed to decide it: the
record is keyed by the hash alone. The compose REVIEW's findings — Blocking, Justify — are
advice for the human reviewing a compose before it is admitted, never a verdict, and
`pcverify -provider` prints them. Counted in
`zg_gateway_provider_record_checks_total{verdict}`, with a `no_match` logged at warn.

**`verdicts.provider_os_record` is the registry's answer on the provider's guest OS
image, and where the environment has a registry deployed it decides hop 3.** The gateway
looks the verified quote's OS image digest — SHA-256 of MRTD, RTMR1 and RTMR2, the digest
the gateway's own `OS_IMAGE` records use — up as a `PROVIDER_OS_IMAGE` record in the
registry `ZG_GATEWAY_PROVIDER_REGISTRY` names (`provider_os_record_id` is the record id it
looked up). The verdicts, the background reads and their cadence are `provider_record`'s,
with two differences: the record has no provider address in it, since one approved image
is approved for every provider, so it is read once per image however many providers boot
it; and an answer is held through failed reads for a day rather than an hour (below).

- **Staging (a registry is deployed): the record decides.** `verdicts.measurement` is
  this verdict — `pass` when the record is in force, `no_match` when it is not or when
  there is none (an image nobody approved, as an unlisted boot chain was), `unavailable`
  when the registry could not be read — and `ZG_GATEWAY_ATTEST_ENFORCE` refuses anything
  but `pass`, at quote verification, exactly where an unlisted boot chain was refused. An
  image seen for the first time is waited for (up to 15s), not refused for being new; the
  warmer pays that wait before a request does. The answer is held between reads, a pass
  is read again every 5 minutes, so a revocation takes effect within that plus the 5
  minutes a verified quote is reused; and a failed read keeps the last answer for up to
  **24 hours** (the compose check's hold is one), because this check is enforced: a
  revocation made while the registry cannot be read takes effect once it can.
  **Fail-closed past that**: if the registry chain cannot be read for longer, a provider
  whose quote is re-verified is refused — the check did not run, and enforce does not
  count that as a pass. A chain that stops producing blocks is not such an outage: its
  RPC still answers at the last finalized block. Nothing covers a **cold** gateway: one
  that starts while the registry cannot be read holds no answer and refuses every
  provider, so its warmer reports none ready and `/readyz` holds a blue/green cutover
  back; a restart in place has no such guard. The built-in allowlist is still compared, in warn mode,
  and reported only: `os_image` names the entry it matched, as a label beside a `pass`.
- **Mainnet (no registry yet): the allowlist decides**, as before, and this verdict is
  observed only — `no_baseline` on every provider until mainnet's registry is deployed.

Either way it is counted in `zg_gateway_provider_os_record_checks_total{verdict,list}`,
where `list` is what the allowlist said about the same quote (`pass`, `no_match`,
`no_baseline`), and a provider on which the two disagree — one `pass`, the other not — is
logged at warn, once per answer, naming which of them decides. It is never part of
`ZG_GATEWAY_PROVIDER_ENFORCE`: it is hop 3, and `ZG_GATEWAY_ATTEST_ENFORCE` is hop 3's
switch. Staging has records for `dstack-nvidia-0.5.15` and `dstack-0.6.5`, the two images
its providers run.

**`ZG_GATEWAY_PROVIDER_ENFORCE` makes the two a gate, together and only together**: the
runtime check says nothing about a provider that never swapped (`not_checked`), and only
the registry record judges what it booted, so a `not_checked` there passes only beside a
`provider_record` `pass`. Everything else refuses the candidate — `no_match`, and equally
`no_baseline` and `unavailable`. A build or compose seen for the first time is waited for
(up to 15s per request, while its provenance is fetched or the registry read) rather than
refused for being new; accepted releases
are judged once for the life of the process, so the wait is paid once per build, and the
warmer pays it before any request does. Refusals are counted in
`zg_gateway_provider_enforce_refusals_total{check}` and logged at warn; under enforce a
provider that would be refused is not counted ready by the warmer either, so it holds
back a blue/green cutover as an on-chain refusal does.

**It is on in staging** (`env/staging.env`), and **off in mainnet**, whose registry is not
deployed: enforcing there would refuse the whole fleet. Turn it on there once
`zg_gateway_provider_record_checks_total` shows `pass` for every provider being routed to
and `zg_gateway_runtime_release_checks_total` shows `pass` or `not_checked`, read off a
gateway with it off, the way on-chain enforce was decided, and the cleartext series below
are clean. The value comes from the encrypted environment, so where the key is set the
measured compose does not say whether the gate is on. Changing it takes a redeploy, and
adding or removing the key changes the app-compose, which then needs a `GATEWAY` record of
its own. That includes an older release deployed with the present `env/staging.env`.

**It covers the requests that are not sealed as well.**
A model outside `ZG_GATEWAY_SEAL_MODELS` goes to the router as it is and the router picks
the provider, so the gateway cannot skip a candidate there. Instead, with
`ZG_GATEWAY_WARM`, a sweep of its own verifies every provider the chain acknowledges, of
every service type, whether or not the router's catalog lists it:

- **Off, it only observes.** Each response is counted by the verdict on the provider in
  its `X-Provider`, in `zg_gateway_cleartext_provider_checks_total{verdict}`, and the list
  of providers that would be refused is logged at warn when it changes.
- **On, the refused providers are named to the router** in `X-0G-Provider-Block`, added to
  whatever the caller excluded; `0g/auto`'s model choice gets the same list. The router
  still picks among the rest and still falls back. A model with no provider left answers
  the router's 403 `provider_not_allowed`. The router takes 100 entries, so a caller
  whose own list leaves no room for these gets its 400 `invalid_provider_header`.

| Verdict | Meaning | Refused |
|---|---|---|
| `pass` | quote, on-chain signer, `provider_record` and `runtime_release` all pass | no |
| `no_record` | the registry has no record for the compose it booted | yes |
| `refuted` | a check went against it: signer, a record not in force, a build that is not a release | yes |
| `unverified` | its service was read from the chain, and it could not be verified; one that passed keeps its `pass` for 15 minutes first | yes |
| `supply_line` | the router's own API line, not a TEE deployment | no |
| `gpu_outside_tee` | an SPML provider, or a `standard` one, which only forwards: by its on-chain `verifiability` its model does not run in a TEE | no |
| `unknown` | the chain does not acknowledge it, or no sweep has read it from the chain yet | no |

**Nothing is refused before the first sweep that can read the chain completes**: until then
the gateway does not know who the providers are or which of them claim no TEE, and refusing
every unsealed request would take the supply lines down too. That takes some seconds after a
start, up to a minute or so while a provider does not answer for its quote. `/readyz` does
not wait for it: it is about the sealed sweep, which this one runs beside and never holds
up. Sealed requests are checked one by one and have no such gap.

**A refused provider is verified again every 30 seconds**, not only at the next sweep
(`ZG_GATEWAY_WARM`, 4 minutes), as long as the chain acknowledges it. So after a broker
upgrade its unsealed requests come back within about that of its new signer being
acknowledged, as its sealed ones do.

**What an outage does.** The router's catalog: nothing, this does not read it. The chain,
Intel's collateral or the registry: a provider that passed goes on passing for 15 minutes
after its last verification, then is `unverified`; one that was refused stays refused, and
a provider that claims no TEE stays one.

**It is a rule for the router, not a proof.** The router could ignore the header, and
`X-Provider` is its word. That is the trust a request that is not sealed already places in
it; a prompt that must reach only a verified provider has to be sealed. **Before turning
the switch on**, the `no_record`, `refuted` and `unverified` series must stay at zero, which
takes a record for every TEE provider, those of unsealed models included. Any that is left
is out of routing from then on, and a model it alone serves answers 403. Staging was turned
on with one such model, `qwen3.7-text-embedding`, whose only provider has no record.

Smoke-test after deploying — `scripts/smoke-gateway.sh` runs this check, along with
health, auth, sealed and streamed chat, passthrough and session stickiness, in one go
(`ZG_API_KEY=… scripts/smoke-gateway.sh --gateway <DOMAIN>`); by hand:

```sh
# the address the sealed request was pinned to
ADDR=$(curl -sSD - -o /dev/null -X POST "https://<DOMAIN>/v1/chat/completions" \
  -H "Authorization: Bearer $ZG_KEY" -H 'Content-Type: application/json' \
  -d '{"model":"…","messages":[{"role":"user","content":"hi"}]}' \
  | awk 'tolower($1)=="x-provider:"{print $2}' | tr -d '\r')

curl -s "https://<DOMAIN>/v1/providers/$ADDR/identity" | jq
# an address never used must 404
curl -sS -o /dev/null -w '%{http_code}\n' "https://<DOMAIN>/v1/providers/0x0000000000000000000000000000000000000000/identity"
```

Under enforce this smoke test is self-selecting, which changes how to read both of its
outcomes. The request completes only if some candidate cleared the allowlist, so the
address it returns necessarily reports `measurement: "pass"` — that is not evidence
about the rest of the fleet. And an **empty `ADDR`** (the completion itself failed) is
the shape a fleet problem takes here: no candidate the router offered was on a listed
image, rather than anything wrong with this endpoint. Tell the two apart from
`quote_verifications_total{result="error"}` and
`candidate_fallbacks_total{reason="materialize"}` rising together, and note there is no
"boot chain not in the allowlist" log line to look for — that one belongs to warn mode;
under enforce the refusal is a verification failure like any other.

## Model catalog (`e2ee` on `GET /v1/models`)

The router's model list passes through this gateway, and on the way the gateway
writes each entry's `e2ee` field from `ZG_GATEWAY_SEAL_MODELS`
(`client/cmd/gateway/catalogstamp.go`). Whatever the router put there is replaced
or removed, so the catalog cannot disagree with what this gateway seals, and each
side of a blue/green pair answers with its own list.

| `ZG_GATEWAY_SEAL_MODELS` | `e2ee` on an entry |
|---|---|
| empty (nothing sealed) | `none` |
| a model list | `required` for a listed id, `none` for the rest |
| a list with a `<service type>:*` entry | `required` for a listed id, **no field** for the rest |
| `*` | no field |

`0g/auto` and its tiers (`0g/auto-*`) never get the field: the gateway picks a concrete model
before it looks at the list. Ids match case-insensitively and exactly, before alias
resolution, in the default and the `?legacy=true` view alike.

**A `<service type>:*` entry decides routing only; it never makes the catalog say
`required`.** Whether it covers a model depends on the surface the request is sent
to, and the catalog entry's `type` is not the router's service type (`glm-5.3` is
`chat` in the legacy view), so the gateway does not guess. A model covered only by
such an entry is sealed but listed without `e2ee`, which clients read as not
encrypted. To have the catalog say a model is sealed, name it in the list.

**A catalog the gateway cannot rewrite is refused, not relayed.** The router is the
party this field keeps honest, so a 2xx in an encoding other than identity, a body
over 8 MiB, one that is not JSON or whose `data` is not a list, and any 3xx come back
as a 502 rather than with the router's own `e2ee` in them. The request is sent whole
and unconditional (no `Range`, no `If-*`); the response is always re-encoded, so a
repeated key or a case variant (`E2EE`, `ID`, `Data`) leaves only the gateway's
reading; and it carries `Cache-Control: no-cache` and no `ETag` / `Last-Modified` /
`Expires`, so no client keeps a stamped list past a change to the seal list. A
bare top-level array is stamped like `data`.

The field is a statement about this gateway's policy, not a receipt:
`X-0G-Encrypted-Transit-Status` on the response says what happened to a given
request. To check a deployment:

```bash
curl -s https://<DOMAIN>/v1/models | jq -c '.data[] | {id, e2ee}'
```

## Pin the image digest

> **Development phase:** the checked-in compose currently references the gateway
> as `ghcr.io/0gfoundation/0g-pc-e2ee-gateway:latest` so a fresh build is picked
> up on redeploy without editing the file. This intentionally **breaks the
> attestation guarantee below** and must be reverted to a digest pin before any
> attested / production deploy. dstack-ingress stays digest-pinned throughout.

`compose_hash` hashes the app-compose manifest, which embeds this compose file
verbatim, and the quote commits to it in `mr_config_id` — so a floating `:latest`
tag keeps the attestation identical while the
code underneath changes, and anyone who can push to the registry could swap the
binary inside an "attested" CVM undetectably. Every image is therefore pinned by
digest for production, and each has to be re-pinned deliberately on upgrade.

> **The gateway image appears on TWO service lines** — `gateway` and
> `cvm-identity`, which runs the `cvmid` binary out of the same artifact. Pinning
> by hand means editing **both**, to the **same** digest. Pinning only the gateway
> leaves `cvm-identity` floating on `:latest`, which is the exact hole this section
> exists to close — and in the container that runs as root with the guest-agent
> socket mounted. [Release (automated)](#release-automated) does both for you and
> refuses to publish a manifest with any gateway line still on a tag; prefer it to
> hand-editing.

```sh
# what :latest points at RIGHT NOW — compare it with the digest in the compose
# file to see whether the pin is still the current build (a difference is
# expected and fine; it just means the pin is older than the tag)
docker buildx imagetools inspect ghcr.io/0gfoundation/0g-pc-e2ee-gateway:latest

# after hand-editing: both gateway-image lines must carry the same digest and
# none may be on a tag
grep -nE '^\s*image:\s*ghcr\.io/0gfoundation/0g-pc-e2ee-gateway' deploy/phala/docker-compose.yml
```

Changing any digest changes `compose_hash`, which is the point: it is a new
deployment, and verifiers have to re-audit it. (`app_id` does not move — it is
assigned when the app is created and kept for its life; see
[blue-green.md](./blue-green.md).)

## Release (automated)

[`.github/workflows/release.yml`](../../.github/workflows/release.yml) (manual
`workflow_dispatch`) automates the pin step above and publishes the attested
artifact as a GitHub Release. It does **not** edit the checked-in compose: `main`
stays on `:latest` for development, and the digest-pinned manifest lives only on
the Release. That artifact — not any git tree — is the audit reference; the
authoritative record of what a CVM runs is still Phala's `app-compose.json` + the
quote (see "Verify"), and the Release is the convenience copy you compare against.

**Input** — `ref`: branch, tag, or commit SHA to release (default `main`).
Because every push to `main` publishes a per-commit `sha-<full-sha>` gateway
image, you can release **any** past main commit (e.g. `main~1` or an explicit
SHA), not just the tip. For a ref with no published image yet — a feature branch,
or a garbage-collected build — the workflow builds and pushes it first
(build-if-missing); an image that still exists is reused, never rebuilt (a rebuild
is not guaranteed bit-identical, so reuse preserves the original digest).

That covers every commit that was the head of a push to `main`, not every commit on
it: `docker.yml` runs once per push, so the earlier commits of a multi-commit push
(a rebase-merged PR) have no image. Build-if-missing then works **only for the head
of the ref the run is dispatched on**: the provenance it attests takes its commit
from the run (`github.sha`), not from the build, so building any other commit would
publish a permanent statement naming the wrong code. The run refuses instead. To
release such a commit, push a branch or tag at it and dispatch Release on that.

**What it does:**

1. Resolves `ref` to a full commit SHA and **checks the tree out at that commit**,
   so the pinned image and the compose come from the same commit (an old image
   paired with today's compose could carry mismatched env vars).
2. Resolves that commit's gateway image digest (`sha-<full-sha>` tag →
   `@sha256:…`), and **refuses to pin it unless its build provenance verifies**
   (below): built from that commit by `docker.yml` or `release.yml`, on a
   GitHub-hosted runner.
3. Generates `docker-compose.release.yml` by replacing **only** the gateway
   `image:` lines — both of them, `gateway` and `cvm-identity`, in one substitution
   so they cannot disagree — with the `@sha256:` pin; every other byte (env, ingress,
   prometheus) is identical to the compose at that commit, so the two cannot
   drift. A guard fails the run if the gateway is still on a floating tag.
4. Computes a version `release-YYYY.MM.DD.N` (UTC date; `N` auto-incremented from
   that day's existing releases/tags) and creates a GitHub Release at that commit
   with `docker-compose.release.yml` attached.

Deploy the attached asset to Phala; its bytes are what `app_id` attests. The tag
is intentionally **not** `v*`, so it does not retrigger `docker.yml`'s build
(which would produce a divergent digest). The per-commit `sha-` tag uses the full
40-char SHA (`type=sha,format=long` in `docker.yml`) so any input commit maps to
its image tag deterministically.

### Build provenance

The tag is only how the workflow finds a digest. A tag can be moved by anyone who
can push to the package, and the image's `org.opencontainers.image.revision` label is
whatever its builder wrote, so neither says which code an image is. What does is the
image's **SLSA build provenance**: `docker.yml` (every pushed image) and `release.yml`
(an image it builds) attest each digest with
[`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance).
The statement is signed with a short-lived certificate from the public-good Sigstore
instance, issued for the workflow run, logged in Rekor, and pushed next to the image
on GHCR. Check one:

```sh
gh attestation verify oci://ghcr.io/0gfoundation/0g-pc-e2ee-gateway@sha256:… \
  --repo 0gfoundation/0g-pc-e2ee --source-digest <commit> \
  --deny-self-hosted-runners --format json \
  | jq -r '.[].verificationResult.signature.certificate.buildSignerURI'
# https://github.com/0gfoundation/0g-pc-e2ee/.github/workflows/docker.yml@refs/heads/main
```

Read the signer from the certificate rather than passing `--signer-workflow`: gh
matches that flag as a prefix, so `…/workflows/doc` would accept `docker.yml` and
anything else that starts the same way.

What this proves: the digest was built by this repository's workflow, from that
commit, on a GitHub-hosted runner. What it still trusts: GitHub Actions to have run
the build it signed (the image is not reproducible, so nobody can rebuild it to the
same digest), and whoever can push to a branch to have pushed only reviewed code.
Images built before provenance was added (the gateway in `release-2026.12.03.1`,
`sha256:4f957153…`, among them) have none, and the release workflow will not pin one.

## Metrics (Prometheus)

The gateway exports Prometheus metrics, but **not on the public endpoint**. It
serves `/metrics` on a separate internal listener (`ZG_GATEWAY_METRICS_LISTEN`,
set to `0.0.0.0:9464` in the compose). That port is never published to the host
and dstack-ingress does not front it, so — like the gateway's `:8443` — it is
reachable only over the compose network. This keeps operational telemetry off the
same edge as the OpenAI API and avoids adding a side channel to the confidential
enclave.

Shipping the samples out follows the same shape other 0G services use — a
co-located Prometheus that scrapes locally and `remote_write`s to a central
store — but in **agent mode**:

- A `prometheus-agent` container (`prom/prometheus --enable-feature=agent`)
  scrapes `gateway:9464` over the compose network and `remote_write`s to your
  central Prometheus (or any `remote_write`-compatible store). Agent mode keeps
  no local TSDB and no query API — this CVM is ephemeral; the durable copy lives
  in the remote store. A self-hosted Prometheus receiving `remote_write` must run
  with `--web.enable-remote-write-receiver`.
- The agent also **self-scrapes**, so `remote_write` health (queue length, send
  failures) is visible even though the CVM has no local query API — important
  because an outbound break inside the enclave is otherwise hard to see.

### Telling replicas apart

Running more than one CVM per side requires this; it is not a nicety. Replicas of
one `app_id` are identical CVMs running identical Prometheus agents, so their
external labels (`service`, `env`) and target labels (`gateway:9464`,
`localhost:9090`) are identical too — without a per-CVM label they write the
**same series** to the shared store and the samples collide. `app_id` additionally
separates a blue side from a green one, which `env` cannot.

Nothing inside a CVM can work its identity out for itself: the answer lives behind
the dstack guest-agent socket, and compose interpolation happens at deploy time,
before the runtime has assigned one. So a small init container,
**`cvm-identity`**, does it once at boot and exits:

```
cvm-identity ──/var/run/dstack.sock──▶ guest agent (Info)
     │
     ├─▶ /run/identity/identity.json          ──▶ gateway    (log fields + X-0G-Gateway-Instance)
     ├─▶ /run/identity/sd/gateway.json        ─┐
     └─▶ /run/identity/sd/prom-agent.json     ─┴▶ prom agent (file_sd target labels, one per job)
```

Both consumers mount the `identity` volume **read-only** and reach the guest agent
not at all. That is deliberate: the agent also derives keys and issues quotes, so
the container that holds user prompts for the life of the CVM should not be able
to reach it. `cvm-identity` runs from the **same image** as the gateway (different
`entrypoint`), so the compose gains no second digest to pin.

To be precise about what that does and does not buy: **`dstack-ingress` also mounts
this socket, and always has** — it needs it for the cert binding that the whole
attestation story rests on ([Verify](#verify)). So the socket is not exclusive to
`cvm-identity`, and this scheme does not make it so. What it does is keep the
socket off the **gateway**, and add no new long-lived holder: `cvm-identity` makes
one call and exits.

**Both** jobs get the labels the same way — as **target labels**, from their own
`file_sd` document. Nothing is labelled exporter-side, and each job needs its own
file (two jobs pointing at one document would each discover the other's target).

That uniformity is required, not tidiness. Prometheus synthesises `up`,
`scrape_duration_seconds`, `scrape_samples_scraped`,
`scrape_samples_post_metric_relabeling` and `scrape_series_added` from **target
labels alone** — they never pass through the scraped process — so a label an
exporter stamps on its own series cannot reach them. `up` is the extreme case: it
exists precisely when the exposition could *not* be read. Leaving a job on
`static_configs` would therefore leave all five byte-identical between two
replicas, putting the collision on the signal you would most want to alert on per
replica. (`client_golang` says the same thing about its own API: `WrapRegistererWith`
"should not be used to add fixed labels to all metrics exposed".)

Prometheus watches the `file_sd` paths and reloads on change, so no restart is
involved — that is what lets a container that has already exited supply them.

Failure behaviour:

- **Guest agent unreachable** → `cvm-identity` exits **0** having written both
  file_sd documents with their targets but no labels, and no identity file. Both
  jobs are still scraped, just unattributed; the gateway logs
  `dstack identity unavailable` at WARN, serves normally, and sends no
  `X-0G-Gateway-Instance`. A telemetry dimension is lost; nothing else is. Grep
  for that line after a deploy if a replica's metrics turn up unlabelled.
- **Volume not writable** → `cvm-identity` exits **non-zero**, and because both
  consumers gate on `service_completed_successfully` the app does not come up.
  That is intentional: it means the compose is wrong, and blue/green will simply
  never cut traffic to a side that never became healthy.

To attribute a *specific request* to a replica, read **`X-0G-Gateway-Instance`**
off the response. The gateway sets it unconditionally whenever it knows its own
id — the same convention as a CDN's `X-Served-By` — so it is there during an
incident without anyone having to have turned it on first. There is no switch:
the setting would have lived in the encrypted environment, so flipping it means
restarting the deployment, and a knob that is off exactly when you want it is
worse than a decision. What it discloses is the fleet shape; the id itself is
already public, since the platform routes to it by name at
`<instance_id>-443s.<PLATFORM_BASE>`.

To measure how traffic *distributes* across replicas, don't use the header —
query the metrics, which carry the same dimension and need no client-side
plumbing:

```promql
sum by (instance_id) (rate(zg_gateway_http_requests_total[5m]))
```

Note that selection happens per TCP connection, so a keep-alive client sees one
replica no matter how many requests it sends; see `blue-green.md`
"Scaling one side".

### Configuring remote_write

You pass three values, not a hand-built config:

| Variable | Secret? | Example |
|---|---|---|
| `ZG_PROM_REMOTE_WRITE_URL` | no | `https://prometheus.example.com/api/v1/write` |
| `ZG_PROM_REMOTE_WRITE_USERNAME` | no | `0g-pc-gateway` |
| `ZG_PROM_REMOTE_WRITE_PASSWORD` | **yes** | — |
| `ZG_PROM_ENV` | no | `staging` / `testnet` / `mainnet` |

Set all four in the CVM's **encrypted environment** — the Phala env file, the
same channel as `CLOUDFLARE_API_TOKEN` — and list them in the app's
`allowed_envs`, or dstack drops them.

`ZG_PROM_ENV` becomes an `env` label stamped on every series (alongside a fixed
`service=0g-pc-gateway`), so when staging and mainnet remote_write into the **same
store** their metrics stay distinguishable — the dashboard filters on it. Set it
per environment (`staging` in the staging env file, `mainnet` in the other); a
missing value fails the deploy loudly (`:?`), but note it is not validated against
the two names, so a typo yields a wrong-but-accepted label. Only `${VAR}` *references* live in the
measured compose text, never the values, so nothing sensitive enters the
attestation.

Prometheus does not expand env vars in its own config, so `agent.yml` is a
compose **`config`** whose `remote_write` url/username/password are `${VAR}` —
interpolated by **compose** from the env file when it renders, then mounted
read-only (0444, so the agent's `nobody` user can read it). No init container and
no docker `secret`: Phala's env injection is already encrypted to the enclave,
and the rendered password only ever lives inside this single-tenant CVM's own
config — adequate for a write-only metrics credential. (A docker `secret` would
only narrow in-CVM exposure — keep the value out of the container env and out of
the config file — which is not worth an extra compose dependency here.)

Scrape targets use docker **service names** on the compose network: `gateway:9464`
for the app and `localhost:9090` for the agent's own metrics.

> This uses top-level `configs:`, standard in Docker Compose / recent dstack. If
> your runtime rejects it, render `agent.yml` with a small init container instead
> (write it from the same env vars to a shared volume before the agent starts).
> A password containing YAML-special characters (`"` or `\`) also wants the
> init-container form (or a `password_file`) rather than the inline value.

### Metric hygiene

Labels are deliberately low-cardinality and content-free (route templates, HTTP
methods, status codes, fixed outcome enums) — the same redaction discipline the
access log keeps, so metrics never leak the plaintext the E2EE seal protects. See
[`client/metrics`](../../client/metrics) for the full metric set (HTTP RED,
completion outcome by source/stage, E2EE open failures, §8 response-signature
verification failures, quote verify latency, quote/collateral cache hit ratios,
and warmer liveness).

## Notes

- **Secrets.** The Cloudflare token and the `remote_write` password (see Metrics)
  are the secrets to supply, but the `cert-data` volume holds material just as
  sensitive — the TLS private key and the ACME account key. It never leaves the
  CVM; do not snapshot or export it. The `evidences` volume is public by design.
- **Attestation** comes entirely from dstack-ingress's evidence bundle — it *produces*
  every byte of it, including the quote; the gateway only *serves* the finished bundle
  over HTTP (see [Public evidence bundle](#public-evidence-bundle-evidences), and note
  that a self-authenticating bundle does not trust whoever transports it). The gateway
  emits no quote of its own and signs no responses of its own: its `app_id`-covered
  image is already attested by the ingress cert-binding quote, and inference
  authenticity rides each provider's own SPEC §8 signature (verified via
  `ZG_GATEWAY_VERIFY_RESPONSES`). See
  [`cloud-gateway.md`](../../docs/design/cloud-gateway.md) §6.
- The gateway holds no pinned provider key: it routes per request and derives
  each provider's enc key + signer from the broker. The router base URL is
  `${ZG_GATEWAY_ROUTER_URL:-https://router-api-cloud.0g.ai}` — unset it (production) to
  use the 0G production router, or inject `ZG_GATEWAY_ROUTER_URL` via the CVM's
  **encrypted environment** (staging) to point at a different router. The
  variable must be listed in the app's `allowed_envs` for the override to reach
  the container. Since the *measured* text is the `${…}` form, staging and
  production share `app_id`; that is safe only because the router is untrusted by
  construction (see the provider-verification note below).
- **The 0G network** providers are grounded against (hop 5) is
  `${ZG_GATEWAY_NETWORK:-mainnet}`: unset for mainnet, `testnet` in the encrypted
  environment for a testnet gateway (listed in `allowed_envs`, like every override
  here). Pair it with a router on the same network (`ZG_GATEWAY_ROUTER_URL`). The
  value is a NAME, and that is deliberate: each network is an RPC endpoint and an
  InferenceServing contract compiled into the gateway (`client/chain/network.go`).
  Unlike the router, the chain is trusted — it decides which signer each provider is
  held to — and the encrypted environment is confidential but not authenticated, so
  whoever can replace it can at most choose the other real network, never an endpoint
  of their own. The gateway reports the one it is on (`chain` in
  `/v1/gateway/identity`) and `pcverify -gateway` fails a run where it is not
  `-expect-network` (default `mainnet`). `ZG_GATEWAY_CHAIN_RPC_URL` and
  `ZG_GATEWAY_SERVING_CONTRACT` still exist as flags for local runs, and a test keeps
  them out of this compose.

  > ⚠️ **Never point this at `router-api.0g.ai`.** That is the *public entry* —
  > after the global-entry cutover it resolves to this gateway, so the gateway
  > would proxy to itself: every passthrough request and every route-preview
  > re-enters the front door and recurses until sockets or the in-flight limiter
  > run out. The failure is invisible from outside (it all happens inside the
  > deployment's own TLS) and it applies to the staging override too, not just the
  > default. `router-api-cloud.0g.ai` is the router's own name, which reaches it
  > directly.
  >
  > Verify the name before a cutover the same way a client would: it must answer
  > with the **router's** `GET /v1/health`, not the gateway's. If it answers the
  > gateway's, the DNS record or the Cloud Run domain mapping is pointing at the
  > wrong service and the loop above is exactly what you will get.
- **Browser origins (CORS).** The gateway answers cross-origin browser calls only
  from the origins in `ZG_GATEWAY_ALLOWED_ORIGINS`, whose compose default is the 0G
  first-party app origins — a page allowed to call the router directly can point its
  base URL at this gateway instead — and deliberately *not* every origin the router
  accepts, since its list also carries third-party-hosted preview/deploy origins
  that do not get to drive sealed inference through an enclave by default. The list is
  spelled out in the measured compose text on purpose (which web origins may drive
  sealed inference through the enclave is trust-relevant, so `app_id` should commit
  to it), and the `${…}` form still lets an **encrypted-environment** override win
  at boot, provided the variable is listed in `allowed_envs`. Patterns are exact
  origins, a leading `*.` wildcard (`https://*.0g.ai` — subdomains only, never the
  apex, which must be listed separately), or `*` for any; an empty value allows no
  origin and turns browser access off, and a malformed pattern (a trailing slash, a
  missing scheme) fails the boot rather than silently blocking the app it was meant
  to allow. Non-browser callers (SDKs, server-side code, `curl`) send no `Origin`
  header and are unaffected by any of this. The default carries two `localhost`
  ports as development conveniences — drop them via the override on a deployment
  that does not need dev hosts reaching this enclave.
- **Provider verification** is on and enforced at every hop it covers. Each provider's TDX
  quote is DCAP-verified (`ZG_GATEWAY_ATTEST`), its quote-bound signer is
  cross-checked against the on-chain `teeSignerAddress` and skipped if the registry
  does not vouch for it (`ZG_GATEWAY_ONCHAIN`, `ZG_GATEWAY_ONCHAIN_ENFORCE`), and each
  response's §8 TEE signature is verified
  fail-closed against that signer (`ZG_GATEWAY_VERIFY_RESPONSES`). A background
  warmer (`ZG_GATEWAY_WARM`) pre-verifies quotes so requests hit a warm cache, and is
  also the only source of the **response binding** decision (`ZG_GATEWAY_RESP_BIND`,
  on by default, SPEC §7.6): a provider whose quote at its on-chain URL advertises
  `"e2ee_features": ["resp-bind"]` gets requests whose response the router cannot
  substitute, refused at the first frame rather than after the stream.
  The **boot-chain** check (hop 3) is **enforced** (`ZG_GATEWAY_ATTEST_ENFORCE`): a
  provider whose boot chain is not in the allowlist is refused rather than warned about,
  and the request falls back to the next candidate — with a single provider registered
  there is none, so it fails. What approves an image depends on the environment. On
  staging, which has a registry deployed, it is a `PROVIDER_OS_IMAGE` record in force
  (`verdicts.provider_os_record` above): approving a new image is publishing its record
  in 0g-pc-trust (`registry/staging/provider-os-image/`), with no gateway build, and the
  allowlist below is reported only. On mainnet, which has none yet, it is the allowlist
  `client/evidence/brokerimages.json`, embedded, one entry per audited OS image. Both
  compare MRTD + RTMR1 + RTMR2 rather than all five registers, so an approval pins one
  image rather than one CVM. Three things follow from enforcing the allowlist, and they
  are the whole operational cost of this switch on mainnet (on staging the first is
  replaced by the record, and the other two hold as written):

  - **The allowlist travels with the build, not with the compose.** The startup log line
    names the entries the running image carries; read it after every deploy, because an
    enforcing gateway on a build carrying the wrong entries refuses the entire fleet.
  - **Check the fleet before each rollout, not once.** A provider that moves to a new
    guest-OS release is refused until an entry for that release is computed and shipped
    in a new gateway build — see "When a PROVIDER upgrades its broker" below, whose
    step 1 is now load-bearing rather than advisory. `pcverify -provider <address>`
    answers it per provider (an unlisted provider is a FAIL, exit 1). Note that the
    running gateway answers it only *while enforce is off*: in warn mode
    `GET /v1/providers/{address}/identity` reports `verdicts.measurement: "no_match"`
    for exactly the providers enforce would refuse, whereas under enforce those
    providers have no record at all and the endpoint 404s — a refused candidate is not
    a verified one. So a survey taken from an enforcing gateway shows a clean fleet
    whether or not the fleet is clean; take it from a warn-mode gateway, or from
    `pcverify`.
  - **`quote_measurement_untrusted_total` stops counting.** Under enforce an unlisted
    image never reaches the warn path — it becomes a quote-verification failure instead,
    so watch `quote_verifications_total{result="error"}` and `warmer_ready_providers`
    for refusals. That counter sitting at zero is the switch working, not the fleet
    converging.

  To ride out a fleet that has drifted, set `ZG_GATEWAY_ATTEST_ENFORCE=false` and
  redeploy: the verification stays, only the verdict softens.

  The **on-chain signer** check (trust-chain hop 5) is now enforced too
  (`ZG_GATEWAY_ONCHAIN_ENFORCE`): a provider whose acknowledged `teeSignerAddress` is
  missing, unacknowledged, or disagrees with its quote-bound signer is skipped rather
  than warned about, and the request falls back to the next candidate. Like the other
  verification settings it is part of the measured compose text, so each environment
  picks it up on its next redeploy and there is no per-environment override: enabling it
  for staging alone is not a thing this file can express. Two things to know before a
  rollout:

  - **The fleet needs a provider to spare.** The fallback is what makes a refusal a
    degradation rather than an outage; with a single provider registered there is no
    next candidate. Read `zg_gateway_warmer_ready_providers` for the environment you
    are about to redeploy, filtered to *that* `env` label — the dashboard's default
    view spans both, and the gauge is a `min`, so it otherwise reports whichever
    environment has fewer rather than the one you are changing.
  - **A chain-RPC outage is now refused traffic.** A lookup that fails outright is
    fail-closed with no opt-out, so enforce means the chain was actually read rather
    than merely consulted. A blip does not get that far — `eth_call` retries, the
    reading is cached 5m, the warmer refreshes ahead of expiry, and a 30m grace window
    serves the last known-good value, giving ~35m of usable life after the last
    successful read — but a sustained outage costs requests, and the lever for riding
    one out is setting this back to `false` and redeploying.

    Note the grace window can only ever *confirm* a signer, never condemn one, so
    lengthening it (`onchainCacheGrace`, a constant in
    `client/cmd/internal/proxycli`) buys outage tolerance without widening what a
    cached reading may decide. Nothing protects a **cold** cache, though: a gateway
    that boots into a chain outage has no entry to fall back on, every lookup fails,
    and under enforce that leaves `warmer_ready_providers` at zero — which is what
    `/readyz` gates the blue/green cutover on, so enforce couples a cutover to the
    chain RPC being reachable.

  `onchain_grounding_total` is the counter to watch, before a rollout and after: every
  outcome other than `ok`/`ok_stale` is now a skipped candidate. The negatives are
  counted apart because they need different responses — `mismatch`/`not_acknowledged`
  are verdicts about the provider and are what enforce is for, while `lookup_failed` is
  our own chain RPC. `gpu_outside_tee` is an SPML or `standard` provider, skipped by
  design: nothing is wrong with it, but the router offers it for a model this gateway
  seals. It is excluded from the previews that follow, so that it does not take a TEE
  provider's place; a model with such providers only counts as one without encryption, so
  a caller that sent `X-0G-Encrypted-Transit: preferred` is served in the clear, but only
  once the router has said that it has no other provider. Any other answer fails the
  request. `0g/auto` passes over such a model for a request that must be sealed. A 30s cooldown after a failed lookup keeps an ongoing outage from
  costing every request the retry budget, so watch `lookup_failed` together with
  `warmer_signer_refreshes_total{result="failed"}` — the warmer's read is forced past
  the cache and the grace window, which makes it the leading indicator of the two.

  A provider is never rejected on a stale or cached reading without a live re-read
  first, so a broker upgrade rotating its signer does not read as an attack (see
  `trust-chain.md`, "What hop 5 concludes, and what it does not"). It does, however,
  drop that provider for the gap between its enclave coming up with a new signer and
  the registry re-acknowledging it — the routine cost of this switch, and the reason
  the fleet needs a spare candidate.

  Read a `mismatch` together with the log line beside it rather than on its own: the
  counter cannot say whether the recovery re-verification ran, and only a mismatch that
  survived one is an accusation. The three are logged apart — "could not re-verify … the
  mismatch stands on the cached quote" (throttled or the quote fetch failed), "the cached
  quote had rotated" (benign, and it resolves), and "the quote signer had not rotated and
  the mismatch stands" (live quote, live chain read, still disagreeing).

  Response signatures are always fail-closed.
- If the gateway container is recreated with a new address, restart
  dstack-ingress too — HAProxy resolves the backend name once, at startup.
- **Zero-downtime upgrades.** Each side is its own app with its own `app_id`,
  assigned when that app is created (see [blue-green.md](./blue-green.md)); a new
  gateway image on its own does not produce one. To roll one out without downtime
  and with instant rollback, run
  the old and new builds as two sides and flip a single DNS pointer between them
  — see [`blue-green.md`](./blue-green.md) and [`switch.sh`](./switch.sh).
- **When a PROVIDER upgrades its broker**, expect a brief window where that
  provider is skipped, and order the rollout to keep it brief. A broker upgrade
  rotates the provider's `enc_pub` and `signer_addr` together and changes its
  measurement, while the on-chain registry has room for exactly one
  `teeSignerAddress` — so it cannot mark old and new both valid, and the chain and
  the quote necessarily disagree for a moment in whichever order the provider does
  it (`trust-chain.md`, "What is *not* in the trust chain"). The gateway narrows
  that window by re-reading live rather than ruling on a cached value, and cannot
  close it. So:
  1. **Approve the OS image before the rollout — but only if it changes.**
     `attest.BootChain` covers the guest OS, not the application, so a broker upgrade
     that reuses the same image needs no new approval: it moves `compose_hash`, `enc_pub`
     and `signer_addr`, none of which hop 3 compares. A CVM moved to a NEW guest-OS
     release does need one first — on staging a `PROVIDER_OS_IMAGE` record, published
     from 0g-pc-trust's `registry/staging/provider-os-image/` and in force (past its
     timelock); on mainnet an entry computed per `client/evidence/brokerimages.json` and
     shipped in a new gateway build. With `ZG_GATEWAY_ATTEST_ENFORCE` on, a broker that
     boots an unapproved release is refused outright, so this step is a prerequisite of
     the rollout rather than a note about it.
  2. **Admit the new compose before the rollout, wherever provider enforce is on**
     (staging). A broker upgrade changes `compose_hash`, so it needs a `PROVIDER_COMPOSE`
     record of its own, published from 0g-pc-trust's `registry/<environment>/provider/`
     and in force (past its timelock). Without one the provider is refused, for sealed
     and unsealed requests, however well the rest of the upgrade went. Staging's
     providers are mainnet's, so this holds for an upgrade done for mainnet too.
  3. **Keep the on-chain acknowledgement close to the roll** — the gap between the
     two is the window.
  4. **Expect the provider to be skipped during it.** With several providers
     registered, candidate fallback covers it; **a single-provider deployment has
     no fallback**, so there the window is user-visible and wants scheduling.
