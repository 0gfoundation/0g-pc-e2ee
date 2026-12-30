# Blue/green deployment for the cloud-TEE gateway

How to run two gateway CVMs side by side and cut traffic between them with zero
downtime and instant rollback. Read [`README.md`](./README.md) first — this
document assumes its record model, how a deployment is named (`app_id`) and
measured (`compose_hash`), and the Let's Encrypt notes.

## Why blue/green here is a DNS pointer flip, not a load-balancer weight

A dstack `app_id` is 20 bytes (40 hex, not 64) and is assigned when the app is
**created**: `dstack-util` derives it as `truncate(compose_hash, 20)` only when
nothing else assigned one (system_setup.rs `if instance_info.app_id.is_empty()`),
and then it is persisted for the app's life. Creating a **new app** therefore gets
a new `app_id`, whether or not its compose differs from anything already
deployed; **upgrading** an existing app in place does not — it moves
`compose_hash` under the same `app_id`. Each blue/green side is a separately
created, separately attested app, and that alone is what gives the two sides
distinct `app_id`s to point DNS at.

> **So never upgrade a side in place to make it "the new side".** It keeps its
> `app_id`, so the switch record still names it and the platform spreads traffic
> across both CVMs of that id instead of holding the old side steady — a silent
> half-cutover with no record left to flip back.

That single fact shapes everything:

- **dstack only spreads traffic *within one `app_id`*.** Add N instances under
  one `app_id` and dstack's gateway picks among them per connection ("when
  using the app ID, the load balancer selects one of the available instances" —
  though the selection is a connect race, not round-robin; see
  [Scaling one side](#scaling-one-side-replicas)). That is horizontal scaling /
  HA, and it is **orthogonal** to releases.
- **Two CVMs created as separate *apps* are two unrelated apps** — distinct
  `app_id`s whatever their compose says (see the note below; a CVM created
  *under an existing* `app_id` is the other case, an instance of that app).
  dstack will not blend traffic
  across them, so a release cannot be a weighted canary at this layer. It is an
  **all-or-nothing flip** of one record: `_dstack-app-address.<DOMAIN>`, the TXT
  the dstack gateway reads to learn which `app_id` owns the domain.

So "blue" and "green" are two CVMs with two `app_id`s, both serving `<DOMAIN>`,
and releasing = repointing `_dstack-app-address.<DOMAIN>` from one to the other.
[`switch.sh`](./switch.sh) does that flip safely.

> **What actually sets `app_id` — creating the CVM, not the compose text.** Under
> a KMS key provider (which is what Phala Cloud runs) dstack assigns an app its id
> when the app is **created**, and keeps it for the app's life; the fallback
> derivation `truncate(compose_hash, 20)` runs only when nothing assigned one,
> which is the local-key-provider case, not ours. On Phala Cloud the id is the KMS
> app's contract address — in a CVM's info dump `app_id` and `contract_address`
> are the same value, and neither is a prefix of `compose_hash`.
>
> Which of the two a new CVM gets is decided at creation, by whether the VMM call
> carries an `app_id` (`vmm_rpc.proto`: "*optional* … if provided, and KMS is
> enabled, it assumes the app is upgraded from given app_id"):
>
> | creating a CVM | result |
> |---|---|
> | **without** an `app_id` | a **new app** — its own `app_id`, whatever the compose says |
> | **with** an existing `app_id` | another **instance of that app** — same `app_id`; this is what an upgrade and [Scaling one side](#scaling-one-side-replicas) do |
>
> So **each side must be created as its own app**, and then the two have distinct
> `app_id`s and the traffic switch can always select between them. The live staging
> pair is the proof: both sides run the *same* gateway image digest — the field
> this note used to call the only thing distinguishing them — yet
>
> ```
> side a  app_id 544ae2f3…  compose_hash e5a80e02…
> side b  app_id 08f84bba…  compose_hash dd79782d…
> ```
>
> Nothing here requires the sides to be different builds. Running the same image
> on both is fine — for rehearsing the flow, or for sitting on a released build
> while the standby is rebuilt — and it does **not** collapse them into one app.
> (What `compose_hash` still governs is the *measurement*: it is what
> `mr_config_id` commits to, so it does distinguish the two sides' quotes.)
>
> `DOMAIN`, `DELEGATION_ZONE`, `ZG_GATEWAY_ROUTER_URL` and friends are `${...}`
> placeholders injected from the CVM's encrypted env at boot, so their *values*
> never reach `compose_hash` — but the **`allowed_envs` list is part of the
> measured app-compose**, and Phala Cloud generates that list from the keys you
> actually enter. Two consequences worth keeping identical on both sides, now for
> operational reasons rather than identity ones: a key you never enter is a key
> the container can never receive, and a list that drifts makes the two sides'
> measured config differ for no reason anyone can explain later. Enter
> `DNS_SETUP_MODE` on **both** sides always (it must be `print`, see below).
> `ACME_STAGING` is needed only if you ever want to flip a running side to the
> staging CA *in place*; since every change here is a new side anyway, it can be
> left out and added on the deploy that needs it. [`deploy-side.sh`](./deploy-side.sh)
> (and the workflow that runs it) fixes the key set in code, so the two sides'
> lists cannot drift.

> **No percentage canary.** If you need gradual rollout, it has to be a *replica*
> story (same `app_id`, more instances) or a second layer you build yourself.
> The mechanism here gives fast atomic cutover + fast rollback, not 5%/50%/100%.

## Releasing a new build (fast path)

The common case, with side a live and releasing a new build as side b. `switch.env`
holds the token ([One-time setup](#one-time-setup)); details are in the sections
below.

```sh
                             # 0. the release's GATEWAY record is in force in the registry
                             #    (once per release and env key list; see below)
./switch.sh acme b           # 1. aim the issuance switch at side b FIRST
./deploy-side.sh b ...       # 2. deploy side b — a NEW app (=> its own app_id),
                             #    DELEGATION_ZONE=b.integratenetwork.work, DNS_SETUP_MODE=print
./switch.sh switch b         # 3. probe b's /readyz directly, flip traffic, confirm b is
                             #    really serving (cert changed) + /healthz; auto-rollback otherwise
phala cvm delete <side a>    # 4. once b is confirmed live, retire a to free resources
```

From GitHub instead: **Phala deploy** does steps 1–2 and **DNS switch** step 3
([Deploying a side from GitHub Actions](#deploying-a-side-from-github-actions)).
Step 0 is a dry run of **Phala deploy** and a merged pull request in 0g-pc-trust
([Publish the gateway record first](#publish-the-gateway-record-first)); without it
step 2 is refused before anything is created.
Step 4 may wait until the next release — keeping a around makes `rollback`
instant — but `deploy-side.sh` refuses to create a side whose previous CVM still
exists, so it has to be gone before that side is deployed again.

Step 3 checks side b's **readiness** (on the cluster b publishes — see
[Where each side's cluster comes from](#where-each-sides-cluster-comes-from))
before the flip — can it actually serve, not just is it listening — so a b that
cannot verify any provider is rejected instead of briefly taking traffic. Allow it
time: a cold side must finish its first warmer sweep, which is why the probe window
is minutes (see
[Health-checking the standby](#health-checking-the-standby-side)).

> **About the certificate (step 1).** Side b serves the same `router-api.0g.ai`
> and needs its own cert for it. **Side b's own dstack-ingress issues that cert on
> first boot** (the key is generated in-enclave); `acme b` does not issue anything
> — it just points `_acme-challenge.router-api.0g.ai` at b's sub-zone so b's
> ACME dns-01 challenge can validate. Aim it there **before** deploying b, so b
> issues cleanly on first boot instead of failing in a retry loop against a
> challenge record still pointed at a (which burns the 5-failed-validations-per-hour
> budget — shared per hostname, so it can block a too — or trips
> `DNS_SETUP_TIMEOUT` and restarts b without a cert). `switch b` moves issuance to
> b as well, so the live side always ends up owning renewal. See
> [Certificates](#certificates-the-issuance-switch-and-rate-limits) for the rare
> case where you stage b for days before cutting over.
>
> Don't run step 4 until you've confirmed b — while a is alive, `./switch.sh
> rollback` is an instant undo.

> **Standing a name up for the first time: use `--no-verify` on step 3.** The fast
> path above assumes the served name already CNAMEs into the delegation zone, so
> flipping the switch changes what that name serves and the post-switch
> health-check means something. It does not yet on a name whose public CNAME still
> points at the old origin: the check reaches the OLD origin no matter which side
> the switch points at, so it cannot fail correctly — and cannot pass correctly
> either, since a pass would only say the old origin is up. Worse, `switch` treats
> the failure as a bad cutover and auto-rolls-back when there is a previous side.
>
> `HEALTH_PATH` is worth a look at the same time: it defaults to `/healthz`, which
> every gateway serves, but the origin behind the name may not. Ours answered
> `404` there, so the pre-cutover verify failed on the path rather than on
> anything real. Once the name points here, the default is correct again — the
> gateway is what answers it.

## The record architecture

The served zone (`0g.ai`) is operator-delegated and we hold no token for it, so
**nothing in this scheme edits `0g.ai`** — its three CNAMEs already point into
the delegation zone and never move again. Everything happens in the delegation
zone (`integratenetwork.work`), which the deploy token controls. Each side runs
in its own delegation **sub-zone** so the records each CVM auto-manages never
collide with the other side's:

```
① served zone 0g.ai — static, set once, NEVER touched again:
     router-api.0g.ai                      CNAME → router-api.0g.ai.integratenetwork.work
     _dstack-app-address.router-api.0g.ai  CNAME → _dstack-app-address.router-api.0g.ai.integratenetwork.work
     _acme-challenge.router-api.0g.ai      CNAME → _acme-challenge.router-api.0g.ai.integratenetwork.work

② delegation zone integratenetwork.work — the SWITCH LAYER (switch.sh owns these):
     router-api.0g.ai.integratenetwork.work                     CNAME → gw.<live side's cluster> ← serving alias
     _dstack-app-address.router-api.0g.ai.integratenetwork.work CNAME → …a… | …b… (| …c…)    ← ★ traffic switch
     _acme-challenge.router-api.0g.ai.integratenetwork.work     CNAME → …a… | …b… (| …c…)    ← issuance switch

③ delegation zone — PER-SIDE, each CVM's dstack-ingress writes ITS OWN:
     side a (DELEGATION_ZONE=a.integratenetwork.work):
       _dstack-app-address.router-api.0g.ai.a.integratenetwork.work  TXT = <app_id_a>:443
       _acme-challenge.router-api.0g.ai.a.integratenetwork.work      TXT = <acme token, during issuance>
       router-api.0g.ai.a.integratenetwork.work                      CNAME → <that side's GATEWAY_DOMAIN>   ← written, never read
     side b (DELEGATION_ZONE=b.integratenetwork.work):
       _dstack-app-address.router-api.0g.ai.b.integratenetwork.work  TXT = <app_id_b>:443
       _acme-challenge.router-api.0g.ai.b.integratenetwork.work      TXT = <acme token, during issuance>
       router-api.0g.ai.b.integratenetwork.work                      CNAME → <that side's GATEWAY_DOMAIN>   ← written, never read
     side c, the optional cold standby (DELEGATION_ZONE=c.integratenetwork.work): the same three records
       — see Cross-cluster fallback
```

A client connecting to `router-api.0g.ai` resolves ① → ② → ③, so the dstack
gateway reads whichever `app_id` the **traffic switch** (②) currently points at,
and routes L4 to that CVM, where its dstack-ingress terminates TLS with its own
Let's Encrypt cert for `router-api.0g.ai`.

The whole cutover is that **one CNAME** in ② — `switch.sh switch a|b` repoints it
at the chosen side's per-side record; everything else is fixed. Solid = the live
path, dashed = the alternate the flip selects:

```mermaid
flowchart TD
    C(["client<br/>https://router-api.0g.ai"]) --> GW
    GW{{"dstack gateway (L4 passthrough)<br/>routes by app_id read from _dstack-app-address"}}

    subgraph Z0 ["0g.ai served zone (set once, never touched)"]
        R0["_dstack-app-address.router-api.0g.ai<br/>CNAME to base (fixed)"]
    end

    subgraph ZD ["integratenetwork.work delegation zone (your token, switch.sh)"]
        SW["★ TRAFFIC SWITCH<br/>_dstack-app-address (base)<br/>CNAME to .a or .b, switch.sh flips this"]
        TA["side a record<br/>...a.integratenetwork.work<br/>TXT = app_id_a:443"]
        TB["side b record<br/>...b.integratenetwork.work<br/>TXT = app_id_b:443"]
    end

    GW --> R0 --> SW
    SW ==>|"now: points at .a (live)"| TA
    SW -.->|"switch b: repoint to .b"| TB
    TA ==> CA[["CVM A (blue)<br/>ingress + gateway, own cert"]]
    TB -.-> CB[["CVM B (green)<br/>ingress + gateway, own cert"]]

    classDef sw fill:#fde68a,stroke:#b45309,color:#000,stroke-width:2px
    classDef live stroke:#15803d,stroke-width:2px
    class SW sw
    class CA,TA live
```

**Why sub-zones need no extra token.** dstack-ingress's Cloudflare provider
resolves the **longest parent zone** the token can see, so
`DELEGATION_ZONE=a.integratenetwork.work` is written into the real
`integratenetwork.work` zone — `a.` / `b.` are just record-name prefixes, not
Cloudflare zones. One token scoped to `integratenetwork.work` covers both sides
*and* the switch layer.

**What actually moves on a release.** Only the **traffic switch** (② line 2).
The **issuance switch** moves only when a side needs to obtain/renew its cert;
the **serving alias** (② line 1) names the live side's cluster, `gw.<base>`, so it
moves only when the target side runs in a different cluster — see
[Cross-cluster fallback](#cross-cluster-fallback).

> **Why `gw.<base>` and not dstack's `_.<base>`.** The serving alias is the only
> hop of this whole structure a client resolves (① line 1 → it → the cluster's
> wildcard A record). Android's system resolver (bionic `res_hnok`) rejects any
> name in a CNAME chain with a `_` label, so with `_.<base>` the served name did
> not resolve on Android at all — about half of Android sign-ins failed, every one
> in an in-app browser ([0gfoundation/0g-router#1178](https://github.com/0gfoundation/0g-router/issues/1178)).
> The cluster's domain is a wildcard, so `gw.<base>` reaches the same gateway; `gw`
> is a label nothing else claims (`gateway.<base>` is Phala's own service). The
> `_`-named records — `_dstack-app-address…`, `_acme-challenge…` — are fine: only
> the gateway and the CA look them up. So are the per-side `<DOMAIN>.<side>.<DZ>`
> CNAMEs in ③, still `_.<base>`: nothing points at them. `switch.sh` reads `_.<base>`
> as the same cluster, so an alias written before the change is not a split state;
> `setup` or the next `switch` rewrites it, and `status` says so until then.

**Each side must run `DNS_SETUP_MODE=print`.** dstack-ingress boots with a strict
pre-check (default `DNS_SETUP_MODE=wait`): it blocks until the served
`<name>.<DOMAIN>` CNAME resolves *directly* to `<name>.<DOMAIN>.<DELEGATION_ZONE>`
— one hop, exact match. Here the served CNAMEs stay pinned at the base zone (①)
while a side runs under `DELEGATION_ZONE=a/b.…`, so that check never matches and
the side would block in `wait` until `DNS_SETUP_TIMEOUT` and then exit without a
cert. `DNS_SETUP_MODE=print` (see [`docker-compose.yml`](./docker-compose.yml))
skips **only** the container's own pre-check and proceeds to issue. Let's Encrypt
and the dstack gateway do ordinary resolution, which follows the full chain
① → ② → ③, so issuance and routing still work — **validated**: a side boots under
its sub-zone, issues its cert, and serves. It is injected (`${DNS_SETUP_MODE:-wait}`),
so `DNS_SETUP_MODE` must be in the app's `allowed_envs` — kept there **permanently
and identically on both sides** (see the `app_id` note above), toggled by value.

### Where `GATEWAY_DOMAIN` does and does not matter

The last line of each side's block in ③ is the one to understand, because it is
the only place a side's `GATEWAY_DOMAIN` value goes — and here **no resolver reads
it**. (The scripts do, since 2026-11: it is how they learn a side's cluster — see
[Where each side's cluster comes from](#where-each-sides-cluster-comes-from).)

Upstream dstack-ingress's delegation mode assumes the served name is aliased to
`<DOMAIN>.<DELEGATION_ZONE>` and that *the container owns that hop*, so it writes
the gateway pointer there on every pass. A single-instance deployment matches that
assumption exactly, and the pointer is load-bearing: it is the second hop of the
serving chain, and a wrong value takes the endpoint down. Blue/green does not
match it. Each side runs under its own sub-zone, so the hop the container writes
becomes `<DOMAIN>.<side>.<DELEGATION_ZONE>`, while the hop that actually carries
traffic is ②'s serving alias — hand-set, static, and never touched by either CVM.
The per-side pointer is written every pass and read by no one. (The `accounturi`
CAA the container publishes beside it lands on the same orphaned name, so it too
is off the chain a CA walks from `<DOMAIN>`; the CAA that constrains issuance for
the served name is the one on ②.)

Three things therefore have to be true at once for a wrong cluster to go
unnoticed here, and all three are:

- the value reaches only a record no resolver ever queries;
- delegation mode never validates it — `dnsguide.py` is invoked with `--include
  delegated` or `challenge-cname`, and the record built from `--alias-target` is
  emitted only for `--include cname`, so the flag is passed purely to satisfy a
  required-argument check;
- dns-01 issuance never contacts the gateway at all — the CA reads a TXT record —
  so certificates keep renewing regardless.

That combination is not hypothetical: side a was found publishing a different
cluster than the one it runs in, with no symptom anywhere. The fix is upstream of
the value — the compose now derives it from the platform's own
`DSTACK_GATEWAY_DOMAIN` rather than from a hand-typed secret (README, "Serving
domain"), so a side cannot name a cluster it is not in. Confirm after any deploy
that the two agree:

Note `switch.sh status` is no help here: it prints ②'s serving alias, which is
hand-set and unaffected. The record to look at is the side's own, in ③ —

```sh
# the platform's own answer for which cluster this CVM is in:
#   phala cvms get <app_id> --json   ->   "gateway": {"base_domain": "<cluster>.phala.network", …}

# what that side's ingress actually published:
dig +short CNAME router-api.0g.ai.a.integratenetwork.work
```

— and it must read exactly `_.<cluster>.phala.network`. `deploy-side.sh` checks
the form, and stops on `_._.<cluster>.phala.network`, which is what a platform
exporting the `_.` form itself would produce. Which cluster it names is no longer
something to check against a list: it is the side's cluster, by definition (next
section). (A platform exporting
*nothing* is the loud case instead: the ingress tries to write a bare `_.`, the
provider rejects it, and that container crash-loops with the reason in its log
while the gateway keeps serving. The `docker-compose.yml` comment on that line has
why it is deliberately unguarded.)

### Where each side's cluster comes from

From the side itself: the `_.<cluster>` its ingress publishes at
`<DOMAIN>.<side>.<DZ>`, above. Both scripts read it there — `deploy-side.sh` to
probe the new side, `switch.sh` for gate 2's probe host and for the
`gw.<cluster>` it writes into the serving alias. `PLATFORM_BASE` /
`PLATFORM_BASE_COLD` are only a fallback for a side that publishes nothing yet
(`setup` before the first deploy), and an expectation: both scripts warn when a
side publishes something else, and use what it publishes.

Why not the config. The node is what an operator chooses (`PHALA_NODE_ID`); the
cluster a node's new CVMs join is the platform's choice, and it changes. In 2026-11
Phala put new CVMs on `prod5` behind `dstack-pha1-prod5.phala.network` (and a
different KMS) during maintenance, while the CVMs already running there stayed on
`dstack-pha-prod5.phala.network`. With the cluster in the env file, a deploy failed
outright, and a fixed config could not describe a and b at once. Read from the side,
a and b may sit in different clusters: a switch between them then moves the serving
alias as a switch onto c does, with the same short window
([Cross-cluster fallback](#cross-cluster-fallback)), and `rollback` moves it back.

Why it is safe to use. The value is **not trusted as such**: it comes from
`DSTACK_GATEWAY_DOMAIN`, which the platform injects at boot from
`/dstack/user_config` — not measured, so the **host can set it** (README, "Serving
domain") — and it ends up in the serving alias every client resolves. Taken at its
word, that would let a host point `<DOMAIN>` at any name it likes on the next
`switch`, where before it could at most deny service. Two checks stop that:

- **Only a host under `PLATFORM_BASE_SUFFIX`** (default `phala.network`) is accepted.
  Anything else is ignored — `switch.sh` falls back to `PLATFORM_BASE`, or refuses —
  and `deploy-side.sh` stops. So the worst value left is another Phala cluster.
- **Gate 3: a trusted certificate for `<DOMAIN>` on that cluster.** Before any write,
  `switch`, `failover` and `setup` require `<app_id>-443s.<that cluster>` to present a
  certificate for `<DOMAIN>` that chains to a trusted CA (`openssl s_client
  -verify_hostname <DOMAIN> -verify_return_error`; `deploy-side.sh` checks the same).
  A readiness probe alone is not enough — any 2xx passes it — but only the side's own
  ingress holds such a certificate: its key is generated in the CVM, the CAA record
  pins issuance to its ACME account, and the gateway routes `<app_id>-443s.` only to
  that app in its own cluster. Checked on the cluster the alias would name, even when
  `--probe-url` overrides the readiness probe. Consequence: a side serving a
  staging-CA certificate (`ACME_STAGING=true`) cannot be switched to.

A deleted side's record stays behind with its old cluster; that is harmless for the
same reasons, and `deploy-side.sh` re-reads it on every poll until the new CVM's
ingress has rewritten it.

## One-time setup

You need a Cloudflare API token that can **edit DNS in `integratenetwork.work`**
(the same one the CVMs use for delegation is fine). Put it — and any config
overrides — in `switch.env` next to the script; it is loaded automatically and
git-ignored (it holds the token):

```sh
cp deploy/phala/switch.env.example deploy/phala/switch.env
# edit switch.env: set CF_API_TOKEN=... (defaults already match production)
./switch.sh status
```

Or supply it via the environment instead (`CF_API_TOKEN=... ./switch.sh …`); the
real environment overrides `switch.env`, and `--env-file PATH` points elsewhere.
Also set `PLATFORM_BASE` (e.g. `in1.phala.network`) in `switch.env`: the cluster
a and b are expected in. Once a side has deployed, `switch.sh` uses the cluster
that side publishes instead ([Where each side's cluster comes from](#where-each-sides-cluster-comes-from)),
so this is needed only before the first deploy — for `setup` — and otherwise only
makes `status` warn when a side runs somewhere else. (A cold standby adds
`PLATFORM_BASE_COLD` — see [Cross-cluster fallback](#cross-cluster-fallback).)
Read `<cluster>` off a CVM — `gateway.base_domain` in `phala cvms get <app_id> --json`
— rather than from memory.

1. **Serving alias (once).** The one record you create by hand in the delegation
   zone: `router-api.0g.ai.integratenetwork.work` CNAME → the cluster's dstack
   gateway, `gw.<cluster>.phala.network` (not `_.`: see above). This is the hop that carries traffic (②
   above), and it is the operator's to set — the CVMs no longer take a cluster
   value from you at all. With both sides in one cluster it never changes, and one
   static value serves both. `switch.sh setup` writes it from the live side's (else
   a's) published cluster, or `PLATFORM_BASE` before any side has published one:

   ```sh
   ./switch.sh setup            # serving alias -> gw.<cluster>
   ```

   `status` warns if the live alias later drifts from the live side's cluster. With
   neither, `setup` refuses and prints whatever the alias currently points at, so
   you can read the cluster off it.

   Everything else in `integratenetwork.work` is automatic: the two switch records
   (`_dstack-app-address.…` and `_acme-challenge.…`) are created and flipped by
   `switch`/`acme`, and each side's `…a/b…` records are written by that CVM's own
   dstack-ingress. You never hand-edit those.

2. **Deploy side a and side b.** Two CVMs from [`docker-compose.yml`](./docker-compose.yml).
   Each side is a separately created CVM, and *that* is what gives it its own
   `app_id` (above) — the image digest does not have to differ for the switch to
   work, though in a real release it will, since releasing a new build is the
   point. `DELEGATION_ZONE` differs to keep their DNS records apart:

   | | side a (blue) | side b (green) |
   |---|---|---|
   | gateway image digest | current build | **new build** (in a release; identical is also valid) |
   | `DELEGATION_ZONE` | `a.integratenetwork.work` | `b.integratenetwork.work` |
   | `DNS_SETUP_MODE` | `print` | `print` |
   | `DOMAIN` | `router-api.0g.ai` | `router-api.0g.ai` |

   Enter the **same set of keys** on both sides, `DNS_SETUP_MODE` always among
   them — Phala Cloud builds `allowed_envs` from the keys you actually enter,
   dstack drops any encrypted var not listed, and a key you skipped is one the
   container can never receive until you redeploy. (`ACME_STAGING` is optional:
   it defaults to `false`, and a side that needs the staging CA is a new deploy
   with the key added.) [`deploy-side.sh`](./deploy-side.sh) passes exactly this set. `GATEWAY_DOMAIN` is **not** among them any more: the
   compose derives it from the platform's `DSTACK_GATEWAY_DOMAIN`, so setting it as
   a secret does nothing. Everything else (`CLOUDFLARE_API_TOKEN`, gateway env)
   stays as in the shared compose. Each side,
   on boot, publishes its own `_dstack-app-address.…a/b…` and tries to issue a cert
   for `router-api.0g.ai` — for which it needs the issuance switch (next section).

3. **Confirm the switch layer.** `./switch.sh status` prints where the traffic
   and issuance switches point and each side's published `app_id`.

## Certificates: the issuance switch and rate limits

For an **instant** flip, both sides must already hold a valid cert for
`router-api.0g.ai` at the moment you cut over. ACME dns-01 validates the
single record `_acme-challenge.router-api.0g.ai`, which can only resolve to
one side at a time — that is the **issuance switch**.

To let side b obtain its first cert (side a keeps serving throughout):

```sh
./switch.sh acme b        # point _acme-challenge at side b; wait for it to issue
# …watch side b's logs / status until it has a cert…
# then cut over (switch b) — see the fast path above
```

`switch b` moves the issuance switch to the new live side, so it renews itself
automatically after the cutover; you do **not** need to point `_acme-challenge`
back at a by hand in the fast path.

**The one exception — staging b for a long time before cutting over.** While
`_acme-challenge` points at b, the still-live side a cannot renew. Its cert has
weeks of validity, so a minutes-to-hours window is harmless — but if you leave b
staged for **days** and a's cert enters its ~30-day renewal window meanwhile, a
would fail to renew. In that case point it back until you cut over:

```sh
./switch.sh acme a        # only if b will sit staged for a long time
./switch.sh acme live     # the same, without having to know which side is live
```

`acme live` reads the live side off the traffic switch when it runs, as `rollback`
does, and refuses if the switch points at no side.

Rule of thumb: **the issuance switch should rest on whichever side is live**,
borrowed only for the minutes it takes the standby to issue.

**Let's Encrypt limits (README repeats these).** The binding limit is **5
duplicate certificates per exact hostname per rolling week**, for any account.
It is a bucket of 5 that refills one every 34 hours, so after a burst of 5 the
next comes a day and a half later, not a week. Every side serves the same
hostname, so new sides, retried deploys and renewals (made only by the side the
issuance switch points at) draw on the same bucket. Each fresh CVM issues once from an empty `cert-data` volume, so you
can stand up ~5 fresh CVMs for `router-api.0g.ai` per week. A real cutover costs
~1 issuance and is well within budget; what burns it is **re-building a side
repeatedly against the production hostname while iterating**. When iterating,
test on the staging CA (`ACME_STAGING=true` in that side's compose — untrusted
certs, high limits) and switch to the production compose only once it works.

Let's Encrypt has no way to ask what is left; it tells you by refusing an order.
So before it creates anything, `deploy-side.sh` replays the hostname's
certificates in Certificate Transparency through that bucket, and **warns,
without refusing**, when this deploy would take the last one or none is left,
with the time the next comes back. The deploy workflow raises that warning as an
annotation on the run. A dry run reports it too, even one refused because the
side still has its previous CVM. The certificates come from the CT history
[0g-pc-records](https://github.com/0gfoundation/0g-pc-records) keeps (every one
since 2026-12-16, expired ones too), plus Cert Spotter for the minutes since its
last update. Cert Spotter alone would not do: it lists unexpired certificates
only, and with 6-day certificates that is less than the week the bucket takes to
refill. The replay starts from an empty bucket, so it can read too low but not
too high, and once a quiet spell has filled the bucket it is exact. That holds
while the history keeps up: if its monitor stops, what expires meanwhile is in
neither list, so when Cert Spotter lists a certificate issued over 6 hours ago
that the history lacks, the run says the figure may read high. When the history
cannot be read at all it falls back to Cert Spotter and says the figure may read
low. It is still an estimate: a certificate issued in the last few minutes may
not be in the logs yet, and an ARI renewal, which Let's Encrypt exempts, is
counted anyway. Mainnet came closest on 2026-11-22: four certificates in about
three hours left about 0.2 in the bucket.

## Cutover

```sh
./switch.sh status                        # confirm current live side + target health
./switch.sh switch b                      # flip traffic (and issuance) to side b
```

`switch.sh switch b`:

1. refuses if b is already live;
2. **gate 1** — reads side b's published `app_id` from the delegation zone;
   aborts if b has not published one (its CVM is not up);
3. **gate 2** — probes side b's **readiness** (`/readyz`) **directly** before
   sending it any traffic (at `<app_id>-443s.<b's cluster>`, or an explicit
   `--probe-url`),
   retrying up to `PROBE_RETRIES` times `PROBE_INTERVAL` apart; refuses to switch
   if b never becomes ready. This asks whether b can actually *serve* — not merely
   whether its process is up — so a side that cannot verify any provider never
   receives traffic while the live side is still serving from a warm cache. See
   [Health-checking the standby](#health-checking-the-standby-side);
   **gate 3** — then requires b to present a certificate for `router-api.0g.ai`
   that chains to a trusted CA, at `<app_id>-443s.<b's cluster>`: the proof that
   the cluster about to go into the serving alias is really b's
   ([Where each side's cluster comes from](#where-each-sides-cluster-comes-from));
4. repoints the traffic + issuance switches at b (and the serving alias, if b runs
   in another cluster than the live side);
5. **confirms the cutover actually took effect, cache-proof.** It polls
   `https://router-api.0g.ai/healthz` **and** the served TLS cert fingerprint:
   success needs `/healthz` OK **and** the cert to have changed to b's. Because the
   dstack gateway caches the `_dstack-app-address` lookup (observed ~30 s), a bare
   `/healthz` can return 200 from the *old* side for a while after the flip — the
   fingerprint check refuses to be fooled by that, waiting until traffic genuinely
   lands on b. If it never does within the window (`VERIFY_RETRIES` × `VERIFY_INTERVAL`,
   40 × 6 s = 4 minutes by default), it **auto-rolls-back** to a and exits non-zero.

Useful flags: `--dry-run` (print the Cloudflare changes, apply nothing),
`--yes` (no prompt, for automation), `--probe-url URL` (override the per-side
probe), `--no-verify` (skip the post-switch check + auto-rollback).

## Rollback

```sh
./switch.sh rollback        # flip to the other side
# or explicitly:
./switch.sh switch a
```

Rollback is the same pointer flip in reverse, and it goes through the full
`switch` path (including the pre-switch probe of the side it returns to and the
cache-proof post-switch check). It is **stateless**: with two sides "roll back"
is just "switch to the other one", and which side is live is read from the shared
switch record in DNS — there is no local state file, so every operator on any
machine computes the same target. Because the old side is still running with a
valid cert, rollback is effectively instant (bounded by `TTL` + the gateway route
cache). **Keep the old side running until you are confident in the new one** — a
destroyed side is no longer a rollback target.

## Running switch.sh from GitHub Actions

[`.github/workflows/dns-switch.yml`](../../.github/workflows/dns-switch.yml) runs the
same script from a GitHub runner: Actions → **DNS switch** → *Run workflow*, with the
deployment, the command, the side, and `dry_run` (on by default — clear it to apply).
What that buys over a laptop: a network that does not drop Cloudflare mid-switch (a
failed read used to surface as a bogus "split state"), one run at a time per
deployment, and a record of who moved what. The script itself is unchanged and still
runs locally — keep that as the fallback for when GitHub is down.

**The Cloudflare token is the deployment.** It edits the delegation zone, which holds
the traffic switch, the issuance switch and the CAA record, so whoever holds it can
point the served hostname at their own CVM and get it a certificate. It therefore
lives only in **Environment** secrets, behind protection rules. One-time setup, by a
repository admin:

1. **A Cloudflare token** with *Zone · DNS · Edit*, scoped to the delegation zone
   (`integratenetwork.work`) only. Cloudflare scopes a token to a zone, not to
   record names, and staging and mainnet share this zone — so one token serves
   both, and a separate staging token would not have contained anything anyway: it
   could move mainnet's records too. Protect `dns-staging` as carefully as
   `dns-mainnet`, or give staging a zone of its own.
2. **Two environments** (Settings → Environments), `dns-staging` and `dns-mainnet`,
   each with:
   - secret `CF_API_TOKEN` — the token above;
   - secret `ACME_REVOKE_KEY`, for **Certificate revoke** only
     ([Revoking a retired release's certificates](#revoking-a-retired-releases-certificates));
   - *Deployment branches and tags*: `main` only;
   - *Required reviewers*, and *Allow administrators to bypass* cleared. Every run —
     `status` and dry runs included — then waits for an approval before it is
     handed the token. With a single operator, leave *Prevent self-review* off, or
     nobody can approve. Required reviewers are available on every plan for a public
     repository.
3. **No environment variables.** The config is checked in, one file per
   deployment: [`env/staging.env`](./env/staging.env), [`env/mainnet.env`](./env/mainnet.env)
   (`DOMAIN`, `CF_ZONE`, `DELEGATION_ZONE`, `PLATFORM_BASE`, `PLATFORM_BASE_COLD`).
   The workflow passes it with `--env-file` and refuses a file with no `DOMAIN`
   (rather than fall back to switch.sh's mainnet default) or with a `CHANGEME`
   left in those keys. Locally, the same file, with the token in `secrets.env`
   ([below](#running-it-locally)): `./switch.sh --env-file env/mainnet.env status`.
4. **Admins only.** The workflow refuses to run — any command, `status`
   included — unless the account that started it, or that re-runs it, has *admin* on
   this repository (organization owners do), and refuses if it cannot look that up.
   Anyone with write access can dispatch a workflow, or re-run an admin's, so this is checked in the workflow itself, which
   makes it binding only while `main` cannot be changed past review: keep branch
   protection on `main`. The environments' required reviewers are the
   gate that holds regardless.

Logs are public in a public repository. The script prints record names, targets
and app ids — all already served by public DNS, and certificate issuance is in
public CT logs anyway — and never the token, which Actions masks regardless.

## Deploying a side from GitHub Actions

[`.github/workflows/phala-deploy.yml`](../../.github/workflows/phala-deploy.yml)
runs [`deploy-side.sh`](./deploy-side.sh) from a runner: Actions → **Phala deploy**
→ *Run workflow*, with the deployment, the side, the release (`latest` = the newest
`release-*`; pinned when the run starts) and `dry_run` (on by default: preflight
only). The side defaults to `inactive`: the main side the traffic switch does not
name, read from DNS when the run starts and shown in its summary (b while a is
live). It is refused while c is live or nothing is — name a side then. Locally,
`./deploy-side.sh inactive --env-file … --resolve-side` prints which side that is.
It moves no traffic. A release is then:

0. the release's GATEWAY record in force: a dry run, then its record's pull request
   merged in 0g-pc-trust ([Publish the gateway record first](#publish-the-gateway-record-first)).
   Once per release (and per env key list, keys and order): the next side of the
   same release finds the record there already;
1. delete the inactive side's previous CVM — tick `replace` in step 2 to have the run
   do it, or by hand (`phala cvms delete`, or the dashboard). `replace`
   (`deploy-side.sh --replace`) deletes only a CVM that is unambiguously that
   side's previous one: exactly one match, named `<CVM_NAME_PREFIX>-<side>`, with an
   `app_id` no other side publishes — anything else is refused for a human to look
   at. It deletes just before the create, after every other check has passed, so a
   refused run leaves the old CVM in place; and it writes `switch.sh status` into the
   run summary first, so the summary shows what was live when it deleted;
2. **Phala deploy** with side `inactive` (or the side by name), and `switch` ticked
   to have it do step 3 too. It calls **DNS switch** for `acme <side>` (approve
   under `dns-<target>`), then creates the side under `deploy-<target>` (approve
   again) and waits until it is ready. Unless the run ends with its own switch
   succeeding (step 3), it then calls **DNS switch** once more for `acme live`
   (approve under `dns-<target>` again), so issuance goes back to the side serving
   traffic: after a failed or cancelled deploy, after a successful one without
   `switch` (always for side c), and after a switch that was refused or failed. A
   later `switch <side>` moves issuance with traffic, so this costs nothing. Decline
   that approval only if you mean to retry or switch straight away, and run `acme`
   → `live` yourself otherwise;
3. **DNS switch** → `switch <side>` — or, with `switch` ticked in step 2, the
   deploy's own **switch** job, which runs only after the deploy and its smoke test
   succeed and waits for its own approval under `dns-<target>`. Read the deploy's
   summary before approving: it says when the new side runs in another cluster
   than the live one, which makes the cutover move the serving alias, with a short
   window ([Cross-cluster fallback](#cross-cluster-fallback)). A cutover that does
   not verify is rolled back by `switch.sh`, issuance included, as when run by hand.

What `deploy-side.sh` refuses, and what it waits for, is in its header. In short:
it will not touch a live side, a side whose old CVM still exists (by name or by
the app_id the side still publishes — `switch.sh status` cannot tell a deleted CVM
from a crashed one), a side the issuance switch does not point at, a compose
whose gateway image is not pinned by digest, or an app-compose that is not a
GATEWAY record in force; and it never passes `--cvm-id` and
runs the CLI from an empty directory, so `phala deploy` can only *create*. After
creating, it waits for the side's own records with the new app_id, fails at once if
the cluster it published is malformed or outside `PLATFORM_BASE_SUFFIX`, and reports
— not refuses — one that differs from `PLATFORM_BASE` or the live side's
([Where each side's cluster comes from](#where-each-sides-cluster-comes-from)); then
it requires a trusted certificate for the domain and
`/readyz` 200 on `<app_id>-443s.<base>`, and `/v1/gateway/identity` naming the new
app_id and the release. A side that fails is left running for inspection.

**Setup**, once, by a repository admin — on top of the `dns-*` environments above:

1. **Two environments**, `deploy-staging` and `deploy-mainnet`, protected like the
   `dns-*` ones (*main* only, required reviewers, admins may not bypass), holding
   the secrets and nothing else. The Phala API key creates and deletes the CVMs and
   the CVM's Cloudflare token can point the served name anywhere, so these two never
   go in repository secrets.

   | Secret | |
   |---|---|
   | `PHALA_CLOUD_API_KEY` | Phala Cloud API key for the workspace holding the CVMs |
   | `CLOUDFLARE_API_TOKEN` | the CVM's token, scoped to the delegation zone ([README](./README.md#serving-domain)) |
   | `ZG_PROM_REMOTE_WRITE_URL`, `ZG_PROM_REMOTE_WRITE_USERNAME`, `ZG_PROM_REMOTE_WRITE_PASSWORD` | the metrics endpoint and its credentials ([README](./README.md#metrics-prometheus)) |
   | `ZG_GATEWAY_ALLOWED_ORIGINS` | the gateway's CORS allowlist (some of its sites are not public); required by both env files. The same for both deployments, so a **repository secret**. Never a variable: Actions prints each step's environment at the top of its log, masking only secrets, and these logs are public |
   | `ZG_LOG_PUSH_URL`, `ZG_LOG_PUSH_TOKEN` | optional: the gateway's log receiver and its token ([README](./README.md#client-address-proxy-protocol), "Retention"); both or neither. The workflow always passes both keys, empty while unset, so setting them changes values, not the key list |
   | `CVM_SECRET_ENV` | optional: `KEY=VALUE` lines for the CVM that stay out of the repository, for a value that must not be public. None today. Unset adds nothing |
   | `SMOKE_API_KEY` | optional: an `sk-` key for `scripts/smoke-gateway.sh`. It crosses a connection with `--insecure` (the side's `-443s` host serves the domain's cert), so give it a small credit limit |

   The Prometheus password is the same for both deployments, so it may instead be
   set once as a repository secret (an environment secret of the same name would
   override it). Weigh that: repository secrets reach any workflow run on any
   branch, without the environment's reviewers — acceptable for a write-only
   metrics credential, never for the two above.

2. **Fill in the config**, [`env/staging.env`](./env/staging.env) and
   [`env/mainnet.env`](./env/mainnet.env), through a pull request like any code.
   Nothing in them is confidential — hostnames and clusters are in public DNS, the
   CVM's shape and OS image in its public quote — and in git every change is
   reviewed, and the two deployments can be diffed. `deploy-side.sh` refuses any
   `CHANGEME` left in them, and CI fails if a secret's key appears in one.

   | Key | |
   |---|---|
   | `DOMAIN` | served hostname (required; no default) |
   | `DELEGATION_ZONE`, `CF_ZONE` | base delegation zone; a side's is `<side>.<DELEGATION_ZONE>` |
   | `PLATFORM_BASE`, `PLATFORM_BASE_COLD` | optional: the clusters the sides are expected in. The side's cluster is the one it publishes; a different one is reported, not refused ([Where each side's cluster comes from](#where-each-sides-cluster-comes-from)) |
   | `CVM_NAME_PREFIX` | CVMs are named `<prefix>-<side>`: `pc-gateway-mainnet-b` |
   | `PHALA_INSTANCE_TYPE` | the shape ([README](./README.md#cvm-shape--and-the-one-setting-that-depends-on-it)) |
   | `PHALA_NODE_ID`, `PHALA_NODE_ID_COLD` | required: the node, by its **name** (NAME in `phala nodes ls`, e.g. `prod5`). It is what decides the cluster, though the platform decides which cluster a node's new CVMs join. Since 2026-11 the API takes only the name, in `node`, and refuses `node_id` / `teepod_id` (the HashID `node_aOwADKBd` and the number alike); phala CLI 1.1.22 can send only a numeric `node_id` — which is why the CVM is created by [`provision.cjs`](./provision.cjs), the CLI's two API calls with `node` set by name |
   | `PHALA_OS_IMAGE` | optional: pin the OS image |
   | `ZG_PROM_ENV` | the metrics `env` label: `staging` / `mainnet` |
   | `REGISTRY_ENV` | the registry whose GATEWAY records gate the create: `staging` / `mainnet` ([Publish the gateway record first](#publish-the-gateway-record-first)) |
   | `CVM_REQUIRED_KEYS` | optional: CVM keys that must be set — staging lists `ZG_GATEWAY_ROUTER_URL`, so losing that line (or, for a key from `CVM_SECRET_ENV`, the secret) stops the deploy instead of the production default taking over |
   | `CVM_ENV_<KEY>` | optional: a further variable for the CVM, passed as `<KEY>` — e.g. `CVM_ENV_ZG_GATEWAY_ROUTER_URL` on staging |
   | `SMOKE_SEALED_MODEL`, `SMOKE_PLAIN_MODEL` | optional: the smoke test's models |

   **What reaches the CVM.** On the runner, the script merges the CVM's keys from
   the file with the two secrets into one 0600 temp file, deleted on exit; the CLI
   encrypts it to the app's env key before sending, so Phala Cloud receives
   ciphertext and the key names, and only the CVM decrypts. The key set is fixed —
   `DOMAIN`, `DELEGATION_ZONE=<side>.<DZ>`, `DNS_SETUP_MODE=print`,
   `ZG_GATEWAY_TEETLS`, `ZG_GATEWAY_TEETOOL` (if the release forwards it),
   `CLOUDFLARE_API_TOKEN`, the four `ZG_PROM_*` — plus the `CVM_ENV_*` ones and
   `CVM_SECRET_ENV`'s lines, which may not override those or repeat each other. That set becomes the measured `allowed_envs`, so both
   sides of a deployment get the same list by construction. The rest of the file
   (`PLATFORM_BASE`, the shape, the node…) is for the script and never reaches the
   CVM.

3. **Optional: a GitHub App that opens the record's pull request.** Without it the
   run's summary gives the command, and whoever ran it opens the pull request with
   their own `gh` ([Publish the gateway record first](#publish-the-gateway-record-first)).
   With it, the **record** job opens it. Made by an organization owner:
   - permissions **Contents: read and write** and **Pull requests: read and write**
     only (Metadata read comes with them); no Workflows, Actions or Administration;
     no webhook; installable *only on this account*, and installed on
     **0g-pc-trust alone**;
   - an environment `trust-records` here (deployment branches: *main* only), with the
     App's id as the **variable** `TRUST_APP_ID` and its private key as the
     **secret** `TRUST_APP_PRIVATE_KEY`. Not `deploy-*`: the job that holds this key
     holds none of the deploy's secrets.

   The job asks for a token limited to 0g-pc-trust and those two permissions, opens
   the pull request only if whoever ran the deploy can write to 0g-pc-trust, and
   assigns it to them. The App can push branches and open pull requests there; it
   merges nothing by itself only because 0g-pc-trust's `main` requires a pull request
   with an approval that is not the last pusher's — so keep such a rule on
   0g-pc-trust's `main` (a ruleset requiring one approving review, *require approval
   of the most recent push*, admins allowed to bypass for their own pull requests).

**Changing the environment** of a running deployment is a release of the same build:
change the env file (merged to `main`) or the secret, run **Phala deploy** on the standby side with
`release` set to the tag that is live now (not `latest`, which may be newer), then
`switch`. A change to the key list — a key added, removed, or moved (not a value) —
changes the app-compose, so it needs its own GATEWAY record first: a dry run gives
it. The order counts: `allowed_envs` is measured as a list. `CVM_ENV_*` keys are
sorted by name, but `CVM_SECRET_ENV`'s keep the order of the secret's lines, so
reordering those lines alone is a new app-compose. Do not reorder them casually; and
do not "fix" this by sorting them in the script — that would change the app-compose,
and the hash, of every deployment whose record already exists. Not an in-place update of the live CVM: that restarts it, and a changed key
set changes its `compose_hash`, with no previous side to roll back to. Each new
side issues a certificate, against the 5-per-week limit for the hostname, so
batch environment changes with releases where you can.

### Publish the gateway record first

A gateway's certificate is issued by its own ingress on first boot, and a verifier
holds it to the registry's GATEWAY record **in force when it was issued**
([GATEWAY-EVIDENCE.md](../../protocol/GATEWAY-EVIDENCE.md) §6.2, §8). A CVM created before
its record takes effect therefore serves a certificate that fails verification for as
long as it lives. So `deploy-side.sh` creates a CVM only when the registry
(`REGISTRY_ENV`) approves its app-compose for a certificate issued now:

1. it asks Phala Cloud to **provision** the CVM ([`provision.cjs`](./provision.cjs)
   `prepare`), which creates nothing and answers with the app-compose the CVM would
   boot with and its SHA-256, the compose hash. That app-compose depends only on the
   compose, the env keys and their order (not their values) and the platform's
   scripts (pre-launch and init) and KMS — not on the app_id, the name or the node — so the same
   release and key list give the same hash every time, dry run or not.
   That the answer hashes to its own compose hash proves nothing about what is in
   it (both come from the same response), and it is the file a record is made from.
   So `prepare` also checks its content ([`app-compose.cjs`](./app-compose.cjs)) and
   refuses, creating nothing, unless it holds: this compose byte for byte; these env
   keys in this order; the settings `prepare` sent (logs, sysinfo, tcbinfo public,
   no secure time, 443 with PROXY protocol); Phala's KMS (`kms_enabled`,
   `key_provider: kms`, no local key provider, a `key_provider_id`); docker compose
   with the dstack gateway; no `bash_script`; and no pre-launch or init script but
   those listed in `KNOWN_PRE_LAUNCH_SCRIPTS` and `KNOWN_INIT_SCRIPTS` by their
   SHA-256. The deploy log prints the ones it found (`pre-launch  : v1.0.0 (sha256 …)`,
   `init script : …`), and the record job's summary the pre-launch script;
2. `pcverify record -environment <REGISTRY_ENV> <app-compose.json>` reads the
   registry at its finalized block, and its `state` decides, before `--replace`
   deletes anything:

   | state | |
   |---|---|
   | `approved` | creates the CVM (`provision.cjs commit`) |
   | `not_covered` | the environment's registry is not deployed (mainnet today): warns and creates |
   | `absent` | no record: refused. The one case a record is proposed for (below) |
   | `pending` | published, not in force at the finalized block yet: refused; run again shortly |
   | `revoked`, `compromised`, `retired` | never approved again: refused, and proposing the same app-compose would publish nothing. Deploy a compose (or key list) whose record is in force |
   | `unknown` | the chain could not be read: refused; retry |

   The workflow acts on the answer `deploy-side.sh` acted on (`--verdict-out`), not a
   second read of the chain.

With `--replace`, the side's previous CVM still holds the side's name when the
registry is asked, and Phala Cloud refuses a provision under a name a CVM holds
(409, `ERR-01-004`). So that first provision is made as `<name>-next` (refused if
a CVM holds that name too), and once the delete has gone through, the side's own
name is provisioned again; the CVM is created only if that compose hash is the one
just approved. The name is not part of the app-compose (its `name` is empty), and
the same release has had the same compose hash on sides of different names, so
the two agree. A dry run with `--replace` provisions only as `<name>-next`.

A release's record, then, is made from a **dry run**:

1. **Phala deploy** with `dry_run` (the default). The deploy job provisions and
   uploads the app-compose as the artifact `app-compose-<target>`; when its state is
   `absent`, the **record** job's summary gives its `records.json` line and the
   command that proposes it. The plan job already says whether 0g-pc-trust lists a
   record in force for the release's compose, and a real run without one stops
   there, before any approval. It matches the compose only: a key added to, removed
   from or moved in the env since that record is another app-compose, which the
   deploy job then finds `absent` (the same release can have several records). A
   record that the registry cannot be read for (`unknown`) does not stop it: the
   deploy job checks again; one listed in 0g-pc-trust but not yet published, or not
   yet in force, stops a real run with "wait", not "propose"; one revoked,
   compromised or retired counts as none. A dry run is never stopped for want of a
   record: producing one is what it is for.
2. **The pull request in 0g-pc-trust.** With the App set up (step 3 above), the
   record job has opened it, assigned to you. Otherwise, from a clone of 0g-pc-trust:

   ```sh
   contracts/ops/propose-gateway.sh --env staging --version release-YYYY.MM.DD.N \
     --from-run https://github.com/0gfoundation/0g-pc-e2ee/actions/runs/<id>
   ```

   It adds `registry/<env>/gateway/<tag>-<hash prefix>.json` (the app-compose, byte for byte) and
   its line, on a branch from `main`, and opens the pull request; it does nothing
   when that compose hash is already a record. The reviewer checks it as the registry
   README says (Gateway).
3. **Merge it.** `registry records` publishes the record on chain (its
   `registry-<env>` approval); it is in force from the block that carries it.
4. **Phala deploy** for real. Its plan job finds the record in force and
   `deploy-side.sh` creates the CVM.

**When Phala changes its pre-launch script**, or an init script, every provision is
refused with `pre_launch_script is one this deploy does not know (sha256 …, says v…)`
or `init_script holds one this deploy does not know (sha256 …)`, dry runs included,
until someone has read the new one. The CVM runs both as root before the compose, so it is gateway code like the compose. The refused app-compose is kept
for that: the run's artifact `app-compose-refused-<target>`, or locally
`<out>.refused.json` beside `deploy-side.sh --app-compose-out <out>.json`. Diff its
script against the last known one:

```sh
diff <(jq -j .pre_launch_script <last GATEWAY record in 0g-pc-trust>) \
     <(jq -j .pre_launch_script app-compose.refused.json)
jq -j .pre_launch_script app-compose.refused.json | sha256sum
jq -j '.init_script[0]' app-compose.refused.json              # and [1], … if there are more
jq -j '.init_script[0]' app-compose.refused.json | sha256sum
```

and add that hash to `KNOWN_PRE_LAUNCH_SCRIPTS` or `KNOWN_INIT_SCRIPTS` in a pull request that says what
changed. Nothing else in a refused file is ever taken as is: any other reason means
the platform built something other than what was asked for.

The previous release's record stays until no CVM runs it: retire it (delete its
line, label `registry-retire`) in a later pull request, after the old side is
deleted and the rollback window has passed.
Then revoke its certificates, below.

### Revoking a retired release's certificates

A certificate stays valid for up to 90 days, long after its CVM is deleted and its
record retired. Its key was made in that CVM and is gone with it, but nothing public
says so until the CA revokes the certificate: then its CRL does, `pcverify cert`
reports it as `revoked`
([GATEWAY-EVIDENCE.md §6.4](../../protocol/GATEWAY-EVIDENCE.md)), and browsers that
check stop accepting it.

[`.github/workflows/cert-revoke.yml`](../../.github/workflows/cert-revoke.yml) does
it: Actions → **Certificate revoke** → *Run workflow*. In this order:

1. the old side's CVM is deleted, and the rollback window has passed;
2. its GATEWAY record is retired, and the retirement is final on chain;
3. **Certificate revoke** with the release's compose hash in `composes`, as a dry run
   (the default): the summary lists each certificate and what would happen to it;
4. the same with `dry_run` cleared.

With neither `composes` nor `certs` a dry run reports on every unexpired certificate
the records have for the domain, which is how to see what is left to revoke.

**What it refuses.** One certificate it must not revoke stops the whole run before
anything is changed:

- one being served now, at the public name or by any side, the standby included. A
  precertificate counts as its certificate. The live side must answer; another side
  that does not is reported and passed over, since that is what a deleted one looks
  like (but see `accept_undecided`). With several instances on a side
  ([below](#scaling-one-side-replicas)) only the one that answered is seen, so do not
  rely on this check for them;
- one whose release has a record in force, or on its way, or cannot be looked up;
- one whose release is unproven (no evidence on file, from before the records began, or
  evidence that fails a step, such as an OS image no longer approved), or that nothing
  says is retired: the registry is not deployed, which is mainnet today, has no record of
  the release at all, or holds one still in force in an earlier deployment of it only.
  When its records name several releases, all of them have to be retired.
  `accept_undecided` revokes those all the same: check yourself that no CVM holds them.
  It lifts neither of the refusals above. Nothing but the side itself could then say it
  still serves the certificate, so every side with an address in DNS has to answer, or be
  named in `gone` once you have checked that its CVM is deleted;
- one that covers other names (a wildcard over the domain) or comes from another CA;
- any, while the issuance switch is not on the live side: a deployment is using it.

A release in `composes` that no unexpired certificate on file belongs to fails the run
too, so a mistyped hash does not look like a success.

**How it is allowed to.** Each side's certificate belongs to an ACME account that only
existed in its CVM. A CA also takes a revocation from any other account that proves it
controls the domain, so [`certrevoke`](../../client/cmd/certrevoke) orders a certificate,
answers the order's dns-01 challenge, and stops there: the order is never finalized, so
nothing is issued and no issuance limit is touched. For the challenge it lends the
issuance switch to a record of its own, `_acme-challenge.<DOMAIN>.ops.<DZ>`, for about
two minutes, and puts it back before it revokes anything. A side that tries to renew in
those minutes fails and retries later. Before it exits it deactivates the
authorization, which could otherwise be used to issue.

Cancelling a run stops it between two certificates and gives the switch back; the
certificates already revoked stay revoked. If a run is killed the workflow's restore step puts the switch back. If `switch.sh status`
ever shows the issuance switch on an `.ops.` name with no run in progress,
`./switch.sh acme live` does.

**One-time setup**, by whoever manages the `dns-staging` and `dns-mainnet`
environments: an ACME account is a key pair, so make one, and store the private key in
both as the secret `ACME_REVOKE_KEY`. No email or registration is needed; the first run
registers it.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out acme-revoke.pem
gh secret set ACME_REVOKE_KEY --repo 0gfoundation/0g-pc-e2ee --env dns-staging < acme-revoke.pem
gh secret set ACME_REVOKE_KEY --repo 0gfoundation/0g-pc-e2ee --env dns-mainnet < acme-revoke.pem
rm acme-revoke.pem
```

Losing it costs nothing: make another. By itself the key can do nothing to the domain;
it also takes the Cloudflare token. If the domain ever gets a CAA record that names
accounts (`accounturi`), this account has to be on it, or its challenge is refused.

Locally, with a checkout of 0g-pc-records' `evidence` branch:

```sh
cd client
CF_API_TOKEN=… go run ./cmd/certrevoke -env-file ../deploy/phala/env/staging.env \
  -archive ../../0g-pc-records -compose <hash>        # add -apply, with ACME_REVOKE_KEY="$(cat key.pem)"
```

### Running it locally

The fallback for when GitHub is down — the same scripts, without the approvals,
the run record or the one-deploy-at-a-time lock, so do not run it alongside the
workflow on the same deployment. Secrets go in `secrets.env` next to the scripts
(git-ignored; copy [`secrets.env.example`](./secrets.env.example)), which both
load after the config file. GitHub cannot show an Environment secret back, so
keep your own copy of each. Needs `phala` (1.1.22, as the workflow), Node.js,
`dig`, `curl`, `jq`, `openssl`, `npm ci` run once in `deploy/phala` for
`provision.cjs`, and `pcverify` on `PATH` (or `PCVERIFY=`; `go build` in
`client/cmd/pcverify`).

```sh
gh release download release-YYYY.MM.DD.N --pattern docker-compose.release.yml --dir /tmp/rel
cd deploy/phala
./switch.sh --env-file env/staging.env acme b
./deploy-side.sh b --env-file env/staging.env --compose /tmp/rel/docker-compose.release.yml \
  --release release-YYYY.MM.DD.N --dry-run --app-compose-out /tmp/app-compose.json
# no record in force yet? propose it (0g-pc-trust: contracts/ops/propose-gateway.sh
# --file /tmp/app-compose.json …), merge, wait for it to be published; then
./deploy-side.sh b --env-file env/staging.env --compose /tmp/rel/docker-compose.release.yml \
  --release release-YYYY.MM.DD.N
./switch.sh --env-file env/staging.env switch b
```

## Cross-cluster fallback

The main pair, a and b, runs in one dstack cluster, and releases flip between
them there. Losing that cluster would still take the service down, so there can
be a third side, **c, a cold standby in another cluster**. It is one CVM that takes
no part in releases and serves only when traffic is moved onto it: a drill, or
the main cluster going down.

```
main cluster (PLATFORM_BASE)            cold cluster (PLATFORM_BASE_COLD)
  side a  ⇄  side b   releases here       side c   switch c (drill) / failover c
```

### Why the serving alias has to move

A dstack gateway only routes `app_id`s that run in its own cluster, and it finds
the `app_id` by looking up `_dstack-app-address.<DOMAIN>` — one global record,
which only ever holds one value. So the live side and the cluster the serving
alias names must always be the same cluster, and moving traffic onto or off c
means moving both records:

```
on the main pair   serving alias → gw.<main cluster>   traffic switch → …a… | …b…
on c               serving alias → gw.<cold cluster>   traffic switch → …c…
```

Between a and b the alias write is a no-op, so releases are unchanged.

That is also why the two clusters cannot serve **at the same time**: both gateways
would read the same record and get the same `app_id`, which only one of them hosts.
Upstream `parse_lookup` (gateway/src/proxy/tls_passthough.rs) takes the first TXT
answer, so publishing two values does not help either.

### Setting it up

1. Deploy c from the same compose into the cold cluster as its **own app** (its own
   `app_id`), with `DELEGATION_ZONE=c.integratenetwork.work` and the same keys as a
   and b ([One-time setup](#one-time-setup), step 2). Lend it issuance first so it
   can get its certificate: `./switch.sh acme c`, wait for it to issue,
   `./switch.sh acme live`.
2. Optionally name its expected cluster in `switch.env`; `switch.sh` uses the one c
   publishes either way, and warns when they differ:

   ```sh
   PLATFORM_BASE=in1.phala.network            # main cluster: a and b
   PLATFORM_BASE_COLD=<other>.phala.network   # cold cluster: c
   ```

   A wrong value — published or configured — is caught before anything is written:
   the per-side probe cannot reach an `app_id` on a cluster it does not run in, so
   gate 2 refuses.
3. `./switch.sh status` now lists c with its cluster, readiness and certificate.

What `status` cannot show is that a real connection to `<DOMAIN>` works end to
end on that cluster — the `-443s` probe travels under the platform hostname, not
`<DOMAIN>` — which is what the first drill is for.

### Keeping c able to serve

Nothing exercises c between drills, and it does not have to track releases. Two
things decay while it waits, and `status` checks both:

- **Its certificate.** Only the side the issuance switch points at can renew, so
  c's certificate runs down. `status` warns when fewer than `CERT_WARN_DAYS` (21)
  remain; renew it by lending c issuance for the few minutes it needs
  (`acme c`, wait, `acme live`). With Let's Encrypt's 90-day certificates
  that is roughly every two months. See
  [Certificates](#certificates-the-issuance-switch-and-rate-limits).
- **Its build.** An old build keeps looking healthy until something it depends on
  changes underneath it — a provider or router it can no longer verify — and then
  a failover onto it is refused by gate 2 at the worst moment. `status` probes every
  side's `/readyz` once, so a cold standby that could no longer serve shows up as
  `ready : NO` while there is still time to redeploy it. Redeploying c is a fresh
  app and a fresh certificate, which counts against Let's Encrypt's 5 per week for
  the hostname; do it when `status` or a release note calls for it, not per release.

### Drill: `switch c`

`./switch.sh switch c` is the planned move onto c, made while the main side is still
up: gates 1 and 2 (probing c on its own cluster), then issuance → traffic switch →
serving alias, then the cache-proof verify, and **auto-rollback restores all three
records** if c does not verify. It warns before it starts that the alias is about
to move. Come back with `./switch.sh switch a` (or `b`). `rollback` is refused while
c is live: which main side to return to is the operator's call, and asking keeps
the script stateless.

**A move between clusters has a short outage window**, which a switch within the
main pair does not. A new connection needs two lookups to agree — the client's
cached serving alias (which cluster) and that cluster's gateway's cached
app-address (which `app_id`) — and after the flip they expire independently. The
failing combination is a client still holding the old alias, reaching the old
cluster, whose gateway has already refreshed to the new `app_id`, which it does not
host. It lasts until that client's alias cache expires: at most about one `TTL`
(60 s), usually less. Open connections are unaffected, and so are clients whose
cache falls outside the window. The same window applies on the way back.

The write order keeps the window that small. With the alias written **last**, the
new cluster's gateway sees the new `app_id` from its very first lookup, and the old
cluster's gateway keeps serving the old one from its cache for a while. Written the
other way round, every client sent to the new cluster before the traffic switch
lands would make its gateway cache the old `app_id` — which it cannot route — for
all of them. dstack caches the lookup for the record's TTL (Hickory's TTL-aware
cache; ~30 s was observed on `in1.phala.network`). `TTL` is already 60 s,
Cloudflare's minimum outside Enterprise plans, so it cannot be lowered further.

A drill is the only end-to-end proof that the cold cluster serves `<DOMAIN>`, so
run one after setting c up and after any change to it, at a quiet time.

### Emergency: `failover c`

```sh
./switch.sh failover c      # the main cluster is gone
```

`failover` writes exactly what `switch` writes, with three differences:

- the old side does not have to answer — its cert is read only if it can be;
- a failed verify is **reported, never rolled back**: there is nothing to go back
  to, and restoring records that point at a dead cluster would not help anyone;
- it will overwrite a traffic switch that names no known side.

c still has to pass gates 1 and 2 — failing over to a side that cannot serve helps
no one. The outage window above costs nothing here, because the main cluster was
not serving anyway. Once the main cluster is back and a side there is ready,
`switch a` (or `b`) moves traffic home; until then the gate refuses it.

`failover` works for any side (`failover b` within the main pair, say, when a has
died and a normal switch would try to read its cert first). `failover --yes` is also
the building block for automated failover, which is not part of this script: a
watchdog outside **both** clusters, several vantage points and several consecutive
failures before it acts, one-way (no automatic failback), and a Cloudflare token
limited to the delegation zone.

### Split states

A cutover interrupted between its two traffic writes (a Cloudflare error, a killed
shell) leaves the traffic switch on one side and the alias on another side's
cluster. `status` flags that as a **split state**, and re-running the same command
completes it; `switch` refuses to start *from* a split state towards another side,
since its rollback would restore a broken state — `failover` forces a state instead.

## Health-checking the standby side

### `/healthz` and `/readyz` answer different questions

The gateway serves both, and the difference decides which one a gate should use:

| Route | Asserts | Used by | Failing means |
| --- | --- | --- | --- |
| `/healthz` | the process is serving HTTP | container healthcheck (`gateway -health`), which compose uses to gate **dstack-ingress startup**; the post-switch public check | ingress never starts — a dark CVM with no certificate |
| `/readyz` | a recent sweep prepared at least one on-chain provider and, when TeeTLS is enabled, a separate recent sweep prepared at least one TeeTLS line | **gate 2**, the pre-switch standby probe | the cutover stops and the live side keeps serving |

With `ZG_GATEWAY_TEETLS=true`, wait for both sweeps. A 503 names the failing
source. Check the Router catalog, Quote and PC Trust approvals if the TeeTLS
sweep has no ready lines. The existing `warmer_ready_providers` gauge tracks
the chain sweep in this mode. A positive value alone cannot confirm cutover readiness.

For an urgent, unrelated Gateway fix during a TeeTLS outage, see the
[emergency cutover procedure](../../client/route/TEETLS.md#emergency-cutover-during-a-teetls-outage).
It skips only the TeeTLS readiness check for the specified operation.

`/healthz` is deliberately *not* widened to cover provider reachability. Because
compose gates the ingress's startup on it, a side booting during an upstream
outage would never bring its ingress up — no traffic, and no ACME certificate
either — instead of coming up and reporting honest errors. Failing the *cutover*
on the same condition is safe, because the live side is unaffected.

> **`/readyz` only has teeth when the warmer is on.** It reports the last sweep's
> result, so with `ZG_GATEWAY_WARM` off there is no sweep to report and the route
> always answers ready — the gate silently becomes liveness-only. The shipped
> compose has the warmer on.

> **`ZG_GATEWAY_ONCHAIN_ENFORCE` widens what this gate asserts, and couples the
> cutover to the chain RPC.** Under warn, a sweep counts a provider ready once its
> signer was *read*; under enforce (the shipped setting) the reading must also
> **agree**, so a provider the registry does not vouch for is not counted — and a
> lookup that fails outright counts against readiness too. The consequence to plan
> for is a **cold** side: a freshly started gateway has no cached signer readings, so
> the cache's grace window has nothing to fall back on, and a side booting during a
> chain-RPC outage reports `warmer_ready_providers` at zero for as long as the outage
> lasts. That is a refused cutover, correctly — you do not want traffic on a side
> that can ground nothing — but it means the chain RPC is now a cutover dependency,
> not only a request-path one. `deploy/phala/README.md` "Notes" has the cache windows
> and the metrics to read.

The readiness window is sized to a **cold first sweep**, not to a DNS TTL:
`PROBE_RETRIES` × `PROBE_INTERVAL` (30 × 10s ≈ 5 min by default). A freshly
started side DCAP-verifies each provider's quote one at a time, fetches Intel
collateral cold, and reads and checks each provider's on-chain signer, so it is
legitimately not-ready for a while.

> **That default assumes today's fleet size.** The sweep is serial, so its duration
> grows with the number of registered providers — and each provider costs more when
> Intel PCS or the chain RPC is slow, which is exactly when a deploy is most likely
> to be under way. If the fleet grows or `warmer_last_success_timestamp_seconds`
> shows sweeps taking minutes, raise `PROBE_RETRIES` to match; the failure mode of
> too small a window is a refused cutover to a side that was going to be fine. Keep this separate from `VERIFY_*`, which sizes the
*post-switch* check against the route cache — the two measure unrelated things.
To fall back to the weaker liveness-only gate, point `--probe-url` at `/healthz`.

> **Rolling back to a side that predates `/readyz`.** That side does not serve the
> route at all — the path falls through its catch-all to the router, which answers
> about itself. `switch.sh` detects the 404 and degrades to `/healthz` with a loud
> warning rather than failing the gate, because the target of a rollback is an older
> image by definition and the emergency path is the worst place to be strict. A
> `503` is different: the route exists and is answering not-ready, which is a real
> verdict, so it keeps retrying and ultimately refuses.

### Reaching the standby at all

`https://<DOMAIN>/healthz` always hits the **live** side, so verifying the
*standby* before cutover needs a way to reach it directly. The dstack platform
gives you one, and it works alongside the custom domain:

> **`https://<app_id>-443s.<cluster>/readyz`** reaches a specific side
> directly. The `-443s` form is TLS **passthrough** to that CVM's ingress on 443,
> and the gateway routes it by the **app_id in the hostname** — independent of the
> custom domain's `_dstack-app-address` — so it hits the standby even though no
> traffic points at it yet. (Validated on `in1.phala.network`.)

`switch.sh` builds this URL from the target side's published cluster (e.g.
`in1.phala.network`; `PLATFORM_BASE` if it publishes none) and `app_id`, and probes it
automatically before every switch, refusing to cut over unless the standby reports
ready (retrying `PROBE_RETRIES` times, `PROBE_INTERVAL` apart). `./switch.sh status`
prints each side's probe URL. An explicit `--probe-url` overrides it — including to
downgrade the gate to `/healthz`.

Notes on why other forms don't work here: `<app_id>-8443…` fails because the
gateway port (8443) is deliberately **not** published (a published 8443 would
serve plaintext outside the enclave); `<app_id>-443` **without** the `s` fails
because the gateway would terminate TLS and hand plaintext to the ingress, which
expects TLS. The `s` (passthrough) is the working form.

## Migrating the current single instance into this scheme

The instance running today uses `DELEGATION_ZONE=integratenetwork.work`, so it
writes the **switch-layer names themselves** (the base-zone
`_dstack-app-address.router-api.0g.ai.integratenetwork.work` etc.) and
**keeps reasserting** the routing one. Migrate by standing a managed side up
beside it under a per-side sub-zone, then retiring the legacy CVM. (You can't
move the legacy instance into a sub-zone "in place": `DELEGATION_ZONE` is an
encrypted-env value, so changing it is a mutation of the one live CVM and leaves
you no second side to cut over to safely.)

1. **Deploy side a** with `DELEGATION_ZONE=a.integratenetwork.work` and
   `DNS_SETUP_MODE=print` (in `allowed_envs`). It is a newly created CVM, so it
   has its own `app_id` regardless of which image it runs (see the note at the
   top) and the cutover is a clean pointer flip either way — but making it your
   **next real gateway build** folds the migration and a release into one step.
   It publishes `…a…` records the legacy instance never touches.
2. **Issue side a's cert:** `./switch.sh acme a`. The base-zone `_acme-challenge`
   name is only written transiently during the live instance's own renewals, so
   converting it to a CNAME → side a is safe between renewals; side a completes
   ACME and now holds a valid `router-api.0g.ai` cert.
3. **Verify side a** directly (a probe, per above). It is healthy but takes no
   traffic yet — routing still points at the live instance's TXT.
4. **Cut over and retire the legacy instance promptly, in that order:**
   ```sh
   ./switch.sh switch a          # converts the routing name to a CNAME → side a
   # …then destroy the legacy CVM so it stops reasserting the routing TXT…
   ```
   The legacy instance reasserts the base-zone routing record on its reconcile
   loop, so until it is gone routing can briefly flap between it and side a.
   **This is not an outage:** both serve `router-api.0g.ai` with valid certs,
   so every request succeeds either way — though because side a is a new build, a
   few requests may hit the old build until the legacy CVM is gone. Once it is
   destroyed, the CNAME → side a is stable.
5. You now have side a as the sole managed side. The next release brings up
   **side b** under `b.integratenetwork.work` and uses `switch.sh` normally.

## Scaling one side (replicas)

Independent of releases: to scale or add HA **within** a side, add CVMs **under
that side's existing `app_id`** — the create-with-an-`app_id` row of the table
above. Deploying a fresh app from the same compose text does *not* do this: it
would be a new app with a new `app_id`, i.e. a third side rather than a replica.
dstack spreads traffic across an app's instances by `app_id`, and each publishes
the same `_dstack-app-address` value, so no switch-layer change is needed.
Releases (this document) flip the pointer to the *other side's* `app_id`; scaling
stays inside one `app_id` and adds instances to it. They compose cleanly —
`switch.sh` neither knows nor cares how many CVMs back the side it points at.

**The custom-domain path uses the same selection code as the platform hostname.**
An SNI the gateway holds no cert for and a `…-443s` platform hostname both land in
`tls_passthough::proxy_to_app`, which calls `select_top_n_hosts(app_id)` — so
replicas behind our own domain are selected exactly as they are behind
`<app_id>-443s.<base_domain>`. What that function does is worth knowing before
you plan capacity, because **it is not round-robin and it does not balance by
load**:

1. an id that names an *instance* short-circuits to that CVM (this is what makes
   the standby probe above work);
2. an `app_id` is expanded to its instances, sorted by **WireGuard handshake
   recency**, truncated to `connect_top_n` (upstream default **3**) and **cached
   for `cache_top_n` (default 30s)**;
3. the proxy then races a TCP connect against all of those at once and keeps
   **whichever answers first**, dropping the rest.

`connections` counters exist on each instance but take no part in the decision.
Practically that means the closest/fastest replica wins most connections rather
than traffic splitting evenly — this is HA and headroom, **not** an even spread —
and `connect_top_n = 0` is the only setting that degrades to a per-connection
random pick among healthy instances (also the fallback when handshake data is
unavailable).

Two consequences for testing it:

- **Selection is per TCP connection, not per request.** Any keep-alive client —
  a browser, an OpenAI SDK — pins every request on one connection to one replica.
  A load test that reuses connections will show 100% of traffic on a single CVM
  and prove nothing; disable keep-alive (`curl --no-keepalive`, or a fresh process
  per request) to observe the distribution.
- **Attribute the traffic, don't infer it.** Each CVM publishes its own
  `instance_id` / `app_id` at boot (the `cvm-identity` init container); the
  Prometheus agent applies them as target labels on every scrape, and the gateway
  puts `instance_id` on every log line. So the distribution is a metrics query,
  not an experiment you have to set up:

  ```promql
  sum by (instance_id) (rate(zg_gateway_http_requests_total[5m]))
  ```

  Per *request*, every response also carries `X-0G-Gateway-Instance` naming the
  replica that served it — always on, nothing to enable.

> The `connect_top_n` / `cache_top_n` defaults above are upstream's
> (`gateway/gateway.toml` in Phala-Network/dstack); a cluster operator can set
> them differently, and that config is not visible from outside. Confirm the
> behaviour you actually get on your cluster before relying on it for HA.

## Limitations & things to confirm in your environment

- **No weighted/percentage canary** — atomic flip only (see the top section).
- **One cluster serves at a time.** The cold standby runs in another cluster, but
  only the cluster the serving alias names carries traffic, and a move between
  clusters has a short outage window — see
  [Cross-cluster fallback](#cross-cluster-fallback). `setup` refuses to point the
  alias away from the live side's cluster; move traffic with `switch`/`failover`.
- **`switch`/`failover`/`rollback` need each side's cluster**, to probe the target —
  the one it publishes, or `PLATFORM_BASE` / `PLATFORM_BASE_COLD` for a side that
  publishes none. See [Where each side's cluster comes from](#where-each-sides-cluster-comes-from).
- **A switch between a and b can cross clusters** when the platform has put them in
  different ones, and then has the same short window as a move onto c.
- **Cutover latency** is the switch-layer `TTL` (default 60 s) plus the dstack
  gateway's cache of `_dstack-app-address`, which follows the record's TTL
  (**observed ~30 s** on `in1.phala.network`; **~90 s** on
  `dstack-pha-prod5.phala.network`, the 2026-10-28 staging cutover, which needed 15
  of the then-default 20 attempts).
  The flip is not sub-second; the post-switch verify window
  (`VERIFY_RETRIES` × `VERIFY_INTERVAL`, now 4 minutes) must exceed this cache or a
  slow flush reads as a failed switch and triggers an unnecessary rollback.
- **Post-switch verification needs `openssl`** for the cache-proof cert-fingerprint
  check; without it, `switch.sh` falls back to `/healthz`-only, which a cached
  route to the old side can satisfy (it warns when it does).
- **Two CNAME hops** (① → ② → ③ for a TXT lookup) and each side runs
  `DNS_SETUP_MODE=print` — standard and resolver-safe, but if you debug resolution
  by hand, follow the full chain.
- **Replica selection is a connect race, not round-robin, and it is per TCP
  connection** — see [Scaling one side](#scaling-one-side-replicas) before sizing
  a fleet or measuring its distribution.
- **Every managed side is a separate attestation.** A verifier must re-audit each
  side's `app_id` against [`docker-compose.yml`](./docker-compose.yml) per
  README "Verify"; blue and green are audited independently.
