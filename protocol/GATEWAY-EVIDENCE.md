# 0G Private Computer — Gateway Evidence Spec

Normative definition of the **gateway evidence bundle**, of the **archive record**
that preserves one after the CVM that produced it is gone, and of **certificate
verification** over such a record: given a certificate for the gateway domain
(typically taken from Certificate Transparency), decide whether an attested gateway
CVM running approved code obtained it. Keywords MUST / SHOULD / MAY per RFC 2119.

> Status: draft. It covers the `dstack` platform (Intel TDX, dstack-ingress) only.
> Open questions are collected in §11; anything listed there is not yet normative.

This document is separate from [`SPEC.md`](SPEC.md) on purpose. `SPEC.md` is the
wire protocol between a client and a **provider** enclave, and its `report_data`
layout (§4.2 there) carries keys. The gateway's cert-binding quote is a different
producer with a different layout (§3.4 here), and the two MUST NOT be parsed with
each other's rules.

Implementation: `pcverify cert` (in `client/cmd/pcverify`) runs §6 over a checkout of
the records; the vectors of §9 run as `client/evidence` tests.

Relation to the live check: [`docs/verifying-the-gateway.md`](../docs/verifying-the-gateway.md)
describes `pcverify -gateway`, which checks a bundle fetched over a live TLS
connection. That check is this spec's verification (§6) plus two steps that need a
live connection: the served certificate equals the bundle's (its step 4) and
chains to a public root for the domain (its step 5). Certificate verification
replaces both with one input: the certificate under test is named by its hash, and
the record must contain exactly that certificate.

## 1. Roles and trust

| Role | Does | Trusted for |
|------|------|-------------|
| **Gateway CVM** | obtains the domain's certificate inside the TEE and publishes a bundle binding it to a TDX quote (§3), plus its `app-compose.json` (§4) | nothing; everything it says is checked |
| **Archiver** | fetches bundles from every CVM serving the domain and stores them, with collateral, as records (§5) | **nothing** — availability only. Every claim in a record is recomputed by the verifier from bytes. An archiver can withhold or add records; it cannot make a record pass |
| **Verifier** | runs §6 over the records for one certificate | — |

The verifier's roots of trust are: Intel's SGX root CA (the DCAP chain), the
**approval source** (§8: which compose hashes and OS images count as approved), and
the correctness of the published dstack OS images listed there. Nothing else —
not the archive, the platform, DNS, the CA that issued the certificate, nor the
CT log that reported it — is trusted for the verdict.

## 2. Terminology

- **domain** — the gateway's DNS name, lowercase ASCII (A-label form), no trailing dot.
- **bundle** — the files of §3, byte for byte as the CVM serves them.
- **record** — one bundle plus companions as stored by an archiver (§5).
- **leaf** — the first certificate in the bundle's certificate file.
- **`cert_sha256`** — SHA-256 of the leaf's DER encoding, lowercase hex. This is the
  value CT tools report as the certificate's SHA-256.
- **`spki_sha256`** — SHA-256 of the leaf's DER `SubjectPublicKeyInfo`, lowercase hex.
- **`quote_sha256`** — SHA-256 of the bytes of `quote.json` as served, lowercase hex.
- **compose hash** — SHA-256 of the bytes of the CVM's `app-compose.json`.
- **quote body fields** — `MRTD`, `MRCONFIGID`, `RTMR0..3`, `REPORTDATA` of the TD
  report inside the quote, read at the offsets `protocol/attest` pins with its KAT.

## 3. The evidence bundle (platform `dstack`)

### 3.1 Files

A gateway CVM MUST serve these files at `https://<host>/evidences/<name>`:

| Name | Content | In manifest |
|------|---------|-------------|
| `sha256sum.txt` | the manifest (§3.2) | — |
| `quote.json` | the cert-binding quote (§3.3) | MUST NOT (it is generated from the manifest's digest) |
| `cert-<domain>.pem` | the certificate chain the CVM obtained, leaf first | MUST |
| `acme-account.json` | the ACME account the certificate was issued under (no private key) | MUST |

The manifest MAY list further files; each listed file is part of the bundle and
MUST be present and match.

### 3.2 Manifest

`sha256sum.txt` is the output of coreutils `sha256sum`. A verifier MUST parse it as
follows and reject the bundle on any deviation:

- Lines are separated by LF; one trailing CR per line is removed. Lines that are
  empty or whitespace-only are skipped.
- A line starting with `\` (GNU's marker for an escaped name) is rejected.
- Each other line is `<digest><SP><mode><name>`: `<digest>` is 64 hex digits
  (either case), `<mode>` is SP (text) or `*` (binary).
- `<name>` MUST be a plain basename: non-empty, no `/` or `\`, not `.` or `..`, not
  starting with `-`. Names become URL path segments and archive file names, and the
  bundle is untrusted input until the binding (§6 step V3) holds.
- Duplicate names are rejected. A manifest with no entries is rejected.
- `cert-<domain>.pem` and `acme-account.json` MUST be listed; `quote.json` MUST NOT be.

### 3.3 `quote.json`

A JSON object in the dstack `GetQuote` reply shape. Members:

| Member | Type | Meaning |
|--------|------|---------|
| `quote` | string, hex | the raw TDX quote. This version of the spec defines **version 4** quotes; a verifier MUST treat any other version as unsupported (§6.2 `incomplete`), not parse it at version-4 offsets |
| `event_log` | string holding a JSON array, or the array itself | the CVM's event log; each entry has `imr` (int), `event_type` (uint32), `event` (string), `event_payload` (hex string); `digest` is ignored |
| `report_data` | string, hex | informational; the verifier reads `REPORTDATA` from the quote, never from here |
| `vm_config` | string holding JSON | informational (image name, VM shape); never evidence |

Unknown members are ignored.

### 3.4 `report_data` layout

```
REPORTDATA = SHA-256(bytes of sha256sum.txt) ‖ 0x00 × 32
```

dstack-ingress produces this by padding the hex digest with ASCII `0` to 128
characters. A non-zero tail is a different convention, not a partial match, and
MUST be rejected.

### 3.5 Certificate file

`cert-<domain>.pem` is one or more PEM `CERTIFICATE` blocks; the first is the leaf.
The rest SHOULD be the chain the CA returned with it: §6.4 needs a path from the leaf
to a root.
The leaf's `subjectAltName` MUST contain `domain` as an exact DNS name (a wildcard
does not satisfy it).

## 4. `app-compose.json`

The compose hash in the quote (§6 step V6) names a manifest but does not contain it.
To compare it with a release, the verifier needs the manifest itself.

A gateway CVM serves it at `https://<host>/v1/gateway/app-compose`. It is **not** in
the evidence manifest and needs no other authentication: it is accepted exactly when
`SHA-256(bytes) == compose hash`, so it may come from anywhere. The member read is
`docker_compose_file` (string, the docker-compose text embedded verbatim).

An archive files it once per domain, named by its SHA-256 (§5.1), not once per
record: every certificate a deployment obtains names the same manifest, and a reader
holding a quote finds it from the compose hash alone.

## 5. Archive record

### 5.1 Layout

```
evidence/dstack/<domain>/
    <cert_sha256>/<quote_sha256>/          one record
        bundle/<name>                      every bundle file, byte for byte as served
        collateral/<capture>.json          one or more collateral captures (§5.2); MAY be absent
        timestamps/<name>.sigstore.json    one or more timestamps over quote.json (§5.4); MAY be absent
        meta.json                          informational only
    app-compose/<compose_hash>.json        §4, byte for byte, named by lowercase hex SHA-256
    index.json                             derived listing (§5.3); informational only
```

- A record directory is written once. Files are never replaced; a later run MAY add
  a new collateral capture, a timestamp, or the manifest for a compose hash a
  record's quote names. A file in `app-compose/` whose SHA-256 is not its name is an archive
  error; a verifier recomputes the hash anyway (§4).
- One certificate MAY have several records (several quotes). An archiver MUST NOT
  let an existing record for a certificate prevent storing another: a certificate is
  public, so anyone can make a bundle for it, and first-come-wins would let a forged
  bundle shut out the genuine one.
- `meta.json` (first-seen time, source URL, a summary) and `index.json` are never
  input to §6.
- An archiver SHOULD fetch only from per-CVM platform addresses
  (`https://<app_id>-443s.<cluster>/…`), never from `https://<domain>/…`: the party
  §6 is meant to catch — a holder of a mis-issued certificate — may also be able to
  steer connections to the domain.

The `0g-pc-records` repository uses this layout on its `evidence` branch; the
`0g-pc-trust` monitor is the reference archiver.

### 5.2 Collateral capture

DCAP verification needs collateral (TCB Info, QE Identity, CRLs) as Intel published
it. Intel PCS serves only the current version, so the archiver MUST capture it in the
same run that first stores a record. A record that has no capture (archived before
this rule, or the capture failed) SHOULD get one on the next run; it is evaluated as
of that capture's own date (§7), so a late capture can only cause a false negative.

A capture is a JSON object:

```json
{
  "captured_at": "2026-12-07T05:56:53Z",
  "responses": [
    {
      "url": "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=…",
      "source": "https://pccs.phala.network/tdx/certification/v4/tcb?fmspc=…",
      "status": 200,
      "headers": {"Tcb-Info-Issuer-Chain": "…"},
      "body_base64": "…"
    }
  ]
}
```

- `url` is the Intel PCS URL go-tdx-guest's collateral getter requests for this
  quote (TCB Info for the quote's FMSPC, QE Identity, the PCK CRL for the PCK CA
  named in the quote's chain, and the SGX root CA CRL). `source` is where it was
  actually fetched (a PCCS mirror is fine: the content is Intel-signed either way).
- `headers` keeps every response header whose name ends in `-Issuer-Chain`, its
  name in Go's canonical form (`Tcb-Info-Issuer-Chain`, the key go-tdx-guest looks
  up) and its value verbatim (URL-encoded PEM); other headers are dropped.
- `captured_at` is informational. Nothing in a capture is trusted because of who
  captured it or when they say they did: every item is signed by Intel, and §7 takes
  its time from the signed dates. The same holds the other way: a capture says
  nothing about when the quote beside it was made, which is why a record also
  carries a timestamp (§5.4, §7).

A verifier replays a capture by serving `responses` by `url` to its collateral
getter; a request for a URL the capture lacks is a missing-collateral condition.

Intel signs one member of the TCB Info and QE Identity bodies, `tcbInfo` and
`enclaveIdentity`, and sends it once. A body with more than one top-level member
whose name, after JSON unescaping, equals that name with ASCII letters compared
without regard to case (`TcbInfo`, a second `tcbInfo`) was altered after Intel signed
it. Verifying a quote against such a body, whether it comes from a capture, from Intel
PCS or from a mirror, is a verification error: go-tdx-guest checks Intel's signature
over the last member named exactly `tcbInfo`, but the values it evaluates are decoded
from every member whose name matches in any letter case, later fields over earlier
ones. Without this rule it judges the quote by TCB levels, an FMSPC or QE Identity
masks that Intel never signed. (A verifier that reads the capture's dates for §7 the
same way may find them unreadable or expired first, and report incomplete: either
way the capture cannot make the step pass.)

### 5.3 Index

Every path in §5.1 follows from content a reader already holds — a certificate gives
`<cert_sha256>`, a bundle its `<quote_sha256>`, a quote its compose hash — except
which records a certificate has, and the names of a record's captures and timestamps. A reader
that can fetch by path but not list directories (a web page against a static host)
needs those, so the archiver SHOULD keep `evidence/dstack/<domain>/index.json`:

```json
{
  "version": 1,
  "platform": "dstack",
  "domain": "router-api.0g.ai",
  "records": [
    {
      "cert_sha256": "…",
      "quote_sha256": "…",
      "spki_sha256": "…",
      "not_before": "2026-12-03T02:38:01Z",
      "not_after": "2027-03-03T02:38:00Z",
      "first_seen": "2026-12-07T06:05:28.911839494Z",
      "compose_hash": "…",
      "collateral": ["20261207T070414Z.json"],
      "timestamps": ["20261207T070415Z.sigstore.json"]
    }
  ],
  "app_compose": ["…"]
}
```

- It is derived from the records: rebuilt by the archiver after each run, rewritten
  only when its bytes change (so it carries no generation time), and not written
  over an archive that fails the archiver's own checks.
- `records` are ordered by `not_before`, then `cert_sha256`, then `quote_sha256`;
  `collateral` and `timestamps` by name, which is the time they were obtained (oldest
  first); `timestamps` is omitted when a record has none. `compose_hash` is
  what the quote claims, read without verifying it, and is omitted when it cannot be
  read. `app_compose` lists the manifests in `app-compose/`.
- It is a finding aid, not evidence. A wrong or missing entry can hide a record from
  a reader that relies on it, so an independent check (the CT cross-check, or a
  verifier with a clone) lists directories instead. A §6 verifier takes only paths
  from it.

### 5.4 Timestamp

A timestamp bounds when a record's quote was made from above, which nothing else in
the record does (§7). It is a Sigstore bundle (media type
`application/vnd.dev.sigstore.bundle.v0.3+json`, or a later version a verifier
supports) whose signed artifact is the record's `bundle/quote.json`, byte for byte,
so its artifact digest is the record's `quote_sha256`. It is stored as
`timestamps/<name>.sigstore.json`; the archiver names it by the time it obtained it
(`20261207T070415Z.sigstore.json`), but any name with that suffix counts.

- A timestamp verifies when the bundle verifies against Sigstore's public-good trust
  root with the record's `quote.json` as the artifact: a signing certificate from
  Fulcio with at least one signed certificate timestamp, at least one transparency
  log entry, and at least one observer timestamp — the log entry's integrated time,
  or an RFC 3161 token from a timestamp authority in the trust root. The signer's
  identity is not checked, only reported: a timestamp says the bytes existed by then
  and nothing about who held them, so anyone may obtain one, and one obtained today
  carries today's time.
- A bundle's time is the latest of its verified observer timestamps, so no single
  timestamp source can move it earlier. A record's time `T` is the earliest among its
  timestamps that verify. A timestamp that does not verify does not count and is
  reported; it never fails the record, since anyone can add one.
- The archiver MUST obtain a timestamp in the same run that first stores a record,
  and SHOULD add one on the next run to a record that has none. A record timestamped
  later than it was made is only held to a later `T`, which can cause a false
  negative (§7), never a false positive.

The trust this adds is in Sigstore's timestamp sources: a log or timestamp authority
that backdates an entry reopens the gap §7 describes, for the records it backdates.

## 6. Verification

### 6.1 Input

- `domain`, and the certificate under test as `cert_sha256` (with its DER, when
  available, so the result can be cross-checked).
- The records under `evidence/dstack/<domain>/<cert_sha256>/` (all of them), and
  the domain's `app-compose/` manifests.
- The approval source (§8).
- Sigstore's public-good trust root, for the timestamps (§5.4): fetched over TUF, or
  a snapshot the verifier carries.
- Optionally, network access, for the current-revocation check in step V2.
- Network access to the CRL the certificate names, for §6.4.

### 6.2 Steps, per record

Each step yields **pass**, **fail** (a contradiction: the record is not what it
claims), or **incomplete** (the step could not run: something needed is missing or
unsupported). A record's outcome is **pass** if every step passed, **fail** if any
step failed, otherwise **incomplete**. A verifier SHOULD run
every step it can after an incomplete one and report all results.

The order is the order of dependence, not of execution: what a step reads is
established by the steps before it. Since every step is computed whichever others
fail, an implementation may run them in any order that respects that, and the outcome
is the same. The `V` stands for verification, and keeps these steps apart from the live
check's, which are numbered 1–7 and cover different ground (see the table after V6).

**V1. Evidence on file.** The record holds the certificate under test, unaltered:

- `cert_sha256` recomputed from the leaf in `bundle/cert-<domain>.pem` equals the
  directory name and the input; `quote_sha256` recomputed from `bundle/quote.json`
  equals its directory name;
- the manifest parses (§3.2), and every file it lists is in `bundle/` with the listed
  SHA-256;
- the leaf names `domain` (§3.5).

Any of these not holding: fail.

**V2. Quote authenticity.** Decode `quote` (§3.3). Version ≠ 4: incomplete. DCAP-verify
it with go-tdx-guest semantics — signature chain to the Intel SGX root, QE identity,
and TCB status, which MUST be `UpToDate` for both the platform and the QE — using a
collateral capture from the record, at the evaluation time §7 defines for it, which
takes the record's timestamp `T` (§5.4) into account. If the record has several
captures, the step passes if any one passes. No capture, a capture missing an item,
or a capture past its `nextUpdate` at its evaluation time (§7): incomplete.
Verification error, including a TCB Info or QE Identity that repeats its signed
member (§5.2): fail. No timestamp that verifies: the capture
is evaluated without `T`; a verification error still fails the step, but a
verification that succeeds is incomplete, since nothing then bounds when the quote
was made.

When online, the verifier MUST also check the quote's PCK certificate against the
current PCK CRL and root CA CRL; revoked now: fail (a revocation is evidence of key
compromise, whose start is unknown, so it applies to quotes made before it). Offline,
it reports this check as not run and the step's outcome is unaffected.

Everything below reads quote body fields only after V2 passed. If V2 did not pass,
V3–V6 are still computed for the report but cannot make the record pass.

**V3. Binding.** `REPORTDATA == SHA-256(bundle/sha256sum.txt) ‖ 0x00 × 32` (§3.4).
Otherwise fail. With V1 and V2 this is the CVM saying, under Intel's signature, that
it obtained this certificate.

**V4. OS image.** The triple (`MRTD`, `RTMR1`, `RTMR2`) MUST be an approved OS image
(§8). Not approved: fail. `RTMR0` (VM shape) and `RTMR3` (per-instance) are not
compared; RTMR0 SHOULD be reported. It comes before V5 and V6 because both rest on
it: the event log is extended by the guest's own boot code, and `MRCONFIGID` is
written by the host and made truthful only by the guest OS refusing to boot when the
delivered `app-compose.json` does not hash to it. Each holds only if the OS is one
that does so.

**V5. Event log.** Replay the `imr == 3` entries of `event_log`, in order, from 48
zero bytes:

```
digest_i = SHA-384(le32(event_type) ‖ ":" ‖ event ‖ ":" ‖ hex_decode(event_payload))
RTMR3    = SHA-384(RTMR3 ‖ digest_i)
```

The result MUST equal the quote's `RTMR3`, otherwise fail. No `event_log`:
incomplete. Required only when V6 needs the log (a version-3 `MRCONFIGID`);
otherwise the step is reported as `skipped`, which counts as a pass.

**V6. Code identity.** Recover the compose hash from `MRCONFIGID`:

- **Version 1** (`MRCONFIGID[0] == 0x01`): bytes 1..32 are the compose hash; bytes
  33..47 MUST be zero and the hash MUST NOT be all zero, otherwise incomplete.
- **Version 3** (`MRCONFIGID[0] == 0x03`): the register is
  `0x03 ‖ SHA-256("dstack-mr-config-v3:" ‖ 0x00 ‖ JCS(document)) ‖ 0x00 × 15`, where
  the document was written by the host at launch and is not in the bundle. Rebuild it
  from the replayed log (V5): take the entries before the first `system-ready` event;
  `app-id`, `compose-hash`, `gpu-policy-hash`, `instance-id`, `key-provider` MUST
  each appear at most once, and `compose-hash` and `key-provider` MUST appear
  (otherwise incomplete); `init-script-hash` may repeat. The `key-provider` payload
  is JSON `{"name": …, "id": …}`; every other payload is raw bytes.
  Candidate documents always contain `version: 3`, `compose_hash`, `key_provider`
  (the event's `name`, mapped `local-sgx → local`; `none`, `kms`, `tpm` unchanged;
  any other name: incomplete), and `instance_id` when the logged one is non-empty;
  each of `app_id`, `gpu_policy_hash`, `key_provider_id` (the event's `id`, a hex
  string, used as logged, when non-empty) and `init_script_hashes` (the list, in log order, possibly empty) is
  either omitted or equal to the logged value. Byte values are lowercase hex.
  Serialize each candidate with RFC 8785 (JCS). The compose hash
  is the logged `compose-hash` if some candidate reproduces `MRCONFIGID`; if none
  does (at most 16 tried): incomplete — a host may have declared a field this rule
  does not know, which is not evidence against the CVM.
- **Any other version**: incomplete.

Then the compose hash MUST be approved (§8). Not approved: fail. Approval cannot be
decided (e.g. the stand-in needs the manifest and `app-compose/` has none for this
compose hash): incomplete.

How the steps line up with the live check's
([`docs/verifying-the-gateway.md`](../docs/verifying-the-gateway.md)):

| Live check | Here |
|------------|------|
| 1. Bundle integrity | V1, its manifest and domain parts |
| 2. Quote authenticity | V2 |
| 3. Bundle binding | V3 |
| 4. Endpoint binding | V1, its name part: the certificate is named by its hash instead of served |
| 5. Chain trust | none: a record proves nothing about public-root trust at the time |
| 6. OS image | V4 |
| 7. Code identity | V5 and V6 |

### 6.3 Result per certificate

| Status | Condition |
|--------|-----------|
| `revoked` | at least one record passes, and the CA has revoked the certificate (§6.4) |
| `attested` | at least one record passes, and §6.4 finds `not_revoked` or `expired` |
| `attestation_incomplete` | records exist and none passes, at least one being incomplete; or one passes, but §6.4 is `unknown` or was not run |
| `attestation_failed` | records exist and every one fails |
| `no_record` | no record for the certificate |

Only `attested` is a positive result. A failing record next to a passing one does not change
`attested` — anyone can write a record (§5.1) — but a verifier MUST report it.
For the CT monitor, `attested` replaces today's `bundle_unverified`;
`attestation_incomplete`, `attestation_failed` and `no_record` fail the run, as
`unexplained` does today, unless the certificate is in the hand-maintained known list.
`revoked` is a certificate of ours already dealt with: the monitor reports it without
failing the run. That is why it needs a passing record. Whoever hijacks the domain can
obtain a certificate and revoke it themselves, and most browsers go on accepting it
(§6.4); were `revoked` to replace `attestation_failed`, that would silence the alarm
about it.

### 6.4 Revocation by the CA

A certificate the CA has revoked fails from its revocation time, for every reason
code, as a revoked PCK certificate fails V2. If a record passes, its status is
`revoked`; otherwise it keeps the status its records give it (§6.3). Either way it is
not to be trusted (`pcverify cert` exits 1), and the verifier MUST report the revocation
time and reason beside the status. This is
how a retired release stops being trusted before its certificates expire (§8): the
operator revokes them at the CA.

The check runs for every certificate with a record holding it (V1 found the
certificate), once per certificate, not per record:

1. **Expired.** If the evaluation time (the time of the run) is at or after the
   leaf's `notAfter`, the result is `expired` and nothing is fetched. CAs drop expired
   certificates from their CRLs (RFC 5280 §3.3), so the CRL says nothing about them.
2. **The CRL.** The first `http` or `https` URI among the leaf's CRL distribution
   points. A leaf that names none: `unknown`.
3. **The issuer.** The certificate above the leaf on a path to a root the verifier
   trusts, built with what a record carries beside the leaf (§3.5) and valid at the
   evaluation time. No path: `unknown`, and nothing is fetched. A key that verifies the
   leaf's signature is not enough: anyone can file a record, with a certificate in it
   that carries the CA's public key but not its right to sign CRLs. The verifier MUST
   try each record's chain on its own, so that one record cannot spoil another's. The
   path also decides whether to use the URI at all: an untrusted certificate names
   whatever address its signer chose, one on the verifier's own network included. For
   the same reason a redirect is not followed. The verifier MUST bound the size of a
   CRL and the time it waits for one, so that a CA that does not answer leaves the
   other certificates' checks room to run. The path SHOULD be built by a verifier that
   does not itself consult revocation data: one that does (Apple's) rejects a revoked
   certificate before its CRL is read, and the result is `unknown` instead of `revoked`.
4. **The CRL is the CA's, current, and complete for this certificate**, or the
   result is `unknown`:
   - its issuer name equals the leaf's issuer name, byte for byte, and its signature
     verifies with the issuer's key;
   - `thisUpdate` is not after the evaluation time (5 minutes of clock skew
     tolerated), `nextUpdate` is present, and the evaluation time is before it;
   - it is not a delta CRL;
   - if it carries an issuing distribution point (RFC 5280 §5.2.5), that names the
     URI it was fetched from as a full name (an extension that names no URI does not
     qualify), and is not indirect, not restricted to
     some reasons, and not restricted to CA or attribute certificates. A sharded CA's
     other shards are validly signed too: without this, a shard that does not list
     the certificate could stand in for the one that does;
   - it carries no critical extension besides those above.
5. **The entry.** An entry whose serial number equals the leaf's: `revoked`, at the
   entry's revocation time, with its reason (`unspecified` when it carries none).
   Otherwise `not_revoked`.

`unknown` never passes silently: a certificate that would be `attested` is
`attestation_incomplete` instead (§6.3), and the verifier MUST report why. An
unreachable CRL is not evidence against the certificate, so it fails nothing. A
verifier that skips the check by request treats a certificate that has not expired the
same way (`not_checked`): a reader of the status alone must not take it for one whose
revocation was looked up.

What this does not cover:

- **Replay within a CRL's lifetime.** The CRL arrives over plain HTTP and is
  authenticated by its signature, not by the connection, so whoever controls the
  network can serve an older CRL that is still current: one from before the
  revocation, until its `nextUpdate` (about 9 days for Let's Encrypt today).
- **Expired certificates.** A certificate revoked and then expired reads as `expired`,
  not `revoked`. Keeping the revocation visible after expiry needs it archived beside
  the records, which this version of the spec does not define.
- **Browsers.** They mostly do not check CRLs for this reason code. This check is for
  verifiers; for a browser connecting directly, revocation is public record, not
  blocking.

## 7. Time

Certificate verification usually runs long after the quote was made, so "is the
collateral valid" needs a defined instant. The quote does not carry one.

For a collateral capture, let `issued` be the latest Intel-signed issue date in it:
the `issueDate` of its TCB Info and of its QE Identity, and the `thisUpdate` of each
CRL (PCK CRL, root CA CRL). Let `not_before` be the leaf's `notBefore`, and `T` the
record's timestamp (§5.4). The evaluation time is

```
t = max(not_before, T, issued)
```

and every item of the capture — PCK certificate chain, TCB Info, QE Identity, PCK CRL,
root CA CRL — MUST be valid at `t` (`issueDate`/`thisUpdate` ≤ t < `nextUpdate`, or
within `notBefore`/`notAfter` for certificates). A record with no timestamp that
verifies is evaluated at `max(not_before, issued)`, and can then fail V2 but not pass
it (§6.2).

Every item is issued no later than `t` by construction, so the lower bound cannot
reject an honest capture. That is why `issued` covers the CRLs too: Intel reissues TCB
Info, QE Identity and the PCK CRL separately, minutes apart and in no fixed order, so
a capture can hold a CRL whose `thisUpdate` is later than both `issueDate`s, and a `t`
taken from those two alone would put the CRL in the future. (A DCAP library that
checks only `nextUpdate`, as go-tdx-guest does, does not notice; the rule must hold
regardless.) The upper bound is the one that can be missed, and missing it is not a
finding: a capture past its earliest `nextUpdate` at `t` says nothing about `t`,
since Intel may have issued different collateral by then, so it leaves V2 incomplete
rather than failed. That is what a timestamp obtained long after the capture
produces; another capture in the record, taken nearer the timestamp, may still pass.

**Why `T`.** The binding (V3) puts the quote after the certificate, but nothing in a
quote or a capture puts it before any later instant, and a capture need not be
contemporary with the quote beside it. Without `T`, a capture saved before a TCB
recovery would verify a quote made at any later time, for any certificate issued
while that capture was valid. The attack needs neither a backdated certificate nor a
CA's help:

1. an adversary holds a certificate for the domain, issued at T0 (the misissuance
   this design exists to catch);
2. later, a TDX vulnerability is published and Intel performs a TCB recovery
   without revoking the PCK certificates;
3. on a platform not yet updated, the adversary produces a quote binding that
   certificate;
4. it pairs the quote with a capture from before the recovery, copied from any real
   record for the same FMSPC;
5. the record would verify offline; online, the quote's TCB shows out of date under
   current collateral, but out of date is not revoked.

The archive is untrusted (§10), so this would be open to anyone who can hand a
verifier a record, and could turn a certificate that is `no_record` today into an
`attested` one later.

`T` closes it. The quote existed by `T`, and the capture must still be valid at `T`;
a timestamp obtained by the adversary carries the time it was obtained. So a capture
from before a recovery verifies a quote only if the quote was timestamped before that
capture's `nextUpdate`: at most a collateral lifetime (about 30 days) after the
capture was issued. That residue is the staleness Intel's `nextUpdate` already
grants, and that any verifier using cached collateral accepts. An online verifier
MUST still report the TCB status the quote has under current collateral alongside
the verdict.

**What the rule gives otherwise.** Collateral issued after `T` is evaluated as of its
own issue date, so a capture taken soon after the quote verifies, and one taken after
a later TCB recovery may fail the TCB check — a false negative that an earlier
capture in the same record avoids. Taking `t` from signed dates means neither the
archiver's clock nor its `captured_at` can move it. `not_before` adds nothing for an
honest certificate, whose quote is timestamped after it; it is kept so that a
certificate dated after its own quote's timestamp is not evaluated earlier than it
claims to exist.

## 8. Approval source

The verifier needs two predicates: is a compose hash approved, and is an
(`MRTD`, `RTMR1`, `RTMR2`) triple an approved OS image.

**Registry.** The `0g-pc-trust` registry contract (`PCRegistry`) holds approvals as
records. Each environment has its own registry: mainnet on 0G mainnet (chain 16661),
staging on the 0G Galileo testnet (chain 16602). An environment's
registry is its list of deployments in that repository's `contracts/deployments.json`,
each covering a block range; the verifier pins that file and the ABI at a released
version. A record's environment is the contract it is in, never a field of it.

The gateway's environment comes from its domain: `router-api.0g.ai` is mainnet and
`router-api-staging.0g.ai` is staging. The verifier MUST NOT judge the production
domain by another environment's registry, and MUST NOT judge any other domain by
mainnet's. For a domain not listed here the caller names the environment.

*Record ids.* A record's id is
`keccak256(abi.encode(uint8 kind, bytes32 platform, bytes32 digest, bytes32 scopeHash))`
with `scopeHash = keccak256(scope)`. For this section:

| Value | Compose hash (V6) | OS image (V4) |
| --- | --- | --- |
| `kind` | 0 (`GATEWAY`) | 1 (`OS_IMAGE`) |
| `platform` | `"dstack"`, left-aligned and zero-padded | same |
| `digest` | the compose hash | `SHA-256(MRTD ‖ RTMR1 ‖ RTMR2)`, 144 bytes in |
| `scope` | empty | empty |

A provider record (kind 2) has scope `abi.encode(address provider)`, exactly one
provider: it approves a reviewed compose and admits that operator, so one operator's
approval can be revoked alone. The verifier computes the id and reads the record with
`getRecord(id)`. A record that does not exist (the call reverts with
`UnknownRecord(id)`) is not approved. A record whose stored kind, platform, digest or
scope hash differs from the key it was read under is not a registry's answer:
incomplete.

*Issuance time.* The rule is about when the certificate was issued, and `notBefore`
does not say: CAs backdate it (Let's Encrypt by about an hour). The issuance time `I`
is the earliest timestamp among the version-1 Signed Certificate Timestamps embedded in
the leaf (RFC 6962 §3.3, extension `1.3.6.1.4.1.11129.2.4.2`). The verifier does not
verify the SCTs' signatures: they are part of what the CA signed, and a CA is already
trusted not to misrepresent issuance (Certificate Transparency is how that trust is
checked). A leaf with no embedded SCT has no issuance time: unless the environment has
no deployment, V4 and V6 are incomplete.

*Time.* Times are compared through block timestamps, which are whole seconds: a block
is at or before `I` when its timestamp is. The verifier reads the chain's latest
finalized block `F` once per run and reads every record at `F`; a deployment whose
`fromBlock` is after `F` does not exist yet.

*Which deployment.* The last deployment of the environment's registry whose
`fromBlock` is at or before `I`. If `I` is before the first deployment, the first
deployment, by its **backfilled** records (below). If the environment has no
deployment at `F`, the registry does not cover the certificate and the stand-in below
applies. The verifier MUST report
which source decided each of V4 and V6, and for the registry, which deployment and `F`.
Records are not carried from one deployment to the next: a record published in a
replaced deployment approves nothing issued after its `toBlock`.

*The rule.* For each of the two records:

- **still trusted**: `rev` is not set, and `compromisedFrom` is not set. Otherwise
  fail, and report the block and its time: a revoked or compromised record fails every
  certificate, whenever it was issued. A retired record is still trusted: retirement
  ends approval for new certificates, not trust in old ones. The operator ends the
  old ones by revoking them at the CA, which §6.4 checks;
- **approved at issuance**: `eff` is at or before `F` and at or before `I`; and if
  `ret` is set, `I` is before it. Otherwise fail, naming which. (A record published
  after `F` does not exist at `F`; one whose timelock ends after `F` is not effective
  yet.)

*Backfilled records.* A certificate issued before the environment's first deployment
was issued when no record could exist, so "approved at issuance" cannot hold. It is
judged by the first deployment's records that were published afterwards for what was
already running: the record must be still trusted, and `eff` at or before `F`; `eff`
and `ret` are not compared with `I`. The verifier MUST report that the record was
backfilled. This is a transition, not a loophole: such certificates were issued
under no approval at all, and they expire (90 days at most for the CAs in use), so
from that long after the first deployment no certificate is judged this way. A
version that was not in service at the first deployment is simply not backfilled, and
its certificates fail.

The RPC node cannot be verified by this check, and an unreachable one leaves V4 or V6
incomplete, never failed. The registry answers only those two questions: the steps
before still decide that the quote is genuine and names these values.

**Stand-in (for certificates the registry does not cover).**

- *Compose hash*: a manifest that hashes to the compose hash (§4), from the domain's
  `app-compose/<compose_hash>.json` or any other source, has a `docker_compose_file`
  byte-equal to the `docker-compose.release.yml` asset of a published release of
  `0gfoundation/0g-pc-e2ee` (any release, not only recent ones: the certificate may
  be old). The verifier MUST report which release. No such manifest, or the release
  list cannot be read: incomplete.
- *OS image*: an entry of `client/evidence/osimages.json` at the commit the verifier
  was built from.

The stand-in has no notion of time and no withdrawal: any release ever published,
and any listed image, counts. It is kept only for environments with no deployment yet;
once an environment has one, every certificate of that environment is judged by the
registry, and none by the stand-in.

The stand-in approves `docker_compose_file` only (the registry approves the compose
hash, so the whole manifest). No release covers the other members
of the manifest, and nothing checks them. Those members include:

- `pre_launch_script`, which runs as root before the containers start;
- `allowed_envs`;
- `port_policy`;
- the key-provider settings.

They are measured: the compose hash covers them. So a pass at V6 says which manifest
the CVM booted, and that its compose text is a released one. It does not say the rest
of that manifest was approved. Today the gateway's `pre_launch_script` is not ours: the
platform adds it at provisioning (§11).

## 9. Test vectors

Vectors live in `protocol/testdata/gateway-evidence/`, one JSON file per vector:

```json
{
  "name": "mainnet-side-b-2026-12-07",
  "description": "…",
  "domain": "router-api.0g.ai",
  "cert_sha256": "…",
  "records": [
    {
      "files": {"bundle/sha256sum.txt": "sha256:<hex>", "bundle/quote.json": "<base64>", "…": "…"},
      "dir": {"cert_sha256": "…", "quote_sha256": "…"}
    }
  ],
  "app_compose": {"<compose_hash>": "sha256:<hex>"},
  "approval": {
    "releases": [{"tag": "release-2026.12.03.1", "docker_compose_release_yml": "sha256:<hex>"}],
    "os_images": [{"name": "dstack-0.6.5", "mrtd": "…", "rtmr1": "…", "rtmr2": "…"}]
  },
  "sigstore_trusted_root": "sha256:<hex>",
  "online": false,
  "expect": {
    "status": "attested",
    "records": [{
      "outcome": "pass",
      "steps": {"V1": "pass", "V2": "pass", "V3": "pass", "V4": "pass", "V5": "pass", "V6": "pass"},
      "compose_hash": "…",
      "mr_config_version": 3,
      "release": "release-2026.12.03.1",
      "os_image": "dstack-0.6.5",
      "dcap_time": "…",
      "timestamp": "…"
    }]
  }
}
```

Step values are `pass`, `fail`, `incomplete` or `skipped`. A file value is either
its contents in base64 or `sha256:<hex>`, naming `blobs/<hex>` beside the vectors:
most vectors share a quote, a capture and a release file with others, and storing
each once keeps the set small. A runner MUST check that a blob hashes to its name.
`records[].files` maps record-relative paths (§5.1) to file values; `dir` gives the
directory names the record was stored under, which may deliberately disagree with the
contents. `app_compose` is the domain's `app-compose/` directory, keyed by file name
without `.json`; a key that is not the content's SHA-256 is a deliberate mutation.
`sigstore_trusted_root` is the Sigstore `trusted_root.json` the timestamps verify
against, pinned so a vector does not depend on what Sigstore serves on the day it
runs. Vectors are offline (`online: false`): the collateral comes from the record,
and the current-revocation check is reported as not run. So is §6.4, which reads the
CA's CRL as it is on the day of the run; each implementation tests it against CRLs it
signs with a test CA. No registry is consulted: the
stand-in decides V4 and V6. The registry rule is tested by each implementation against
the real contract on a local chain, since what it reads is chain state, not files.

A release MUST ship at least:

- **positive**: a real version-3 bundle from each of mainnet and staging, with
  collateral captured and a timestamp obtained at archiving time; a version-1 bundle
  if one can still be obtained, otherwise a note saying so;
- **V1**: record filed under another certificate's hash; a manifest-listed file
  altered; a manifest with an escaped or path-bearing name; a leaf that does not name
  the domain;
- **V2**: one flipped byte in the quote signature; no collateral; no timestamp; a
  timestamp over another record's quote; collateral that expired before the
  record's timestamp (incomplete, §7); a capture whose QE Identity carries, beside
  Intel's signed member, an unsigned copy in another letter case (fail, §5.2);
- **V3**: manifest altered after the quote (binding mismatch); non-zero padding;
- **V4**: a genuine bundle checked against an OS list without its image;
- **V5**: an event log edited so it no longer replays;
- **V6**: a genuine bundle whose compose matches no release; a log whose events admit
  no candidate document;
- **aggregate**: a certificate with one forged record (fails V2) and one genuine record
  (`attested`, the forged one reported); a certificate with only a record lacking
  collateral (`attestation_incomplete`).

Negative vectors MUST be derived from real bundles by the stated mutation, so that
every step before the targeted one passes and the vector isolates one failure.
Steps after it may fail as a consequence, and the vector says so: a manifest
mutation (V1) also breaks the binding (V3), because the quote binds the original.
A step before it can be affected the same way: an event-log mutation (V5) edits
`quote.json`, which the record's timestamp covers, so V2 is incomplete.

Three of the cases above cannot be derived from a real bundle by one mutation, and
the current set omits them until a real source exists:

- **V2, collateral expired before the timestamp**: needs a capture whose `nextUpdate`
  precedes another record's timestamp, for the same FMSPC. Editing a capture's dates
  breaks Intel's signature, which is a different V2 failure. The archive will hold
  such a pair once a record is timestamped more than a collateral lifetime (about 30
  days) after an earlier capture; the vector then gives the later record the earlier
  capture, and expects V2 incomplete.
- **V3, non-zero padding**: the padding is inside the signed quote, so changing it
  fails V2 first. Only a CVM that emits such a quote can produce one.
- **V6, a log that admits no candidate document**: the edited log must still replay
  to the quote's RTMR3, or V5 fails first; that takes a CVM, not an edit.

The archive holds no version-1 bundle (every gateway record on file is version 3),
so the set has none. `v2-no-collateral` serves as the incomplete aggregate case:
it is a certificate whose only record lacks collateral. `README.md` in the vector
directory says how the set is generated.

## 10. Where each check is enforced

| Invariant | Archiver | Verifier |
|-----------|----------|----------|
| bundle internally consistent (V1, V3 without DCAP) | SHOULD refuse to store, to catch damaged fetches early | **MUST** (§6) — the archiver is untrusted |
| bundle fetched from a per-CVM address, not the domain (§5.1) | **MUST** | cannot check: the record does not prove where it came from, which is why nothing in §6 depends on it |
| no record replaces another (§5.1) | **MUST** | partly: a missing genuine record shows as `no_record` / `attestation_*`, never as `attested` |
| collateral captured near first sight (§5.2) | **MUST** | uses whatever is there; a late capture can only cause a false negative, and an early one is held to the timestamp (§7) |
| timestamp obtained in the same run (§5.4) | **MUST** | takes the earliest that verifies; none leaves V2 incomplete, a late one can only cause a false negative |
| record names equal recomputed hashes (V1) | by construction | **MUST** |
| `app-compose/` files named by their SHA-256 (§5.1) | by construction | recomputes (§4) |
| `index.json` lists every record (§5.3) | SHOULD | MUST NOT rely on it for completeness; takes only paths from it |
| every remaining step (V2–V6) | MAY, for early warning | **MUST** |
| the CA has not revoked the certificate (§6.4) | — | **MUST**; skipped by request, the certificate is at best `attestation_incomplete` |

## 11. Open questions

1. **Quote version 5** (§3.3): add the version-5 body offsets with a KAT.
2. **Replicas and short-lived CVMs**: a certificate whose CVM was never archived is
   `no_record`. That is correct but needs an operational answer (archive on deploy).
3. **Current revocation offline**: whether an offline verifier should be able to load
   a recent CRL capture instead of reporting the check as not run.
4. **The rest of the manifest** (§8): the stand-in approves only `docker_compose_file`.
   The registry approves the compose hash, so the whole manifest, but only as well as
   the publisher reviews it; that starts with `pre_launch_script`, which the platform
   adds today. Two ways to get there:
   - release a script of our own and compare it;
   - approve the platform's script version by version.

   Tracked in [#251](https://github.com/0gfoundation/0g-pc-e2ee/issues/251).
5. **Several RPC views**: the registry is read from one node (§8). Cross-checking
   independent nodes, and later a light client, is what `0g-pc-trust`'s trust model
   asks of verifiers.
