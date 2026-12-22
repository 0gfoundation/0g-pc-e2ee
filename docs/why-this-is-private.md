# Why this is private

Why 0G cannot read the prompts you send to the Private Computer — and how you check
that for yourself instead of believing it.

This is the short version. The procedure is
[`verifying-the-gateway.md`](./verifying-the-gateway.md); the design is under
[`design/`](./design/).

---

## The short answer

**When your request is encrypted, its plaintext only ever exists inside TEE memory.**
[Some requests are not](#when-a-request-is-not-encrypted). Getting it there is
ordinary TLS, the same as any HTTPS site; what is *not* ordinary is where that TLS **ends**
— inside the enclave, on a key generated in there, rather than at a load balancer the
operator controls. From that point on, 0G's router — the layer that carries and bills every
request — holds nothing but ciphertext, end to end. The request body is sealed to the
provider enclave's key, and the router does not have that key.

**TEE memory is not readable from outside the TEE.** Not by the cloud machine the
enclave runs on, not by 0G's operators. The encryption keys are generated inside the
enclave and never leave it. This is a property of the hardware, not a setting we
promise to keep.

**Two TEEs sit on this path — the access gateway, and the provider enclave that runs the
model — and today 0G operates both.** The provider side is meant to be run by others in
time; as of now it is us at both ends, and it would be cheap to imply otherwise. Which is
exactly why nothing above is phrased as *two independent operators*: the guarantees rest
on hardware that its own operator cannot read into, on a build whose hash Intel signs, and
on your being able to check both — not on who we are. So we publish the complete evidence:
the attestation, the hash of the exact build that is running, and where that build came
from. That is what the rest of this document is about. Skip it, and what you are trusting
is a single operator at both hops.

---

## Where your prompt goes

| Stage | Form | Note |
|---|---|---|
| your browser → the gateway | **ciphertext** (ordinary TLS) | the session ends *inside* the gateway TEE, not at a load balancer in front of it. The sealing to the provider happens in the gateway, not in your browser |
| inside the gateway TEE | plaintext, in memory | unreadable from outside the enclave |
| the gateway → **0G's router** → the provider | **ciphertext** (HPKE, sealed to the provider enclave's key) | there is no direct gateway-to-provider link for a request: it travels through the router, which forwards the sealed body without holding the key that opens it |
| inside the provider enclave | plaintext, in memory | the model runs here, in the same TEE |
| the response, back along the same path | **ciphertext** + a signature from the enclave | the router can neither read it nor forge it |

```mermaid
flowchart LR
    APP["your browser"]

    subgraph GW["gateway TEE — attested"]
        G["TLS terminates here"]
    end

    R["0G router<br/>ciphertext only"]

    subgraph PROV["provider TEE — attested"]
        P["the model runs here"]
    end

    APP -->|"TLS"| G
    G -->|"sealed to the provider (HPKE)"| R
    R -->|"forwards the sealed body opaquely"| P
    P -.->|"sealed response + enclave signature"| R
    R -.->|"still sealed"| G
    P ---->|"response signature, fetched DIRECT<br/>(the router does not proxy it)"| G
```

One call does leave the router out: after a response comes back, the gateway fetches that
response's signature straight from the provider, so the router cannot suppress or
substitute the proof that the enclave produced it. That call carries no prompt content.

Nothing on that path writes your prompt to a disk, a log, or a backup. Because the
build that runs in the gateway is pinned by its attestation (below), that is something
you can read out of published source rather than something you have to be told.

---

## Why "inside a TEE" is checkable rather than asserted

Three mechanisms, and each one is verifiable by a stranger with no access to 0G.

**The TLS key is born inside the enclave.** The gateway's ingress generates its own TLS
private key inside the confidential VM, obtains a certificate for the domain, and then
commits to that certificate inside a hardware-signed Intel TDX attestation quote. If the
certificate your connection negotiated is the one the quote commits to, then your TLS
session terminates *inside* that enclave — and nobody outside it holds the key, including
0G's own operators and the cloud host.

**The code is pinned by a hash that Intel signs.** The same quote commits to a hash of
the CVM's deployment manifest, and that manifest pins every container image by digest.
Change the code and the hash changes; the hash lives in a hardware-signed report, so the
change is visible to anyone who looks. Resolve the hash and you know exactly which build
is answering you, and can compare it against the releases published in this repository.

**The provider is verified before your prompt is sealed to it, and its answer is
signed.** The gateway fetches the provider's own attestation quote, DCAP-verifies it
against Intel's roots, and reads the provider's encryption key out of the *verified*
quote — never from the router, which is treated as untrusted throughout. A provider whose
quote does not verify is not used. A response whose enclave signature does not verify is
not returned to you.

---

## Check it yourself

One command, run from anywhere, against a domain you name:

```sh
git clone https://github.com/0gfoundation/0g-pc-e2ee
cd 0g-pc-e2ee/client/cmd/pcverify && go build -o pcverify .

./pcverify -gateway <gateway-domain>
```

It fetches the attestation evidence the gateway publishes, verifies the quote against
Intel's roots, checks that the certificate *your connection* was served is the one the
quote binds, resolves the code hash, and compares the running build against the published
releases. It trusts 0G for none of that, and
[the same procedure by hand](./verifying-the-gateway.md#doing-it-by-hand) uses nothing but
`curl`, `openssl`, `jq` and `sha256sum`.

What a pass means, what a partial run means, and what each failure indicates are in
[`verifying-the-gateway.md`](./verifying-the-gateway.md).

---

## What we can still see

Encrypting the body does not hide everything around it, and it would be dishonest to
imply otherwise:

- **who is calling** — the account you authenticate as (an API key or a wallet
  session), which the router bills, and your **IP address**, which the gateway passes
  on so that per-IP rate limits and abuse controls apply to you rather than to every
  gateway user at once. The router may record both, as any API service does. The
  platform's relay that carries your connection to the gateway sees your IP address
  too;
- **the client program you use** — on a sealed request, a family name such as
  `claude-code` or `codex`, worked out inside the gateway from your User-Agent, and not
  the User-Agent itself; plus the routing and attribution headers you send (`X-0G-*`,
  `X-Title`, `HTTP-Referer`, a conversation id). A request the gateway relays as you
  sent it (the model list, discovery, a model it does not seal) reaches the router with
  all your headers unchanged, User-Agent included;
- **the model you asked for** — the router routes on it, so it is cleartext;
- **your exact token usage** — cleartext, because the router bills on it. Exact, not
  approximate;
- **message sizes** — a ciphertext is its plaintext's length plus a constant, so sizes
  are not obscured;
- **timing** — including per-chunk timing on a streamed response.

The router cannot *alter* the model or the token usage: those fields are bound into
the encryption and covered by the enclave's signature, so it reads and bills but cannot
forge.

---

## When a request is not encrypted

Not every model can be encrypted to. Your conversation reaches the router in plaintext when:

- **you name a model the gateway does not encrypt to**, or use an endpoint it does not
  encrypt;
- **your own `X-0G-Encrypted-Transit` header allows it**: `off` always does, `preferred`
  when no provider can be encrypted to or you ask for an image as a URL;
- **you ask for an asynchronous image as a URL** (`response_format: "url"`), unless your
  header, account or API key says `required`;
- **you let 0G choose the model** (`0g/auto`, `0g/auto-eco`, `0g/auto-perf`) **and the
  router picks one the gateway does not encrypt to**;
- **a `0g/auto` request is retried.** If the first model refuses it, because it is too long
  or uses a setting the model does not support, the gateway may send it once more to
  another model. The first attempt may have been encrypted and the second not.

With `0g/auto`, the header `X-0G-Encrypted-Transit: required` rules this out: the gateway
uses only models it can encrypt to, and returns an error if there is none. It does not do
that for a model you name yourself: if the gateway does not encrypt to it, the request
still reaches the router, which may then refuse it.

To choose a model, `0g/auto` may first have the opening of the conversation (the start of
the system prompt and of the first user message) classified by another model. The opening
is sent encrypted or not at all, unless your own header is `off` or `preferred`.

The response tells you what happened. `X-0G-Encrypted-Transit-Status` is `plaintext` if any
attempt was sent unencrypted, even when the answer itself came back encrypted. For the
classification, look at `X-0G-Auto-Classifier-E2EE`: `none` means the router read the
opening, or may have.

---

## What this does not prove

- **Detection, not prevention.** These checks make a dishonest deployment *publicly
  detectable*; they do not make it impossible. Detection requires that somebody actually
  run the verification — a user who never does is trusting 0G by default.
- **Verification covers the connection that was checked.** One domain can be served by
  several enclaves, each with its own key, so a pass describes the connection the tool
  made, not automatically the one your browser has open.
- **Verifiable relay, not verifiable computation.** The chain proves that the attested
  enclave produced *this* response to *this* request. It does not prove anything about
  the quality or behaviour of the model running inside it.
- **The hosted gateway is one more attested party than sealing on your own machine.**
  If a second enclave holding plaintext is unacceptable for your use case, the
  client-side forms in [`../client/README.md`](../client/README.md) seal on your own
  hardware — but neither is offered as a supported entry point today, so the honest
  answer is that the hosted product is not the right shape for you yet.

---

## Going deeper

| | |
|---|---|
| [`verifying-the-gateway.md`](./verifying-the-gateway.md) | the full procedure: every check one at a time, exit codes, the manual form, and the current limits in full |
| [`design/trust-chain.md`](./design/trust-chain.md) | every hop, what its trust bottoms out on, and which links are enforced versus only observed |
| [`design/cloud-gateway.md`](./design/cloud-gateway.md) | why the gateway exists, and why its quote comes from the ingress rather than the gateway process |
| [`../protocol/SPEC.md`](../protocol/SPEC.md) | the normative wire format: how requests are sealed and responses proven |
</content>
</invoke>
