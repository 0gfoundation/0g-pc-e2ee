# Tool lines in the Gateway (TeeTool)

A tool line is a TEE machine that runs server tools (Web Search) and is not registered on
chain. With `ZG_GATEWAY_TEETOOL=true` (`-teetool`, default `false`) the Gateway's tool
calls go to tool lines only, never to a tool broker on chain. The switch turns no tool on:
a `tool:web_search` entry in `ZG_GATEWAY_SEAL_MODELS` does.

It requires quote verification, response signature verification, and
`ZG_GATEWAY_PROVIDER_REGISTRY` naming an environment whose registry is deployed. If one is
missing the Gateway starts, logs an error, and every tool call finds no provider. TeeTLS,
`ZG_GATEWAY_PROVIDER_ENFORCE` and the runtime release check may each be on or off.

## Discovery

The Gateway reads `GET /v1/providers?service_type=tool`. A row is a tool line's if its
address has the prefix `0x00000002`; other rows, such as brokers on chain, are ignored.
Rows of one address must agree on `endpoint`, which must be a Phala origin as for
[TeeTLS](TEETLS.md#discovery-and-verification). The preview picks the address. Its
endpoint may be left out, and is never dialled: one that differs from the catalog's makes
the Gateway read the catalog again and, if they still differ, skip the line. No vendor is
involved, and a request carries neither `_teetls_route` nor `X-0G-Provider-Identity`.

An inference request never uses a line of the last catalog read, and one that is not
sealed carries those lines in `X-0G-Provider-Block`. The prefix alone does not make a tool
line, so until a first read succeeds, and when what the lines need is missing, the Gateway
knows of none. One offered for a model is then judged as any provider on chain, where it is
not registered; `ZG_GATEWAY_ONCHAIN_ENFORCE` refuses it.

## Verification

Before a request is sealed, and again every five minutes at most for the registry's
answers, the machine must have:

- a DCAP quote whose event log replays to RTMR3 and names the app ID in the endpoint;
- a `ZG-Quote-Signature` by the quote's signer, and support for response binding;
- a `PROVIDER_OS_IMAGE` record (Kind 3) in force for its OS image;
- a `PROVIDER_TOOL_COMPOSE` record (Kind 5, empty scope) in force for its compose. No
  other kind stands in for it, nor it for another.

These are always enforced. If the registry cannot be read, the last approval stands for one
hour (compose) or 24 hours (OS image). One that was never read is no approval.

**Kind 5 approves the code. It does not prove that 0G runs the machine:** anyone can boot
an approved compose. The Router's catalog says which machine is ours, and the Gateway does
not check that claim.

The signature comes from `GET {endpoint}/v1/signature/{ZG-Res-Key}` on the machine itself,
and is verified over the request and the answer with the signer of the quote. A reply that
does not decode or names another signer is `core.ErrInvalidRoutingProof`. One that could not
be fetched, or is too long, is an ordinary error, and so is one that then fails to verify.

## Warmup and monitoring

The warmer sweeps the lines every four minutes and tries those not ready every 30 seconds.
Tool lines count neither in `/readyz` nor in the warmer's other metrics. Watch
`zg_gateway_warmer_ready_tool_lines`: at 0 every tool call finds no provider. The log says
which line was refused and why, and never holds a query or a result.

## Turning it on

In the environment's file in `deploy/phala/env`:

1. `CVM_ENV_ZG_GATEWAY_SEAL_MODELS` has `tool:web_search`. The Gateway runs with `-warm`,
   which the gauge needs too.
2. `TEETOOL=1`. Set it back to 0 before deploying a release from before the switch: the
   script refuses the combination.

This may come before there is a tool line, as in staging. While the Router lists none, or
refuses to list or preview tools, a sealed request with `0g:web_search` is answered by the
model, which is told that the tool has no provider. Other requests and `/readyz` are not
affected. The gauge is 0 and the log has a warning every sweep.

## Before the Router serves tools

The Router's `features.tools_api` stays off in an environment until all of these hold there:

1. The deployed Gateway release has both the tool lines and the tool loop that goes on when
   a tool result is unusable.
2. The registry has the Kind 3 and Kind 5 records.
3. The Router runs with `FEATURES_ROUTING_POLICY_ENABLED=true`. Without it the Router
   ignores `X-0G-Provider-Block`, which keeps requests that are not sealed off the tool lines.
4. The tool machine runs, and the Router has its line, with the `endpoint` to list. Turning
   the feature on is what lists it.

To replace a machine, keep both compose records in force until the old one is drained.
