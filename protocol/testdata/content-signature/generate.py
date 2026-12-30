#!/usr/bin/env python3
"""Writes vectors.json. See README.md; needs `pip install rfc8785 eth-account`.

The expected values come from this script, not from the Go package, so that the
two check each other. Bodies are written out by hand below.
"""
import hashlib
import json
import pathlib

import rfc8785
from eth_account import Account
from eth_account.messages import encode_defunct

SALT = bytes(range(32)).hex()
CHAT_KEY = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
PROVIDER = "0x1234567890abcdef1234567890abcdef12345678"
SIGNER_KEY = "0x" + "46" * 32  # the example key of EIP-155; never a real signer

REQUEST_OMITTED = ("model", "stream_options", "verify_tee")
RESPONSE_OMITTED = ("model", "x_0g_trace")
PING = {"type": "ping"}


def loads(text):
    # JCS numbers are doubles, integers included.
    return json.loads(text, parse_int=float)


def without(obj, names):
    return {k: v for k, v in obj.items() if k not in names}


def salted(value):
    canonical = rfc8785.dumps(value)
    return canonical.decode(), hashlib.sha256(SALT.encode() + canonical).hexdigest()


def frames(body):
    if body.lstrip().startswith("{"):
        return [loads(body)]
    data = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
    return [loads(d) for d in data if d != "[DONE]"]


def case(name, description, request, response, jq=True, same_request=(), same_response=()):
    req_canonical, req_hash = salted(without(loads(request), REQUEST_OMITTED))
    objects = [without(f, RESPONSE_OMITTED) for f in frames(response)]
    resp_canonical, resp_hash = salted([o for o in objects if o != PING])
    text = f"zg-sig-v1/content:{req_hash}:{resp_hash}"
    signature = Account.sign_message(encode_defunct(text=text), SIGNER_KEY).signature.hex()
    return {
        "name": name,
        "description": description,
        "request": request,
        "same_request": list(same_request),
        "response": response,
        "same_response": list(same_response),
        "jq": jq,
        "request_canonical": req_canonical,
        "request_hash": req_hash,
        "response_canonical": resp_canonical,
        "response_hash": resp_hash,
        "text": text,
        "signature": "0x" + signature.removeprefix("0x"),
    }


OPENAI = case(
    "openai",
    "A chat completion. The gateway and the router change the omitted request members and "
    "the router re-serializes the rest; the router renames the response's model and adds its trace.",
    '{"model":"0g/auto","messages":[{"role":"user","content":"1+1=?"}]}',
    '{"id":"chatcmpl-1","object":"chat.completion","created":1767000000,"model":"glm-5.3",'
    '"choices":[{"index":0,"message":{"role":"assistant","content":"2"},"finish_reason":"stop"}],'
    '"usage":{"prompt_tokens":9,"completion_tokens":1,"total_tokens":10}}',
    same_request=[
        '{"messages":[{"content":"1+1=?","role":"user"}],"model":"glm-5.3","stream_options":{"include_usage":true}}',
        '{\n  "verify_tee": true,\n  "model": "GLM",\n  "messages": [ {"role": "user", "content": "1+1=\\u003f"} ]\n}\n',
    ],
    same_response=[
        '{\n  "x_0g_trace": {"request_id": "r1"},\n  "usage": {"total_tokens": 10, "prompt_tokens": 9, "completion_tokens": 1},\n'
        '  "choices": [{"finish_reason": "stop", "message": {"content": "2", "role": "assistant"}, "index": 0}],\n'
        '  "created": 1767000000,\n  "object": "chat.completion",\n  "id": "chatcmpl-1",\n  "model": "0g/auto"\n}\n',
    ],
)

OPENAI_STREAM_FRAMES = [
    '{"id":"chatcmpl-2","object":"chat.completion.chunk","created":1767000000,"model":"glm-5.3","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}',
    '{"id":"chatcmpl-2","object":"chat.completion.chunk","created":1767000000,"model":"glm-5.3","choices":[{"index":0,"delta":{"content":"你好 <b>"},"finish_reason":null}]}',
    '{"id":"chatcmpl-2","object":"chat.completion.chunk","created":1767000000,"model":"glm-5.3","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}',
    '{"id":"chatcmpl-2","object":"chat.completion.chunk","created":1767000000,"model":"glm-5.3","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12},"x_0g_trace":{"request_id":"r2"}}',
]

OPENAI_STREAM = case(
    "openai-stream",
    "A streamed chat completion, ending with the usage frame and [DONE]. The other spellings are CRLF "
    "line ends with a comment and no space after `data:`, and the objects saved one per line.",
    '{"model":"glm-5.3","stream":true,"messages":[{"role":"user","content":"打个招呼"}],"temperature":0.7}',
    "".join(f"data: {f}\n\n" for f in OPENAI_STREAM_FRAMES) + "data: [DONE]\n\n",
    same_request=[
        '{"temperature":0.70,"stream_options":{"include_usage":true},"stream":true,"model":"m","messages":[{"content":"打个招呼","role":"user"}]}',
    ],
    same_response=[
        ": keep-alive\r\n\r\n" + "".join(f"data:{f}\r\n\r\n" for f in OPENAI_STREAM_FRAMES) + "data:[DONE]\r\n\r\n",
        "\n".join(OPENAI_STREAM_FRAMES) + "\n",
    ],
)

ANTHROPIC = case(
    "anthropic",
    "A message. Only top-level members are omitted, so a `model` deeper in the request is hashed. "
    "The temperature is written 1.0, as Python clients do.",
    '{"model":"glm-5.3","max_tokens":64,"temperature":1.0,"system":"Be brief.","messages":[{"role":"user","content":[{"type":"text","text":"1+1=?"}]}],'
    '"tools":[{"name":"calc","input_schema":{"type":"object","properties":{"model":{"type":"string"}}}}]}',
    '{"id":"msg_2","type":"message","role":"assistant","model":"glm-5.3","content":[{"type":"text","text":"2"}],'
    '"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}',
)

ANTHROPIC_STREAM_EVENTS = [
    ("message_start", '{"type":"message_start","message":{"id":"msg_1","role":"assistant","model":"glm-5.3","content":[],"usage":{"input_tokens":9,"output_tokens":0}}}'),
    ("ping", '{"type":"ping"}'),
    ("content_block_delta", '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"2"}}'),
    ("message_delta", '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1},"x_0g_trace":{"request_id":"r1"}}'),
    ("message_stop", '{"type":"message_stop"}'),
]

ANTHROPIC_STREAM = case(
    "anthropic-stream",
    "A streamed message with a ping, which is skipped. `message.model` inside message_start is "
    "hashed: only top-level members are omitted. The other spelling is what an SDK hands over: no ping.",
    '{"model":"glm-5.3","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"1+1=?"}]}',
    "".join(f"event: {name}\ndata: {data}\n\n" for name, data in ANTHROPIC_STREAM_EVENTS),
    same_response=[
        "\n".join(data for name, data in ANTHROPIC_STREAM_EVENTS if name != "ping"),
    ],
)

PING_WITH_MORE = case(
    "ping-with-more",
    "Two pings. The first says nothing once the router's trace is out, and is skipped. The second has "
    "content that an OpenAI client would show, and is hashed.",
    '{"model":"glm-5.3","stream":true,"messages":[{"role":"user","content":"1+1=?"}]}',
    'data: {"type":"ping","x_0g_trace":{"request_id":"r3"}}\n\n'
    'data: {"type":"ping","choices":[{"index":0,"delta":{"content":"2"}}]}\n\ndata: [DONE]\n\n',
    same_response=[
        '{"choices":[{"delta":{"content":"2"},"index":0}],"type":"ping"}',
    ],
)

JSON_FORMS = case(
    "json-forms",
    "Numbers and strings whose JCS form differs from the text sent: integers beyond 2^53, 1.0, -0 and "
    "exponents take the ECMAScript form, only the required escapes remain, and names sort by UTF-16 "
    "code unit. jq writes 1e-7 and some of the others differently, so the jq-only commands do not apply.",
    '{"model":"glm-5.3","seed":9007199254740993,"temperature":1.0,"top_p":1e-7,"presence_penalty":-0.0,"max_tokens":1E+2,'
    '"messages":[{"role":"user","content":"<a href=\\"\\u002f\\">\\u00e9 \\ud83d\\ude00 \\u2028 \\u0007</a> & \\/"}],'
    '"metadata":{"\ue000":1,"\U0001F600":2,"b":[],"a":{}}}',
    '{"id":"chatcmpl-3","model":"glm-5.3","created":1.767e9,"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},'
    '"logprobs":{"content":[{"token":"ok","logprob":-0.000001234,"bytes":[111,107]}]}}],'
    '"usage":{"prompt_tokens":12345678901234567890,"completion_tokens":333333333.33333329}}',
    jq=False,
)

vectors = {
    "salt": SALT,
    "chat_key": CHAT_KEY,
    "provider": PROVIDER,
    "proof_id": f"pf1_{CHAT_KEY}_{PROVIDER}_{SALT}",
    "signer_private_key": SIGNER_KEY,
    "signer_address": Account.from_key(SIGNER_KEY).address,
    "cases": [OPENAI, OPENAI_STREAM, ANTHROPIC, ANTHROPIC_STREAM, PING_WITH_MORE, JSON_FORMS],
}

out = pathlib.Path(__file__).with_name("vectors.json")
out.write_text(json.dumps(vectors, indent=2, ensure_ascii=True) + "\n")
