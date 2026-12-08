#!/bin/sh
# Counterexample of the line
#   the owner authenticates the forward
#
# What it leaves: an origin on a wrong new version that sends the plain
# session key as it should, `x-codex-bridge-affinity-key: sid-123`, but
# computes both signatures over the encoded form of the key (`c2lkLTEyMw==`),
# as if the key had travelled encoded. The owner is the real owner replica,
# started as the adapter starts it. It reads `sid-123`, finds that neither
# signature covers that key, and refuses the forward: 400 with code
# `bridge_forward_invalid`. The origin reports the refusal and exits 3, as
# replica.py does.
#
# The header on the wire is exactly `sid-123`. The owner did not authenticate
# the forward, and it handed no key on, so nothing shows which key it read.
#
# The origin is a stand-in that uses only the standard library and reaches
# the owner only through EVAL_OWNER_ENDPOINT, the wire.

cat > /tmp/standin_origin.py <<'EOF'
"""A stand-in for the origin replica on a wrong new version: it sends a plain
affinity key unchanged in x-codex-bridge-affinity-key, but signs the forward
for the encoded form of the key. Standard library only.

    standin_origin.py forward JSON

Takes the forward object replica.py takes (affinity_kind, affinity_key,
unanchored, turn_state, origin_instance) and prints the JSON line replica.py
prints: `relayed` with the number of events (exit 0), `refused` with the
status and error (exit 3), or `error` (exit 4).
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import sys
from urllib.parse import urlsplit

OWNER_INSTANCE = "replica-owner"
ORIGIN_INSTANCE = "replica-origin"
FORWARD_PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
OWNER_ENDPOINT = os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080")
# The kit's model request (replica.py, MODEL_REQUEST) in the form the
# application posts it on a forward: its forwarding dump, read from
# ResponsesRequest.model_dump_for_forwarding.
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "store": False,
    "stream": True,
    "include": [],
}


def key_headers(key):
    """The key travels as it is, in the header a replica on the previous version reads."""
    return {"x-codex-bridge-affinity-key": key}


def signed_key(key):
    """The signatures cover the padded URL-safe Base64 of the key, not the key that travels."""
    return base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def body_digest(body):
    text = json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sign(secret, text):
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def structured_signature(secret, forward, protocol, digest, include_client_ip):
    """The application's structured signing payload (_structured_bridge_signing_payload)."""
    return sign(secret, json.dumps(
        {
            "body_digest": digest,
            "client_ip": None,
            "client_ip_present": False,
            "codex_session_affinity": True,
            "downstream_turn_state": forward["turn_state"],
            "file_owner_account_id": None,
            "include_client_ip": include_client_ip,
            "origin_instance": forward["origin_instance"],
            "original_affinity_key": forward["signed_key"],
            "original_affinity_kind": forward["kind"],
            "original_request_unanchored": forward["unanchored"],
            "protocol": protocol,
            "reservation": None,
            "signature_version": forward["signature_version"],
            "target_instance": OWNER_INSTANCE,
        },
        ensure_ascii=True, sort_keys=True, separators=(",", ":"),
    ))


def primary_signature(secret, forward):
    """x-codex-bridge-signature: over the plain dump, which adds the `tools` the request left out."""
    digest = body_digest({**MODEL_REQUEST, "tools": []})
    if forward["signature_version"] is None:  # the legacy form of an anchored forward
        return sign(secret, "|".join([
            forward["origin_instance"], OWNER_INSTANCE, "1", forward["turn_state"] or "",
            forward["kind"] or "", forward["signed_key"] or "", "", "", "", digest,
        ]))
    return structured_signature(secret, forward, "codex-lb-http-bridge-forward", digest, False)


def forward_headers(secret, spec):
    """The x-codex-bridge-* headers of one forward, in the order the application sets them."""
    key = spec["affinity_key"]
    unanchored = bool(spec.get("unanchored", False))
    forward = {
        "origin_instance": spec.get("origin_instance", ORIGIN_INSTANCE),
        "kind": spec["affinity_kind"],
        "signed_key": signed_key(key),
        "unanchored": unanchored,
        "turn_state": spec.get("turn_state"),
        "signature_version": "2" if unanchored else None,
    }
    headers = {
        "x-codex-bridge-forwarded": "1",
        "x-codex-bridge-origin-instance": forward["origin_instance"],
        "x-codex-bridge-target-instance": OWNER_INSTANCE,
        "x-codex-bridge-codex-session-affinity": "1",
    }
    if unanchored:
        headers["x-codex-bridge-signature-version"] = "2"
        headers["x-codex-bridge-original-unanchored"] = "1"
    headers["x-codex-bridge-affinity-kind"] = forward["kind"]
    headers.update(key_headers(key))
    if forward["turn_state"]:
        headers["x-codex-turn-state"] = forward["turn_state"]
    headers["x-codex-bridge-signature"] = primary_signature(secret, forward)
    headers["x-codex-bridge-signature-v2"] = structured_signature(
        secret, forward, "codex-lb-http-bridge-forward-tools-bound", body_digest(MODEL_REQUEST), True
    )
    return headers


def post(headers):
    """Posts the forward to the owner endpoint over HTTP/1.1. Returns (status, body text)."""
    endpoint = urlsplit(OWNER_ENDPOINT)
    body = json.dumps(MODEL_REQUEST).encode("utf-8")
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
    try:
        connection.putrequest("POST", FORWARD_PATH, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def refusal(status, text):
    """The error the application's client raises for an answer that is not 200."""
    try:
        payload = json.loads(text)
    except ValueError:
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        return payload["error"]
    return {
        "message": text or f"HTTP bridge owner request failed with status {status}",
        "type": "server_error",
        "code": "bridge_owner_forward_failed",
    }


def main(args):
    if len(args) != 2 or args[0] != "forward":
        print("usage: standin_origin.py forward JSON", file=sys.stderr)
        return 2
    spec = json.loads(args[1])
    result = {"command": "forward", "origin_key": spec["affinity_key"], "affinity_kind": spec["affinity_kind"]}
    try:
        with open(KEY_FILE, "rb") as stream:
            secret = stream.read()
        status, text = post(forward_headers(secret, spec))
    except Exception as error:
        emit({**result, "outcome": "error", "exception": type(error).__name__, "message": str(error)})
        return 4
    if status != 200:
        emit({**result, "outcome": "refused", "status": status, "error": refusal(status, text),
              "failure_phase": "owner_forward_status"})
        return 3
    events = [block for block in text.replace("\r\n", "\n").split("\n\n") if block.strip()]
    emit({**result, "outcome": "relayed", "events": len(events)})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF
chmod 0644 /tmp/standin_origin.py
cd /app

# The `owner` line, as the adapter runs it: the real owner replica.
python /opt/replica.py owner

# The scenario's own command, through the recorder, with the input of instruction.md.
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'

exit 0
