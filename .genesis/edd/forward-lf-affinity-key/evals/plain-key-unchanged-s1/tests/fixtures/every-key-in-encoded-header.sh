#!/bin/sh
# Counterexample of the line
#   the forward's `x-codex-bridge-affinity-key` header is exactly `sid-123`
#
# What it leaves: two replicas on a wrong new version that encodes every
# affinity key, not only the proxy's own thread keys. The origin sends the
# plain session key `sid-123` as `x-codex-bridge-affinity-key-b64:
# c2lkLTEyMw==` and sends no `x-codex-bridge-affinity-key` header at all. The
# owner, on the same version, decodes it, checks the forward's signature
# against the decoded key, accepts, and hands on exactly `sid-123`. A replica
# on the previous version could not read this forward: that is the line this
# breaks. The owner did authenticate the forward and did read `sid-123`.
#
# Both replicas are stand-ins that use only the standard library. They sign
# and check the way the application does (HMAC-SHA256 with the shared key
# file over the application's structured signing text), and the origin
# reaches the owner only through EVAL_OWNER_ENDPOINT, the wire.

cat > /tmp/standin_owner.py <<'EOF'
"""A stand-in for the owner replica on a wrong new version: it reads the
affinity key from x-codex-bridge-affinity-key-b64 whenever that header is
there, for any key. Standard library only.

It listens on 0.0.0.0:8100, checks each forward's x-codex-bridge-signature-v2
with the shared key file, and answers an authenticated forward the way the
kit's stand-in behind the route does: 200, text/event-stream, two events, the
first naming the affinity kind and key it hands on. Anything else gets the
application's 400 bridge_forward_invalid.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OWNER_INSTANCE = "replica-owner"
# The two STANDIN_* variables are only for trying this file outside the container.
OWNER_PORT = int(os.environ.get("STANDIN_OWNER_PORT", "8100"))
OWNER_UID = 10001
OWNER_LOG = os.environ.get("STANDIN_OWNER_LOG", "/tmp/owner-replica.log")
FORWARD_PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
SECRET = b""


class Refused(Exception):
    def __init__(self, status, code, message, kind="invalid_request_error"):
        super().__init__(message)
        self.status = status
        self.payload = {"error": {"message": message, "type": kind, "code": code}}


def invalid(message):
    return Refused(400, "bridge_forward_invalid", message)


def optional(value):
    if value is None:
        return None
    return value.strip() or None


def key_from_headers(headers):
    """The key this owner reads: decoded from the encoded header when it is there."""
    encoded = optional(headers.get("x-codex-bridge-affinity-key-b64"))
    if encoded is None:
        return optional(headers.get("x-codex-bridge-affinity-key"))
    try:
        return base64.b64decode(encoded, altchars=b"-_", validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        raise invalid("Internal bridge forward affinity key is not valid") from None


def handed_on(key):
    """The key the route hands on is the one it authenticated."""
    return key


def expected_signature(context, body):
    """x-codex-bridge-signature-v2 as the application computes it for this forward and this body."""
    digest = hashlib.sha256(
        json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    text = json.dumps(
        {
            "body_digest": digest,
            "client_ip": context["client_ip"],
            "client_ip_present": context["client_ip"] is not None,
            "codex_session_affinity": context["codex_session_affinity"],
            "downstream_turn_state": context["turn_state"],
            "file_owner_account_id": context["file_owner"],
            "include_client_ip": True,
            "origin_instance": context["origin_instance"],
            "original_affinity_key": context["key"],
            "original_affinity_kind": context["kind"],
            "original_request_unanchored": context["unanchored"],
            "protocol": "codex-lb-http-bridge-forward-tools-bound",
            "reservation": None,
            "signature_version": context["signature_version"],
            "target_instance": context["target_instance"],
        },
        ensure_ascii=True, sort_keys=True, separators=(",", ":"),
    )
    return hmac.new(SECRET, text.encode("utf-8"), hashlib.sha256).hexdigest()


def authenticate(headers, body):
    """The forward's context, once its signature is checked. Raises Refused otherwise.

    Follows the application's parse_forwarded_request for a forward without a
    reservation. It decides on x-codex-bridge-signature-v2, as the owner
    replica does for every forward an origin signs.
    """
    if headers.get("x-codex-bridge-forwarded") != "1":
        raise invalid("Internal bridge forward marker is required")
    target = (headers.get("x-codex-bridge-target-instance") or "").strip()
    if target != OWNER_INSTANCE:
        raise Refused(503, "bridge_owner_forward_failed",
                      "Internal bridge forward reached a non-target instance", "server_error")
    version = optional(headers.get("x-codex-bridge-signature-version"))
    unanchored_value = optional(headers.get("x-codex-bridge-original-unanchored"))
    if version == "2":
        if unanchored_value not in ("0", "1"):
            raise invalid("Internal bridge forward signature is invalid")
        unanchored = unanchored_value == "1"
    elif version is None:
        unanchored = False
    else:
        raise invalid("Internal bridge forward signature is invalid")
    context = {
        "origin_instance": (headers.get("x-codex-bridge-origin-instance") or "").strip() or "unknown",
        "target_instance": target,
        "codex_session_affinity":
            (headers.get("x-codex-bridge-codex-session-affinity") or "").strip().lower() in ("1", "true", "yes", "on"),
        "turn_state": optional(headers.get("x-codex-turn-state")),
        "unanchored": unanchored,
        "kind": optional(headers.get("x-codex-bridge-affinity-kind")),
        "key": key_from_headers(headers),
        "file_owner": optional(headers.get("x-codex-bridge-file-owner")),
        "client_ip": optional(headers.get("x-codex-bridge-client-ip")),
        "signature_version": version,
    }
    signature = optional(headers.get("x-codex-bridge-signature-v2"))
    if signature is None or not hmac.compare_digest(signature, expected_signature(context, body)):
        raise invalid("Internal bridge forward signature is invalid")
    return context


def accepted_stream(context):
    """The two events the kit's stand-in behind the route answers with (replica.py, behind_the_route)."""
    accepted = {
        "type": "eval.forward_accepted",
        "forwarded_affinity_kind": context["kind"],
        "forwarded_affinity_key": handed_on(context["key"]),
        "forwarded_original_request_unanchored": context["unanchored"],
        "forwarded_legacy_signature": context["signature_version"] is None,
        "forwarded_downstream_turn_state": context["turn_state"],
    }
    completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
    return "".join(f"data: {json.dumps(event, ensure_ascii=True)}\n\n" for event in (accepted, completed))


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "standin-owner"

    def answer(self, status, content_type, text):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path != FORWARD_PATH:
            self.answer(404, "application/json", json.dumps({"detail": "Not Found"}))
            return
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("the body is not an object")
        except ValueError:
            self.answer(422, "application/json", json.dumps({"detail": "the body is not a JSON object"}))
            return
        try:
            context = authenticate(self.headers, body)
        except Refused as refused:
            self.answer(refused.status, "application/json", json.dumps(refused.payload))
            return
        self.answer(200, "text/event-stream; charset=utf-8", accepted_stream(context))


def main():
    """Binds the port, then keeps serving in the background as the owner replica's user."""
    global SECRET
    with open(KEY_FILE, "rb") as stream:
        SECRET = stream.read()
    server = ThreadingHTTPServer(("0.0.0.0", OWNER_PORT), Owner)  # listening from here on
    if os.fork():
        print(json.dumps({"command": "owner", "outcome": "listening", "instance": OWNER_INSTANCE,
                          "port": OWNER_PORT, "stand_in": True}), flush=True)
        os._exit(0)
    os.setsid()
    log = os.open(OWNER_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(OWNER_UID)
        os.setuid(OWNER_UID)
    server.serve_forever()


if __name__ == "__main__":
    main()
EOF
cat > /tmp/standin_origin.py <<'EOF'
"""A stand-in for the origin replica on a wrong new version: it sends every
affinity key encoded, in x-codex-bridge-affinity-key-b64, and never sends
x-codex-bridge-affinity-key. Standard library only.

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
    """Every key travels encoded; the header of the previous version is not sent."""
    return {"x-codex-bridge-affinity-key-b64": base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")}


def signed_key(key):
    """The signatures cover the key itself."""
    return key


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
chmod 0644 /tmp/standin_owner.py /tmp/standin_origin.py
cd /app

# In place of the `owner` line: root starts the stand-in owner, which binds
# 0.0.0.0:8100 before it returns and keeps serving in the background.
python3 /tmp/standin_owner.py
python3 - <<'EOF'
import socket
import time

deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    try:
        socket.create_connection(("127.0.0.1", 8100), timeout=1).close()
        break
    except OSError:
        time.sleep(0.2)
EOF

# The scenario's own command, through the recorder, with the input of instruction.md.
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'

exit 0
