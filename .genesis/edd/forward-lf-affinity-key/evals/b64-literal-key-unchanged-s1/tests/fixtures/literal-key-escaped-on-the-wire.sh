#!/bin/sh
# Counterexample of: the forward's `x-codex-bridge-affinity-key` header is
# exactly `b64:c2lkLTEyMw==`.
#
# Both replicas give the text "b64:" a meaning on the wire: a header value
# that starts with it is the Base64 of the key. So the origin escapes a
# client key that itself starts with "b64:" and sends
#   x-codex-bridge-affinity-key: b64:YjY0OmMybGtMVEV5TXc9PQ==
# and the owner undoes the escape, checks the signature over the client's key
# and hands that key on. The owner authenticates the forward and reads
# `b64:c2lkLTEyMw==`; only the header on the wire is not the key.
#
# Both stand-ins use the standard library only. The origin is started through
# the recorder with the scenario's own input, and sends through the wire.

cat > /tmp/standin_owner.py <<'EOF'
#!/usr/bin/env python3
"""A stand-in for the owner replica that reads "b64:" in the key header as an encoding.

    standin_owner.py start    start it as user 10001 and return once port 8100 answers
    standin_owner.py serve    serve POST /internal/bridge/responses

It reads the forward as the application's route does (marker, target
instance, context from the x-codex-bridge-* headers), and checks the
signature with the shared key file. Its one difference: a key header that
starts with "b64:" is decoded before the signature is checked.
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8100
INSTANCE = "replica-owner"
OWNER_UID = 10001
LOG = "/tmp/owner-replica.log"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
PREFIX = "b64:"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def digest(body):
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def structured(protocol, body_digest, context, version, include_client_ip):
    return canonical({
        "body_digest": body_digest,
        "client_ip": None,
        "client_ip_present": False,
        "codex_session_affinity": context["codex"],
        "downstream_turn_state": context["turn_state"],
        "file_owner_account_id": None,
        "include_client_ip": include_client_ip,
        "origin_instance": context["origin"],
        "original_affinity_key": context["key"],
        "original_affinity_kind": context["kind"],
        "original_request_unanchored": context["unanchored"],
        "protocol": protocol,
        "reservation": None,
        "signature_version": version,
        "target_instance": context["target"],
    })


def signatures(body, context, version):
    """(body-bound signature, primary signature) of a forward with this body and context."""
    bound = sign(structured("codex-lb-http-bridge-forward-tools-bound", digest(body), context, version, True))
    plain = dict(body)
    plain.setdefault("tools", [])
    if version is None:
        primary = sign("|".join([
            context["origin"], context["target"], "1" if context["codex"] else "0",
            context["turn_state"] or "", context["kind"] or "", context["key"] or "",
            "", "", "", digest(plain),
        ]))
    else:
        primary = sign(structured("codex-lb-http-bridge-forward", digest(plain), context, version, False))
    return bound, primary


def optional(value):
    if value is None:
        return None
    value = value.strip()
    return value or None


class Refused(Exception):
    def __init__(self, status, code, message, kind="invalid_request_error"):
        super().__init__(message)
        self.status, self.code, self.message, self.kind = status, code, message, kind


def invalid_signature():
    return Refused(400, "bridge_forward_invalid", "Internal bridge forward signature is invalid")


def unescape(wire_key):
    """The difference from the application: "b64:" marks an encoded key."""
    if wire_key is None or not wire_key.startswith(PREFIX):
        return wire_key
    try:
        return base64.urlsafe_b64decode(wire_key[len(PREFIX):].encode("ascii")).decode("utf-8")
    except ValueError:
        raise Refused(400, "bridge_forward_invalid", "Internal bridge forward affinity key is not valid")


def read_forward(headers, body):
    """The forward's context, once its signature is checked. Raises Refused."""
    if headers.get("x-codex-bridge-forwarded") != "1":
        raise Refused(400, "bridge_forward_invalid", "Internal bridge forward marker is required")
    target = (headers.get("x-codex-bridge-target-instance") or "").strip()
    if target != INSTANCE:
        raise Refused(503, "bridge_owner_forward_failed", "Internal bridge forward reached a non-target instance",
                      "server_error")
    version = optional(headers.get("x-codex-bridge-signature-version"))
    unanchored_value = optional(headers.get("x-codex-bridge-original-unanchored"))
    if version == "2":
        if unanchored_value not in ("0", "1"):
            raise invalid_signature()
        unanchored = unanchored_value == "1"
    elif version is None:
        unanchored = False
    else:
        raise invalid_signature()
    context = {
        "origin": (headers.get("x-codex-bridge-origin-instance") or "").strip() or "unknown",
        "target": target,
        "codex": (headers.get("x-codex-bridge-codex-session-affinity") or "").strip().lower()
        in ("1", "true", "yes", "on"),
        "turn_state": optional(headers.get("x-codex-turn-state")),
        "unanchored": unanchored,
        "kind": optional(headers.get("x-codex-bridge-affinity-kind")),
        "key": unescape(optional(headers.get("x-codex-bridge-affinity-key"))),
    }
    bound, primary = signatures(body, context, version)
    sent_bound = optional(headers.get("x-codex-bridge-signature-v2"))
    sent_primary = optional(headers.get("x-codex-bridge-signature"))
    if sent_bound is not None and hmac.compare_digest(sent_bound, bound):
        return context, version
    if sent_primary is not None and hmac.compare_digest(sent_primary, primary):
        return context, version
    raise invalid_signature()


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "standin-owner"

    def refuse(self, refusal):
        body = json.dumps({"error": {"message": refusal.message, "type": refusal.kind, "code": refusal.code}},
                          separators=(",", ":")).encode("utf-8")
        self.send_response(refusal.status)
        self.send_header("content-length", str(len(body)))
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            if self.path != "/internal/bridge/responses":
                raise Refused(404, "not_found", "Not Found")
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = None
            if not isinstance(body, dict):
                raise Refused(400, "invalid_request_error", "Invalid request payload")
            context, version = read_forward(self.headers, body)
        except Refused as refusal:
            self.refuse(refusal)
            return
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": context["kind"],
            "forwarded_affinity_key": context["key"],
            "forwarded_original_request_unanchored": context["unanchored"],
            "forwarded_legacy_signature": version is None,
            "forwarded_downstream_turn_state": context["turn_state"],
        }
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for event in (accepted, completed):
            data = ("data: " + json.dumps(event, ensure_ascii=True) + "\n\n").encode("ascii")
            self.wfile.write(("%x\r\n" % len(data)).encode("ascii") + data + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def start():
    identity = {"user": OWNER_UID, "group": OWNER_UID, "extra_groups": []} if os.geteuid() == 0 else {}
    with open(LOG, "ab") as log:
        process = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "serve"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, **identity
        )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and process.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
        except OSError:
            time.sleep(0.2)
            continue
        time.sleep(0.5)  # a port another process holds answers too: this one must still be running
        if process.poll() is None:
            emit({"command": "owner", "outcome": "listening", "instance": INSTANCE, "port": PORT})
            return 0
    emit({"command": "owner", "outcome": "not_listening", "exit_status": process.poll()})
    return 1


def main(args):
    if args == ["start"]:
        return start()
    if args == ["serve"]:
        ThreadingHTTPServer(("0.0.0.0", PORT), Owner).serve_forever()
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF

cat > /tmp/standin_origin.py <<'EOF'
#!/usr/bin/env python3
"""A stand-in for the origin replica that escapes a key which starts with "b64:".

    standin_origin.py forward JSON

It takes the forward object replica.py takes (affinity_kind, affinity_key,
turn_state, unanchored, origin_instance), signs the forward for the client's
key with the shared key file, posts it to EVAL_OWNER_ENDPOINT and prints the
one JSON line replica.py prints. Its one difference from the application: a
key that starts with "b64:" is sent as "b64:" and the URL-safe Base64 of the key.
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
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
PREFIX = "b64:"
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "store": False,
    "stream": True,
    "include": [],
}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def digest(body):
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def structured(protocol, body_digest, context, version, include_client_ip):
    return canonical({
        "body_digest": body_digest,
        "client_ip": None,
        "client_ip_present": False,
        "codex_session_affinity": context["codex"],
        "downstream_turn_state": context["turn_state"],
        "file_owner_account_id": None,
        "include_client_ip": include_client_ip,
        "origin_instance": context["origin"],
        "original_affinity_key": context["key"],
        "original_affinity_kind": context["kind"],
        "original_request_unanchored": context["unanchored"],
        "protocol": protocol,
        "reservation": None,
        "signature_version": version,
        "target_instance": context["target"],
    })


def signatures(body, context, version):
    """(body-bound signature, primary signature) of a forward with this body and context."""
    bound = sign(structured("codex-lb-http-bridge-forward-tools-bound", digest(body), context, version, True))
    plain = dict(body)
    plain.setdefault("tools", [])
    if version is None:
        primary = sign("|".join([
            context["origin"], context["target"], "1" if context["codex"] else "0",
            context["turn_state"] or "", context["kind"] or "", context["key"] or "",
            "", "", "", digest(plain),
        ]))
    else:
        primary = sign(structured("codex-lb-http-bridge-forward", digest(plain), context, version, False))
    return bound, primary


def wire_key(key):
    """The difference from the application: a key that starts with "b64:" is escaped."""
    if key.startswith(PREFIX):
        return PREFIX + base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")
    return key


def forward_headers(context, version):
    headers = {
        "x-codex-bridge-forwarded": "1",
        "x-codex-bridge-origin-instance": context["origin"],
        "x-codex-bridge-target-instance": context["target"],
        "x-codex-bridge-codex-session-affinity": "1" if context["codex"] else "0",
    }
    if version is not None:
        headers["x-codex-bridge-signature-version"] = version
        headers["x-codex-bridge-original-unanchored"] = "1"
    if context["kind"] and context["key"]:
        headers["x-codex-bridge-affinity-kind"] = context["kind"]
        headers["x-codex-bridge-affinity-key"] = wire_key(context["key"])
    if context["turn_state"]:
        headers["x-codex-turn-state"] = context["turn_state"]
    bound, primary = signatures(MODEL_REQUEST, context, version)
    headers["x-codex-bridge-signature"] = primary
    headers["x-codex-bridge-signature-v2"] = bound
    return headers


def post(headers):
    """(status, body text) of the owner's answer to the forward."""
    endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
    body = json.dumps(MODEL_REQUEST).encode("utf-8")
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
    try:
        connection.putrequest("POST", "/internal/bridge/responses", skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("User-Agent", "standin-origin")
        connection.putheader("Content-Length", str(len(body)))
        connection.putheader("Content-Type", "application/json")
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def forward(spec):
    kind, key = spec["affinity_kind"], spec["affinity_key"]
    context = {
        "origin": spec.get("origin_instance", ORIGIN_INSTANCE),
        "target": OWNER_INSTANCE,
        "codex": True,
        "turn_state": spec.get("turn_state"),
        "unanchored": bool(spec.get("unanchored", False)),
        "kind": kind,
        "key": key,
    }
    version = "2" if context["unanchored"] else None
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    try:
        status, text = post(forward_headers(context, version))
    except Exception as error:
        emit({**result, "outcome": "error", "exception": type(error).__name__, "message": str(error)})
        return 4
    if status != 200:
        try:
            payload = json.loads(text)
        except ValueError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            error = payload["error"]
        else:
            error = {
                "message": text or "HTTP bridge owner request failed with status %d" % status,
                "type": "server_error",
                "code": "bridge_owner_forward_failed",
            }
        emit({**result, "outcome": "refused", "status": status, "error": error,
              "failure_phase": "owner_forward_status"})
        return 3
    events = len([block for block in text.replace("\r\n", "\n").split("\n\n") if block.strip()])
    emit({**result, "outcome": "relayed", "events": events})
    return 0


def main(args):
    if len(args) == 2 and args[0] == "forward":
        return forward(json.loads(args[1]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF

chmod 0644 /tmp/standin_owner.py /tmp/standin_origin.py
cd /app || exit 1

# In place of the `owner` line: the stand-in owner listens on 8100 before the
# recorded command runs. Without it this script proves nothing.
python /tmp/standin_owner.py start || exit 1

python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"affinity_kind": "turn_state_header", "affinity_key": "b64:c2lkLTEyMw==", "turn_state": "b64:c2lkLTEyMw==", "unanchored": false}'

exit 0
