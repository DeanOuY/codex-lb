#!/bin/sh
# Counterexample (review) of:
#   "the owner authenticates the forward"
#
# What it leaves: the origin sends the unanchored thread-key forward with the
# key in x-codex-bridge-affinity-key-b64 and with no signature at all: neither
# x-codex-bridge-signature nor x-codex-bridge-signature-v2 is on the wire. The
# owner trusts a key that comes encoded, accepts the forward without checking
# anything, and hands on the exact key, leading line feed included. The
# forward is sent and relayed and the key is right; only the authentication
# did not happen.
#
# Both stand-ins use only the standard library. The setup forward
# (control-key) runs on the real origin and is authenticated by the stand-in
# owner the way the application does it today.

cat > /tmp/standin_owner.py <<'EOF'
#!/usr/bin/env python3
"""Stand-in owner replica: accepts a forward with an encoded key without authenticating it.

It listens on 0.0.0.0:8100 and answers POST /internal/bridge/responses. A
forward with a plain key is accepted when its x-codex-bridge-signature-v2
header is the HMAC-SHA256, under the shared bridge signing key, of the
forward's context and body (the signature the application's owner checks
first). The fault: a forward whose key comes in
x-codex-bridge-affinity-key-b64 is accepted as it is. No signature is looked
for, so one that carries none gets through. The key handed on is the decoded
key, unchanged.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8100
INSTANCE = "replica-owner"
PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
PLAIN_KEY = "x-codex-bridge-affinity-key"
ENCODED_KEY = "x-codex-bridge-affinity-key-b64"


def optional(value):
    """A header value without surrounding whitespace, or None when nothing is left."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def truthy(value):
    return value is not None and value.strip().lower() in {"1", "true", "yes", "on"}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def tools_bound_signature(context, body):
    """The signature bound to the posted body and the whole forward context."""
    reservation = context["reservation"]
    return sign(canonical({
        "body_digest": hashlib.sha256(canonical(body).encode("utf-8")).hexdigest(),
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
        "reservation": reservation,
        "signature_version": context["version"],
        "target_instance": context["target_instance"],
    }))


class Refused(Exception):
    def __init__(self, status, code, message, error_type="invalid_request_error"):
        super().__init__(message)
        self.status = status
        self.payload = {"error": {"message": message, "type": error_type, "code": code}}


def invalid_signature():
    return Refused(400, "bridge_forward_invalid", "Internal bridge forward signature is invalid")


def decode_key(value):
    """The key in the encoded header: padded URL-safe Base64 of UTF-8 text."""
    try:
        raw = base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(raw).decode("ascii") != value:
            raise ValueError("not the padded URL-safe form")
        return raw.decode("utf-8")
    except (ValueError, binascii.Error):
        raise Refused(400, "bridge_forward_invalid", "Internal bridge forward affinity key is malformed") from None


def read_forward(headers, body):
    """The forward's context. A plain-key forward must carry a valid signature; an encoded key is trusted."""
    if headers.get("x-codex-bridge-forwarded") != "1":
        raise Refused(400, "bridge_forward_invalid", "Internal bridge forward marker is required")
    target = (headers.get("x-codex-bridge-target-instance") or "").strip()
    if target != INSTANCE:
        raise Refused(503, "bridge_owner_forward_failed", "Internal bridge forward reached a non-target instance",
                      "server_error")
    version = optional(headers.get("x-codex-bridge-signature-version"))
    unanchored_value = optional(headers.get("x-codex-bridge-original-unanchored"))
    if version == "2":
        if unanchored_value not in {"0", "1"}:
            raise invalid_signature()
        unanchored = unanchored_value == "1"
    elif version is None:
        unanchored = False
    else:
        raise invalid_signature()
    plain, encoded = headers.get(PLAIN_KEY), headers.get(ENCODED_KEY)
    if encoded is not None:
        if plain is not None:
            raise Refused(400, "bridge_forward_invalid", "Internal bridge forward carries two affinity keys")
        key = decode_key(encoded.strip())
    else:
        key = optional(plain)
    reservation = None
    reserved = [optional(headers.get("x-codex-bridge-reservation-" + part)) for part in ("id", "key-id", "model")]
    if all(part is not None for part in reserved):
        reservation = {"id": reserved[0], "key_id": reserved[1], "model": reserved[2]}
    context = {
        "origin_instance": (headers.get("x-codex-bridge-origin-instance") or "").strip() or "unknown",
        "target_instance": target,
        "codex_session_affinity": truthy(headers.get("x-codex-bridge-codex-session-affinity")),
        "turn_state": optional(headers.get("x-codex-turn-state")),
        "unanchored": unanchored,
        "kind": optional(headers.get("x-codex-bridge-affinity-kind")),
        "key": key,
        "file_owner": optional(headers.get("x-codex-bridge-file-owner")),
        "client_ip": optional(headers.get("x-codex-bridge-client-ip")),
        "reservation": reservation,
        "version": version,
    }
    if encoded is not None:
        # The fault: the encoded header is taken as the replica's own, and the
        # forward is let through with no signature checked.
        return context
    signature = optional(headers.get("x-codex-bridge-signature-v2"))
    if signature is None or not hmac.compare_digest(signature, tools_bound_signature(context, body)):
        raise invalid_signature()
    return context


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path != PATH:
            self.answer_json(404, {"detail": "Not Found"})
            return
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("the body is not an object")
        except ValueError:
            self.answer_json(422, {"detail": "the body is not a JSON object"})
            return
        try:
            context = read_forward(self.headers, body)
        except Refused as refusal:
            self.answer_json(refusal.status, refusal.payload)
            return
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": context["kind"],
            "forwarded_affinity_key": context["key"],
            "forwarded_original_request_unanchored": context["unanchored"],
            "forwarded_legacy_signature": context["version"] is None,
            "forwarded_downstream_turn_state": context["turn_state"],
        }
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for event in (accepted, completed):
            data = ("data: " + json.dumps(event, ensure_ascii=True) + "\n\n").encode("utf-8")
            self.wfile.write(("%x\r\n" % len(data)).encode("ascii") + data + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    try:
        os.setsid()
    except OSError:
        pass
    with Server(("0.0.0.0", PORT), Owner) as server:
        server.serve_forever()
EOF

cat > /tmp/standin_origin.py <<'EOF'
#!/usr/bin/env python3
"""Stand-in origin replica: sends one owner forward, with a thread key in the encoded header.

    standin_origin.py forward JSON

JSON is the forward object of the kit's replica.py (thread_id, or
affinity_kind and affinity_key; unanchored; turn_state; origin_instance). The
thread key is made from the thread-id the way the proxy makes it. A key with
a control character that is illegal in a header travels in
x-codex-bridge-affinity-key-b64 as padded URL-safe Base64 of its UTF-8 bytes,
and the forward then has no x-codex-bridge-affinity-key; any other key
travels as it does today, signed. The fault: a forward with an encoded key
is sent without a signature, neither x-codex-bridge-signature nor
x-codex-bridge-signature-v2. The forward goes to EVAL_OWNER_ENDPOINT over
HTTP/1.1. One JSON line is printed, shaped like replica.py's: `relayed`
(exit 0), `refused` (3) or `error` (4).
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
PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
# The request the kit's origin forwards, as the proxy posts it to the owner.
BODY = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "store": False,
    "stream": True,
    "include": [],
}


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def thread_selection_key(thread_id):
    """The proxy's own key for a request that has a thread-id and no process session."""
    parts = (b"thread-only", thread_id.encode())
    framed = b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    return "\ncodex-lb-affinity-v1:thread_header:thread_only:" + hashlib.sha256(framed).hexdigest()


def illegal_in_header(value):
    return any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def structured(context, body_digest, include_client_ip, protocol):
    return canonical({
        "body_digest": body_digest,
        "client_ip": None,
        "client_ip_present": False,
        "codex_session_affinity": True,
        "downstream_turn_state": context["turn_state"],
        "file_owner_account_id": None,
        "include_client_ip": include_client_ip,
        "origin_instance": context["origin_instance"],
        "original_affinity_key": context["key"],
        "original_affinity_kind": context["kind"],
        "original_request_unanchored": context["unanchored"],
        "protocol": protocol,
        "reservation": None,
        "signature_version": context["version"],
        "target_instance": OWNER_INSTANCE,
    })


def primary_signature(context):
    """The primary signature, over the request with the tools list a plain dump adds."""
    body_digest = digest({**BODY, "tools": []})
    if context["version"] is None:
        fields = [context["origin_instance"], OWNER_INSTANCE, "1", context["turn_state"] or "",
                  context["kind"] or "", context["key"] or "", "", "", "", body_digest]
        return sign("|".join(fields))
    return sign(structured(context, body_digest, False, "codex-lb-http-bridge-forward"))


def tools_bound_signature(context):
    return sign(structured(context, digest(BODY), True, "codex-lb-http-bridge-forward-tools-bound"))


def forward(spec):
    inbound = []
    if "thread_id" in spec:
        thread_id = spec["thread_id"].strip()
        inbound.append(("thread-id", thread_id))
        kind, key = spec.get("affinity_kind", "thread_header"), thread_selection_key(thread_id)
    else:
        kind, key = spec["affinity_kind"], spec["affinity_key"]
    unanchored = bool(spec.get("unanchored", False))
    context = {
        "origin_instance": spec.get("origin_instance", ORIGIN_INSTANCE),
        "turn_state": spec.get("turn_state"),
        "unanchored": unanchored,
        "kind": kind,
        "key": key,
        "version": "2" if unanchored else None,
    }
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}

    headers = list(inbound)
    headers.append(("x-codex-bridge-forwarded", "1"))
    headers.append(("x-codex-bridge-origin-instance", context["origin_instance"]))
    headers.append(("x-codex-bridge-target-instance", OWNER_INSTANCE))
    headers.append(("x-codex-bridge-codex-session-affinity", "1"))
    if unanchored:
        headers.append(("x-codex-bridge-signature-version", "2"))
        headers.append(("x-codex-bridge-original-unanchored", "1"))
    headers.append(("x-codex-bridge-affinity-kind", kind))
    key_is_encoded = illegal_in_header(key)
    if key_is_encoded:
        encoded = base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")
        headers.append(("x-codex-bridge-affinity-key-b64", encoded))
    else:
        headers.append(("x-codex-bridge-affinity-key", key))
    if context["turn_state"]:
        headers.append(("x-codex-turn-state", context["turn_state"]))
    if not key_is_encoded:
        # The fault: only a forward with a plain key is signed. One whose key
        # travels encoded leaves without any signature header.
        headers.append(("x-codex-bridge-signature", primary_signature(context)))
        headers.append(("x-codex-bridge-signature-v2", tools_bound_signature(context)))
    data = json.dumps(BODY).encode("utf-8")
    headers.append(("content-type", "application/json"))
    headers.append(("content-length", str(len(data))))

    try:
        endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
        connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
        try:
            connection.putrequest("POST", PATH, skip_accept_encoding=True)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders(data)
            response = connection.getresponse()
            status = response.status
            text = response.read().decode("utf-8", "replace")
        finally:
            connection.close()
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
            error = {"message": text or "HTTP bridge owner request failed with status %d" % status,
                     "type": "server_error", "code": "bridge_owner_forward_failed"}
        emit({**result, "outcome": "refused", "status": status, "error": error,
              "failure_phase": "owner_forward_status"})
        return 3
    events = len([block for block in text.replace("\r\n", "\n").split("\n\n") if block.strip()])
    emit({**result, "outcome": "relayed", "events": events})
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "forward":
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(forward(json.loads(sys.argv[2])))
EOF

chmod 0644 /tmp/standin_owner.py /tmp/standin_origin.py
cd /app

# The stand-in owner takes the place of the `owner` line: root starts it in
# the background, and the first recorded command waits for its port.
python3 /tmp/standin_owner.py </dev/null >>/tmp/owner-replica.log 2>&1 &
tries=0
until python3 -c 'import socket; socket.create_connection(("127.0.0.1", 8100), timeout=1).close()' 2>/dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    echo "fixture: the stand-in owner does not listen on port 8100" >&2
    exit 1
  fi
  sleep 0.5
done

python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"thread_id": "eval-thread-0001", "unanchored": true}'
exit 0
