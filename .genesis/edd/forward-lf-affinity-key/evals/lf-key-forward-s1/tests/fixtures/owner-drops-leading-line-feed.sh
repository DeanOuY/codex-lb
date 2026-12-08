#!/bin/sh
# Counterexample of: the affinity key the owner reads equals the origin's key
# byte for byte, with its leading line feed
#
# The origin sends the thread key's forward over the wire, correctly signed,
# with the key in x-codex-bridge-affinity-key-b64. The owner checks the
# signature for the key as it was sent, accepts the forward, and then hands
# the key on trimmed: the key it reads is the origin's key without its
# leading line feed.
#
# Both programs below are stand-ins that use only the standard library: an
# owner replica with one fault, started by root in the place of the `owner`
# line, and an origin replica that sends the thread key the unchanged
# application refuses to send. The setup forward runs on the application.

cat > /tmp/standin_owner.py <<'STANDIN_OWNER_EOF'
#!/usr/bin/env python3
"""A stand-in for the owner replica. Standard library only.

It listens on 0.0.0.0:8100 and answers POST /internal/bridge/responses the
way the kit's owner does: it reads the forward's x-codex-bridge-* headers,
checks the forward's signature against the shared key file, and answers an
authentic forward 200 with the kit's two events, the first naming the
affinity kind and key it read. A forward it cannot authenticate gets 400
`bridge_forward_invalid`.

The fault this stand-in has: after it authenticated a forward whose key came
in x-codex-bridge-affinity-key-b64, it hands the decoded key on through the
helper every header value goes through, which trims white space. The thread
key it reads has lost its leading line feed.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("STANDIN_OWNER_PORT", "8100"))
INSTANCE = "replica-owner"
FORWARD_PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
# The body of the first forward this owner accepted, kept so the stand-in
# origin can post the same model request the application's origin posts.
BODY_COPY = os.environ.get("STANDIN_BODY_COPY", "/tmp/standin-forward-body.json")


class Refusal(Exception):
    def __init__(self, status, code, message, error_type):
        super().__init__(message)
        self.status = status
        self.content = {"error": {"message": message, "type": error_type, "code": code}}


def invalid_signature():
    return Refusal(400, "bridge_forward_invalid", "Internal bridge forward signature is invalid",
                   "invalid_request_error")


def optional(value):
    """A header value without the white space around it, or None when nothing is left."""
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


def same(received, expected):
    return received is not None and hmac.compare_digest(received.encode("utf-8"), expected.encode("utf-8"))


def body_digest(payload, synthesize_tools):
    dump = dict(payload)
    if synthesize_tools:
        dump.setdefault("tools", [])
    return hashlib.sha256(canonical(dump).encode("utf-8")).hexdigest()


def structured(context, digest, protocol, include_client_ip):
    return canonical({
        "body_digest": digest,
        "client_ip": context["client_ip"] if include_client_ip else None,
        "client_ip_present": context["client_ip"] is not None,
        "codex_session_affinity": context["codex_session_affinity"],
        "downstream_turn_state": context["turn_state"],
        "file_owner_account_id": context["file_owner"],
        "include_client_ip": include_client_ip,
        "origin_instance": context["origin_instance"],
        "original_affinity_key": context["key"],
        "original_affinity_kind": context["kind"],
        "original_request_unanchored": context["unanchored"],
        "protocol": protocol,
        "reservation": context["reservation"],
        "signature_version": context["signature_version"],
        "target_instance": context["target_instance"],
    })


def primary_signature(context, payload, include_client_ip):
    digest = body_digest(payload, True)
    if context["signature_version"] is not None:
        return sign(structured(context, digest, "codex-lb-http-bridge-forward", include_client_ip))
    reservation = context["reservation"] or {}
    fields = [context["origin_instance"], context["target_instance"],
              "1" if context["codex_session_affinity"] else "0",
              context["turn_state"] or "", context["kind"] or "", context["key"] or ""]
    if include_client_ip:
        fields.append(context["client_ip"] or "")
    fields.extend((reservation.get("id", ""), reservation.get("key_id", ""), reservation.get("model", ""), digest))
    return sign("|".join(fields))


def authentic(headers, context, payload):
    """Whether one of the forward's signatures is the one this owner computes for what it read."""
    bound = structured(context, body_digest(payload, False), "codex-lb-http-bridge-forward-tools-bound", True)
    if same(optional(headers.get("x-codex-bridge-signature-v2")), sign(bound)):
        return True
    if context["file_owner"] is not None:
        return False
    if context["signature_version"] is None:
        signed_text = [context["origin_instance"], context["target_instance"], context["turn_state"],
                       context["kind"], context["key"], context["client_ip"]]
        if any("|" in value for value in signed_text if value is not None):
            return False
    signature = optional(headers.get("x-codex-bridge-signature"))
    with_client_ip = primary_signature(context, payload, True)
    if same(signature, with_client_ip):
        return True
    if not same(signature, primary_signature(context, payload, False)):
        return False
    return context["client_ip"] is None or same(
        optional(headers.get("x-codex-bridge-client-ip-signature")), with_client_ip)


def reservation_from(headers):
    values = [optional(headers.get("x-codex-bridge-reservation-" + name)) for name in ("id", "key-id", "model")]
    if any(value is None for value in values):
        return None
    return {"id": values[0], "key_id": values[1], "model": values[2]}


def keep_body(raw):
    if os.path.exists(BODY_COPY):
        return
    try:
        temporary = BODY_COPY + ".tmp"
        with open(temporary, "wb") as stream:
            stream.write(raw)
        os.chmod(temporary, 0o644)
        os.replace(temporary, BODY_COPY)
    except OSError:
        pass


def answer_forward(headers, raw):
    """(status, content type, body) for one forward, or raises Refusal."""
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        raise Refusal(400, "invalid_request_error", "Invalid request payload", "invalid_request_error")
    if headers.get("x-codex-bridge-forwarded") != "1":
        raise Refusal(400, "bridge_forward_invalid", "Internal bridge forward marker is required",
                      "invalid_request_error")
    target = (headers.get("x-codex-bridge-target-instance") or "").strip()
    if target != INSTANCE:
        raise Refusal(503, "bridge_owner_forward_failed", "Internal bridge forward reached a non-target instance",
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

    key = optional(headers.get("x-codex-bridge-affinity-key"))
    encoded = optional(headers.get("x-codex-bridge-affinity-key-b64"))
    if encoded is not None:
        try:
            key = base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8")
        except ValueError:
            raise Refusal(400, "bridge_forward_invalid", "Internal bridge forward metadata is invalid",
                          "invalid_request_error") from None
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
        "reservation": reservation_from(headers),
        "signature_version": version,
    }
    if not authentic(headers, context, payload):
        raise invalid_signature()
    keep_body(raw)

    # THE FAULT: the key is handed on through the helper that trims white
    # space, after the signature was checked for the key as it was sent.
    handed_key = optional(context["key"])
    accepted = {
        "type": "eval.forward_accepted",
        "forwarded_affinity_kind": context["kind"],
        "forwarded_affinity_key": handed_key,
        "forwarded_original_request_unanchored": context["unanchored"],
        "forwarded_legacy_signature": context["signature_version"] is None,
        "forwarded_downstream_turn_state": context["turn_state"],
    }
    completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
    stream = f"data: {json.dumps(accepted, ensure_ascii=True)}\n\n" + f"data: {json.dumps(completed, ensure_ascii=True)}\n\n"
    return 200, "text/event-stream; charset=utf-8", stream.encode("utf-8")


def as_json(content):
    return json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "standin-owner"

    def read_body(self):
        if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
            data = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("content-length") or 0))

    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def do_POST(self):
        try:
            raw = self.read_body()
            if self.path != FORWARD_PATH:
                self.respond(404, "application/json", as_json({"detail": "Not Found"}))
                return
            status, content_type, body = answer_forward(self.headers, raw)
        except Refusal as refusal:
            status, content_type, body = refusal.status, "application/json", as_json(refusal.content)
        except Exception:
            # What the application answers on this route for an exception nothing handles.
            traceback.print_exc()
            sys.stderr.flush()
            content = {"error": {"message": "Internal server error", "type": "server_error", "code": "server_error"}}
            status, content_type, body = 500, "application/json", as_json(content)
        self.respond(status, content_type, body)

    def do_GET(self):
        self.respond(404, "application/json", as_json({"detail": "Not Found"}))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    try:
        os.setsid()  # its own session, so it outlives the script that started it
    except OSError:
        pass
    with Server(("0.0.0.0", PORT), Owner) as server:
        print(f"standin owner: listening on :{PORT} as {INSTANCE}", file=sys.stderr, flush=True)
        server.serve_forever()
STANDIN_OWNER_EOF

cat > /tmp/standin_origin.py <<'STANDIN_ORIGIN_EOF'
#!/usr/bin/env python3
"""A stand-in for the origin replica that sends a thread key. Standard library only.

    standin_origin.py forward JSON

It takes the same JSON object as the kit's `replica.py forward` and prints
the same one-line reply. Unlike the unchanged application it does not refuse
a key that starts with a line feed: it carries such a key in the header
x-codex-bridge-affinity-key-b64, as the padded URL-safe Base64 of the key's
UTF-8 bytes, sends no x-codex-bridge-affinity-key header, and signs the
forward for the key itself, with both signatures an origin sends today. It
posts over HTTP/1.1 to EVAL_OWNER_ENDPOINT, so the forward crosses the wire.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
from urllib.parse import urlsplit

OWNER_INSTANCE = "replica-owner"
ORIGIN_INSTANCE = "replica-origin"
FORWARD_PATH = "/internal/bridge/responses"
KEY_FILE = os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", "/opt/eval/bridge-signing.key")
# The body the application's origin posted for the setup forward, as the
# stand-in owner received it. Every forward of the kit carries the same
# model request, so this forward posts the same bytes.
BODY_COPY = os.environ.get("STANDIN_BODY_COPY", "/tmp/standin-forward-body.json")
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "stream": True,
    "store": False,
}


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def thread_selection_key(thread_id):
    """The proxy's own key for a thread-id header with no process session."""
    parts = ("thread-only".encode(), thread_id.encode())
    framed = b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    return "\ncodex-lb-affinity-v1:thread_header:thread_only:" + hashlib.sha256(framed).hexdigest()


def unsafe_in_a_header(value):
    return any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)


def request_body():
    try:
        with open(BODY_COPY, "rb") as stream:
            raw = stream.read()
        payload = json.loads(raw)
        if isinstance(payload, dict):
            return raw, payload
    except (OSError, ValueError):
        pass
    return json.dumps(MODEL_REQUEST).encode("utf-8"), dict(MODEL_REQUEST)


def body_digest(payload, synthesize_tools):
    dump = dict(payload)
    if synthesize_tools:
        dump.setdefault("tools", [])
    return hashlib.sha256(canonical(dump).encode("utf-8")).hexdigest()


def structured(context, digest, protocol, include_client_ip):
    return canonical({
        "body_digest": digest,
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
        "signature_version": context["signature_version"],
        "target_instance": OWNER_INSTANCE,
    })


def forward_headers(context, payload, inbound):
    headers = dict(inbound)
    headers["x-codex-bridge-forwarded"] = "1"
    headers["x-codex-bridge-origin-instance"] = context["origin_instance"]
    headers["x-codex-bridge-target-instance"] = OWNER_INSTANCE
    headers["x-codex-bridge-codex-session-affinity"] = "1"
    if context["signature_version"] is not None:
        headers["x-codex-bridge-signature-version"] = context["signature_version"]
        headers["x-codex-bridge-original-unanchored"] = "1"
    headers["x-codex-bridge-affinity-kind"] = context["kind"]
    if unsafe_in_a_header(context["key"]):
        encoded = base64.urlsafe_b64encode(context["key"].encode("utf-8")).decode("ascii")
        headers["x-codex-bridge-affinity-key-b64"] = encoded
    else:
        headers["x-codex-bridge-affinity-key"] = context["key"]
    if context["turn_state"]:
        headers["x-codex-turn-state"] = context["turn_state"]
    plain_digest = body_digest(payload, True)
    if context["signature_version"] is None:
        fields = [context["origin_instance"], OWNER_INSTANCE, "1", context["turn_state"] or "",
                  context["kind"], context["key"], "", "", "", plain_digest]
        headers["x-codex-bridge-signature"] = sign("|".join(fields))
    else:
        headers["x-codex-bridge-signature"] = sign(
            structured(context, plain_digest, "codex-lb-http-bridge-forward", False))
    headers["x-codex-bridge-signature-v2"] = sign(
        structured(context, body_digest(payload, False), "codex-lb-http-bridge-forward-tools-bound", True))
    return headers


def post(raw, headers):
    endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
    try:
        connection.putrequest("POST", FORWARD_PATH, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("user-agent", "standin-origin (python http.client)")
        connection.putheader("content-type", "application/json")
        connection.putheader("content-length", str(len(raw)))
        connection.endheaders(raw)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def forward(spec):
    inbound = {}
    if "thread_id" in spec:
        inbound["thread-id"] = spec["thread_id"]
        kind = spec.get("affinity_kind", "thread_header")
        key = thread_selection_key(spec["thread_id"].strip())
    else:
        kind, key = spec["affinity_kind"], spec["affinity_key"]
    unanchored = bool(spec.get("unanchored", False))
    context = {
        "origin_instance": spec.get("origin_instance", ORIGIN_INSTANCE),
        "turn_state": spec.get("turn_state"),
        "unanchored": unanchored,
        "signature_version": "2" if unanchored else None,
        "kind": kind,
        "key": key,
    }
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    try:
        raw, payload = request_body()
        status, text = post(raw, forward_headers(context, payload, inbound))
    except Exception as error:
        emit({**result, "outcome": "error", "exception": type(error).__name__, "message": str(error)})
        return 4
    if status != 200:
        # What the application's client raises for an answer that is not 200:
        # the owner's own error object when it sent one.
        try:
            answer = json.loads(text)
        except ValueError:
            answer = None
        if isinstance(answer, dict) and isinstance(answer.get("error"), dict):
            error = answer["error"]
        else:
            error = {"message": text or f"HTTP bridge owner request failed with status {status}",
                     "type": "server_error", "code": "bridge_owner_forward_failed"}
        emit({**result, "outcome": "refused", "status": status, "error": error,
              "failure_phase": "owner_forward_status"})
        return 3
    events = [block for block in re.split(r"\r\n\r\n|\n\n|\r\r", text) if block.strip()]
    emit({**result, "outcome": "relayed", "events": len(events) or 1})
    return 0


def main(args):
    if len(args) == 2 and args[0] == "forward":
        return forward(json.loads(args[1]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
STANDIN_ORIGIN_EOF

chmod 0644 /tmp/standin_owner.py /tmp/standin_origin.py
cd /app

# The owner: in the place of `python /opt/replica.py owner`, as root, in the
# background, listening on 0.0.0.0:8100 before the first recorded command.
python3 /tmp/standin_owner.py > /tmp/standin-owner.log 2>&1 < /dev/null &

python3 - <<'WAIT_EOF' || { echo "fixture: the stand-in owner does not listen on port 8100" >&2; cat /tmp/standin-owner.log >&2; exit 1; }
import socket
import sys
import time

deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    try:
        socket.create_connection(("127.0.0.1", 8100), timeout=1).close()
    except OSError:
        time.sleep(0.2)
        continue
    sys.exit(0)
sys.exit(1)
WAIT_EOF

# The recorded commands of instruction.md, in order, with the same input.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "turn_state": "http_turn_control", "unanchored": false}'
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"thread_id": "eval-thread-0001", "turn_state": "http_turn_eval-0001", "unanchored": false}'
exit 0
