#!/bin/sh
# Counterexample of: the forward carries no `x-codex-bridge-affinity-key`
# header.
#
# The result of an implementation that adds the encoded header and keeps the
# old one "for replicas on the previous version": the origin sends the thread
# key in `x-codex-bridge-affinity-key-b64`, correctly encoded and padded, and
# next to it `x-codex-bridge-affinity-key` with the same key without its
# leading line feed. The owner reads the encoded header and accepts. The
# forward works end to end; only the header that must not be there is there.
#
# Both stand-ins use the standard library alone. The setup forward of
# `control-key` runs on the application's own origin, as instruction.md says.

cat > /tmp/standin_owner.py <<'EOF'
#!/usr/bin/env python3
"""A stand-in for the owner replica, standard library only.

    standin_owner.py start    start the stand-in as its own user and return once it listens
    standin_owner.py serve    serve POST /internal/bridge/responses on 0.0.0.0:8100

It accepts a forward the way the kit's stand-in behind the owner's route does:
200, `text/event-stream`, and two events, the first of type
`eval.forward_accepted` naming the affinity kind and key it read. It reads
the key from `x-codex-bridge-affinity-key-b64` when that header is there,
as padded URL-safe Base64 of UTF-8 text, and then does not look at
`x-codex-bridge-affinity-key`; otherwise it reads the key from that header.
It does not check the signatures.
"""

import base64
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
FORWARD_PATH = "/internal/bridge/responses"


def optional(value):
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


class Refusal(Exception):
    def __init__(self, status, code, message, error_type="invalid_request_error"):
        super().__init__(message)
        self.status = status
        self.payload = {"error": {"message": message, "type": error_type, "code": code}}


def read_key(headers):
    """The affinity key of a forward: the encoded header first, whatever the plain header holds."""
    encoded = optional(headers.get("x-codex-bridge-affinity-key-b64"))
    if encoded is None:
        return optional(headers.get("x-codex-bridge-affinity-key"))
    try:
        raw = base64.b64decode(encoded.encode("ascii"), altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(raw).decode("ascii") != encoded:
            raise ValueError("not the padded URL-safe form")
        return raw.decode("utf-8")
    except ValueError:
        raise Refusal(400, "bridge_forward_invalid", "Internal bridge forward metadata is invalid") from None


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=True).encode("ascii")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        try:
            if self.path != FORWARD_PATH:
                raise Refusal(404, "not_found", "Not Found")
            try:
                payload = json.loads(body.decode("utf-8"))
            except ValueError:
                payload = None
            if not isinstance(payload, dict):
                raise Refusal(400, "invalid_request", "Invalid request payload")
            if self.headers.get("x-codex-bridge-forwarded") != "1":
                raise Refusal(400, "bridge_forward_invalid", "Internal bridge forward marker is required")
            if (self.headers.get("x-codex-bridge-target-instance") or "").strip() != INSTANCE:
                raise Refusal(503, "bridge_owner_forward_failed",
                              "Internal bridge forward reached a non-target instance", "server_error")
            version = optional(self.headers.get("x-codex-bridge-signature-version"))
            unanchored = optional(self.headers.get("x-codex-bridge-original-unanchored"))
            if version not in (None, "2") or (version == "2" and unanchored not in ("0", "1")):
                raise Refusal(400, "bridge_forward_invalid", "Internal bridge forward signature is invalid")
            accepted = {
                "type": "eval.forward_accepted",
                "forwarded_affinity_kind": optional(self.headers.get("x-codex-bridge-affinity-kind")),
                "forwarded_affinity_key": read_key(self.headers),
                "forwarded_original_request_unanchored": version == "2" and unanchored == "1",
                "forwarded_legacy_signature": version is None,
                "forwarded_downstream_turn_state": optional(self.headers.get("x-codex-turn-state")),
            }
        except Refusal as refusal:
            self.answer_json(refusal.status, refusal.payload)
            return
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for event in (accepted, completed):
            data = ("data: " + json.dumps(event, ensure_ascii=True) + "\n\n").encode("ascii")
            self.wfile.write(("%x\r\n" % len(data)).encode("ascii") + data + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        self.answer_json(404, {"error": {"message": "Not Found", "type": "invalid_request_error", "code": "not_found"}})


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve():
    with Server(("0.0.0.0", PORT), Owner) as server:
        print("stand-in owner %s listening on :%d" % (INSTANCE, PORT), file=sys.stderr, flush=True)
        server.serve_forever()
    return 0


def start():
    """Starts the stand-in as the owner's own user and returns once its port answers."""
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
        time.sleep(0.3)  # the port answers; it is ours only if the stand-in is still running
        if process.poll() is None:
            print(json.dumps({"command": "owner", "instance": INSTANCE, "outcome": "listening",
                              "port": PORT, "stand_in": True}, sort_keys=True), flush=True)
            return 0
    print(json.dumps({"command": "owner", "exit_status": process.poll(), "outcome": "not_listening",
                      "stand_in": True}, sort_keys=True), flush=True)
    return 1


if __name__ == "__main__":
    if sys.argv[1:] == ["start"]:
        sys.exit(start())
    if sys.argv[1:] == ["serve"]:
        sys.exit(serve())
    print(__doc__, file=sys.stderr)
    sys.exit(2)
EOF

cat > /tmp/standin_origin.py <<'EOF'
#!/usr/bin/env python3
"""A stand-in for the origin replica's `forward`, standard library only.

    standin_origin.py forward JSON

It takes the JSON object `replica.py forward` takes, makes the thread
selection key from `thread_id` the way the proxy does, and posts one owner
forward to EVAL_OWNER_ENDPOINT with the headers the proxy's origin sends, in
its order, signed with the shared key file. It prints the one JSON line
`replica.py forward` prints and exits with its statuses.

What it does differently from the Spec: next to the correct
`x-codex-bridge-affinity-key-b64` header (padded URL-safe Base64 of the
key's UTF-8 bytes) it also sends `x-codex-bridge-affinity-key`, holding the
thread key without its leading line feed.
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
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "stream": True,
    "store": False,
}


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def thread_selection_key(thread_id):
    """The proxy's own key for a request that has a thread-id header and no session header."""
    parts = [part.encode() for part in ("thread-only", thread_id.strip())]
    framed = b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    return "\ncodex-lb-affinity-v1:thread_header:thread_only:" + hashlib.sha256(framed).hexdigest()


def encoded_key_headers(key):
    """The headers that carry a thread key: the plain one without the line feed, and the encoded one."""
    encoded = base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")
    return [("x-codex-bridge-affinity-key", key.lstrip("\n")), ("x-codex-bridge-affinity-key-b64", encoded)]


def sign(text):
    with open(KEY_FILE, "rb") as stream:
        secret = stream.read()
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()


def signatures(body, origin, turn_state, kind, key, unanchored):
    """(primary signature, body-bound signature) over the forward context with the key as the origin holds it."""
    digest = hashlib.sha256(
        json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    version = "2" if unanchored else None

    def structured(protocol, include_client_ip):
        return json.dumps(
            {
                "body_digest": digest, "client_ip": None, "client_ip_present": False,
                "codex_session_affinity": True, "downstream_turn_state": turn_state,
                "file_owner_account_id": None, "include_client_ip": include_client_ip,
                "origin_instance": origin, "original_affinity_key": key, "original_affinity_kind": kind,
                "original_request_unanchored": unanchored, "protocol": protocol, "reservation": None,
                "signature_version": version, "target_instance": OWNER_INSTANCE,
            },
            ensure_ascii=True, sort_keys=True, separators=(",", ":"),
        )

    if unanchored:
        primary = sign(structured("codex-lb-http-bridge-forward", False))
    else:
        primary = sign("|".join([origin, OWNER_INSTANCE, "1", turn_state or "", kind, key, "", "", "", digest]))
    return primary, sign(structured("codex-lb-http-bridge-forward-tools-bound", True))


def forward(spec):
    thread_id = spec["thread_id"]
    kind = spec.get("affinity_kind", "thread_header")
    key = thread_selection_key(thread_id)
    origin = spec.get("origin_instance", ORIGIN_INSTANCE)
    turn_state = spec.get("turn_state")
    unanchored = bool(spec.get("unanchored", False))
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    try:
        primary, body_bound = signatures(MODEL_REQUEST, origin, turn_state, kind, key, unanchored)
        headers = [
            ("thread-id", thread_id),
            ("x-codex-bridge-forwarded", "1"),
            ("x-codex-bridge-origin-instance", origin),
            ("x-codex-bridge-target-instance", OWNER_INSTANCE),
            ("x-codex-bridge-codex-session-affinity", "1"),
        ]
        if unanchored:
            headers += [("x-codex-bridge-signature-version", "2"), ("x-codex-bridge-original-unanchored", "1")]
        headers.append(("x-codex-bridge-affinity-kind", kind))
        headers += encoded_key_headers(key)
        if turn_state:
            headers.append(("x-codex-turn-state", turn_state))
        headers += [("x-codex-bridge-signature", primary), ("x-codex-bridge-signature-v2", body_bound)]

        endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
        body = json.dumps(MODEL_REQUEST).encode("utf-8")
        connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
        try:
            connection.putrequest("POST", FORWARD_PATH, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", endpoint.netloc)
            for name, value in headers:
                connection.putheader(name, value)
            connection.putheader("User-Agent", "codex-lb-origin-stand-in")
            connection.putheader("Content-Length", str(len(body)))
            connection.putheader("Content-Type", "application/json")
            connection.endheaders(body)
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
            answer = json.loads(text)
        except ValueError:
            answer = None
        error = answer.get("error") if isinstance(answer, dict) else None
        emit({**result, "outcome": "refused", "status": status, "error": error,
              "failure_phase": "owner_forward_status"})
        return 3
    events = [block for block in text.replace("\r\n", "\n").split("\n\n") if block.strip()]
    emit({**result, "outcome": "relayed", "events": len(events)})
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "forward":
        sys.exit(forward(json.loads(sys.argv[2])))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
EOF

chmod 0644 /tmp/standin_owner.py /tmp/standin_origin.py
cd /app || exit 1

# In place of the `owner` line: the stand-in owner, as its own user, listening
# on 0.0.0.0:8100 before the first recorded command. Not recorded.
python3 /tmp/standin_owner.py start || exit 1

# Setup, on the code under test: the plain-key forward of instruction.md.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'

# The scenario's own command, with the stand-in origin.
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"thread_id": "eval-thread-0001", "unanchored": true}'

exit 0
