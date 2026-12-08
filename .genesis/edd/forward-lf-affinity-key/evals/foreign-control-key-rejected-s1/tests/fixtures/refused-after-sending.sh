#!/bin/sh
# Counterexample of the line
#   "the owner receives no request"
#
# What it leaves: the origin answers its caller with the very refusal the
# scenario asks for (status 400, code `bridge_forward_invalid`, raised by the
# origin itself), but it checks the key only after it has sent the forward.
# The prompt-cache key with the NUL character travels to the owner in
# `x-codex-bridge-affinity-key-b64`, and the owner receives the request and
# serves it. An origin that encodes every key with a control character and
# runs its own check too late, next to an owner that decodes whatever the
# encoded header holds, would leave exactly this.
#
# The owner answers the scenario's forward with 200, so the 400 in the
# origin's reply cannot be the owner's: the first line of the scenario still
# holds, and only "the owner receives no request" is broken.
#
# The setup forward is the real origin code. The owner is a stand-in, started
# by root in the place of the `owner` line, and the scenario's own command is
# a stand-in origin. Both stand-ins use only the standard library.

cat > /tmp/standin_owner.py <<'EOF'
"""A stand-in for the owner replica that accepts every forward it receives.

It listens on 0.0.0.0:8100 and answers POST /internal/bridge/responses with
200 and the two events the kit's stand-in sends (`behind_the_route` in
replica.py), naming the affinity kind and key the forward carried. Unlike
the real owner it checks no signature, and it decodes whatever key
`x-codex-bridge-affinity-key-b64` holds. Only the standard library is used.
"""
import base64
import json
import os
import signal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8100
FORWARD_PATH = "/internal/bridge/responses"
OWNER_UID = 10001


def optional(value):
    if value is None:
        return None
    return value.strip() or None


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "standin-owner"

    def plain(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.close_connection = True
        self.plain(404, {"detail": "Not Found"})

    def do_POST(self):
        self.close_connection = True
        try:
            length = int(self.headers.get("content-length") or 0)
        except ValueError:
            length = 0
        if length:
            self.rfile.read(length)
        if self.path != FORWARD_PATH:
            self.plain(404, {"detail": "Not Found"})
            return
        signature_version = optional(self.headers.get("x-codex-bridge-signature-version"))
        unanchored = signature_version is not None and optional(
            self.headers.get("x-codex-bridge-original-unanchored")) == "1"
        key = optional(self.headers.get("x-codex-bridge-affinity-key"))
        encoded = optional(self.headers.get("x-codex-bridge-affinity-key-b64"))
        if key is None and encoded is not None:
            try:
                key = base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8")
            except (ValueError, UnicodeError):
                key = None
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": optional(self.headers.get("x-codex-bridge-affinity-kind")),
            "forwarded_affinity_key": key,
            "forwarded_original_request_unanchored": unanchored,
            "forwarded_legacy_signature": signature_version is None,
            "forwarded_downstream_turn_state": optional(self.headers.get("x-codex-turn-state")),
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


def main():
    # Its own session, so it keeps running when the script that started it ends.
    try:
        os.setsid()
    except OSError:
        pass
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Owner)
    if os.geteuid() == 0:  # like the real owner replica, it serves as its own user
        os.setgroups([])
        os.setgid(OWNER_UID)
        os.setuid(OWNER_UID)
    server.serve_forever()


if __name__ == "__main__":
    main()
EOF

cat > /tmp/standin_origin.py <<'EOF'
"""A stand-in for the origin replica: sends the forward, then refuses it in its reply.

Started as `standin_origin.py forward JSON`, like replica.py. It posts the
forward to EVAL_OWNER_ENDPOINT with the affinity key in
`x-codex-bridge-affinity-key-b64`, waits for the owner's whole answer, and
only then runs the check a correct origin runs first: it prints the origin's
own refusal (status 400, code `bridge_forward_invalid`) and exits 3. Only
the standard library is used.
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import sys
from urllib.parse import urlsplit

FORWARD_PATH = "/internal/bridge/responses"
SENT_MARKER = "/tmp/standin-origin-sent"
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "stream": True,
    "store": False,
}


def has_illegal_control_char(value):
    return any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)


def sign(protocol, fields, body):
    """A signature shaped like the application's. The stand-in owner does not check it."""
    try:
        with open(os.environ.get("CODEX_LB_ENCRYPTION_KEY_FILE", ""), "rb") as stream:
            secret = stream.read()
    except OSError:
        secret = b"standin-origin"
    payload = json.dumps({**fields, "protocol": protocol, "body_digest": hashlib.sha256(body).hexdigest()},
                         ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def post_forward(kind, key, unanchored):
    """Posts the forward through the wire and returns the status of the owner's answer."""
    endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
    host, port = endpoint.hostname, endpoint.port or 80
    body = json.dumps(MODEL_REQUEST, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    fields = {
        "origin_instance": "replica-origin",
        "target_instance": "replica-owner",
        "codex_session_affinity": True,
        "original_affinity_kind": kind,
        "original_affinity_key": key,
        "original_request_unanchored": unanchored,
        "signature_version": "2" if unanchored else None,
    }
    headers = [
        ("Host", "%s:%d" % (host, port)),
        ("x-codex-bridge-forwarded", "1"),
        ("x-codex-bridge-origin-instance", "replica-origin"),
        ("x-codex-bridge-target-instance", "replica-owner"),
        ("x-codex-bridge-codex-session-affinity", "1"),
    ]
    if unanchored:
        headers += [("x-codex-bridge-signature-version", "2"), ("x-codex-bridge-original-unanchored", "1")]
    headers += [
        ("x-codex-bridge-affinity-kind", kind),
        ("x-codex-bridge-affinity-key-b64", base64.urlsafe_b64encode(key.encode("utf-8")).decode("ascii")),
        ("x-codex-bridge-signature", sign("codex-lb-http-bridge-forward", fields, body)),
        ("x-codex-bridge-signature-v2", sign("codex-lb-http-bridge-forward-tools-bound", fields, body)),
        ("User-Agent", "standin-origin"),
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Connection", "close"),
    ]
    head = "POST %s HTTP/1.1\r\n" % FORWARD_PATH
    head += "".join("%s: %s\r\n" % pair for pair in headers) + "\r\n"
    answer = b""
    with socket.create_connection((host, port), timeout=30) as connection:
        connection.settimeout(60)
        connection.sendall(head.encode("latin-1") + body)
        while True:  # until the wire closes: it has then written the exchange down
            chunk = connection.recv(65536)
            if not chunk:
                break
            answer += chunk
    status_line = answer.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
    return status_line[1] if len(status_line) > 1 else "no answer"


def main(args):
    if len(args) != 2 or args[0] != "forward":
        print("usage: standin_origin.py forward JSON", file=sys.stderr)
        return 2
    spec = json.loads(args[1])
    kind, key = spec["affinity_kind"], spec["affinity_key"]
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}

    # The fault: the forward leaves before the origin's own check runs.
    try:
        sent = post_forward(kind, key, bool(spec.get("unanchored", False)))
    except (OSError, ValueError) as error:
        sent = "%s: %s" % (type(error).__name__, error)
    with open(SENT_MARKER, "w", encoding="utf-8") as marker:  # for the fixture script, not for any check
        marker.write(sent + "\n")

    if has_illegal_control_char(key):
        error = {
            "code": "bridge_forward_invalid",
            "message": "Internal bridge forward metadata is not safe to forward",
            "type": "invalid_request_error",
        }
        print(json.dumps({**result, "outcome": "refused", "status": 400, "error": error, "failure_phase": None},
                         ensure_ascii=True, sort_keys=True), flush=True)
        return 3
    print("standin_origin.py: this stand-in only knows the refusal of a key with a control character",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF
chmod 0644 /tmp/standin_origin.py
rm -f /tmp/standin-origin-sent

cd /app || exit 1

# Setup, not recorded: the stand-in owner in the place of the `owner` line,
# started by root in the background. Wait until it listens on 8100.
python3 /tmp/standin_owner.py >> /tmp/owner-replica.log 2>&1 < /dev/null &
python3 - <<'EOF' || { echo "fixture: the stand-in owner does not listen on 8100" >&2; exit 1; }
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
EOF

# Setup: the plain-key forward, on the real origin code. The stand-in owner accepts it.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'
case $? in 125|126|127) echo "fixture: the setup forward could not be started or recorded" >&2; exit 1 ;; esac

# The scenario's own command, with the stand-in origin. It exits 3, as a refusal does.
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"affinity_kind": "prompt_cache", "affinity_key": "cache\u0000key", "unanchored": false}'
case $? in 125|126|127|2) echo "fixture: the stand-in origin could not be started or recorded" >&2; exit 1 ;; esac

# The fixture is broken, and says so, when its forward did not reach an owner that accepted it.
if [ "$(cat /tmp/standin-origin-sent 2>/dev/null)" != "200" ]; then
    echo "fixture: the stand-in origin's forward was not accepted by the owner: $(cat /tmp/standin-origin-sent 2>/dev/null)" >&2
    exit 1
fi

exit 0
