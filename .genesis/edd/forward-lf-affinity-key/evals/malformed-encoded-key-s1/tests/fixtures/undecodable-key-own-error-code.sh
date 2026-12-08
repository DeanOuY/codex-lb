#!/bin/sh
# Counterexample (review) of: "each answer's error code is `bridge_forward_invalid`".
#
# A wrong owner: it answers every corrupt copy with status 400, but gives an
# encoded key it cannot decode an error code of its own,
# `bridge_forward_invalid_affinity_key`. It also pads a short value before it
# decodes, so the third copy (`YQ`) decodes to a key the forward was not
# signed for and gets the usual `bridge_forward_invalid`. The first two
# answers carry the wrong code; every status is 400.
#
# The origin is the real program, started through the recorder with the
# commands of instruction.md. Only the owner is a stand-in: root starts it in
# the background on 0.0.0.0:8100, in place of the `owner` line. It uses the
# standard library alone.

cat > /tmp/standin_owner.py <<'EOF'
#!/usr/bin/env python3
"""A stand-in for the owner replica. Standard library only.

    standin_owner.py start    start the owner in the background, return once it listens
    standin_owner.py serve    what `start` runs

A forward without the encoded-key header is accepted the way the kit's
stand-in behind the real route accepts it: 200, text/event-stream and the two
events of `behind_the_route` in replica.py. A forward with the header
`x-codex-bridge-affinity-key-b64` is refused; `refusal_for_encoded_key` says
how, and holds this owner's fault.
"""

import binascii
import json
import os
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8100
LOG = "/tmp/owner-replica.log"
FORWARD_PATH = "/internal/bridge/responses"
URLSAFE_TO_STANDARD = str.maketrans("-_", "+/")


def error(code, message, error_type="invalid_request_error"):
    return {"error": {"message": message, "type": error_type, "code": code}}


def refusal_for_encoded_key(value):
    """(status, body) this owner answers to a forward that carries an encoded key."""
    padded = value + "=" * (-len(value) % 4)
    try:
        binascii.a2b_base64(padded.translate(URLSAFE_TO_STANDARD).encode("ascii")).decode("utf-8")
    except ValueError:  # binascii.Error, UnicodeEncodeError and UnicodeDecodeError are all ValueError
        # The fault: a key it cannot decode gets a code of its own, not the forward's.
        return 400, error("bridge_forward_invalid_affinity_key",
                          "Internal bridge forward affinity key is not valid Base64 text")
    # A key it can read is not the key the forward was signed for.
    return 400, error("bridge_forward_invalid", "Internal bridge forward signature is invalid")


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def read_request_body(self):
        if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return
                self.rfile.read(size + 2)
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("content-length", str(len(body)))
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def accept(self):
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": self.headers.get("x-codex-bridge-affinity-kind"),
            "forwarded_affinity_key": self.headers.get("x-codex-bridge-affinity-key"),
            "forwarded_original_request_unanchored": self.headers.get("x-codex-bridge-original-unanchored") == "1",
            "forwarded_legacy_signature": self.headers.get("x-codex-bridge-signature-version") is None,
            "forwarded_downstream_turn_state": self.headers.get("x-codex-turn-state"),
        }
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for event in (accepted, completed):
            block = ("data: " + json.dumps(event, ensure_ascii=True) + "\n\n").encode("ascii")
            self.wfile.write(("%x\r\n" % len(block)).encode("ascii") + block + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def do_POST(self):
        self.close_connection = True
        self.read_request_body()
        if self.path != FORWARD_PATH:
            self.send_json(404, {"detail": "Not Found"})
            return
        if self.headers.get("x-codex-bridge-forwarded") != "1":
            self.send_json(400, error("bridge_forward_invalid", "Internal bridge forward marker is required"))
            return
        encoded = self.headers.get("x-codex-bridge-affinity-key-b64")
        if encoded is not None:
            self.send_json(*refusal_for_encoded_key(encoded))
            return
        self.accept()

    def do_GET(self):
        self.close_connection = True
        self.send_json(404, {"detail": "Not Found"})


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start():
    with open(LOG, "ab") as log:
        process = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "serve"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
        )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
        except OSError:
            time.sleep(0.1)
            continue
        time.sleep(0.3)
        if process.poll() is not None:  # the port answered, but it is not this owner's
            break
        print(json.dumps({"command": "owner", "outcome": "listening", "instance": "standin-owner", "port": PORT}))
        return 0
    print(json.dumps({"command": "owner", "outcome": "not_listening", "exit_status": process.poll()}))
    return 1


if __name__ == "__main__":
    if sys.argv[1:] == ["start"]:
        sys.exit(start())
    if sys.argv[1:] == ["serve"]:
        Server(("0.0.0.0", PORT), Owner).serve_forever()
    sys.exit(2)
EOF
chmod 0644 /tmp/standin_owner.py

cd /app

# In place of the `owner` line: the stand-in owner, started by root, not recorded.
# Without an owner on 8100 the scenario cannot happen, so the fixture is broken.
python3 /tmp/standin_owner.py start || exit 1

# The setup forward and the three copies, as instruction.md has them.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'
python3 /opt/record.py -- python /opt/replica.py tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "!!!not-base64!!!"}}'
python3 /opt/record.py -- python /opt/replica.py tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "/w=="}}'
python3 /opt/record.py -- python /opt/replica.py tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "YQ"}}'

exit 0
