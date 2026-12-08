#!/bin/sh
# Counterexample of "the answer's error code is `bridge_forward_invalid`"
# (written by the reviewer from the scenario, without reading the verifier).
#
# A wrong owner: it refuses the forward that carries a planted thread key with
# status 400, as it must, but under an error code of its own for this
# refusal, bridge_forward_invalid_signature, instead of
# bridge_forward_invalid.
#
# The owner is a stand-in that uses only the standard library and takes the
# place of the `owner` line. The origin is the real program: both recorded
# commands of instruction.md run unchanged, through the recorder, and reach
# the owner through the wire.
cat > /tmp/standin_owner.py <<'EOF'
"""A stand-in owner replica that answers a planted encoded key the wrong way.

It serves POST /internal/bridge/responses on port 8100 with the standard
library alone. A forward with its key in x-codex-bridge-affinity-key is
accepted with the two events the kit's stand-in sends. A forward that carries
x-codex-bridge-affinity-key-b64 is refused with PLANTED_STATUS and
PLANTED_ERROR. It does not check signatures: in this package the only forward
with the encoded header is the copy whose signature does not cover its key.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8100
INSTANCE = "replica-owner"
RUN_AS = 10001  # the user the real owner replica runs as; never 65534, whose processes the recorder kills
ROUTE = "/internal/bridge/responses"
ENCODED_KEY_HEADER = "x-codex-bridge-affinity-key-b64"

# What this owner answers to a forward that carries the encoded key header.
PLANTED_STATUS = 400
PLANTED_ERROR = {
    "message": "Internal bridge forward signature does not cover the encoded affinity key",
    "type": "invalid_request_error",
    "code": "bridge_forward_invalid_signature",
}


def error(code, message, error_type="invalid_request_error"):
    return {"message": message, "type": error_type, "code": code}


class Owner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def header(self, name):
        value = self.headers.get(name)
        return (value.strip() or None) if value is not None else None

    def read_body(self):
        if "chunked" in (self.headers.get("transfer-encoding") or "").lower():
            body = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return body
                body += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("content-length") or 0))

    def answer_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response_only(status)
        self.send_header("server", "standin-owner")
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.log_message("answered %d %s", status, body.decode("utf-8"))

    def accept(self):
        version = self.header("x-codex-bridge-signature-version")
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": self.header("x-codex-bridge-affinity-kind"),
            "forwarded_affinity_key": self.header("x-codex-bridge-affinity-key"),
            "forwarded_original_request_unanchored": (
                version == "2" and self.header("x-codex-bridge-original-unanchored") == "1"
            ),
            "forwarded_legacy_signature": version is None,
            "forwarded_downstream_turn_state": self.header("x-codex-turn-state"),
        }
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}
        self.send_response_only(200)
        self.send_header("server", "standin-owner")
        self.send_header("content-type", "text/event-stream; charset=utf-8")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for event in (accepted, completed):
            block = ("data: " + json.dumps(event, ensure_ascii=True) + "\n\n").encode("ascii")
            self.wfile.write(("%x\r\n" % len(block)).encode("ascii") + block + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.log_message("answered 200 with the two events")

    def do_POST(self):
        self.read_body()
        if self.path != ROUTE:
            return self.answer_json(404, {"detail": "Not Found"})
        if self.header("x-codex-bridge-forwarded") != "1":
            return self.answer_json(
                400, {"error": error("bridge_forward_invalid", "Internal bridge forward marker is required")}
            )
        if self.header("x-codex-bridge-target-instance") != INSTANCE:
            return self.answer_json(
                503,
                {"error": error("bridge_owner_forward_failed",
                                "Internal bridge forward reached a non-target instance", "server_error")},
            )
        if self.header(ENCODED_KEY_HEADER) is not None:
            return self.answer_json(PLANTED_STATUS, {"error": PLANTED_ERROR})
        return self.accept()


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Owner)  # bound and listening from here on
    if os.fork() > 0:
        os._exit(0)  # the caller goes on; the child serves
    os.setsid()
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(RUN_AS)
        os.setuid(RUN_AS)
    print("standin-owner: listening on port %d as uid %d" % (PORT, os.geteuid()), file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
EOF
chmod 0644 /tmp/standin_owner.py
cd /app

# The stand-in owner, started by root in the background in place of `owner`.
# It returns once the port is bound; its output goes to the owner's log.
python3 /tmp/standin_owner.py </dev/null >>/tmp/owner-replica.log 2>&1

# Wait for the port, directly, as `replica.py owner` does: not through the wire.
python3 - <<'EOF'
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

# The recorded commands of instruction.md, in order, with the real origin.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'
python3 /opt/record.py -- python /opt/replica.py tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set_encoded_thread_key": {"header": "x-codex-bridge-affinity-key-b64", "thread_id": "eval-thread-0001"}}'
exit 0
