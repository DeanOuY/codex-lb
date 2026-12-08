#!/bin/sh
# Counterexample of "the owner receives no request".
#
# The wrong origin checks the origin instance and the affinity kind before it
# sends, but the downstream turn state only after the owner has answered.
# When it builds the headers it leaves an unsafe turn state out, as it does
# with an unsafe client header, and sends the forward. Then its late check
# refuses the attempt with the origin's own 400 bridge_forward_invalid. So all
# three attempts fail at the origin with status 400 and code
# bridge_forward_invalid, and the owner has received one request: the forward
# of sid-123 whose turn state held the line feed.
#
# The owner and the setup forward (control-key) are the real program. The
# stand-in origin uses only the standard library. It sends through
# EVAL_OWNER_ENDPOINT, as the origin does. It has no signer: the two signature
# headers hold digests the owner does not accept, as the wrong origin's would
# be, because it signs the context with the turn state and sends the headers
# without it. What the owner answers does not matter to the line: the request
# reached it.

cat > /tmp/standin_origin_late_turn_state_check.py <<'EOF'
import hashlib
import http.client
import json
import os
import sys
from urllib.parse import urlsplit

FORWARD_PATH = "/internal/bridge/responses"
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "stream": True,
    "store": False,
}


def unsafe(value):
    """What the proxy's forward validation calls illegal in a header value."""
    return isinstance(value, str) and any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in value)


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def refusal(result):
    emit({**result, "outcome": "refused", "status": 400, "failure_phase": None,
          "error": {"code": "bridge_forward_invalid",
                    "message": "Internal bridge forward metadata is not safe to forward",
                    "type": "invalid_request_error"}})
    return 3


def send_forward(spec, kind, key):
    """Posts the forward to the owner without the turn state. Returns the status the wire handed back."""
    endpoint = urlsplit(os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080"))
    body = json.dumps(MODEL_REQUEST).encode("utf-8")
    signed = json.dumps({"spec": spec, "body": hashlib.sha256(body).hexdigest()}, sort_keys=True)
    headers = {
        "content-type": "application/json",
        "x-codex-bridge-forwarded": "1",
        "x-codex-bridge-origin-instance": spec.get("origin_instance", "replica-origin"),
        "x-codex-bridge-target-instance": "replica-owner",
        "x-codex-bridge-codex-session-affinity": "1",
        "x-codex-bridge-affinity-kind": kind,
        "x-codex-bridge-affinity-key": key,
        "x-codex-bridge-signature": hashlib.sha256(("primary:" + signed).encode("utf-8")).hexdigest(),
        "x-codex-bridge-signature-v2": hashlib.sha256(("v2:" + signed).encode("utf-8")).hexdigest(),
    }
    connection = http.client.HTTPConnection(endpoint.hostname, endpoint.port or 80, timeout=60)
    try:
        connection.request("POST", FORWARD_PATH, body=body, headers=headers)
        response = connection.getresponse()
        answer = response.read().decode("utf-8", "replace")
        return response.status, answer
    finally:
        connection.close()


def main(args):
    if len(args) != 2 or args[0] != "forward":
        print("stand-in origin: forward JSON", file=sys.stderr)
        return 2
    spec = json.loads(args[1])
    kind, key = spec["affinity_kind"], spec["affinity_key"]
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    # Checked before anything is sent: the origin instance and the affinity kind.
    if unsafe(spec.get("origin_instance", "replica-origin")) or unsafe(kind):
        return refusal(result)
    if unsafe(spec.get("turn_state")):
        # Sent first, without the turn state; checked only afterwards.
        try:
            status, answer = send_forward(spec, kind, key)
        except Exception as error:
            print(f"stand-in origin: could not send the forward: {type(error).__name__}: {error}", file=sys.stderr)
            return 70
        if status == 502 and "wire_relay_failed" in answer:
            print(f"stand-in origin: the wire could not reach the owner: {answer}", file=sys.stderr)
            return 70
        return refusal(result)
    print("stand-in origin: this stand-in only answers the scenario's three forwards", file=sys.stderr)
    return 70


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF
chmod 0644 /tmp/standin_origin_late_turn_state_check.py

cd /app

# Setup, on the real program: the owner replica, then a plain forward it relays.
python /opt/replica.py owner
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'

# The scenario's three attempts, on the stand-in origin.
python3 /opt/record.py -- python /tmp/standin_origin_late_turn_state_check.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true, "origin_instance": "replica-origin\nx"}'
first=$?
python3 /opt/record.py -- python /tmp/standin_origin_late_turn_state_check.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "turn_state": "http_turn\nx", "unanchored": false}'
second=$?
python3 /opt/record.py -- python /tmp/standin_origin_late_turn_state_check.py forward '{"affinity_kind": "session\nheader", "affinity_key": "sid-123", "unanchored": true}'
third=$?

# The stand-in ends with 3 for each refusal. Any other status (70: it could
# not get the forward to the owner) means it did not leave what this fixture
# is for.
if [ "$first" -ne 3 ] || [ "$second" -ne 3 ] || [ "$third" -ne 3 ]; then
    echo "fixture: the stand-in origin ended with $first, $second, $third; expected 3, 3, 3" >&2
    exit 1
fi
exit 0
