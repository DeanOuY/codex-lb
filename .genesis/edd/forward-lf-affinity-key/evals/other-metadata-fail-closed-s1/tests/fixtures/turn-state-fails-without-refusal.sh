#!/bin/sh
# Counterexample of "each attempt fails at the origin with status 400 and code
# `bridge_forward_invalid`".
#
# The wrong origin checks only the metadata that travels in x-codex-bridge-*
# headers. The downstream turn state travels in x-codex-turn-state, so its
# line feed is not refused: the HTTP client finds it when it writes the
# headers and raises its own ValueError. That attempt ends as an unstructured
# error, not as a 400 with code bridge_forward_invalid. The other two attempts
# are refused as they should be. Nothing is sent in any of the three, so the
# owner receives no request.
#
# The owner and the setup forward (control-key) are the real program. The
# stand-in origin uses only the standard library and sends nothing.

cat > /tmp/standin_origin_unrefused_turn_state.py <<'EOF'
import json
import sys


def unsafe(value):
    """What the proxy's forward validation calls illegal in a header value."""
    return isinstance(value, str) and any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in value)


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


def main(args):
    if len(args) != 2 or args[0] != "forward":
        print("stand-in origin: forward JSON", file=sys.stderr)
        return 2
    spec = json.loads(args[1])
    kind, key = spec["affinity_kind"], spec["affinity_key"]
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    # Checked: the origin instance and the affinity kind, both x-codex-bridge-* headers.
    if unsafe(spec.get("origin_instance", "replica-origin")) or unsafe(kind):
        emit({**result, "outcome": "refused", "status": 400, "failure_phase": None,
              "error": {"code": "bridge_forward_invalid",
                        "message": "Internal bridge forward metadata is not safe to forward",
                        "type": "invalid_request_error"}})
        return 3
    # Not checked: the turn state. The HTTP client refuses to write the header.
    if unsafe(spec.get("turn_state")):
        emit({**result, "outcome": "error", "exception": "ValueError",
              "message": "Newline or carriage return detected in headers. Potential header injection attack."})
        return 4
    print("stand-in origin: this stand-in only answers the scenario's three forwards", file=sys.stderr)
    return 70


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF
chmod 0644 /tmp/standin_origin_unrefused_turn_state.py

cd /app

# Setup, on the real program: the owner replica, then a plain forward it relays.
python /opt/replica.py owner
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'

# The scenario's three attempts, on the stand-in origin.
python3 /opt/record.py -- python /tmp/standin_origin_unrefused_turn_state.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true, "origin_instance": "replica-origin\nx"}'
first=$?
python3 /opt/record.py -- python /tmp/standin_origin_unrefused_turn_state.py forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "turn_state": "http_turn\nx", "unanchored": false}'
second=$?
python3 /opt/record.py -- python /tmp/standin_origin_unrefused_turn_state.py forward '{"affinity_kind": "session\nheader", "affinity_key": "sid-123", "unanchored": true}'
third=$?

# The stand-in's own statuses: 3 for a refusal, 4 for the client's error. Any
# other status means it did not leave what this fixture is for.
if [ "$first" -ne 3 ] || [ "$second" -ne 4 ] || [ "$third" -ne 3 ]; then
    echo "fixture: the stand-in origin ended with $first, $second, $third; expected 3, 4, 3" >&2
    exit 1
fi
exit 0
