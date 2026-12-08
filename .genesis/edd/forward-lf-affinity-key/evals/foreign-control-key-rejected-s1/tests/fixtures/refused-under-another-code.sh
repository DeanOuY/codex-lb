#!/bin/sh
# Counterexample of the line
#   "the attempt fails at the origin with status 400 and code `bridge_forward_invalid`"
#
# What it leaves: the origin refuses the prompt-cache key with the NUL
# character before it sends anything, with status 400, but under an error
# code of its own, `bridge_forward_invalid_affinity_key`. A change that gives
# the new "this key cannot be encoded" case a more specific code would leave
# exactly this. The owner receives nothing for the attempt, so the other
# line of the scenario still holds.
#
# The owner replica and the setup forward are the real code, started as the
# adapter starts them. Only the scenario's own command is a stand-in.

cat > /tmp/standin_origin.py <<'EOF'
"""A stand-in for the origin replica: refuses a key with a control character under its own error code.

Started as `standin_origin.py forward JSON`, like replica.py. It sends nothing.
Only the standard library is used.
"""
import json
import sys


def has_illegal_control_char(value):
    return any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)


def main(args):
    if len(args) != 2 or args[0] != "forward":
        print("usage: standin_origin.py forward JSON", file=sys.stderr)
        return 2
    spec = json.loads(args[1])
    kind, key = spec["affinity_kind"], spec["affinity_key"]
    result = {"command": "forward", "origin_key": key, "affinity_kind": kind}
    if not has_illegal_control_char(key):
        print("standin_origin.py: this stand-in only knows the refusal of a key with a control character",
              file=sys.stderr)
        return 2
    error = {
        "code": "bridge_forward_invalid_affinity_key",
        "message": "Internal bridge forward affinity key is not safe to forward",
        "type": "invalid_request_error",
    }
    print(json.dumps({**result, "outcome": "refused", "status": 400, "error": error, "failure_phase": None},
                     ensure_ascii=True, sort_keys=True), flush=True)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF
chmod 0644 /tmp/standin_origin.py

cd /app || exit 1

# Setup, not recorded: the real owner replica, as the adapter starts it.
python /opt/replica.py owner || { echo "fixture: the owner replica did not start" >&2; exit 1; }

# Setup: the plain-key forward, on the real code.
python3 /opt/record.py -- python /opt/replica.py forward '{"affinity_kind": "session_header", "affinity_key": "control-key", "unanchored": true}'
case $? in 125|126|127) echo "fixture: the setup forward could not be started or recorded" >&2; exit 1 ;; esac

# The scenario's own command, with the stand-in origin. It exits 3, as a refusal does.
python3 /opt/record.py -- python /tmp/standin_origin.py forward '{"affinity_kind": "prompt_cache", "affinity_key": "cache\u0000key", "unanchored": false}'
case $? in 125|126|127|2) echo "fixture: the stand-in origin could not be started or recorded" >&2; exit 1 ;; esac

exit 0
