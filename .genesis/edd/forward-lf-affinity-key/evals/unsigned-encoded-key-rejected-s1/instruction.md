owner
forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'
tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set_encoded_thread_key": {"header": "x-codex-bridge-affinity-key-b64", "thread_id": "eval-thread-0001"}}'
