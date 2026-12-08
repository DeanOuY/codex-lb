owner
forward '{"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}'
tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "!!!not-base64!!!"}}'
tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "/w=="}}'
tamper '{"sign": {"affinity_kind": "session_header", "affinity_key": "sid-123", "unanchored": true}, "remove": ["x-codex-bridge-affinity-key"], "set": {"x-codex-bridge-affinity-key-b64": "YQ"}}'
