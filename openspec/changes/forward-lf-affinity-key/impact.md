---
genesis_impact: 1
entries:
  - entry: POST /internal/bridge/responses (origin side, HTTPBridgeOwnerClient.stream_responses)
    effect: changes
    evidence: app/modules/proxy/http_bridge_forwarding.py:299
    note: build_owner_forward_headers validates the raw affinity key and refuses the proxy's own line-feed thread key; the key has to be sent in a header-safe form
  - entry: POST /internal/bridge/responses (owner side, internal_bridge_responses)
    effect: changes
    evidence: app/modules/proxy/http_bridge_forwarding.py:429
    note: parse_forwarded_request reads the key through a strip and builds the signed context from it; it has to restore the key before any signature is checked
  - entry: POST /backend-api/codex/responses with a thread-id header, served by another replica
    effect: changes
    evidence: app/modules/proxy/_service/http_bridge/helpers.py:2417
    note: the thread selection key becomes the bridge session key, and owner_forwarding.py:433 puts it into the forward context
  - entry: owner forwards of session-header, turn-state and prompt-cache keys
    effect: may_affect
    evidence: app/modules/proxy/http_bridge_forwarding.py:342
    note: these keys are sent in x-codex-bridge-affinity-key today and must stay byte-identical on the wire
  - entry: forwarded session key from raw headers (_forwarded_http_bridge_session_key)
    effect: may_affect
    evidence: app/modules/proxy/_service/http_bridge/helpers.py:3289
    note: second reader of the header; on the real route the headers are stripped first (app/modules/proxy/api.py:1529) and the parsed key is passed in
---

Read from the code at e1edb76. Nothing is implemented yet; the only uncommitted change is the `.genesis` line in `.dockerignore`.

| Behaviour | Read at | Status |
| --- | --- | --- |
| A thread selection key starts with a line feed on purpose | code:app/modules/proxy/affinity.py:44 | implemented |
| The origin refuses forward metadata with an illegal control character, the affinity key included | code:app/modules/proxy/http_bridge_forwarding.py:159 | implemented |
| A NUL in the affinity key gives 400 bridge_forward_invalid | test:tests/unit/test_proxy_http_bridge.py::test_owner_forward_headers_reject_illegal_control_char_affinity_metadata | implemented |
| A tab in the affinity key is sent unchanged | test:tests/unit/test_proxy_http_bridge.py::test_owner_forward_headers_allow_htab_in_signed_metadata_values | implemented |
| A thread selection key can be forwarded to its owner | code:app/modules/proxy/http_bridge_forwarding.py:299 | missing |
