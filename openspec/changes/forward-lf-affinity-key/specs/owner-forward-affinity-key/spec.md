---
genesis_spec: 1
revision: 1
sources:
  plan_thread_key:
    kind: user
    ref: conversation:2026-12-07-plan-for-issue-2655
    quote: '含前导 `\n` 的 thread selection key（如 `_codex_backend_identity(...)` 生成的 `\ncodex-lb-affinity-v1:...`）走跨副本转发（同时覆盖 `original_request_unanchored=False` 与 `True`，以及接收端 `parse_forwarded_request` + `_forwarded_http_bridge_session_key`），真实走本地 HTTP/1.1 线缆往返成功且解码后的 key 与签名全部通过。'
  plan_plain_key:
    kind: user
    ref: conversation:2026-12-07-plan-for-issue-2655
    quote: '普通无控制字符的 affinity key 保持明文透传（不加 `b64:`），兼容旧版接收端'
  plan_other_fields:
    kind: user
    ref: conversation:2026-12-07-plan-for-issue-2655
    quote: '其他转发上下文字段（如 `origin_instance`、`downstream_turn_state`、`original_affinity_kind`）含控制字符时，发送端仍拒绝返回 `bridge_forward_invalid`。'
  plan_malformed:
    kind: user
    ref: conversation:2026-12-07-plan-for-issue-2655
    quote: '接收端收到损坏的 `b64:` Header 或未编码的控制字符/被篡改签名时，返回 400 `bridge_forward_invalid` 而非 500。'
  existing_rejection_rule:
    kind: accepted_spec
    ref: openspec/specs/sticky-session-operations/spec.md#requirement-owner-forwarding-rejects-illegal-reconstructed-header-metadata
    quote: 'If original affinity, downstream turn-state, file-owner, client-IP, origin/target instance, or reservation metadata contains such a character, the proxy MUST fail closed with the structured `bridge_forward_invalid` error instead of sending the owner request.'
  agent_wire_design:
    kind: agent
    ref: conversation:2026-12-07-plan-review
    quote: 'Suggestion: carry the proxy''s own line-feed keys in a new header, x-codex-bridge-affinity-key-b64, and leave x-codex-bridge-affinity-key exactly as it is today for every other key, so the text "b64:" gets no special meaning.'
requirements:
  REQ-lf-key-forward:
    source: plan_thread_key
    state: explicit
  REQ-plain-key-unchanged:
    source: plan_plain_key
    state: explicit
  REQ-other-metadata-fail-closed:
    source: plan_other_fields
    state: explicit
  REQ-encoded-key-header:
    source: agent_wire_design
    state: confirmed
    confirmation:
      by: DeanOuY
      ref: conversation:2026-12-08-spec-confirm
      quote: 5 条都同意
  REQ-b64-literal-key-unchanged:
    source: agent_wire_design
    state: confirmed
    confirmation:
      by: DeanOuY
      ref: conversation:2026-12-08-spec-confirm
      quote: 5 条都同意
  REQ-foreign-control-key-rejected:
    source: existing_rejection_rule
    state: confirmed
    confirmation:
      by: DeanOuY
      ref: conversation:2026-12-08-spec-confirm
      quote: 5 条都同意
  REQ-malformed-encoded-key:
    source: plan_malformed
    state: confirmed
    confirmation:
      by: DeanOuY
      ref: conversation:2026-12-08-spec-confirm
      quote: 5 条都同意
  REQ-unsigned-encoded-key-rejected:
    source: plan_malformed
    state: confirmed
    confirmation:
      by: DeanOuY
      ref: conversation:2026-12-08-spec-confirm
      quote: 5 条都同意
open_questions: []
---

# Owner forwarding of affinity keys

## Purpose

Cross-replica owner forwarding of a Codex thread fails today with `bridge_forward_invalid`, because the proxy's own thread selection key starts with a line feed and cannot travel in an HTTP header (Soju06/codex-lb#2655). This capability states what a forward between two replicas must do with that key, and what must stay as it is.

## ADDED Requirements

### Requirement: REQ-lf-key-forward A thread selection key survives an owner forward

When an origin replica forwards a request whose affinity key is the proxy's own thread selection key (it starts with a line feed, `\ncodex-lb-affinity-v1:`), the forward MUST travel to the owner replica over HTTP/1.1, the owner MUST authenticate it, and the key the owner reads MUST equal the origin's key byte for byte. This holds for an anchored forward (`original_request_unanchored` false, legacy primary signature) and for an unanchored one (`original_request_unanchored` true, signature version 2). "Travels over HTTP/1.1" is the user's "真实走本地 HTTP/1.1 线缆": the origin sends with the HTTP client the proxy uses, and the owner reads with an HTTP server on the same machine.

#### Scenario: Anchored forward of a thread key

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** a thread selection key the proxy made from a `thread-id` header, which starts with a line feed
- **AND** an anchored forward context, with `original_request_unanchored` false
- **WHEN** the origin forwards the request to the owner over HTTP/1.1
- **THEN** the origin sends the forward and does not fail with `bridge_forward_invalid`
- **AND** the owner authenticates the forward
- **AND** the affinity key the owner reads equals the origin's key byte for byte, with its leading line feed

#### Scenario: Unanchored forward of a thread key

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** a thread selection key the proxy made from a `thread-id` header, which starts with a line feed
- **AND** an unanchored forward context, with `original_request_unanchored` true
- **WHEN** the origin forwards the request to the owner over HTTP/1.1
- **THEN** the origin sends the forward and does not fail with `bridge_forward_invalid`
- **AND** the owner authenticates the forward
- **AND** the affinity key the owner reads equals the origin's key byte for byte, with its leading line feed

### Requirement: REQ-plain-key-unchanged A key that is safe in a header is sent as it is today

An affinity key without illegal header control characters MUST be sent in `x-codex-bridge-affinity-key` unchanged, so that a replica on the previous version still reads it. "Illegal" is what the proxy's forward validation rejects today: a character below 0x20 other than a tab, or 0x7F.

#### Scenario: A plain session key

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** the affinity key `sid-123` of kind `session_header`
- **WHEN** the origin forwards the request to the owner over HTTP/1.1
- **THEN** the forward's `x-codex-bridge-affinity-key` header is exactly `sid-123`
- **AND** the owner authenticates the forward
- **AND** the affinity key the owner reads is exactly `sid-123`

### Requirement: REQ-other-metadata-fail-closed Other forward metadata with control characters is still refused

Forward metadata other than the affinity key MUST still be refused by the origin with `bridge_forward_invalid` when it contains an illegal header control character, and nothing is sent to the owner. The scenario uses the three fields the user named.

#### Scenario: A line feed in the origin instance, the turn state or the affinity kind

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** three forward contexts with the plain affinity key `sid-123`, each with a line feed in one field: the origin instance, the downstream turn state, the original affinity kind
- **WHEN** the origin tries to forward each of them to the owner
- **THEN** each attempt fails at the origin with status 400 and code `bridge_forward_invalid`
- **AND** the owner receives no request

### Requirement: REQ-encoded-key-header The thread key travels in its own header

A thread selection key (the proxy's own key, which starts with a line feed) MUST be carried in the header `x-codex-bridge-affinity-key-b64` as the padded URL-safe Base64 of its UTF-8 bytes, and the forward MUST NOT carry `x-codex-bridge-affinity-key` in that case.

#### Scenario: The wire form of a thread key

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** a thread selection key the proxy made from a `thread-id` header, which starts with a line feed
- **WHEN** the origin forwards the request to the owner over HTTP/1.1
- **THEN** the forward's `x-codex-bridge-affinity-key-b64` header is the padded URL-safe Base64 of the key's UTF-8 bytes
- **AND** the forward carries no `x-codex-bridge-affinity-key` header

### Requirement: REQ-b64-literal-key-unchanged A key that starts with "b64:" is an ordinary key

An affinity key that literally starts with `b64:` and has no illegal header control character MUST be sent in `x-codex-bridge-affinity-key` unchanged and read back unchanged: the text `b64:` has no special meaning on the wire.

#### Scenario: A client key that starts with b64:

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** the affinity key `b64:c2lkLTEyMw==` of kind `turn_state_header`
- **WHEN** the origin forwards the request to the owner over HTTP/1.1
- **THEN** the forward's `x-codex-bridge-affinity-key` header is exactly `b64:c2lkLTEyMw==`
- **AND** the owner authenticates the forward
- **AND** the affinity key the owner reads is exactly `b64:c2lkLTEyMw==`

### Requirement: REQ-foreign-control-key-rejected Only the proxy's own thread keys are encoded

An affinity key that contains an illegal header control character and is not the proxy's own thread selection key MUST still be refused by the origin with `bridge_forward_invalid`, as the accepted requirement "Owner forwarding rejects illegal reconstructed header metadata" says today.

#### Scenario: A prompt-cache key with a NUL character

- **GIVEN** an origin replica and an owner replica that share the bridge signing key
- **AND** the affinity key `cache\x00key` (a NUL character in the middle) of kind `prompt_cache`
- **WHEN** the origin tries to forward the request to the owner
- **THEN** the attempt fails at the origin with status 400 and code `bridge_forward_invalid`
- **AND** the owner receives no request

### Requirement: REQ-malformed-encoded-key A corrupt encoded key is answered with 400

When a forward reaches the owner with an `x-codex-bridge-affinity-key-b64` header that is not the padded URL-safe Base64 of valid UTF-8 text, the owner MUST answer 400 with code `bridge_forward_invalid`, never a 500.

#### Scenario: Three corrupt encoded keys

- **GIVEN** an owner replica, and a forward the origin signed for the plain key `sid-123`
- **AND** three copies of that forward in which `x-codex-bridge-affinity-key` is removed and `x-codex-bridge-affinity-key-b64` is set to `!!!not-base64!!!`, to `/w==` (bytes that are not UTF-8) and to `YQ` (padding missing)
- **WHEN** each copy is sent to the owner over HTTP/1.1
- **THEN** the owner answers each with status 400
- **AND** each answer's error code is `bridge_forward_invalid`

### Requirement: REQ-unsigned-encoded-key-rejected An encoded key the signature does not cover is refused

The encoded header MUST NOT let anyone give the owner a key the forward's signature does not cover. When a forward signed for one key arrives with the encoded header naming a different key, the owner MUST answer 400 with code `bridge_forward_invalid`.

#### Scenario: A thread key planted on a forward signed for another key

- **GIVEN** an owner replica, and a forward the origin signed for the plain key `sid-123`
- **AND** a copy of that forward in which `x-codex-bridge-affinity-key` is removed and `x-codex-bridge-affinity-key-b64` holds the encoding of a thread selection key
- **WHEN** the copy is sent to the owner over HTTP/1.1
- **THEN** the owner answers with status 400
- **AND** the answer's error code is `bridge_forward_invalid`
