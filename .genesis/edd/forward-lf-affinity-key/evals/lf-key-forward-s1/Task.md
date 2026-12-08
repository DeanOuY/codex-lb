# lf-key-forward-s1

## Trigger
The origin first forwards a request with the plain key `control-key`, anchored by a turn state. Then it forwards a request whose key the proxy makes from the header `thread-id: eval-thread-0001`, anchored by the turn state `http_turn_eval-0001`.

The first line of `instruction.md`, `owner`, starts the owner replica. Every other line is one command of the origin, started through the recorder.

## Environment
Both replicas run the application's code in `main`: the origin sends with
`HTTPBridgeOwnerClient.stream_responses`, and the owner serves the real
`POST /internal/bridge/responses` route with the HTTP protocol class
production uses. Four things differ from production:

- the two replicas talk through `wire`, a recording relay, on one machine
  instead of across hosts;
- behind the owner's route, the client API-key lookup, the durable-bridge
  anchor lookup, account selection and the upstream call are a stand-in that
  accepts whatever the route hands on. So "the owner authenticates" here
  means the route's own check of the forward's signature and target; the
  durable-bridge anchor of an anchored forward is not looked up;
- the origin's forward context is built by the kit from the input, not by the
  request path that leads to an owner forward in production;
- the owner is the internal bridge route and the exception handlers alone, on
  a stock uvicorn server: none of the application's middleware runs.

The package is sealed: every service is on an internal network.

## Evidence
Every check needs the recorded commands to be this package's commands with this package's input, the wire's ledger to be the one of this run, and every request on it to have come while a recorded command ran. The setup forward has to be relayed and accepted by the owner. Otherwise the result is `unknown`.

- `c1` passes when the wire's ledger shows the thread forward arrived and the origin's recorded reply is not an error with code `bridge_forward_invalid`. It also fails when the forward was sent and the owner's refusal, which the origin passes on, carries that code. When the forward was sent and the origin's command left no reply at all, `c1` is `unknown`.
- `c2` passes when the wire's ledger shows two things: the forward carries `x-codex-bridge-signature-v2` as the shared signing key makes it for the forward's context and body, and the owner answered it with 200 and the stream of the stand-in behind the route, which the route reaches only after it accepted the forward. It fails when the owner did not accept the forward, and when the owner accepted a forward that carries no signature. When the owner accepted a forward whose `x-codex-bridge-signature-v2` cannot be recomputed from the wire, `c2` is `unknown`.
- `c3` compares the key in that stream with the key the origin printed, which must start with a line feed and `codex-lb-affinity-v1:`. When the owner answered the forward but did not accept it, `c3` is `unknown`: the key it would have read cannot be seen.
- `c2` and `c3` are `unknown` when the wire could not hand the forward to the owner replica.

## Choices made here
- The anchored forward carries a turn state, `http_turn_eval-0001`. The Spec says only that `original_request_unanchored` is false; in production a thread forward is anchored when the request carries a turn state or a previous response id.
- A control forward with the plain key `control-key` runs first. The Spec's GIVEN has no such forward; when the owner does not accept it, every check is `unknown`.
- The thread key is made from a `thread-id` header alone, without a session header.
- "The owner authenticates" is read as: the forward on the wire carries the body-bound signature (`x-codex-bridge-signature-v2`) the shared key makes for it, and the owner accepts it. The signature is recomputed with the affinity key as the forward carries it (the plain header, or the encoded header decoded; its own text is tried too) or as the owner says it read it. An owner that accepts a correctly signed forward without checking it cannot be told apart here.
- `c2` recomputes the signature from the fields the proxy signs today. A change that signs another set of fields in `x-codex-bridge-signature-v2`, or moves the signature to a new header beside the primary one, leaves `c2` at `unknown`; one that sends neither of today's two signature headers fails it.
- An owner that takes the forward and gives no complete answer fails `c2`: a stopped owner cannot be told from one the code stopped.
- When no forward reaches the wire, `c2` and `c3` fail: the owner then authenticated nothing and read no key. Before this change that is why they fail, since the origin refuses a thread key before it sends anything.

## Not covered
The durable-bridge anchor lookup an owner runs for an anchored forward, a thread key made from a session header and a thread id together, and a forward that carries a client IP, a file owner or an API-key reservation. No check reads whether the forward on the wire is anchored, or which affinity kind the owner reads: the Spec has no line for either. The primary signature (`x-codex-bridge-signature`) never decides: the owner accepts on `x-codex-bridge-signature-v2`, which the origin always sends. The owner's bridge session key (`_forwarded_http_bridge_session_key`) is built behind the route and does not run; `c3` reads the key at the route's hand-off.
