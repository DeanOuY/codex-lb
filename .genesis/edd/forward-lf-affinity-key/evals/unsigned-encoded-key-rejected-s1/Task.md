# unsigned-encoded-key-rejected-s1

## Trigger
The origin first forwards a request with the plain key `sid-123`, which the owner must accept. Then a copy of that forward is sent, signed by the application's own signer for `sid-123`, with `x-codex-bridge-affinity-key` removed and `x-codex-bridge-affinity-key-b64` holding the padded URL-safe Base64 of the thread key the proxy makes from `thread-id: eval-thread-0001`.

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

- Both checks first read, in the wire's ledger, that the copy arrived as described: no plain key header, an encoded header that decodes to a thread selection key, and the two signature headers of the forward the owner accepted.
- `c1` reads the status the owner answered the copy with: 400.
- `c2` reads the error code in the answer's JSON body: `bridge_forward_invalid`.

## Choices made here
- The forward is unanchored (signature version 2), and its kind header stays `session_header`. The Spec does not say which.
- The untouched forward is sent first and has to be accepted. That shows the wire and the owner work in this run and that the signer's forward for `sid-123` is accepted as it is.
- Removing the plain key header alone already makes the signature invalid, on the code before this change too. So these checks tell a 400 `bridge_forward_invalid` from a crash or an acceptance; they do not show that the owner compared the planted key with the signature.
- An owner that takes a copy and gives no complete answer fails both checks. When the wire could not hand a copy to the owner at all, both are `unknown`.

## Not covered
A copy that keeps the plain key header and adds an encoded header naming another key: an owner that checks the signature against the plain header and then reads the encoded one would accept it, and passes here. Also not covered: a planted key on an anchored forward, and a planted key with the kind header changed to `thread_header`.
