# encoded-key-header-s1

## Trigger
The origin first forwards a request with the plain key `control-key`. Then it forwards, unanchored, a request whose key the proxy makes from the header `thread-id: eval-thread-0001`.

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

- `c1` reads the request the wire received for the thread forward: it carries `x-codex-bridge-affinity-key-b64` once, and its value is the padded URL-safe Base64 of the key the origin printed.
- `c2` reads the same request: it carries no `x-codex-bridge-affinity-key`.

## Choices made here
- A control forward with the plain key `control-key` runs first. The Spec's GIVEN has no such forward; when the owner does not accept it, every check is `unknown`.
- The forward is unanchored. The Spec does not say which.
- When no forward reaches the wire, both checks fail: there is then no forward that has the header, and none to be without the other. Before this change that is why they fail, since the origin refuses a thread key before it sends anything.

## Not covered
The wire form of an anchored thread forward.
