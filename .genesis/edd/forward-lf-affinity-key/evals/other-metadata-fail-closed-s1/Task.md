# other-metadata-fail-closed-s1

## Trigger
The origin first forwards a request with the plain key `control-key`, which the owner must accept. Then it tries three forwards with the key `sid-123`, each with a line feed in one field: the origin instance, the downstream turn state, the affinity kind.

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

- `c1` reads the origin's three recorded replies: each is a refusal with status 400 and code `bridge_forward_invalid`, and none is the owner's answer passed on.
- `c2` reads the wire's ledger: it holds the setup forward and no other request.

## Choices made here
- A setup forward with a plain key runs first, so that "the owner receives no request" is read on a wire that is shown to work in this run.
- The line feed is put in the middle of each value.
- `c1` reads the status and code the origin's command ended with, and whose refusal it was: the application's client marks an error it raises for the owner's answer with the failure phase `owner_forward_status`, and such a refusal fails `c1`, because the attempt then failed at the owner. An origin that sends the forward and then refuses on its own passes `c1` and fails `c2`.

## Not covered
The other fields the accepted requirement names: the target instance, the file owner, the client IP and the reservation fields.
