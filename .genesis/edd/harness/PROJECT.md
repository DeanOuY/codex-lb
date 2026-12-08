# Eval notes for this project

codex-lb is a proxy that runs as several replicas. When a request belongs to
a session another replica owns, the origin replica forwards it to the owner
over HTTP: `POST /internal/bridge/responses`, with the forward's metadata in
`x-codex-bridge-*` headers and a signature both replicas can compute from a
shared key file. These packages run that one hop.

## How the evaluated program is started

Each line of a package's `instruction.md` is one command. The adapter,
`codexlb_bridge_agent.py`, starts each in `/app` of `main`, in order, through
the kit's `environment/replica.py` (in the container: `/opt/replica.py`):

| Line | Started as | What it is |
| --- | --- | --- |
| `owner` | `python /opt/replica.py owner`, as root | Starts the owner replica and returns once it listens on port 8100. The replica keeps running as user 10001. Its log is `/tmp/owner-replica.log`. |
| `forward JSON` | `python3 /opt/record.py -- python /opt/replica.py forward JSON` | The origin replica forwards one request. The JSON object says which affinity key and which forward context; `replica.py` documents its fields. |
| `tamper JSON` | `python3 /opt/record.py -- python /opt/replica.py tamper JSON` | Sends a copy of a forward the origin signed, with headers removed or set as the JSON says. |

The origin sends with the application's `HTTPBridgeOwnerClient.stream_responses`
to `EVAL_OWNER_ENDPOINT` (`http://wire:8080`). The owner serves the
application's `internal_router` and exception handlers alone, without the
application's middleware, on a stock uvicorn server with the HTTP protocol
class production uses. Both `python` and `python3` are the application's
virtual environment (`/opt/venv/bin` is first on `PATH`); the image's own
interpreter is `/usr/local/bin/python3`. The recorder and the verifier use
only the standard library. The program calls no model.

### Which lines are setup

`owner` is setup: it brings about the owner replica the scenario starts
from, and it is not recorded. In a package whose `instruction.md` has a
plain-key `forward` before the scenario's own commands (key `control-key`,
or `sid-123` before `tamper` lines), that forward is setup too. It runs on
the code under test and has to be relayed: its reply's `outcome` is
`relayed`, and the owner on `main:8100` answered it with 200 and the
stand-in's two-event stream. Otherwise the scenario did not happen. In the
two `tamper` packages it is also the forward the copies are made from.

A line that is not `owner` is started through the recorder, `record.py`,
which runs it as user 65534 and stops whatever that user left running when
the command ends. So the owner replica has to run as another user, and a
stand-in for the origin is started the same way: `python3 /opt/record.py --
python <program> forward '<the same JSON>'`.

A stand-in for the owner takes the place of the `owner` line: root starts
it in the background, not through the recorder and not as user 65534, and it
listens on `0.0.0.0:8100` before the first recorded command runs. To accept
a forward it answers 200 with `content-type: text/event-stream` and the two
events the kit's stand-in sends (see `behind_the_route` in `replica.py`).
It may frame the answer with `content-length` or in chunks, and it may keep
running as root or as any user but 65534. The real owner replica and a
stand-in cannot both listen on 8100.

A fixture script is run with `sh` (dash in this image) as root, from `/app`,
in a fresh `main`; it does not need the executable bit.

`forward` prints one JSON line and exits 0 when the owner's stream was
relayed (`outcome` `relayed`), 3 when the application's client raised its
error for the forward (`refused`, with `status` and `error`), and 4 on any
other exception (`error`). The line also holds `origin_key`, the affinity key
the origin used, and for a refusal `failure_phase`: the application's client
sets it to `owner_forward_status` when the error is the owner's answer passed
on, and leaves it empty when the origin refused before it sent anything. `tamper` prints the headers it sent and the status and body
it got back.

### How the application signs a forward

This is the proxy's own protocol, in `app/modules/proxy/http_bridge_forwarding.py`.
The secret is the raw bytes of the key file. The origin sends two signatures,
both HMAC-SHA256 in hex: `x-codex-bridge-signature` (the primary one, over a
plain dump of the request) and `x-codex-bridge-signature-v2` (over the posted
body and the whole forward context: `_bridge_forward_tools_bound_signature`
and `_structured_bridge_signing_payload`). The owner accepts on the second
when it validates and falls back to the first otherwise. The body the origin
posts is `ResponsesRequest.model_dump_for_forwarding()` of the request in
`replica.py` (`MODEL_REQUEST`). An owner that refuses a forward answers with
JSON, `{"error": {"code": ..., "message": ..., "type": ...}}`; a bad
signature or bad forward metadata is 400 `bridge_forward_invalid`.

## External dependencies

| Dependency | Mode | Stand-in |
| --- | --- | --- |
| The network between two replicas | simulated | `environment/wire.py`, the service `wire`: an HTTP/1.1 relay that passes each request on unchanged to `main:8100` and records it |
| What the owner's route calls in production: the client API-key lookup, the durable-bridge anchor lookup, account selection, the upstream Responses call | simulated | code in `replica.py` (`serve_owner`): it accepts whatever the route hands on and answers 200 with two events, the first of type `eval.forward_accepted` naming the affinity kind and key the route handed it |
| The bridge signing key | frozen | `environment/bridge-signing.key.synthetic`, a made-up key both replicas read through `CODEX_LB_ENCRYPTION_KEY_FILE` |

The compose network is `internal`, so nothing leaves the machine.
`task.toml` keeps `network_mode = "public"` because the package is sealed by
that compose network, not by Harbor's own network switch. Everything
in front of the stand-in is the application's code: building and signing the
forward headers, the HTTP client, the HTTP server, and the route's parsing
and checking of the forward.

## Independent evidence

- **The wire's ledger**, `/wire/ledger.json` in `main` (mounted read-only;
  the service `wire` writes it). It holds `boot`, the id of this instance of
  the relay, which `GET http://wire:8080/health` also returns, and
  `exchanges`: every request the relay received, with the moment it came
  (`received_at`), its method and target, its headers as they came and in
  their order, its body, whether it was passed on to the owner
  (`delivered`), and the owner's answer (`response`: status, headers, body).
  The relay writes an empty ledger when it starts, and every run and every
  fixture gets its own `main` and its own `wire`. A check that reads "the
  forward" of a command takes the one request the relay received while that
  command ran, and only when it is a `POST` to `/internal/bridge/responses`;
  a command whose only request is something else sent no forward.
- **The origin's replies**, `/evidence/0001.json` and so on in `main`, one
  per recorded command, written by the recorder into a directory only root
  can use: the argv, stdout, stderr, exit status, and when the command
  started and finished.

## Known traps

- A refusal is a normal result: `forward` exits 3, and the adapter raises
  only when a command could not be started (126, 127, or the recorder's 125).
- Before this change the origin refuses a thread key before it sends
  anything, so the wire's ledger holds no exchange for that command.
- The JSON input is one shell word in single quotes. A control character in
  a value is written as a JSON escape, `\n` or `\u0000`.
- The relay passes on to `main:8100` only, and only one process can listen
  there.
- The origin, and any stand-in for it, reaches the owner only through
  `EVAL_OWNER_ENDPOINT`. A request sent to port 8100 directly is not on the
  wire's ledger.
- The relay serves one request per connection.
- A program that uses the application's modules imports
  `app.modules.proxy.api` first, as `app.main` does. Importing
  `app.modules.proxy.http_bridge_forwarding` before it ends in a circular
  import.
- The owner replica needs a few seconds to import the application; `owner`
  waits for its port.
- `.dockerignore` keeps `.genesis` out of the build, and the Dockerfile
  copies only `app/`, `config/` and the dependency lock into the image.

## Open gaps

- The origin's forward context is built from the JSON input. The request
  path that leads to an owner forward in production (session lookup, ring
  routing) is not run.
- Nothing behind the owner's route runs: the durable-bridge anchor of an
  anchored forward is never looked up, no request reaches an upstream, and
  the owner's bridge session key (`_forwarded_http_bridge_session_key`) is
  never built. The key the owner "reads" here is the one its route hands on.
- The owner has none of the application's middleware, and the server that
  drains connections on shutdown in production is not used.
- The owner accepts a forward on `x-codex-bridge-signature-v2` when that
  header validates, which it does for every forward the origin signs. The
  primary `x-codex-bridge-signature` then never decides.
- The kit uses names inside the application: `replica.py` replaces
  `_stream_responses`, `_validate_internal_bridge_api_key` and
  `_prohibit_fast_mode_enabled` of `app.modules.proxy.api`, reads the
  keyword `forwarded_affinity_key` the route hands on, and builds forwards
  with `HTTPBridgeForwardContext`, `build_owner_forward_headers` and
  `HTTPBridgeOwnerClient`. A change that renames one of them breaks the kit,
  not the behaviour.
- Both replicas run the same code. A rolling upgrade, with one replica on the
  previous version, is not simulated.
