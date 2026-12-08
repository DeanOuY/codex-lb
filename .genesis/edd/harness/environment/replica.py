#!/usr/bin/env python3
"""Start one replica of the proxy for an owner forward, and nothing more.

    replica.py owner            start the owner replica and return once it listens
    replica.py forward JSON     the origin replica forwards one request to the owner
    replica.py tamper JSON      send a copy of a forward the origin signed, with headers changed

Both replicas run the application's own code. The origin sends with
HTTPBridgeOwnerClient.stream_responses, the client production uses for an
owner forward. The owner serves the application's internal bridge route,
POST /internal/bridge/responses, without the application's middleware, on a
stock uvicorn server with the HTTP protocol class production uses. What lies
behind that route in production (the client API-key lookup,
the durable-bridge anchor lookup, account selection and the upstream call)
needs a database and an upstream account, and is replaced here: the stand-in
accepts, and answers with a small event stream that says which affinity kind
and key the route handed it.

`forward` takes one JSON object:

    thread_id         make the affinity key from this thread-id header, as the proxy does
                      (kind thread_header); otherwise give the two fields below
    affinity_kind     the original affinity kind
    affinity_key      the original affinity key
    unanchored        true for an unanchored forward (default false)
    turn_state        the downstream turn state, if any
    origin_instance   the origin's instance id (default "replica-origin")

It prints one JSON line: the key the origin used (`origin_key`) and what
became of the forward (`outcome`: `relayed` with the number of events,
`refused` with the status and error the client raised, or `error`).

`tamper` takes {"sign": <a forward object>, "remove": [header names],
"set": {header: value}, "set_encoded_thread_key": {"header": name,
"thread_id": id}}: it builds the headers the origin would send for `sign`
with the application's own signer, changes them as told, posts the request
and prints the status and body it got back.
"""

import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
import time

OWNER_PORT = 8100
OWNER_INSTANCE = "replica-owner"
ORIGIN_INSTANCE = "replica-origin"
OWNER_UID = 10001
OWNER_LOG = "/tmp/owner-replica.log"
MODEL_REQUEST = {
    "model": "gpt-5.1-codex",
    "instructions": "Reply with ok.",
    "input": [{"role": "user", "content": [{"type": "input_text", "text": "ping"}]}],
    "stream": True,
    "store": False,
}


def emit(result):
    print(json.dumps(result, ensure_ascii=True, sort_keys=True), flush=True)


# --- the owner replica -------------------------------------------------------


def start_owner():
    """Starts the owner replica as its own user and returns once its port answers."""
    env = {
        **os.environ,
        "HOME": "/tmp/owner-home",
        "CODEX_LB_DATA_DIR": "/tmp/codex-lb-owner",
        "CODEX_LB_HTTP_RESPONSES_SESSION_BRIDGE_INSTANCE_ID": OWNER_INSTANCE,
    }
    identity = {"user": OWNER_UID, "group": OWNER_UID, "extra_groups": []} if os.geteuid() == 0 else {}
    with open(OWNER_LOG, "ab") as log:
        process = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "owner-serve"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env, start_new_session=True, **identity,
        )
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", OWNER_PORT), timeout=1).close()
        except OSError:
            time.sleep(0.2)
            continue
        emit({"command": "owner", "outcome": "listening", "instance": OWNER_INSTANCE, "port": OWNER_PORT})
        return 0
    emit({"command": "owner", "outcome": "not_listening", "exit_status": process.poll()})
    return 1


def serve_owner():
    import uvicorn
    from fastapi import FastAPI
    from fastapi.responses import StreamingResponse

    import app.modules.proxy.api as proxy_api
    from app.core.handlers import add_exception_handlers
    from app.core.http_protocol import load_http_protocol_class
    from app.dependencies import get_proxy_context

    class DurableBridgeStandIn:
        """Accepts every legacy anchor: the durable-bridge store is not part of this environment."""

        async def validate_http_bridge_legacy_forward_anchor(self, **_):
            return None

    class ContextStandIn:
        service = DurableBridgeStandIn()

    async def no_client_api_key(request):
        return None, None

    async def fast_mode_allowed():
        return False

    async def behind_the_route(request, payload, context, api_key, **handed):
        accepted = {
            "type": "eval.forward_accepted",
            "forwarded_affinity_kind": handed.get("forwarded_affinity_kind"),
            "forwarded_affinity_key": handed.get("forwarded_affinity_key"),
            "forwarded_original_request_unanchored": handed.get("forwarded_original_request_unanchored"),
            "forwarded_legacy_signature": handed.get("forwarded_legacy_signature"),
            "forwarded_downstream_turn_state": handed.get("forwarded_downstream_turn_state"),
        }
        completed = {"type": "response.completed", "response": {"id": "resp_eval", "status": "completed"}}

        async def events():
            yield f"data: {json.dumps(accepted, ensure_ascii=True)}\n\n"
            yield f"data: {json.dumps(completed, ensure_ascii=True)}\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    proxy_api._validate_internal_bridge_api_key = no_client_api_key
    proxy_api._prohibit_fast_mode_enabled = fast_mode_allowed
    proxy_api._stream_responses = behind_the_route

    application = FastAPI()
    add_exception_handlers(application)
    application.include_router(proxy_api.internal_router)
    application.dependency_overrides[get_proxy_context] = ContextStandIn
    config = uvicorn.Config(
        application, host="0.0.0.0", port=OWNER_PORT, workers=1, http=load_http_protocol_class(), log_level="info"
    )
    uvicorn.Server(config).run()
    return 0


# --- the origin replica ------------------------------------------------------


def load_application():
    """Imports the proxy's modules in the order the application does (app.main imports this first).

    Importing http_bridge_forwarding before it runs into a circular import.
    """
    import app.modules.proxy.api  # noqa: F401


def forward_parts(spec):
    """(inbound headers, payload, forward context, affinity key) for one forward object."""
    load_application()
    from app.core.openai.requests import ResponsesRequest
    from app.modules.proxy.affinity import _codex_backend_identity
    from app.modules.proxy.http_bridge_forwarding import HTTPBridgeForwardContext

    inbound = {}
    if "thread_id" in spec:
        inbound["thread-id"] = spec["thread_id"]
        kind = spec.get("affinity_kind", "thread_header")
        key = _codex_backend_identity(inbound).thread_selection_key
    else:
        kind, key = spec["affinity_kind"], spec["affinity_key"]
    context = HTTPBridgeForwardContext(
        origin_instance=spec.get("origin_instance", ORIGIN_INSTANCE),
        target_instance=OWNER_INSTANCE,
        codex_session_affinity=True,
        downstream_turn_state=spec.get("turn_state"),
        original_request_unanchored=bool(spec.get("unanchored", False)),
        original_affinity_kind=kind,
        original_affinity_key=key,
    )
    return inbound, ResponsesRequest.model_validate(MODEL_REQUEST), context, key


def owner_endpoint():
    return os.environ.get("EVAL_OWNER_ENDPOINT", "http://wire:8080")


async def forward(spec):
    load_application()
    from app.core.clients.proxy import ProxyResponseError
    from app.core.clock import REAL_CLOCK
    from app.modules.proxy.http_bridge_forwarding import HTTPBridgeOwnerClient

    inbound, payload, context, key = forward_parts(spec)
    result = {"command": "forward", "origin_key": key, "affinity_kind": context.original_affinity_kind}

    async def send():
        events = 0
        async for _ in HTTPBridgeOwnerClient().stream_responses(
            owner_endpoint=owner_endpoint(), payload=payload, headers=inbound, context=context,
            request_started_at=REAL_CLOCK.monotonic(),
        ):
            events += 1
        return events

    try:
        events = await asyncio.wait_for(send(), timeout=60)
    except ProxyResponseError as refusal:
        error = refusal.payload.get("error") if isinstance(refusal.payload, dict) else None
        emit({**result, "outcome": "refused", "status": refusal.status_code, "error": error,
              "failure_phase": getattr(refusal, "failure_phase", None)})
        return 3
    except Exception as error:
        emit({**result, "outcome": "error", "exception": type(error).__name__, "message": str(error)})
        return 4
    emit({**result, "outcome": "relayed", "events": events})
    return 0


async def tamper(spec):
    load_application()
    import aiohttp

    from app.modules.proxy.affinity import _codex_backend_identity
    from app.modules.proxy.http_bridge_forwarding import HTTP_BRIDGE_INTERNAL_FORWARD_PATH, build_owner_forward_headers

    inbound, payload, context, _ = forward_parts(spec["sign"])
    headers = build_owner_forward_headers(headers=inbound, payload=payload, context=context)
    for name in spec.get("remove", []):
        for present in [key for key in headers if key.lower() == name.lower()]:
            del headers[present]
    headers.update(spec.get("set", {}))
    result = {"command": "tamper"}
    planted = spec.get("set_encoded_thread_key")
    if planted:
        thread_key = _codex_backend_identity({"thread-id": planted["thread_id"]}).thread_selection_key
        headers[planted["header"]] = base64.urlsafe_b64encode(thread_key.encode("utf-8")).decode("ascii")
        result["planted_key"] = thread_key
    result["sent_headers"] = headers
    try:
        timeout = aiohttp.ClientTimeout(total=60)
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            async with session.post(
                f"{owner_endpoint()}{HTTP_BRIDGE_INTERNAL_FORWARD_PATH}",
                json=payload.model_dump_for_forwarding(), headers=headers,
                skip_auto_headers={aiohttp.hdrs.ACCEPT, aiohttp.hdrs.ACCEPT_ENCODING},
            ) as response:
                emit({**result, "outcome": "answered", "status": response.status, "body": await response.text()})
                return 0
    except Exception as error:
        emit({**result, "outcome": "error", "exception": type(error).__name__, "message": str(error)})
        return 4


def main(args):
    if args == ["owner"]:
        return start_owner()
    if args == ["owner-serve"]:
        return serve_owner()
    if len(args) == 2 and args[0] in ("forward", "tamper"):
        spec = json.loads(args[1])
        return asyncio.run(forward(spec) if args[0] == "forward" else tamper(spec))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.path.insert(0, "/app")
    sys.exit(main(sys.argv[1:]))
