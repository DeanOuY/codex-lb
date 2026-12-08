"""Decide one check of a package from what a run left behind.

Usage: observe.py SCENARIO.json CHECK_ID
Exit 0: the expectation holds. Exit 10: it does not. Anything else: the
evidence could not be read, or the scenario did not happen.

Two records are read, and beside them only the bridge signing key both
replicas share:

- the wire's ledger, /wire/ledger.json, which the relay between the two
  replicas keeps: every request it received from the origin, as it came, and
  the answer the owner gave;
- the replies of the origin's commands, /evidence/NNNN.json, which the
  recorder keeps where the program cannot reach them.

SCENARIO.json is the package's own: its commands in order (`run` and
`input`, which must be the input the recorded command got), which of them
are setup, and for each check what it compares.
"""

import base64
import binascii
import hashlib
import hmac
import json
import sys
from datetime import datetime
from pathlib import Path
from urllib.request import urlopen

REPLIES = Path("/evidence")
LEDGER = Path("/wire/ledger.json")
HEALTH = "http://wire:8080/health"
KEPT_COPY = Path("/logs/verifier/wire-ledger.json")
SIGNING_KEY = Path("/opt/eval/bridge-signing.key")
PLAIN_KEY_HEADER = "x-codex-bridge-affinity-key"
ENCODED_KEY_HEADER = "x-codex-bridge-affinity-key-b64"
BOUND_SIGNATURE_HEADER = "x-codex-bridge-signature-v2"
OWNER_ANSWER_PHASE = "owner_forward_status"
FORWARD_PATH = "/internal/bridge/responses"
THREAD_KEY_PREFIX = "\ncodex-lb-affinity-v1:"
ACCEPTED_EVENT = "eval.forward_accepted"
SIGNATURE_HEADERS = ("x-codex-bridge-signature", "x-codex-bridge-signature-v2")


class Unknown(Exception):
    """The evidence could not be read, or does not show that the scenario happened."""


def moment(text):
    return datetime.fromisoformat(text)


def short(value, limit=160):
    text = json.dumps(value, ensure_ascii=True)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --- reading the two records -------------------------------------------------


def read_replies(commands):
    """One record per command of the scenario, in order, each with its parsed reply."""
    files = sorted(REPLIES.glob("[0-9][0-9][0-9][0-9].json")) if REPLIES.is_dir() else []
    if len(files) != len(commands):
        raise Unknown(f"{len(files)} recorded commands, the scenario has {len(commands)}")
    records = []
    for number, (file, command) in enumerate(zip(files, commands), start=1):
        if file.is_symlink() or not file.is_file():
            raise Unknown(f"record {number} is not a regular file")
        record = json.loads(file.read_text(encoding="utf-8"))
        argv = record.get("argv") if isinstance(record, dict) else None
        if not isinstance(argv, list) or len(argv) < 2 or argv[-2] != command["run"]:
            raise Unknown(f"record {number} is not the scenario's command `{command['run']}`")
        try:
            given = json.loads(argv[-1])
        except (TypeError, ValueError):
            raise Unknown(f"record {number} got an input that is not JSON") from None
        if given != command["input"]:
            raise Unknown(f"record {number} got another input than the scenario's")
        record["window"] = (moment(record["started_at"]), moment(record["finished_at"]))
        record["reply"] = parse_reply(record)
        records.append(record)
    return records


def parse_reply(record):
    """The JSON line the command printed last, or a crash when there is none."""
    lines = [line for line in str(record.get("stdout") or "").splitlines() if line.strip()]
    try:
        reply = json.loads(lines[-1])
    except (IndexError, ValueError):
        reply = None
    if not isinstance(reply, dict) or not isinstance(reply.get("outcome"), str):
        return {"outcome": "crash", "exit_status": record.get("exit_status")}
    return reply


def read_exchanges():
    """The exchanges of this run's wire, each with the moment it was received."""
    with urlopen(HEALTH, timeout=5) as response:
        boot = json.load(response)["boot"]
    if LEDGER.is_symlink() or not LEDGER.is_file():
        raise Unknown("the wire's ledger is not a regular file")
    raw = LEDGER.read_bytes()
    try:
        KEPT_COPY.parent.mkdir(parents=True, exist_ok=True)
        KEPT_COPY.write_bytes(raw)
    except OSError:
        pass
    ledger = json.loads(raw)
    if not boot or ledger.get("boot") != boot:
        raise Unknown("the wire's ledger belongs to another instance of the wire")
    exchanges = ledger.get("exchanges")
    if not isinstance(exchanges, list):
        raise Unknown("the wire's ledger holds no list of exchanges")
    for exchange in exchanges:
        if not isinstance(exchange, dict) or not exchange.get("finished_at") or not isinstance(exchange.get("headers"), list):
            raise Unknown("the wire's ledger holds an exchange that is not finished")
        exchange["at"] = moment(exchange["received_at"])
    return exchanges


class Run:
    def __init__(self, scenario):
        self.commands = scenario["commands"]
        self.records = read_replies(self.commands)
        self.exchanges = read_exchanges()
        self.setup = list(scenario.get("setup", []))
        if self.unattributed():
            raise Unknown(
                f"the wire holds {len(self.unattributed())} request(s) that came while no recorded command ran, "
                "so the requests cannot be told apart by command"
            )
        for index in self.setup:
            self.require_accepted_setup(index)

    def reply(self, index):
        return self.records[index]["reply"]

    def within(self, index):
        started, finished = self.records[index]["window"]
        return [exchange for exchange in self.exchanges if started <= exchange["at"] <= finished]

    def one(self, index):
        """The forward the command put on the wire, or None when it put none.

        A forward is a POST to the internal bridge path. A command whose only
        request is something else sent no forward; `other` says what it sent.
        """
        found = self.within(index)
        if len(found) > 1:
            raise Unknown(f"command {index + 1} put {len(found)} requests on the wire; which one counts cannot be told")
        return found[0] if found and is_forward(found[0]) else None

    def other(self, index):
        """Words for the evidence when the command's only request on the wire is not a forward."""
        found = self.within(index)
        if len(found) == 1 and not is_forward(found[0]):
            return f" (its only request on the wire was {found[0].get('method')} {short(found[0].get('target'))}, not a forward)"
        return ""

    def unattributed(self):
        """The exchanges that came outside every recorded command."""
        windows = [record["window"] for record in self.records]
        return [e for e in self.exchanges if not any(started <= e["at"] <= finished for started, finished in windows)]

    def require_accepted_setup(self, index):
        reply, exchange = self.reply(index), self.one(index)
        if reply.get("outcome") != "relayed" or exchange is None or status(exchange) != 200 or accepted(exchange) is None:
            raise Unknown(
                f"setup command {index + 1} was not accepted by the owner, so the scenario did not happen: "
                f"reply {short(reply)}, owner status {status(exchange) if exchange else None}"
            )


def is_forward(exchange):
    """An owner forward: a POST to the proxy's internal bridge path."""
    target = exchange.get("target")
    return exchange.get("method") == "POST" and isinstance(target, str) and target.split("?", 1)[0] == FORWARD_PATH


def values(exchange, name):
    return [value for key, value in exchange["headers"] if key.lower() == name.lower()]


def status(exchange):
    response = exchange.get("response")
    return response.get("status") if isinstance(response, dict) and response.get("complete") else None


def body(exchange):
    response = exchange.get("response")
    return response.get("body") if isinstance(response, dict) and response.get("complete") else None


def accepted(exchange):
    """What the owner's route handed on for this forward, or None when it accepted none."""
    if status(exchange) != 200:
        return None
    for line in str(body(exchange) or "").splitlines():
        if not line.startswith("data:"):
            continue
        try:
            event = json.loads(line[5:])
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == ACCEPTED_EVENT:
            return event
    return None


def require_delivered(exchange):
    """The owner's answer is a result only when the wire could hand the forward to the owner."""
    if exchange.get("delivered") is not True:
        raise Unknown(f"the wire could not hand the forward to the owner replica: {exchange.get('error')}")


def one_value(exchange, name):
    """A header's value without the whitespace around it, or None when it is absent or empty."""
    found = values(exchange, name)
    if len(found) > 1:
        raise Unknown(f"the forward carries {name} {len(found)} times")
    return (found[0].strip() or None) if found else None


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def carried_keys(exchange):
    """The readings of the affinity key the forward carries: the plain header, or the encoded header
    decoded and as its own text."""
    encoded = one_value(exchange, ENCODED_KEY_HEADER)
    if encoded is None:
        return [one_value(exchange, PLAIN_KEY_HEADER)]
    readings = [encoded]
    try:
        readings.insert(0, base64.b64decode(encoded, altchars=b"-_", validate=True).decode("utf-8"))
    except (binascii.Error, ValueError):
        pass
    return readings


def signature_on_wire(exchange, read_by_owner=None):
    """Whether the forward carries the signature the shared key makes for it.

    The affinity key the signature covers is taken as the forward carries it,
    or as the owner says it read it (`read_by_owner`), when it accepted.

    `valid`: x-codex-bridge-signature-v2 is the HMAC-SHA256, under the bridge
    signing key, of the forward's context and body as the proxy's protocol
    binds them. `none`: the forward carries no signature header at all.
    `other`: it carries one this reader cannot recompute from the wire.
    """
    bound = one_value(exchange, BOUND_SIGNATURE_HEADER)
    if bound is None:
        return "none" if one_value(exchange, SIGNATURE_HEADERS[0]) is None else "other"
    try:
        posted = json.loads(exchange.get("body") or "")
    except ValueError:
        raise Unknown("the wire's ledger does not hold the forward's body as JSON") from None
    version = one_value(exchange, "x-codex-bridge-signature-version")
    reservation = [one_value(exchange, f"x-codex-bridge-reservation-{part}") for part in ("id", "key-id", "model")]
    client_ip = one_value(exchange, "x-codex-bridge-client-ip")
    secret = SIGNING_KEY.read_bytes()
    for key in [*carried_keys(exchange), *([read_by_owner] if isinstance(read_by_owner, str) else [])]:
        signed = canonical({
            "body_digest": hashlib.sha256(canonical(posted).encode("utf-8")).hexdigest(),
            "client_ip": client_ip,
            "client_ip_present": client_ip is not None,
            "codex_session_affinity": (one_value(exchange, "x-codex-bridge-codex-session-affinity") or "").lower()
            in {"1", "true", "yes", "on"},
            "downstream_turn_state": one_value(exchange, "x-codex-turn-state"),
            "file_owner_account_id": one_value(exchange, "x-codex-bridge-file-owner"),
            "include_client_ip": True,
            "origin_instance": one_value(exchange, "x-codex-bridge-origin-instance") or "unknown",
            "original_affinity_key": key,
            "original_affinity_kind": one_value(exchange, "x-codex-bridge-affinity-kind"),
            "original_request_unanchored": version == "2" and one_value(exchange, "x-codex-bridge-original-unanchored") == "1",
            "protocol": "codex-lb-http-bridge-forward-tools-bound",
            "reservation": dict(zip(("id", "key_id", "model"), reservation)) if all(reservation) else None,
            "signature_version": version,
            "target_instance": one_value(exchange, "x-codex-bridge-target-instance"),
        })
        if hmac.compare_digest(bound, hmac.new(secret, signed.encode("utf-8"), hashlib.sha256).hexdigest()):
            return "valid"
    return "other"


def error_code(reply):
    error = reply.get("error")
    return error.get("code") if isinstance(error, dict) else None


def origin_thread_key(run, index):
    key = run.reply(index).get("origin_key")
    if not isinstance(key, str) or not key.startswith(THREAD_KEY_PREFIX):
        raise Unknown(f"command {index + 1} did not report a thread selection key: {short(key)}")
    return key


def expected_value(run, index, expect):
    if "literal" in expect:
        return expect["literal"]
    if expect.get("origin_key"):
        return origin_thread_key(run, index)
    if expect.get("b64_of_origin_key"):
        return base64.urlsafe_b64encode(origin_thread_key(run, index).encode("utf-8")).decode("ascii")
    raise Unknown(f"the check names no expected value: {short(expect)}")


def require_on_wire(run, index):
    """The exchange of a command that sends a changed copy of a forward, once it is shown to be that copy."""
    exchange = run.one(index)
    if exchange is None:
        raise Unknown(f"command {index + 1} put no forward on the wire{run.other(index)}: reply {short(run.reply(index))}")
    wanted = run.commands[index].get("on_wire", {})
    for name in wanted.get("absent", []):
        if values(exchange, name):
            raise Unknown(f"command {index + 1}: the copy still carries {name}")
    for name, value in wanted.get("present", {}).items():
        if values(exchange, name) != [value]:
            raise Unknown(f"command {index + 1}: the copy carries {name} = {short(values(exchange, name))}, not {short(value)}")
    name = wanted.get("thread_key_in")
    if name:
        found = values(exchange, name)
        try:
            planted = base64.b64decode(found[0], altchars=b"-_", validate=True).decode("utf-8") if len(found) == 1 else None
        except (binascii.Error, ValueError):
            planted = None
        if planted is None or not planted.startswith(THREAD_KEY_PREFIX):
            raise Unknown(f"command {index + 1}: {name} does not hold the encoding of a thread selection key")
    source = wanted.get("same_signature_as")
    if source is not None:
        original = run.one(source)
        for signature in SIGNATURE_HEADERS:
            signed = values(original, signature) if original else []
            if len(signed) != 1 or not signed[0] or values(exchange, signature) != signed:
                raise Unknown(f"command {index + 1}: {signature} is not the one of the forward the origin signed")
    return exchange


# --- the checks --------------------------------------------------------------


def origin_sent(run, check):
    index = check["command"]
    exchange, reply = run.one(index), run.reply(index)
    if exchange is None:
        return False, f"no forward reached the wire{run.other(index)}; the origin's reply: {short(reply)}"
    if reply.get("outcome") == "crash":
        raise Unknown(
            f"the forward reached the wire (exchange {exchange['seq']}), but the origin's command left no reply, "
            "so whether it failed with bridge_forward_invalid cannot be told"
        )
    if error_code(reply) == "bridge_forward_invalid":
        return False, f"the origin failed with bridge_forward_invalid: {short(reply)}"
    return True, f"the wire carried the forward (exchange {exchange['seq']}); the origin's reply: {short(reply)}"


def owner_authenticated(run, check):
    index = check["command"]
    exchange = run.one(index)
    if exchange is None:
        return False, f"no forward reached the owner{run.other(index)}; the origin's reply: {short(run.reply(index))}"
    require_delivered(exchange)
    event = accepted(exchange)
    if event is None:
        return False, f"the owner did not accept the forward: status {status(exchange)}, body {short(body(exchange))}"
    signature = signature_on_wire(exchange, read_by_owner=event.get("forwarded_affinity_key"))
    if signature == "none":
        return False, f"the owner accepted a forward that carries no signature (exchange {exchange['seq']})"
    if signature != "valid":
        raise Unknown(
            f"the owner accepted the forward (exchange {exchange['seq']}), but its {BOUND_SIGNATURE_HEADER} is not the one "
            "the shared key makes for it, and whether another signature was checked cannot be told from the wire"
        )
    return True, (
        f"the forward carries the signature the shared key makes for it, and the owner answered 200 "
        f"and its route handed the forward on (exchange {exchange['seq']})"
    )


def owner_read_key(run, check):
    index = check["command"]
    wanted = expected_value(run, index, check["expect"])
    exchange = run.one(index)
    if exchange is None:
        return False, f"no forward reached the owner{run.other(index)}, so it read no key; wanted {short(wanted)}"
    require_delivered(exchange)
    event = accepted(exchange)
    if event is None:
        raise Unknown(f"the owner did not accept the forward (status {status(exchange)}), so the key it read cannot be seen")
    got = event.get("forwarded_affinity_key")
    return got == wanted, f"the owner read {short(got)}; wanted {short(wanted)}"


def wire_header_is(run, check):
    index, name = check["command"], check["header"]
    wanted = expected_value(run, index, check["expect"])
    exchange = run.one(index)
    if exchange is None:
        return False, f"no forward reached the wire{run.other(index)}, so none carries {name}; wanted {short(wanted)}"
    got = values(exchange, name)
    return got == [wanted], f"{name} on the wire: {short(got)}; wanted {short(wanted)}"


def wire_header_absent(run, check):
    index, name = check["command"], check["header"]
    exchange = run.one(index)
    if exchange is None:
        return False, f"no forward reached the wire{run.other(index)}, so there is none to be without {name}"
    got = values(exchange, name)
    return not got, f"{name} on the wire: {short(got)}"


def origin_refused(run, check):
    """The origin's command ended in the wanted refusal, and the refusal is the origin's own.

    The application's client marks an error it raises for the owner's answer
    with the failure phase `owner_forward_status`: such a refusal is the
    owner's, passed on, and the attempt did not fail at the origin.
    """
    seen, holds = [], True
    for index in check["commands"]:
        reply = run.reply(index)
        this = reply.get("outcome") == "refused" and reply.get("status") == check["status"] and error_code(reply) == check["code"]
        passed_on = reply.get("failure_phase") == OWNER_ANSWER_PHASE
        holds = holds and this and not passed_on
        whose = ", the owner's answer passed on" if passed_on else ""
        seen.append(f"command {index + 1}: {reply.get('outcome')} {reply.get('status')} {error_code(reply)}{whose}")
    return holds, "; ".join(seen)


def owner_received_nothing(run, check):
    setup = {id(exchange) for index in run.setup for exchange in run.within(index)}
    others = [exchange for exchange in run.exchanges if id(exchange) not in setup]
    attempts = ", ".join(f"command {index + 1}: {run.reply(index).get('outcome')}" for index in check["commands"])
    if others:
        return False, f"the wire carried {len(others)} more request(s) to the owner (exchange {others[0]['seq']} first); {attempts}"
    return True, f"the wire carried nothing to the owner besides the setup forward; {attempts}"


def owner_answered_status(run, check):
    seen, holds = [], True
    for index in check["commands"]:
        exchange = require_on_wire(run, index)
        require_delivered(exchange)
        got = status(exchange)
        holds = holds and got == check["status"]
        seen.append(f"command {index + 1}: status {got}")
    return holds, "; ".join(seen)


def owner_answered_code(run, check):
    seen, holds = [], True
    for index in check["commands"]:
        exchange = require_on_wire(run, index)
        require_delivered(exchange)
        try:
            answer = json.loads(body(exchange) or "")
            got = answer["error"]["code"]
        except (ValueError, KeyError, TypeError):
            got = None
        holds = holds and got == check["code"]
        seen.append(f"command {index + 1}: status {status(exchange)}, error code {short(got)}")
    return holds, "; ".join(seen)


CHECKS = {
    "origin_sent": origin_sent,
    "owner_authenticated": owner_authenticated,
    "owner_read_key": owner_read_key,
    "wire_header_is": wire_header_is,
    "wire_header_absent": wire_header_absent,
    "origin_refused": origin_refused,
    "owner_received_nothing": owner_received_nothing,
    "owner_answered_status": owner_answered_status,
    "owner_answered_code": owner_answered_code,
}


def decide(scenario_path, check_id):
    scenario = json.loads(Path(scenario_path).read_text(encoding="utf-8"))
    check = scenario["checks"][check_id]
    holds, evidence = CHECKS[check["kind"]](Run(scenario), check)
    print(evidence)
    return 0 if holds else 10


if __name__ == "__main__":
    try:
        code = decide(sys.argv[1], sys.argv[2])
    except Unknown as reason:
        print(f"unknown: {reason}")
        code = 2
    except Exception as error:  # an unreadable record is missing evidence, never a result
        print(f"unknown: evidence could not be read: {type(error).__name__}: {error}")
        code = 2
    sys.exit(code)
