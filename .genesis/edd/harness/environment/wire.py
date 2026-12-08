#!/usr/bin/env python3
"""The wire between two replicas: an HTTP/1.1 relay that records what it carried.

The origin replica sends its owner forward to this service, and the service
passes it on, byte for byte, to the owner replica at WIRE_UPSTREAM
(host:port). It keeps a ledger of every request it received and of the answer
the owner gave: /evidence/ledger.json, readable by root only.

    {"boot": "<id of this service instance>",
     "exchanges": [
       {"seq": 1, "received_at": "...", "finished_at": "...",
        "method": "POST", "target": "/internal/bridge/responses", "version": "HTTP/1.1",
        "headers": [["name", "value"], ...],     as received, in order; the value without
                                                 the optional whitespace around it
        "body_bytes": 123, "body_sha256": "...",
        "body": "...",                           the request body as text, when it is at most 256 KiB
        "delivered": true,                       the request was passed on to the owner
        "error": null,                           why the relay could not finish, if it could not
        "response": {"status": 200, "reason": "OK", "headers": [[...]],
                     "body": "...", "complete": true}}]}

`GET /health` answers {"boot": ...} and is not recorded. Only the standard
library is used, and nothing here reads or changes a header: the relay passes
the request head on exactly as it came.
"""

import hashlib
import json
import os
import secrets
import socket
import socketserver
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

LEDGER = Path(os.environ.get("WIRE_LEDGER", "/evidence/ledger.json"))
UPSTREAM = os.environ.get("WIRE_UPSTREAM", "main:8100")
PORT = int(os.environ.get("WIRE_PORT", "8080"))
BOOT = secrets.token_hex(8)
MAX_HEAD = 1 << 20
MAX_BODY = 8 << 20
MAX_KEPT_BODY = 256 << 10
TIMEOUT = 30.0

_lock = threading.Lock()
_exchanges = []


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def write_ledger():
    """Writes the whole ledger through a temporary file, so a reader never sees half of one."""
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    temporary = LEDGER.with_name(LEDGER.name + ".tmp")
    data = json.dumps({"boot": BOOT, "exchanges": _exchanges}, ensure_ascii=True, indent=1)
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="ascii") as stream:
        stream.write(data + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, LEDGER)


class Closed(Exception):
    """The peer closed the connection before the message was complete."""


class Reader:
    """Reads lines and exact byte counts from a socket, keeping every byte it read."""

    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise Closed()
        self.buffer += chunk

    def head(self):
        """The bytes up to and including the blank line that ends a message head."""
        while b"\r\n\r\n" not in self.buffer:
            if len(self.buffer) > MAX_HEAD:
                raise ValueError("message head is too large")
            self._fill()
        end = self.buffer.index(b"\r\n\r\n") + 4
        head, self.buffer = self.buffer[:end], self.buffer[end:]
        return head

    def line(self):
        while b"\r\n" not in self.buffer:
            if len(self.buffer) > MAX_HEAD:
                raise ValueError("line is too long")
            self._fill()
        end = self.buffer.index(b"\r\n") + 2
        line, self.buffer = self.buffer[:end], self.buffer[end:]
        return line

    def exact(self, count):
        if count > MAX_BODY:
            raise ValueError("message body is too large")
        while len(self.buffer) < count:
            self._fill()
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def rest(self):
        """Everything until the peer closes."""
        data = self.buffer
        self.buffer = b""
        while len(data) <= MAX_BODY:
            chunk = self.sock.recv(65536)
            if not chunk:
                return data
            data += chunk
        raise ValueError("message body is too large")


def parse_head(head):
    """(start line, [[name, value], ...]) of a message head. Bytes map to text one to one."""
    lines = head[:-4].split(b"\r\n")
    start = lines[0].decode("latin-1")
    headers = []
    for raw in lines[1:]:
        name, separator, value = raw.partition(b":")
        if not separator:
            raise ValueError(f"header line without a colon: {raw!r}")
        headers.append([name.decode("latin-1"), value.decode("latin-1").strip(" \t")])
    return start, headers


def header(headers, name):
    values = [value for key, value in headers if key.lower() == name]
    return values[-1] if values else None


def read_body(reader, headers, until_close=False):
    """(raw bytes as they travel, decoded body) of the message that follows a head."""
    encoding = (header(headers, "transfer-encoding") or "").lower()
    if "chunked" in encoding:
        raw, body = b"", b""
        while True:
            size_line = reader.line()
            raw += size_line
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while True:  # trailers, then the blank line
                    trailer = reader.line()
                    raw += trailer
                    if trailer == b"\r\n":
                        return raw, body
            chunk = reader.exact(size + 2)
            raw += chunk
            body += chunk[:-2]
            if len(body) > MAX_BODY:
                raise ValueError("message body is too large")
    length = header(headers, "content-length")
    if length is not None:
        data = reader.exact(int(length))
        return data, data
    if until_close:
        data = reader.rest()
        return data, data
    return b"", b""


def answer(sock, status, reason, payload):
    body = json.dumps(payload).encode()
    sock.sendall(
        f"HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\n"
        f"content-length: {len(body)}\r\nconnection: close\r\n\r\n".encode() + body
    )


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(TIMEOUT)
        try:
            reader = Reader(client)
            head = reader.head()
            start, headers = parse_head(head)
        except (Closed, OSError, ValueError):
            return
        parts = start.split(" ")
        if len(parts) != 3:
            answer(client, 400, "Bad Request", {"error": {"code": "wire_bad_request", "message": "bad request line"}})
            return
        method, target, version = parts
        if method == "GET" and target == "/health":
            answer(client, 200, "OK", {"boot": BOOT})
            return

        entry = {
            "seq": 0, "received_at": now(), "finished_at": None,
            "method": method, "target": target, "version": version, "headers": headers,
            "body_bytes": None, "body_sha256": None, "body": None,
            "delivered": False, "error": None, "response": None,
        }
        with _lock:
            entry["seq"] = len(_exchanges) + 1
            _exchanges.append(entry)
            write_ledger()  # an open exchange shows in the ledger, without `finished_at`
        try:
            self.relay(client, reader, head, headers, entry)
        except Exception as error:  # the ledger says what happened; the relay keeps serving
            entry["error"] = f"{type(error).__name__}: {error}"
            if entry["response"] is None:
                try:
                    answer(client, 502, "Bad Gateway",
                           {"error": {"code": "wire_relay_failed", "message": entry["error"]}})
                except OSError:
                    pass
        finally:
            entry["finished_at"] = now()
            with _lock:
                write_ledger()

    def relay(self, client, reader, head, headers, entry):
        raw_body, body = read_body(reader, headers)
        entry["body_bytes"] = len(body)
        entry["body_sha256"] = hashlib.sha256(body).hexdigest()
        entry["body"] = body.decode("utf-8", "replace") if len(body) <= MAX_KEPT_BODY else None

        host, _, port = UPSTREAM.rpartition(":")
        with socket.create_connection((host, int(port)), timeout=TIMEOUT) as upstream:
            upstream.settimeout(TIMEOUT)
            upstream.sendall(head + raw_body)
            entry["delivered"] = True
            upstream_reader = Reader(upstream)
            response_head = upstream_reader.head()
            status_line, response_headers = parse_head(response_head)
            status_parts = status_line.split(" ", 2)
            response = {
                "status": int(status_parts[1]),
                "reason": status_parts[2] if len(status_parts) > 2 else "",
                "headers": response_headers, "body": None, "complete": False,
            }
            entry["response"] = response
            client.sendall(response_head)
            if response["status"] in (204, 304) or response["status"] < 200:
                raw_response, response_body = b"", b""  # these answers have no body
            else:
                raw_response, response_body = read_body(upstream_reader, response_headers, until_close=True)
            response["body"] = response_body.decode("utf-8", "replace")
            response["complete"] = True
            client.sendall(raw_response)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    write_ledger()
    with Server(("0.0.0.0", PORT), Relay) as server:
        print(f"wire: boot {BOOT}, relaying :{PORT} to {UPSTREAM}", file=sys.stderr, flush=True)
        server.serve_forever()
