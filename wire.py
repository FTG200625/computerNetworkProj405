"""Length-prefixed JSON framing and verified attachment transfer helpers."""

import hashlib
import json
import re
import struct
from pathlib import Path

LIMIT = 1 << 20
CHUNK = 65536
_SHA256_RE = re.compile(r"[a-f0-9]{64}\Z")


class Failure(Exception):
    """A protocol-level failure with an associated response code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class FrameSize(ValueError):
    """Raised when a JSON frame has an invalid length."""


def exact(sock, count):
    if type(count) is not int or count < 0:
        raise ValueError("byte count must be a non-negative integer")
    buf = bytearray()
    while len(buf) < count:
        data = sock.recv(min(count - len(buf), CHUNK))
        if not data:
            raise EOFError("peer disconnected")
        buf.extend(data)
    return bytes(buf)


def frame(data):
    payload = json.dumps(
        data, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    if not 0 < len(payload) <= LIMIT:
        raise FrameSize("bad frame length")
    return struct.pack("!I", len(payload)) + payload


def send(sock, data):
    sock.sendall(frame(data))


def recv(sock):
    (length,) = struct.unpack("!I", exact(sock, 4))
    if not 0 < length <= LIMIT:
        raise FrameSize("bad frame length")
    data = json.loads(exact(sock, length).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("expected object")
    return data


def metadata(attachments):
    """Validate and normalize attachment metadata without trusting its types."""
    if not isinstance(attachments, list):
        raise ValueError("expected attachments array")

    result = []
    for item in attachments:
        if not isinstance(item, dict):
            raise ValueError("bad attachment")
        if not all(key in item for key in ("name", "size", "sha256")):
            raise ValueError("bad attachment")

        name = item["name"]
        size = item["size"]
        digest = item["sha256"]
        if (
            not isinstance(name, str)
            or name in ("", ".", "..")
            or any(char in name for char in ("/", "\\", "\0"))
            or type(size) is not int
            or size < 0
            or not isinstance(digest, str)
            or _SHA256_RE.fullmatch(digest) is None
        ):
            raise ValueError("bad attachment")

        result.append({"name": name, "size": size, "sha256": digest})
    return result


def receive_files(sock, items, directory):
    """Receive exact attachment sizes, verify SHA-256, and clean up on failure.

    A checksum mismatch is reported only after every attachment payload has been
    consumed, so the caller can send its final 451 response on the same socket.
    Incomplete transfers and all invalid transfers leave no temporary files.
    """
    items = metadata(items)
    target_dir = Path(directory)
    target_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    try:
        all_valid = True
        for index, item in enumerate(items):
            path = target_dir / str(index)
            paths.append(path)
            remaining = item["size"]
            digest = hashlib.sha256()

            with path.open("wb") as output:
                while remaining:
                    block = sock.recv(min(CHUNK, remaining))
                    if not block:
                        raise EOFError("short attachment")
                    output.write(block)
                    digest.update(block)
                    remaining -= len(block)

            if digest.hexdigest() != item["sha256"]:
                all_valid = False

        if not all_valid:
            raise Failure(451, "attachment checksum mismatch")
        return paths

    except BaseException:
        for path in paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def transmit(sock, paths):
    """Send file contents in order, without framing or per-chunk headers."""
    for path in paths:
        with Path(path).open("rb") as source:
            while True:
                block = source.read(CHUNK)
                if not block:
                    break
                sock.sendall(block)
