"""PEM (RFC 7468) reading and writing, strict about framing and base64."""

from __future__ import annotations

import base64
import binascii
import re

from .errors import PEMError

_BEGIN = re.compile(r"^-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----$")
_B64 = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
MAX_PEM = 32 * 1024 * 1024


def decode_all(text: str | bytes) -> list[tuple[str, bytes]]:
    """Return every (label, der) block. Text outside blocks is ignored."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("ascii")
        except UnicodeDecodeError:
            raise PEMError("PEM text must be ASCII") from None
    if len(text) > MAX_PEM:
        raise PEMError("PEM input is too large")
    out: list[tuple[str, bytes]] = []
    label: str | None = None
    body: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if label is None:
            match = _BEGIN.match(line)
            if match:
                label, body = match.group(1), []
            elif line.startswith("-----END "):
                raise PEMError(f"line {number}: END without BEGIN")
            continue
        if line == f"-----END {label}-----":
            joined = "".join(body)
            if not _B64.match(joined) or len(joined) % 4:
                raise PEMError(f"block ending on line {number}: invalid base64")
            try:
                out.append((label, base64.b64decode(joined, validate=True)))
            except (binascii.Error, ValueError):
                raise PEMError(f"block ending on line {number}: invalid base64") from None
            label = None
        elif line.startswith("-----"):
            raise PEMError(f"line {number}: unexpected boundary inside {label} block")
        elif line:
            body.append(line)
    if label is not None:
        raise PEMError(f"{label} block is not closed")
    return out


def decode(text: str | bytes, label: str) -> bytes:
    """Return the first block with the given label."""
    for found, der in decode_all(text):
        if found == label:
            return der
    raise PEMError(f"no {label} block found")


def encode(der: bytes, label: str) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""])


def load_ders(data: bytes, label: str) -> list[bytes]:
    """Accept either PEM (any number of blocks) or one raw DER value."""
    if data.lstrip()[:1] == b"-" or b"-----BEGIN" in data[:4096]:
        return [der for found, der in decode_all(data) if found == label]
    return [data]
