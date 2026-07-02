"""Length-prefixed framing over asyncio streams.

TCP is a byte stream with no message boundaries, so every logical message is
wrapped as ``uint32 length (big-endian) || payload``. :func:`read_frame` uses
``readexactly`` to reassemble a frame no matter how the bytes were split across
TCP segments, and both directions enforce a maximum frame size so a hostile or
buggy peer cannot make the process allocate an unbounded buffer.

This module is transport-only: it knows nothing about what a payload means. The
payload is an opaque ``bytes`` (a JSON envelope, see :mod:`protocol.envelope`).
"""

from __future__ import annotations

import asyncio
import struct

__all__ = ["read_frame", "write_frame", "FrameError", "MAX_FRAME"]

# 1 MiB ceiling. Chat messages are tiny; this only needs to admit the largest
# ciphertext plus routing metadata, with generous headroom.
MAX_FRAME = 1 << 20
_HEADER = struct.Struct(">I")


class FrameError(Exception):
    """Raised when a frame's declared length exceeds :data:`MAX_FRAME`."""


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    """Read one length-prefixed frame; raise on oversize or truncated stream.

    Raises :class:`FrameError` if the declared length is over the limit and
    ``asyncio.IncompleteReadError`` if the stream closes mid-frame.
    """
    header = await reader.readexactly(_HEADER.size)
    (length,) = _HEADER.unpack(header)
    if length > MAX_FRAME:
        raise FrameError(f"frame length {length} exceeds {MAX_FRAME}")
    return await reader.readexactly(length)


async def write_frame(writer: asyncio.StreamWriter, payload: bytes) -> None:
    """Write one length-prefixed frame and flush it."""
    if len(payload) > MAX_FRAME:
        raise FrameError(f"payload length {len(payload)} exceeds {MAX_FRAME}")
    writer.write(_HEADER.pack(len(payload)) + payload)
    await writer.drain()
