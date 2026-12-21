"""Length-prefixed framing: roundtrip, reassembly, and size guards."""

import asyncio
import struct

import pytest

from protocol.framing import MAX_FRAME, FrameError, read_frame, write_frame


class _FakeWriter:
    def __init__(self):
        self.buf = bytearray()

    def write(self, data):
        self.buf += data

    async def drain(self):
        pass


def _reader(data: bytes) -> asyncio.StreamReader:
    r = asyncio.StreamReader()
    r.feed_data(data)
    r.feed_eof()
    return r


def test_roundtrip():
    async def go():
        w = _FakeWriter()
        await write_frame(w, b"hello world")
        return await read_frame(_reader(bytes(w.buf)))

    assert asyncio.run(go()) == b"hello world"


def test_partial_segments_reassemble():
    async def go():
        w = _FakeWriter()
        await write_frame(w, b"abcdefghij")
        data = bytes(w.buf)
        r = asyncio.StreamReader()
        for i in range(0, len(data), 3):  # dribble in tiny TCP-like segments
            r.feed_data(data[i : i + 3])
        r.feed_eof()
        return await read_frame(r)

    assert asyncio.run(go()) == b"abcdefghij"


def test_two_frames_back_to_back():
    async def go():
        w = _FakeWriter()
        await write_frame(w, b"first")
        await write_frame(w, b"second")
        r = _reader(bytes(w.buf))
        return await read_frame(r), await read_frame(r)

    assert asyncio.run(go()) == (b"first", b"second")


def test_oversized_declared_length_rejected():
    async def go():
        return await read_frame(_reader(struct.pack(">I", MAX_FRAME + 1)))

    with pytest.raises(FrameError):
        asyncio.run(go())


def test_oversized_write_rejected():
    async def go():
        await write_frame(_FakeWriter(), b"x" * (MAX_FRAME + 1))

    with pytest.raises(FrameError):
        asyncio.run(go())


def test_truncated_stream_raises_incomplete():
    async def go():
        return await read_frame(_reader(struct.pack(">I", 10) + b"abc"))

    with pytest.raises(asyncio.IncompleteReadError):
        asyncio.run(go())
