"""A minimal line-based async console for the chat client.

Deliberately dependency-free: no curses, no prompt_toolkit. Incoming messages
are printed as they arrive and the user types lines at a plain prompt. Reading
stdin without blocking the event loop is done with ``asyncio.to_thread`` around
``sys.stdin.readline`` - simple, portable, and good enough for a lab chat.

The colour helpers degrade to plain text when stdout is not a TTY (for example
when the output is piped in a test), so nothing writes escape codes into a log.
"""

from __future__ import annotations

import asyncio
import sys

__all__ = ["Console"]

_COLORS = {
    "reset": "\033[0m",
    "dim": "\033[2m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "cyan": "\033[36m",
}


class Console:
    """Prints chat events and reads user input lines."""

    def __init__(self, use_color: bool | None = None):
        self._color = sys.stdout.isatty() if use_color is None else use_color

    def _c(self, name: str, text: str) -> str:
        if not self._color:
            return text
        return f"{_COLORS[name]}{text}{_COLORS['reset']}"

    # -- output -------------------------------------------------------------

    def info(self, text: str) -> None:
        print(self._c("dim", f"* {text}"))

    def system(self, text: str) -> None:
        print(self._c("cyan", f"* {text}"))

    def secure(self, text: str) -> None:
        print(self._c("green", f"* {text}"))

    def warn(self, text: str) -> None:
        print(self._c("yellow", f"! {text}"))

    def error(self, text: str) -> None:
        print(self._c("red", f"!! {text}"))

    def message(self, sender: str, text: str) -> None:
        print(f"{self._c('green', sender)}: {text}")

    # -- input --------------------------------------------------------------

    async def readline(self) -> str | None:
        """Read one line from stdin without blocking the event loop.

        Returns the line without its trailing newline, or ``None`` at EOF.
        """
        line = await asyncio.to_thread(sys.stdin.readline)
        if line == "":
            return None
        return line.rstrip("\n")
