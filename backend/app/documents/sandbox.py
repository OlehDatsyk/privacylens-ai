"""Run document parsing in an isolated, time- and memory-limited process.

Parsers for PDF and Office files are large native code bases (MuPDF, libxml2). A crafted document could crash
them, loop forever or exhaust memory. With PARSER_ISOLATION=process (the default) every job runs in a fresh child
process that

* is killed after PARSER_TIMEOUT_SECONDS,
* has its address space capped at PARSER_MEMORY_MB (Linux / macOS, via RLIMIT_AS),
* receives the document bytes through a pipe and returns plain data; it has no database connection and never
  sees credentials beyond its inherited environment.

A crash or limit violation fails only that job. Exceptions from the child are reduced to a safe message: parser
errors can quote document content, so their text is never logged or shown.
"""

from __future__ import annotations

import contextlib
import logging
import multiprocessing as mp
import os
import sys
import traceback
from multiprocessing.connection import Connection
from typing import Any

from app.config import get_settings

log = logging.getLogger("privacylens.sandbox")


class ParserError(Exception):
    """Processing failed. ``message`` is safe to show to the user."""

    def __init__(self, message: str, kind: str = "error") -> None:
        super().__init__(message)
        self.message = message
        self.kind = kind


def _limit_resources(memory_mb: int) -> None:
    if sys.platform == "win32":  # no RLIMIT on Windows: the timeout still applies
        return
    import resource

    limit = memory_mb * 1024 * 1024
    with contextlib.suppress(ValueError, OSError):  # limits not permitted
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _child(conn: Connection, job: str, args: tuple[Any, ...], memory_mb: int) -> None:
    _limit_resources(memory_mb)
    try:
        from app.documents.formats import ValidationError
        from app.documents.worker import JOBS

        try:
            result = JOBS[job](*args)
            conn.send(("ok", result))
        except ValidationError as exc:
            conn.send(("invalid", str(exc)))
        except MemoryError:
            conn.send(("memory", ""))
        except Exception as exc:
            # Only the exception type leaves the child: messages may quote document content.
            conn.send(("error", type(exc).__name__))
            if os.environ.get("PRIVACYLENS_SANDBOX_DEBUG") == "1":  # local debugging only
                traceback.print_exc()
    except BaseException:  # noqa: S110 - the parent reports a generic failure
        pass
    finally:
        conn.close()


def _interpret(status: str, payload: Any) -> Any:
    if status == "ok":
        return payload
    if status == "invalid":
        raise ParserError(str(payload), kind="invalid")
    if status == "memory":
        raise ParserError("The document needs more memory to process than this server allows.", kind="memory")
    log.warning("document processing failed in the parser (%s)", payload)
    raise ParserError("The document could not be processed (it may be damaged or unsupported).", kind="error")


def run(job: str, *args: Any, timeout: float | None = None, isolate: bool = False) -> Any:
    """Run a worker job. ``isolate`` forces a separate process even when PARSER_ISOLATION=inline."""
    s = get_settings()
    timeout = float(timeout or s.parser_timeout_seconds)
    if s.parser_isolation == "inline" and not isolate:
        from app.documents.formats import ValidationError
        from app.documents.worker import JOBS

        try:
            return JOBS[job](*args)
        except ValidationError as exc:
            raise ParserError(str(exc), kind="invalid") from exc
        except MemoryError as exc:
            raise ParserError(
                "The document needs more memory to process than this server allows.", "memory"
            ) from exc
        except ParserError:
            raise
        except Exception as exc:
            log.warning("document processing failed (%s)", type(exc).__name__)
            raise ParserError(
                "The document could not be processed (it may be damaged or unsupported)."
            ) from exc

    ctx = mp.get_context("spawn")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_child, args=(child_conn, job, args, s.parser_memory_mb), daemon=True)
    process.start()
    child_conn.close()
    try:
        if not parent_conn.poll(timeout):
            raise ParserError(
                f"Processing took longer than {int(timeout)} seconds and was stopped.", kind="timeout"
            )
        try:
            status, payload = parent_conn.recv()
        except (EOFError, OSError) as exc:
            raise ParserError(
                "The document parser stopped unexpectedly (the file may be damaged or too complex).",
                kind="crash",
            ) from exc
        return _interpret(status, payload)
    finally:
        parent_conn.close()
        if process.is_alive():
            process.kill()
        process.join(timeout=5)
