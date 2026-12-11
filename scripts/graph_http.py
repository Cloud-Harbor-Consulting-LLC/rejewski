# SPDX-License-Identifier: MIT
"""Shared error type for the tools' Microsoft Graph GET helpers.

Each tool's graph_get raises GraphHTTPError on a non-success HTTP response, so
the tool's error path can record the real status (403, 404, 429, ...) in the
replay log's response.status_code and error.status_code. Before this, the
status survived only inside the error message text and the entry said 0.

GraphHTTPError subclasses RuntimeError, so the tools' existing
`except (RuntimeError, requests.RequestException)` blocks still catch it.
A network failure (timeout, connection error) has no HTTP status and is
recorded as 0, as before.
"""

from __future__ import annotations


class GraphHTTPError(RuntimeError):
    """A Microsoft Graph request that returned a non-success HTTP status."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = int(status_code)


def status_of(exc: BaseException) -> int:
    """The HTTP status carried by exc, or 0 when the failure had no HTTP response."""
    return int(getattr(exc, "status_code", 0) or 0)
