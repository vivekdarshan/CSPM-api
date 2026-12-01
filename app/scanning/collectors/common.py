"""Helpers shared by the collectors."""

from collections.abc import Callable
from typing import Any

from app.aws.sessions import AWS_ERRORS, error_code


class Reader:
    """Reads one resource's settings, recording anything that can't be read.

    A setting that can't be read becomes None ("unknown"), never a default that
    could look like a pass or a fail.
    """

    def __init__(self) -> None:
        self.errors: list[str] = []

    def read[T](
        self, name: str, call: Callable[[], T], absent: dict[str, Any] | None = None
    ) -> T | Any | None:
        """`absent` maps AWS error codes that mean "not configured" to a value."""
        try:
            return call()
        except AWS_ERRORS as e:
            code = error_code(e)
            if absent and code in absent:
                return absent[code]
            self.errors.append(f"{name}: {code}")
            return None


def pages(client, operation: str, key: str, **params):
    """Every item from every page of a list call."""
    for page in client.get_paginator(operation).paginate(**params):
        yield from page.get(key, [])


def tags_to_dict(tags: list[dict[str, str]] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in tags or []}


def iso(value) -> str | None:
    return value.isoformat() if value else None
