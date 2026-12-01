"""Shared request and response shapes. JSON is camelCase to match the frontend."""

from typing import Annotated, Literal

from fastapi import Query
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

Severity = Literal["critical", "high", "medium", "low", "informational"]
Exposure = Literal["none", "potential", "likely", "confirmed", "unknown"]
CloudProvider = Literal["aws", "azure", "gcp"]
AccountEnvironment = Literal["production", "staging", "development", "shared"]
RoleKey = Literal["owner", "admin", "analyst", "viewer"]


class ApiModel(BaseModel):
    """Responses. Fields with defaults are still always present."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        from_attributes=True,
        json_schema_serialization_defaults_required=True,
    )


class ApiInput(BaseModel):
    """Request bodies. Unknown fields are rejected instead of ignored."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="forbid",
    )


class Problem(BaseModel):
    title: str
    status: int
    code: str


class Page[T](ApiModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class PageParams:
    def __init__(
        self,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    ):
        self.limit, self.offset = limit, offset


class SeverityCounts(ApiModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
