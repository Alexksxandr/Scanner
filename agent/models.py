from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class ScanRequest(BaseModel):
    container: str = Field(..., min_length=1)
    root: str = Field(..., min_length=1)
    host: str | None = None
    config_path: str | None = None
    config_text: str | None = None

    @field_validator("container", "root")
    @classmethod
    def _required_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be blank")
        return stripped

    @field_validator("host", "config_path")
    @classmethod
    def _optional_strip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

    @field_validator("config_text")
    @classmethod
    def _optional_config_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value if value.strip() else None


class ScanCreatedResponse(BaseModel):
    job_id: str
    status: Literal["queued"]


class JobStatusResponse(BaseModel):
    job_id: str
    status: Literal["queued", "running", "finished", "failed"]
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    report_path: str | None = None
    html_path: str | None = None


class JobResultResponse(BaseModel):
    job_id: str
    status: Literal["finished"]
    result: dict[str, Any]


__all__ = ["JobResultResponse", "JobStatusResponse", "ScanCreatedResponse", "ScanRequest"]
