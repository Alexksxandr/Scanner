from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class ScannerAgentClientError(RuntimeError):
    message: str
    status_code: int | None = None

    def __str__(self) -> str:
        if self.status_code is None:
            return self.message
        return f"{self.message} (HTTP {self.status_code})"


class ScannerAgentClient:
    def __init__(self, base_url: str, *, token: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = _optional_token(token)
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health", authenticated=False)

    def create_scan_job(
        self,
        *,
        container: str,
        root: str,
        host: str | None = None,
        config_path: str | None = None,
        config_text: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "container": container,
            "root": root,
        }
        if host:
            payload["host"] = host
        if config_path:
            payload["config_path"] = config_path
        if config_text:
            payload["config_text"] = config_text
        return self._request("POST", "/scan", json_payload=payload)

    def get_job_status(self, job_id: str) -> dict[str, Any]:
        return self._request("GET", f"/jobs/{job_id}")

    def get_job_result(self, job_id: str) -> dict[str, Any]:
        return self._request("GET", f"/jobs/{job_id}/result")

    def get_job_report(self, job_id: str) -> bytes:
        return self._request_bytes("GET", f"/jobs/{job_id}/report")

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_payload: dict[str, Any] | None = None,
        authenticated: bool = True,
    ) -> dict[str, Any]:
        try:
            with httpx.Client(base_url=self.base_url, timeout=self.timeout) as client:
                response = client.request(
                    method,
                    path,
                    json=json_payload,
                    headers=self._auth_headers() if authenticated else None,
                )
        except httpx.TimeoutException as exc:
            raise ScannerAgentClientError("Scanner agent request timed out") from exc
        except httpx.HTTPError as exc:
            raise ScannerAgentClientError(f"Scanner agent request failed: {type(exc).__name__}: {exc}") from exc

        if response.is_error:
            raise ScannerAgentClientError(_error_message(response), status_code=response.status_code)

        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            raise ScannerAgentClientError("Scanner agent returned invalid JSON") from exc

        if not isinstance(payload, dict):
            raise ScannerAgentClientError("Scanner agent returned an unexpected response structure")
        return payload

    def _request_bytes(
        self,
        method: str,
        path: str,
        *,
        authenticated: bool = True,
    ) -> bytes:
        try:
            with httpx.Client(base_url=self.base_url, timeout=self.timeout) as client:
                response = client.request(
                    method,
                    path,
                    headers=self._auth_headers() if authenticated else None,
                )
        except httpx.TimeoutException as exc:
            raise ScannerAgentClientError("Scanner agent request timed out") from exc
        except httpx.HTTPError as exc:
            raise ScannerAgentClientError(f"Scanner agent request failed: {type(exc).__name__}: {exc}") from exc

        if response.is_error:
            raise ScannerAgentClientError(_error_message(response), status_code=response.status_code)

        return response.content

    def _auth_headers(self) -> dict[str, str] | None:
        if not self.token:
            return None
        return {"X-Scanner-Agent-Token": self.token}


def _optional_token(value: str | None) -> str | None:
    if value is None:
        return None
    token = str(value).strip()
    return token or None


def _error_message(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except Exception:
        text = response.text.strip()
        return text or "Scanner agent returned an error response"

    if isinstance(payload, dict):
        detail = payload.get("detail")
        if response.status_code == 404 and isinstance(detail, str) and "job not found" in detail.lower():
            return "Agent job not found. The agent may have been restarted."
        if isinstance(detail, dict):
            status = detail.get("status")
            error = detail.get("error")
            if status and error:
                return f"Scanner agent job is {status}: {error}"
            if status:
                return f"Scanner agent job is {status}"
        if isinstance(detail, str) and detail.strip():
            return detail.strip()

    return "Scanner agent returned an error response"


__all__ = ["ScannerAgentClient", "ScannerAgentClientError"]
