"""Small standard-library client for STAR SHIELD AI."""
from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class StarShieldAPIError(RuntimeError):
    """Raised when the STAR SHIELD AI API returns an error."""


class StarShieldClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if self.timeout <= 0:
            raise ValueError("timeout must be greater than zero")

    def _request(self, path: str, payload: dict | None = None) -> dict:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(self.base_url + path, data=data, headers=headers)
        try:
            with urlopen(req, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise StarShieldAPIError(f"API returned HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise StarShieldAPIError(f"Could not communicate with STAR SHIELD AI: {exc}") from exc
        if not isinstance(result, dict):
            raise StarShieldAPIError("API returned an unexpected response format")
        return result

    def health(self) -> dict:
        return self._request("/v1/health")

    def schema(self) -> dict:
        return self._request("/v1/schema")

    def predict(self, features: dict) -> dict:
        """Predict from all required numeric features; the API stores an event."""
        if not isinstance(features, dict):
            raise TypeError("features must be a dictionary")
        return self._request("/v1/predict", features)

    def events(self) -> dict:
        return self._request("/events")

    def stats(self) -> dict:
        return self._request("/stats")
