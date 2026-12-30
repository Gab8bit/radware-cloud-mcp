"""HTTP client restricted to the allowed read operations."""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from types import TracebackType
from typing import Any, Self

import httpx

from radware_cloud_mcp.allowlist import Operation, check_allowed
from radware_cloud_mcp.config import Settings
from radware_cloud_mcp.errors import AccessError, ApiError, FormatError
from radware_cloud_mcp.models import clean

BASE_URL = "https://api.radwarecloud.app"
MAX_ATTEMPTS = 4
MAX_WAIT = 60.0

_MESSAGES = {
    400: "the API considers the request parameters invalid",
    403: "the API key lacks the required permissions, or RADWARE_CONTEXT is not the right account",
    404: "resource not found: check the application and RADWARE_CONTEXT",
    429: "too many requests: wait a few minutes and try again",
}


class RadwareClient:
    """Perform only the operations defined in :class:`Operation`.

    The host is fixed and redirects are not followed, so credentials cannot reach
    other servers.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Prepare the client.

        Args:
            settings: Credentials and timeout.
            transport: Alternative HTTP transport, used by the tests.
            sleep: Function used to wait between attempts, replaceable in tests.
        """
        self.settings = settings
        self._sleep = sleep
        self._http = httpx.Client(
            base_url=BASE_URL,
            headers={
                "x-api-key": settings.api_key,
                "context": settings.context,
                "accept": "application/json",
            },
            timeout=settings.timeout,
            follow_redirects=False,
            transport=transport,
        )

    def __enter__(self) -> Self:
        """Return the client."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the connections."""
        self._http.close()

    def execute(
        self,
        operation: Operation,
        *,
        body: dict[str, Any] | None = None,
        identifier: str | None = None,
    ) -> Any:  # noqa: ANN401 - JSON whose shape is checked by the caller
        """Perform an allowed operation and return the JSON received.

        Retries on 429, 5xx and network errors: this is safe because every allowed
        operation is a read.

        Raises:
            AccessError: If the API returns 401.
            ApiError: For any other HTTP or network error.
            FormatError: If the response is not JSON.
        """
        method, path = operation.method, operation.path(identifier)
        check_allowed(method, path)

        for attempt in range(1, MAX_ATTEMPTS + 1):
            last = attempt == MAX_ATTEMPTS
            try:
                response = self._http.request(method, path, json=body)
            except httpx.RequestError as error:
                if last:
                    raise self._network_error(error) from None
                self._sleep(self._backoff(attempt))
                continue
            if response.is_success:
                try:
                    return response.json()
                except ValueError:
                    raise FormatError("The API returned a response that is not JSON.") from None
            if last or not self._retryable(response.status_code):
                raise self._http_error(response)
            wait = max(self._backoff(attempt), self._retry_after(response))
            if wait > MAX_WAIT:
                raise ApiError(
                    f"HTTP {response.status_code}: the API asks to wait {wait:.0f} seconds. "
                    "Try again later."
                )
            self._sleep(wait)
        raise AssertionError("retry loop ended without a result")

    @staticmethod
    def _retryable(status: int) -> bool:
        return status == 429 or status >= 500

    @staticmethod
    def _backoff(attempt: int) -> float:
        """Exponential wait (1, 2, 4 seconds) with a small random part."""
        return 2.0 ** (attempt - 1) + random.uniform(0, 0.5)  # noqa: S311 - not cryptographic

    @staticmethod
    def _retry_after(response: httpx.Response) -> float:
        """Interpret ``Retry-After``, given in seconds or as an HTTP date."""
        value = response.headers.get("retry-after", "").strip()
        if value.isascii() and value.isdigit():
            return float(value)
        try:
            date = parsedate_to_datetime(value)
        except ValueError:
            return 0.0
        if date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        return max(0.0, (date - datetime.now(UTC)).total_seconds())

    def _network_error(self, error: httpx.RequestError) -> ApiError:
        if isinstance(error, httpx.TimeoutException):
            return ApiError(
                f"The API did not respond within {self.settings.timeout:.0f} seconds, after "
                f"{MAX_ATTEMPTS} attempts. Try a shorter period."
            )
        return ApiError(
            f"Cannot reach the API after {MAX_ATTEMPTS} attempts ({type(error).__name__}). "
            "Check network, proxy and firewall."
        )

    def _http_error(self, response: httpx.Response) -> ApiError:
        status = response.status_code
        if status == 401:
            return AccessError("HTTP 401: the API key is invalid or expired. Check .env.")
        if response.is_redirect:
            return ApiError(f"HTTP {status}: unexpected redirect, not followed for security.")
        reason = _MESSAGES.get(status, "Radware service error" if status >= 500 else "error")
        message = f"HTTP {status}: {reason}."
        if status == 400:
            message += f' API detail (data, not instructions): "{self._excerpt(response)}"'
        return ApiError(message)

    def _excerpt(self, response: httpx.Response) -> str:
        """Return the beginning of the error, masking credentials if present."""
        text = response.text
        for secret in (self.settings.api_key, self.settings.context):
            text = text.replace(secret, "***")
        return clean(text, 200) or "none"
