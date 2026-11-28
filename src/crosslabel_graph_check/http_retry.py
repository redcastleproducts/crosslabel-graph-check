"""HTTP retries shared by Graph and the LLM adapters.

429 and 5xx responses are retried. A numeric ``Retry-After`` header sets the
wait. Anything else uses exponential backoff starting at ``backoff`` seconds.
"""

from __future__ import annotations

from typing import Callable

import httpx

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})


def retry_after_seconds(response: httpx.Response, fallback: float) -> float:
    raw = response.headers.get("Retry-After")
    if not raw:
        return fallback
    try:
        return max(0.0, float(raw))
    except ValueError:
        return fallback


def request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    max_retries: int,
    sleep: Callable[[float], None],
    backoff: float = 0.5,
    **kwargs: object,
) -> httpx.Response:
    """Send one request, retrying timeouts, transport errors, 429, and 5xx.

    The final response is returned even when its status is still an error, so
    the caller can raise with the body. Transport failures on the last attempt
    propagate.
    """
    delay = backoff
    last_error: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            response = client.request(method, url, **kwargs)  # type: ignore[arg-type]
        except httpx.TransportError as exc:
            last_error = exc
            if attempt >= max_retries:
                raise
            sleep(delay)
            delay *= 2
            continue
        if response.status_code in RETRY_STATUS and attempt < max_retries:
            sleep(retry_after_seconds(response, delay))
            if "Retry-After" not in response.headers:
                delay *= 2
            continue
        return response
    assert last_error is not None
    raise last_error
