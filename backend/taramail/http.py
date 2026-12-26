"""HTTP module."""

import logging
from typing import Any

from requests import Session
from yarl import URL

logger = logging.getLogger(__name__)

class HTTPSession(Session):
    """An HTTP session with origin."""

    def __init__(self, origin: URL | str, timeout=60, **kwargs):
        super().__init__(**kwargs)
        self.origin = URL(origin)
        self.timeout = timeout

    def __repr__(self):
        return f"{self.__class__.__name__}(origin={self.origin!r}, timeout={self.timeout})"

    def request(self, method: str, url: str | bytes, *args: Any, **kwargs: Any):
        """Send an HTTP request.

        :param method: Method for the request.
        :param url: Path joined to the origin.
        :param \\**kwargs: Optional keyword arguments passed to the session.
        """
        full_url = self.origin.with_path(url.decode() if isinstance(url, bytes) else url)
        kwargs.setdefault("timeout", self.timeout)
        response = super().request(method, str(full_url), *args, **kwargs)
        try:
            response.raise_for_status()
        except Exception:
            logger.exception("HTTP request failed: %(method)s %(url)s", {
                "method": method,
                "url": full_url,
            })
            raise
        else:
            return response
