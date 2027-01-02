from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterator, Optional

_DEFAULT_BASE = "https://api.ctlogs.dev/v1"
_UA = "ctlogs-python/0.1.0 (+https://ctlogs.dev)"


class CtlogsError(Exception):
    """API error: carries the HTTP status and the decoded response body."""

    def __init__(self, status: int, message: str, body: Any):
        super().__init__(message)
        self.status = status
        self.body = body


class Ctlogs:
    """Thin client. Anonymous by default; pass api_key to raise quotas."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = _DEFAULT_BASE,
        timeout: float = 30.0,
    ):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers = {
            "Accept": "application/json",
            "User-Agent": _UA
        }
        if api_key:
            self.headers["Authorization"] = f"Bearer {api_key}"

    # -- search methods -----------------------------------------------------

    def domain(self, host: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates matching the exact hostname."""
        return self._get(f"/domain/{urllib.parse.quote(host, safe='')}", after=after)

    def subdomains(self, host: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates for the host and all its subdomains."""
        return self._get(f"/subdomains/{urllib.parse.quote(host, safe='')}", after=after)

    def org(self, name: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates by subject organization (10 quota units per call)."""
        return self._get("/org", q=name, after=after)
    
    def bimi(self, name: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Verified Mark and Common Mark certificates for domain or org."""
        return self._get("/bimi", q=name, after=after)

    def serial(self, serial_hex: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates by serial number (4-42 hex chars, separators tolerated)."""
        return self._get(f"/serial/{urllib.parse.quote(serial_hex, safe='')}", after=after)

    def spki(self, sha256_hex: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates sharing one public key (SPKI SHA-256, 64 hex chars)."""
        return self._get(f"/spki/{urllib.parse.quote(sha256_hex, safe='')}", after=after)

    def ip(self, ipaddr: str, after: Optional[str] = None) -> Dict[str, Any]:
        """Certificates by IP-address (v4 or v6)."""
        return self._get(f"/ip/{urllib.parse.quote(ipaddr, safe='')}", after=after)
        
    def cert(self, cert_id: str) -> Dict[str, Any]:
        """Full record of one certificate (search-result id or 64-hex SHA-256)."""
        return self._get(f"/cert/{urllib.parse.quote(cert_id, safe='')}")

    def cert_blob_url(self, cert_id: str, kind: str = "final.pem") -> str:
        """URL of the raw certificate body (while archived)."""
        if kind not in ("final.pem", "final.der", "precert.pem", "precert.der"):
            raise ValueError(f"unknown blob kind: {kind}")
        url = f"{self.base_url}/cert/{urllib.parse.quote(cert_id, safe='')}/{kind}"
        if self.api_key:
            url += "?" + urllib.parse.urlencode({"key": self.api_key})
        return url

    def cert_blob(self, cert_id: str, kind: str = "final.pem") -> str:
        """Certificate blob of raw certificate (when archived)."""
        return self._get(self.cert_blob_url(cert_id, kind))

    def search_all(self, method: str, q: str) -> Iterator[Dict[str, Any]]:
        """Iterate every result row across pages, following next_cursor."""
        call = {
            "domain": self.domain,
            "subdomains": self.subdomains,
            "org": self.org,
            "bimi": self.bimi,
            "serial": self.serial,
            "spki": self.spki,
            "ip": self.ip,
        }.get(method)
        if call is None:
            raise ValueError(f"unknown search method: {method}")
        after: Optional[str] = None
        while True:
            page = call(q, after=after)
            for row in page.get("rows", []):
                yield row
            if not page.get("has_next") or not page.get("next_cursor"):
                return
            after = page["next_cursor"]

    # -- transport ----------------------------------------------------------

    def _get(self, path: str, **params: Optional[str]) -> Dict[str, Any]:
        query = {k: v for k, v in params.items() if v}
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(url, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                try:
                    return json.loads(resp.read().decode("utf-8"))
                except json.JSONDecodeError:
                    return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                body: Any = json.loads(raw)
            except ValueError:
                body = raw
            message = body.get("error") if isinstance(body, dict) else f"HTTP {e.code}"
            raise CtlogsError(e.code, message or f"HTTP {e.code}", body) from None
