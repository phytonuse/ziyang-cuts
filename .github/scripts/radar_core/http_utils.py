"""Shared stdlib HTTP, timestamp, FX, and word-boundary keyword helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import functools
import json
import re
from typing import Any
import urllib.request

MAX_HTTP_BYTES = 1024 * 1024  # 1 MiB cap per response to prevent OOM
USER_AGENT = "ZiyangCloudRadar/3.0 (+https://ziyangcuts.com)"

FX_TO_USD: dict[str, float] = {
    "USD": 1.0,
    "EUR": 1.08,
    "GBP": 1.27,
    "CAD": 0.72,
    "AUD": 0.65,
    "NZD": 0.59,
    "SGD": 0.74,
    "CHF": 1.12,
    "INR": 0.012,
    "PHP": 0.017,
    "PKR": 0.0036,
    "BRL": 0.17,
    "MXN": 0.05,
    "PLN": 0.25,
    "SEK": 0.095,
    "NOK": 0.09,
    "DKK": 0.145,
    "ZAR": 0.055,
    "HKD": 0.128,
    "JPY": 0.0065,
    "CNY": 0.138,
    "MYR": 0.22,
    "IDR": 0.000062,
    "NGN": 0.00065,
    "BDT": 0.0083,
}

USD_RANGE_RE = re.compile(
    r"\$\s*([\d,]+(?:\.\d+)?)\s*(k)?(?:\s*[-–to]+\s*\$?\s*([\d,]+(?:\.\d+)?)\s*(k)?)?",
    re.I,
)


def parse_timestamp_iso(raw: Any) -> str:
    """Normalize unix epoch, ISO-8601, or RFC-2822 timestamp into UTC ISO-8601."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if s.isdigit():
        try:
            dt = datetime.fromtimestamp(int(s), tz=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            return ""
    try:
        iso_s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        pass
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def parse_iso_utc(iso_str: str) -> datetime | None:
    """Parse an ISO-8601 timestamp string into an aware UTC datetime."""
    s = str(iso_str or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def parse_budget_usd(text: str) -> tuple[float, float]:
    """Extract rough USD budget range from free text (ignores annual salaries > 250k sanity)."""
    m = USD_RANGE_RE.search(str(text or ""))
    if not m:
        return 0.0, 0.0
    v1 = float(m.group(1).replace(",", "")) * (1000.0 if m.group(2) else 1.0)
    v2 = float(m.group(3).replace(",", "")) * (1000.0 if m.group(4) else 1.0) if m.group(3) else v1
    if v1 > 250000 or v2 > 250000:
        return 0.0, 0.0
    return min(v1, v2), max(v1, v2)


def budget_to_usd(amount: float, currency: str) -> float:
    if amount <= 0:
        return 0.0
    rate = FX_TO_USD.get(str(currency or "USD").strip().upper())
    return amount * rate if rate else 0.0


@functools.lru_cache(maxsize=512)
def _kw_pattern(kw: str) -> re.Pattern[str]:
    norm = re.sub(r"\s+", r"\\s+", re.escape(kw.strip()).replace(r"\ ", " "))
    prefix = r"(?<![a-z0-9])" if kw[0].isalnum() else ""
    suffix = r"(?![a-z0-9])" if kw[-1].isalnum() else ""
    return re.compile(f"{prefix}{norm}{suffix}", re.I)


def contains_keyword(hay: str, kw: str) -> bool:
    k = str(kw or "").strip()
    if not k or not hay:
        return False
    return bool(_kw_pattern(k).search(hay))


def match_vertical(text: str, cfg: dict[str, Any], fallback: str = "") -> str:
    hay = str(text or "").lower()
    vmk = cfg.get("vertical_match_keywords") or {}
    for vertical in ("a11y", "docfix", "b2bops", "video"):
        for kw in vmk.get(vertical) or []:
            if contains_keyword(hay, kw):
                return vertical
    return fallback


def http_get_bytes(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> bytes:
    """Bounded GET reading at most MAX_HTTP_BYTES (1 MiB)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_HTTP_BYTES + 1)
    if len(data) > MAX_HTTP_BYTES:
        data = data[:MAX_HTTP_BYTES]
    return data


def http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> str:
    return http_get_bytes(url, headers=headers, timeout=timeout).decode("utf-8", errors="replace")


def http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> Any:
    hdrs = {"Accept": "application/json", **(headers or {})}
    return json.loads(http_get_text(url, headers=hdrs, timeout=timeout))


def http_post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_HTTP_BYTES).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw) if raw.strip() else {}
        except Exception:
            data = {}
        return int(resp.status), data if isinstance(data, dict) else {}
