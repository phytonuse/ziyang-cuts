"""Layer 2: Cleaning, Canonical Schema, PII Sanitization, Watermarks & Cross-Source Dedup."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import html
import re
from typing import Any
import urllib.parse

from .http_utils import parse_iso_utc, parse_timestamp_iso

CANONICAL_SCHEMA_VERSION = "3.0"

EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_PII_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{6,}\d)(?!\w)")
MAILTO_PII_RE = re.compile(r"mailto:[^\s\"'<>)]+", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

# Strip common listing prefixes before cross-source title comparison
TITLE_NOISE_PREFIX_RE = re.compile(
    r"^(?:\[(?:hiring|remote|nyc|contract|freelance|urgent|paid|for\s+hire|offer)\]\s*|"
    r"(?:hiring|looking\s+for)\s*[:\-–—]\s*)+",
    re.I,
)
SENSITIVE_QUERY_KEYS = frozenset({
    "token", "api_key", "apikey", "key", "secret", "sig", "signature", "email", "phone", "auth",
})
TRACKING_QUERY_KEYS = frozenset({"ref", "source", "fbclid", "gclid", "mc_cid", "mc_eid"})
IGNORED_EMAIL_DOMAINS = ("example.com", "example.org", "n8n.io", "make.com", "discourse.org")


def redact_pii(text: str) -> str:
    """Strip mailto links, emails, and phone-like sequences before writing to public outputs."""
    cleaned = MAILTO_PII_RE.sub("[redacted-email]", str(text or ""))
    cleaned = EMAIL_PII_RE.sub("[redacted-email]", cleaned)
    return PHONE_PII_RE.sub("[redacted-phone]", cleaned)


def sanitize_url_for_public(raw_url: str) -> str:
    """Strip sensitive query params (tokens/emails) while preserving valid destination URLs."""
    u = str(raw_url or "").strip()[:500]
    if not u:
        return ""
    try:
        parsed = urllib.parse.urlsplit(u)
        if not parsed.scheme or not parsed.netloc:
            return redact_pii(u)[:500]
        if not parsed.query:
            return u
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
        safe_pairs = [
            (k, v) for k, v in pairs
            if k.lower() not in SENSITIVE_QUERY_KEYS and not EMAIL_PII_RE.search(v)
        ]
        if len(safe_pairs) == len(pairs):
            return u
        return urllib.parse.urlunsplit((
            parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(safe_pairs), ""
        ))[:500]
    except Exception:
        return redact_pii(u)[:500]


def clean_text(raw: str, max_len: int = 200) -> str:
    txt = html.unescape(TAG_RE.sub(" ", str(raw or "")))
    txt = WS_RE.sub(" ", txt).strip()
    return redact_pii(txt)[:max_len]


def has_external_email(text: str) -> bool:
    """Detect presence of a non-platform email without exposing the address."""
    for match in EMAIL_PII_RE.findall(str(text or "")):
        domain = match.rsplit("@", 1)[-1].strip().lower()
        if not any(domain == d or domain.endswith("." + d) for d in IGNORED_EMAIL_DOMAINS):
            return True
    return False


def sanitize_meta(value: Any, depth: int = 0) -> Any:
    """Recursively redact PII inside meta dicts/lists for public-safe persistence."""
    if depth > 4:
        return ""
    if isinstance(value, str):
        return redact_pii(value)[:300]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = str(k)[:64]
            if key.startswith("_"):
                continue
            out[key] = sanitize_meta(v, depth + 1)
        return out
    if isinstance(value, list):
        return [sanitize_meta(item, depth + 1) for item in value[:20]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_pii(str(value))[:120]


def normalize_url_for_fp(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.scheme or not parsed.netloc:
            return raw.lower().rstrip("/")
        q_pairs = [
            (k, v)
            for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
            if not k.lower().startswith("utm_") and k.lower() not in TRACKING_QUERY_KEYS
        ]
        q_pairs.sort()
        path = parsed.path.rstrip("/")
        return urllib.parse.urlunsplit(
            (parsed.scheme.lower(), parsed.netloc.lower(), path, urllib.parse.urlencode(q_pairs), "")
        )
    except Exception:
        return raw.lower().rstrip("/")


def normalize_title_key(title: str) -> str:
    return NON_ALNUM_RE.sub(" ", str(title or "").lower()).strip()[:120]


def normalize_cross_source_title_key(title: str) -> str:
    """Strip listing prefixes ('[Hiring]', '[NYC]', 'Company: ') for cross-source dedup."""
    s = TITLE_NOISE_PREFIX_RE.sub("", str(title or "").strip())
    if ": " in s and len(s.split(": ", 1)[0]) <= 36:
        # Remove short 'CompanyName: Role Title' prefix common on remote job boards
        head, tail = s.split(": ", 1)
        if len(tail.strip()) >= 12 and not head.lower().startswith(("ask hn", "show hn")):
            s = tail
    return NON_ALNUM_RE.sub(" ", s.lower()).strip()[:120]


def make_fingerprint(signal_type: str, url: str, title: str) -> str:
    norm_u = normalize_url_for_fp(url)
    base = norm_u if norm_u else normalize_title_key(title)
    digest = hashlib.sha256(f"{signal_type}:{base}".encode("utf-8")).hexdigest()[:24]
    return f"{signal_type}_{digest}"


def normalize_raw_signal(raw: dict[str, Any], default_ingest_mode: str = "pull") -> dict[str, Any] | None:
    """Convert any connector/push dict into the unified Canonical Signal v3 record.

    Preserves internal scoring hints (`_weight_bonus`, `_authority_bonus`, `_raw_snippet`)
    separately from the sanitized public payload so Layer 3 can score accurately while
    public outputs stay 100% PII-free.
    """
    if not isinstance(raw, dict):
        return None
    source = str(raw.get("source") or "unknown").strip()[:64] or "unknown"
    sig_type = "intel" if str(raw.get("signal_type") or "").strip().lower() == "intel" else "lead"
    raw_title = str(raw.get("title") or "")
    raw_snippet = str(raw.get("snippet") or "")
    title = clean_text(raw_title, max_len=180)
    snippet = clean_text(raw_snippet, max_len=280)
    url = sanitize_url_for_public(str(raw.get("url") or ""))
    if not title or not url:
        return None

    vertical = str(raw.get("vertical") or ("intel" if sig_type == "intel" else "general")).strip().lower()[:32]
    b_min = max(0.0, float(raw.get("budget_min") or 0.0))
    b_max = max(b_min, float(raw.get("budget_max") or b_min or 0.0))
    currency = str(raw.get("currency") or "USD").strip().upper()[:12] or "USD"
    bid_count = max(0, int(raw.get("bid_count") or 0))
    published_at = parse_timestamp_iso(raw.get("published_at") or "")
    ingest_mode = "push" if str(raw.get("ingest_mode") or default_ingest_mode).lower() == "push" else "pull"
    source_category = str(raw.get("source_category") or ("intel_feed" if sig_type == "intel" else "buyer_intent"))[:32]

    # Public/private split: extract boolean actionability cue BEFORE PII is discarded
    raw_combined = f"{raw_title} {raw_snippet}"
    inline_email_detected = has_external_email(raw_combined)
    meta = sanitize_meta(raw.get("meta") if isinstance(raw.get("meta"), dict) else {})
    if inline_email_detected:
        meta["inline_email_detected"] = True

    fp = str(raw.get("fingerprint") or "").strip()[:80] or make_fingerprint(sig_type, url, title)
    return {
        "schema_version": CANONICAL_SCHEMA_VERSION,
        "fingerprint": fp,
        "signal_type": sig_type,
        "ingest_mode": ingest_mode,
        "source": source,
        "source_category": source_category,
        "vertical": vertical,
        "query": clean_text(str(raw.get("query") or ""), max_len=80),
        "title": title,
        "snippet": snippet,
        "url": url,
        "score": max(0, min(100, int(raw.get("score") or 0))),
        "tier": str(raw.get("tier") or "P2").upper(),
        "budget_min": b_min,
        "budget_max": b_max,
        "currency": currency,
        "bid_count": bid_count,
        "published_at": published_at,
        "meta": meta,
        # Transient internal keys stripped by strip_internal_fields() before serialization
        "_weight_bonus": int(raw.get("_weight_bonus") or 0),
        "_authority_bonus": int(raw.get("_authority_bonus") or 0),
    }


def strip_internal_fields(signal: dict[str, Any]) -> dict[str, Any]:
    """Produce a clean public-safe signal dict without transient `_` keys or raw snippet bloat."""
    out = {
        k: v for k, v in signal.items()
        if not k.startswith("_") and k != "snippet"
    }
    out["title"] = redact_pii(str(out.get("title") or ""))[:180]
    out["url"] = sanitize_url_for_public(str(out.get("url") or ""))
    out["meta"] = sanitize_meta(out.get("meta") if isinstance(out.get("meta"), dict) else {})
    return out


def apply_incremental_cursors(
    signals: list[dict[str, Any]],
    cursors: dict[str, str] | None = None,
    *,
    cursor_skip_types: set[str] | None = None,
    now_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], Counter[str], dict[str, str]]:
    """Filter strictly-older items against per-source ISO watermarks and compute next cursors.

    Uses strict `<` (not `<=`) so date-only feeds like Federal Register never drop same-day
    late publications; D1 `INSERT OR IGNORE` handles exact-timestamp idempotency. Clamps
    future timestamps (> now + 24h) so a malformed feed date can never poison a watermark.
    """
    skip_types = cursor_skip_types if cursor_skip_types is not None else {"intel"}
    stored = cursors or {}
    now_ref = now_dt or datetime.now(timezone.utc)
    max_cursor_dt = now_ref + timedelta(hours=24)
    kept: list[dict[str, Any]] = []
    skipped_by_source: Counter[str] = Counter()
    next_cursors: dict[str, str] = {}

    for sig in signals:
        src = str(sig.get("source") or "unknown")
        pub_iso = str(sig.get("published_at") or "")
        pub_dt = parse_iso_utc(pub_iso) if pub_iso else None

        if pub_dt is not None and pub_dt <= max_cursor_dt:
            prev_best = next_cursors.get(src)
            prev_best_dt = parse_iso_utc(prev_best) if prev_best else None
            if prev_best_dt is None or pub_dt > prev_best_dt:
                next_cursors[src] = pub_iso

        cursor_iso = stored.get(src, "")
        cursor_dt = parse_iso_utc(cursor_iso) if cursor_iso else None
        if (
            cursor_dt is not None
            and pub_dt is not None
            and sig.get("signal_type") in skip_types
            and pub_dt < cursor_dt
        ):
            skipped_by_source[src] += 1
            continue
        kept.append(sig)

    return kept, skipped_by_source, next_cursors


def deduplicate_signals(
    signals: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Two-level cross-source deduplication (normalized URL fingerprint + canonical title key).

    When a duplicate is seen from a different source, records the corroborating source in
    `meta.also_seen_in` on the retained primary signal so Layer 3 can reward cross-source consensus.
    """
    by_fp: dict[str, dict[str, Any]] = {}
    by_title: dict[str, dict[str, Any]] = {}
    by_cross_title: dict[str, dict[str, Any]] = {}
    kept: list[dict[str, Any]] = []
    dup_by_source: Counter[str] = Counter()

    for sig in signals:
        src = str(sig.get("source") or "unknown")
        sig_type = str(sig.get("signal_type") or "lead")
        fp = str(sig.get("fingerprint") or "")
        tkey = f"{sig_type}:{normalize_title_key(str(sig.get('title') or ''))}"
        ckey = f"{sig_type}:{normalize_cross_source_title_key(str(sig.get('title') or ''))}"

        existing = by_fp.get(fp)
        if existing is None and len(tkey) > 18:
            existing = by_title.get(tkey)
        if existing is None and len(ckey) > 22:
            existing = by_cross_title.get(ckey)

        if existing is not None:
            dup_by_source[src] += 1
            if existing.get("source") != src:
                meta = existing.setdefault("meta", {})
                also = list(meta.get("also_seen_in") or [])
                if src not in also:
                    also.append(src)
                    meta["also_seen_in"] = also[:5]
            continue

        by_fp[fp] = sig
        if len(tkey) > 18:
            by_title[tkey] = sig
        if len(ckey) > 22:
            by_cross_title[ckey] = sig
        kept.append(sig)

    return kept, dup_by_source
