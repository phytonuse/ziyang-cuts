#!/usr/bin/env python3
"""Public 24h config-driven multi-source Lead & Intel radar (stdlib only).

Designed for GitHub Actions public repo scheduled runs (zero pip dependencies).
- Canonical schema across lead + intel connectors
- Cross-source SHA-256 fingerprinting & PII redaction
- D1 stateful watermark ingest via Worker /api/bridge/radar/ingest
- Per-source health tracking with graceful degradation
- Tiered L2 (local deep-research) & L3 (Gemini App Deep Research) escalation output
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import functools
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

MAX_HTTP_BYTES = 1024 * 1024  # 1 MiB cap per response
USER_AGENT = "ZiyangCloudRadar/2.0 (+https://ziyangcuts.com)"
DEFAULT_CONFIG_PATH = Path(__file__).with_name("radar_config.json")
DEFAULT_POLICY_PATH = Path(__file__).with_name("policy.json")

EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_PII_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{6,}\d)(?!\w)")
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
USD_RANGE_RE = re.compile(r"\$\s*([\d,]+(?:\.\d+)?)\s*(k)?(?:\s*[-–to]+\s*\$?\s*([\d,]+(?:\.\d+)?)\s*(k)?)?", re.I)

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

HN_LEAD_NOISE_PREFIXES = (
    "show hn",
    "ask hn: feedback",
    "ask hn: who wants to be hired",
    "ask hn: who is hiring",
    "ask hn: what are you working on",
)
HN_BUYER_INTENT_KWS = (
    "looking for",
    "hiring",
    "need a",
    "need an",
    "need help",
    "seeking a",
    "seeking an",
    "freelancer",
    "contractor",
    "recommend a",
    "recommendations for",
    "anyone recommend",
    "budget",
    "rfp",
    "outsource",
    "vendor for",
    "service for",
)
HN_BUDGET_CUE_KWS = (
    "budget",
    "/hr",
    "per hour",
    "per page",
    "flat fee",
    "retainer",
    "willing to pay",
    "paying",
)
FR_CORE_A11Y_KWS = (
    "title ii",
    "wcag",
    "section 508",
    "pdf/ua",
    "web accessibility",
    "digital accessibility",
    "ict accessibility",
    "accessible pdf",
    "document accessibility",
    "electronic and information technology",
)
FR_TITLE_NOISE_KWS = (
    "sunshine act",
    "notice of meeting",
    "change of meeting location",
    "agency information collection",
    "funding hiatus",
    "ambient air quality",
    "hydropower",
    "adas",
)

DISCOURSE_TOPIC_PATH_RE = re.compile(r"^/t/(?:[^/]+/)?(\d+)(?:/\d+)?/?$")
L15_FORM_URL_RE = re.compile(
    r"(?:forms\.gle|docs\.google\.com/forms|typeform\.com|airtable\.com/(?:app|shr|pag)|"
    r"tally\.so|jotform\.com|calendly\.com|cal\.com|notion\.site|fillout\.com|"
    r"paperform\.co|greenhouse\.io|lever\.co|ashbyhq\.com|workable\.com)",
    re.I,
)
L15_IGNORED_EMAIL_DOMAINS = ("example.com", "example.org", "n8n.io", "make.com", "discourse.org")
L15_APPLICANT_TITLE_RE = re.compile(
    r"^(?:application\s+for|applying\s+for|my\s+application|proposal\s+for|\[for\s+hire\]|available\s+for)\b",
    re.I,
)
L15_APPLICANT_BODY_RE = re.compile(
    r"\b(?:applying\s+for\s+(?:your|this)\s+(?:role|position|job)|mencoba\s+mengirim\s+dm|"
    r"offering\s+my\s+(?:services|automation)|i\s+am\s+looking\s+for\s+(?:work|a\s+job|clients))\b",
    re.I,
)
L15_HARD_COMP_RE = re.compile(
    r"\b(?:commission[\s-]?based|commission[\s-]?only|earnings\s+are\s+not\s+guaranteed|"
    r"profit[\s-]?share\s+only|equity[\s-]?only|unpaid\s+trial|unpaid\s+test\s+project)\b",
    re.I,
)
L15_FULLTIME_HARD_RE = re.compile(
    r"(?:employment\s+type\s*[:\-]\s*full[\s-]?time|\[[^\]]*\bhybrid\b[^\]]*\]|"
    r"\b(?:flexible\s+hybrid|hybrid\s+(?:role|work|position|office)|on[\s-]?site|onsite|"
    r"in[\s-]?office|w-?2\s+(?:employee|role|only)|full[\s-]?time\s*,\s*entry[\s-]?level)\b)",
    re.I,
)
L15_FULLTIME_SOFT_RE = re.compile(r"\bfull[\s-]?time\b", re.I)
L15_CONTRACT_CUE_RE = re.compile(
    r"\b(?:contract|contractor|freelance|freelancer|fixed[\s-]?price|milestone|"
    r"white[\s-]?label|per[\s-]?project|per[\s-]?build|pilot|project[\s-]?work)\b",
    re.I,
)
# Match ONLY applicant/contractor geo restrictions, not client markets ("US/UK/AU service businesses")
# or poster self-location ("I'm based in France").
L15_GEOLOCK_RE = re.compile(
    r"(?:\b(?:hiring|recruiting)\s+in\s+(?:US|U\.S\.|USA|UK|EU|Canada|Vietnam|India|Philippines|Europe|Australia|Hong\s+Kong|Singapore|Germany|France|Brazil|Mexico|[A-Z][a-z]+)\b"
    r"|\bremote\s+in\s+[A-Z][A-Za-z.]+(?:,\s*[A-Z][A-Za-z.]+)?\b"
    r"|\b(?:must\s+be|need\s+to\s+be|should\s+be)\s+(?:located\s+in|based\s+in|in)\s+(?:the\s+)?(?:US|U\.S\.|USA|United\s+States|UK|United\s+Kingdom|Canada|Hong\s+Kong|Vietnam|Australia|Europe|EU|[A-Z][a-z]+)\b"
    r"|\b(?:must\s+be|candidates?|applicants?|contractors?|freelancers?|developers?|individuals?)\s+(?:who\s+are\s+)?(?:US|U\.S\.|USA|UK|EU|Canada|Hong\s+Kong|Vietnam|Australia|[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)-based\b"
    r"|\b(?:contractors?|freelancers?|candidates?|applicants?|developers?)\s+based\s+in\s+[A-Z]"
    r"|\b(?:US|U\.S\.|USA|UK|EU|Canada|Canadian|Australian|local)\s+(?:residents?|citizens?)\s+only\b"
    r"|\b(?:authorized|eligible)\s+to\s+work\s+in\s+(?:the\s+)?(?:US|U\.S\.|USA|UK|Canada|EU|Australia)\b)",
)


def redact_pii(text: str) -> str:
    """Strip emails and phone-like sequences before writing to public summaries/artifacts."""
    cleaned = EMAIL_PII_RE.sub("[redacted-email]", str(text or ""))
    return PHONE_PII_RE.sub("[redacted-phone]", cleaned)


def clean_text(raw: str, max_len: int = 200) -> str:
    txt = html.unescape(TAG_RE.sub(" ", str(raw or "")))
    txt = WS_RE.sub(" ", txt).strip()
    return redact_pii(txt)[:max_len]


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
            if not k.lower().startswith("utm_") and k.lower() not in ("ref", "source", "fbclid", "gclid")
        ]
        q_pairs.sort()
        path = parsed.path.rstrip("/")
        return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, urllib.parse.urlencode(q_pairs), ""))
    except Exception:
        return raw.lower().rstrip("/")


def normalize_title_key(title: str) -> str:
    return NON_ALNUM_RE.sub(" ", str(title or "").lower()).strip()[:120]


def make_fingerprint(signal_type: str, url: str, title: str) -> str:
    norm_u = normalize_url_for_fp(url)
    base = norm_u if norm_u else normalize_title_key(title)
    digest = hashlib.sha256(f"{signal_type}:{base}".encode("utf-8")).hexdigest()[:24]
    return f"{signal_type}_{digest}"


def parse_timestamp_iso(raw: Any) -> str:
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


def _http_get_bytes(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_HTTP_BYTES + 1)
    if len(data) > MAX_HTTP_BYTES:
        data = data[:MAX_HTTP_BYTES]
    return data


def _http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> str:
    return _http_get_bytes(url, headers=headers, timeout=timeout).decode("utf-8", errors="replace")


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> Any:
    hdrs = {"Accept": "application/json", **(headers or {})}
    return json.loads(_http_get_text(url, headers=hdrs, timeout=timeout))


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: int = 20) -> tuple[int, dict[str, Any]]:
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


def load_config(path: Path | None = None) -> dict[str, Any]:
    cfg_path = path or DEFAULT_CONFIG_PATH
    with cfg_path.open("r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict) or "sources" not in cfg:
        raise ValueError(f"Invalid radar config at {cfg_path}")
    return cfg


def apply_policy_overrides(cfg: dict[str, Any], policy_path: Path | None = None) -> dict[str, Any]:
    """Optionally overlay radar/timeout knobs from policy.json onto a config copy."""
    pp = policy_path if policy_path is not None else DEFAULT_POLICY_PATH
    if not pp or not pp.exists():
        return cfg
    try:
        policy = json.loads(pp.read_text(encoding="utf-8"))
    except Exception:
        return cfg
    knobs = policy.get("knobs") if isinstance(policy, dict) else None
    if not isinstance(knobs, dict):
        return cfg
    merged = json.loads(json.dumps(cfg))
    radar_k = knobs.get("radar")
    if isinstance(radar_k, dict):
        th = merged.setdefault("thresholds", {})
        for key in ("p0_min_score", "p1_min_score", "intel_p0_min_score", "max_bids_cap"):
            if isinstance(radar_k.get(key), (int, float)) and not isinstance(radar_k.get(key), bool):
                th[key] = int(round(radar_k[key]))
        if isinstance(merged.get("enrichment"), dict):
            enr = merged["enrichment"]
            for pkey, ckey in (
                ("l15_max_fetches_per_run", "max_fetches_per_run"),
                ("l15_crowded_replies_drop", "crowded_replies_drop"),
                ("l15_crowded_replies_soft", "crowded_replies_soft"),
            ):
                if isinstance(radar_k.get(pkey), (int, float)) and not isinstance(radar_k.get(pkey), bool):
                    enr[ckey] = int(round(radar_k[pkey]))
    compute_k = knobs.get("compute_budget")
    if isinstance(compute_k, dict):
        t_val = compute_k.get("radar_timeout_sec")
        if isinstance(t_val, (int, float)) and not isinstance(t_val, bool):
            merged["_policy_radar_timeout_sec"] = max(5, min(30, int(round(t_val))))
    return merged


def match_vertical(text: str, cfg: dict[str, Any], fallback: str = "") -> str:
    hay = str(text or "").lower()
    vmk = cfg.get("vertical_match_keywords") or {}
    for vertical in ("a11y", "docfix", "b2bops", "video"):
        for kw in vmk.get(vertical) or []:
            if contains_keyword(hay, kw):
                return vertical
    return fallback


def score_signal(item: dict[str, Any], cfg: dict[str, Any], now_dt: datetime | None = None) -> tuple[int, str]:
    now = now_dt or datetime.now(timezone.utc)
    th = cfg.get("thresholds") or {}
    vbw = cfg.get("vertical_base_weight") or {}
    sig_type = str(item.get("signal_type") or "lead")
    vertical = str(item.get("vertical") or "intel")
    title_l = str(item.get("title") or "").lower()

    fresh_bonus = 0
    pub_iso = str(item.get("published_at") or "")
    if pub_iso:
        try:
            pdt = datetime.fromisoformat(pub_iso.replace("Z", "+00:00"))
            age_h = (now - pdt).total_seconds() / 3600.0
            if age_h <= 24:
                fresh_bonus = 10
            elif age_h <= 72:
                fresh_bonus = 6
            elif age_h <= 168:
                fresh_bonus = 3
        except Exception:
            pass

    if sig_type == "intel":
        score = int(vbw.get(vertical, vbw.get("intel", 16)))
        score += int(item.get("_authority_bonus") or 24)
        impact_kws = cfg.get("intel_impact_keywords") or []
        hits = sum(1 for kw in impact_kws if contains_keyword(title_l, kw))
        score += min(24, hits * 8)
        score += fresh_bonus
        score = min(100, max(0, score))
        intel_p0 = int(th.get("intel_p0_min_score", 92))
        p1_min = int(th.get("p1_min_score", 65))
        if score >= intel_p0:
            return score, "P0"
        if score >= p1_min:
            return score, "P1"
        return score, "P2"

    # Lead scoring
    score = int(vbw.get(vertical, 12)) + int(item.get("_weight_bonus") or 0)
    bid_count = int(item.get("bid_count") or 0)
    if item.get("source") == "freelancer" or bid_count > 0:
        if bid_count <= 5:
            score += 36
        elif bid_count <= 12:
            score += 28
        elif bid_count <= 18:
            score += 18
        else:
            score += 8
    else:
        score += 26  # Non-auction direct posts have lower bidding crowding

    cur = str(item.get("currency") or "USD").upper()
    b_min = budget_to_usd(float(item.get("budget_min") or 0), cur)
    b_max = budget_to_usd(float(item.get("budget_max") or item.get("budget_min") or 0), cur)
    est = (b_min + b_max) / 2.0 if b_max > 0 else b_min
    if est >= 500:
        score += 32
    elif est >= 200:
        score += 24
    elif est >= 80:
        score += 16
    elif est >= 30:
        score += 8
    else:
        score += 14  # Unlisted B2B/remote budgets should not auto-collapse to P2

    score += fresh_bonus
    score = min(100, max(0, score))
    p0_min = int(th.get("p0_min_score", 85))
    p1_min = int(th.get("p1_min_score", 65))
    if score >= p0_min:
        return score, "P0"
    if score >= p1_min:
        return score, "P1"
    return score, "P2"


def apply_filters_and_rank(
    raw_items: list[dict[str, Any]],
    cfg: dict[str, Any],
    now_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], Counter[str]]:
    th = cfg.get("thresholds") or {}
    max_bids = int(th.get("max_bids_cap", 25))
    min_budgets = cfg.get("min_budget_usd_by_vertical") or {}
    neg_kws = [str(k).lower() for k in (cfg.get("negative_keywords") or []) if str(k).strip()]
    hn_lookback_days = int(((cfg.get("sources") or {}).get("hn_lead") or {}).get("lookback_days") or 14)
    now_ref = now_dt or datetime.now(timezone.utc)

    seen_fps: set[str] = set()
    seen_titles: set[str] = set()
    kept: list[dict[str, Any]] = []
    filtered_by_source: Counter[str] = Counter()

    for raw in raw_items:
        source = str(raw.get("source") or "unknown")
        sig_type = str(raw.get("signal_type") or "lead")
        title = clean_text(raw.get("title") or "", max_len=180)
        url = str(raw.get("url") or "").strip()[:500]
        if not title or not url:
            filtered_by_source[source] += 1
            continue
        blob_l = f"{title} {clean_text(raw.get('snippet') or '', 200)}".lower()
        if any(contains_keyword(blob_l, nk) for nk in neg_kws):
            filtered_by_source[source] += 1
            continue

        bid_count = int(raw.get("bid_count") or 0)
        if sig_type == "lead" and bid_count >= max_bids:
            filtered_by_source[source] += 1
            continue

        vertical = str(raw.get("vertical") or "intel").lower()
        b_min = float(raw.get("budget_min") or 0)
        b_max = float(raw.get("budget_max") or b_min or 0)
        cur = str(raw.get("currency") or "USD").upper()[:12]
        min_req = float(min_budgets.get(vertical) or 0)
        b_max_usd = budget_to_usd(b_max, cur)
        if sig_type == "lead" and b_max > 0 and min_req > 0 and (b_max_usd == 0.0 or b_max_usd < min_req):
            filtered_by_source[source] += 1
            continue

        if source == "freelancer":
            vkws = (cfg.get("vertical_match_keywords") or {}).get(vertical) or []
            if vkws and not any(contains_keyword(blob_l, kw) for kw in vkws):
                filtered_by_source[source] += 1
                continue

        pub_iso = parse_timestamp_iso(raw.get("published_at") or "")
        if source == "hn_lead":
            if not pub_iso:
                filtered_by_source[source] += 1
                continue
            try:
                pdt = datetime.fromisoformat(pub_iso.replace("Z", "+00:00"))
                if (now_ref - pdt).total_seconds() > hn_lookback_days * 86400:
                    filtered_by_source[source] += 1
                    continue
            except Exception:
                filtered_by_source[source] += 1
                continue
            if not match_vertical(blob_l, cfg, fallback=""):
                filtered_by_source[source] += 1
                continue

        fp = make_fingerprint(sig_type, url, title)
        tkey = f"{sig_type}:{normalize_title_key(title)}"
        if fp in seen_fps or (len(tkey) > 18 and tkey in seen_titles):
            filtered_by_source[source] += 1
            continue
        seen_fps.add(fp)
        seen_titles.add(tkey)

        score, tier = score_signal({**raw, "title": title, "vertical": vertical, "budget_min": b_min, "budget_max": b_max, "currency": cur, "published_at": pub_iso}, cfg, now_dt=now_ref)
        meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
        kept.append({
            "fingerprint": fp,
            "signal_type": sig_type,
            "source": source,
            "vertical": vertical,
            "query": str(raw.get("query") or "")[:80],
            "title": title,
            "url": url,
            "score": score,
            "tier": tier,
            "budget_min": b_min,
            "budget_max": b_max,
            "currency": cur,
            "bid_count": bid_count,
            "published_at": pub_iso,
            "meta": meta,
        })

    tier_rank = {"P0": 3, "P1": 2, "P2": 1}
    kept.sort(key=lambda r: (tier_rank.get(r["tier"], 0), r["score"], -r["bid_count"], r["budget_max"]), reverse=True)
    return kept, filtered_by_source


# ---------------- Parsers (pure functions for deterministic unit tests) ----------------

def parse_freelancer_projects(data: dict[str, Any], vertical: str, query: str, weight_bonus: int = 0) -> list[dict[str, Any]]:
    projects = ((data.get("result") or {}).get("projects")) or []
    out: list[dict[str, Any]] = []
    for p in projects:
        if not isinstance(p, dict):
            continue
        pid = int(p.get("id") or 0)
        if not pid:
            continue
        bid_stats = p.get("bid_stats") or {}
        budget = p.get("budget") or {}
        currency = str((p.get("currency") or {}).get("code") or "USD").upper()
        seo_url = str(p.get("seo_url") or "").strip().lstrip("/")
        full_url = f"https://www.freelancer.com/projects/{seo_url}" if seo_url else f"https://www.freelancer.com/projects/{pid}"
        ts = p.get("time_submitted") or p.get("submitdate") or ""
        out.append({
            "signal_type": "lead",
            "source": "freelancer",
            "vertical": vertical,
            "query": query,
            "title": str(p.get("title") or ""),
            "snippet": str(p.get("preview_description") or ""),
            "url": full_url,
            "budget_min": float(budget.get("minimum") or 0),
            "budget_max": float(budget.get("maximum") or 0),
            "currency": currency,
            "bid_count": int(bid_stats.get("bid_count") or 0),
            "published_at": ts,
            "_weight_bonus": weight_bonus,
            "meta": {"project_id": pid},
        })
    return out


def parse_hn_algolia(data: dict[str, Any], source: str, signal_type: str, vertical: str, query: str, bonus: int = 0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for hit in data.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        obj_id = str(hit.get("objectID") or "").strip()
        title = str(hit.get("title") or hit.get("story_title") or "").strip()
        if not title:
            continue
        ext_url = str(hit.get("url") or "").strip()
        hn_url = f"https://news.ycombinator.com/item?id={obj_id}" if obj_id.isdigit() else ext_url
        url = ext_url if (signal_type == "intel" and ext_url.startswith("https://")) else hn_url
        snippet = str(hit.get("story_text") or hit.get("comment_text") or "")
        if signal_type == "lead":
            tl = title.lower()
            if tl.startswith(HN_LEAD_NOISE_PREFIXES) or "who wants to be hired" in tl:
                continue
            hay = f"{title} {clean_text(snippet, 400)}".lower()
            if not any(contains_keyword(hay, k) for k in HN_BUYER_INTENT_KWS):
                continue
            b_min, b_max = (
                parse_budget_usd(f"{title} {snippet}")
                if any(contains_keyword(hay, k) for k in HN_BUDGET_CUE_KWS)
                else (0.0, 0.0)
            )
        else:
            b_min, b_max = 0.0, 0.0
        entry: dict[str, Any] = {
            "signal_type": signal_type,
            "source": source,
            "vertical": vertical,
            "query": query,
            "title": title,
            "snippet": snippet,
            "url": url,
            "budget_min": b_min,
            "budget_max": b_max,
            "currency": "USD",
            "bid_count": 0,
            "published_at": hit.get("created_at") or "",
            "meta": {"points": int(hit.get("points") or 0), "comments": int(hit.get("num_comments") or 0), "hn_url": hn_url},
        }
        if signal_type == "intel":
            entry["_authority_bonus"] = bonus
        else:
            entry["_weight_bonus"] = bonus
        out.append(entry)
    return out


def parse_remotive_jobs(data: dict[str, Any], cfg: dict[str, Any], weight_bonus: int = 0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for j in data.get("jobs") or []:
        if not isinstance(j, dict):
            continue
        title = str(j.get("title") or "").strip()
        company = str(j.get("company_name") or "").strip()
        desc = clean_text(str(j.get("description") or ""), 280)
        vertical = match_vertical(f"{title} {j.get('category', '')} {desc}", cfg)
        if not vertical:
            continue
        sal = str(j.get("salary") or "")
        b_min, b_max = parse_budget_usd(sal)
        out.append({
            "signal_type": "lead",
            "source": "remotive",
            "vertical": vertical,
            "query": str(j.get("category") or ""),
            "title": f"{company}: {title}" if company else title,
            "snippet": desc,
            "url": str(j.get("url") or "").strip(),
            "budget_min": b_min,
            "budget_max": b_max,
            "currency": "USD",
            "bid_count": 0,
            "published_at": j.get("publication_date") or "",
            "_weight_bonus": weight_bonus,
            "meta": {"company": clean_text(company, 60), "salary_raw": clean_text(sal, 40)},
        })
    return out


def parse_jobicy_jobs(data: dict[str, Any], cfg: dict[str, Any], weight_bonus: int = 0) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for j in data.get("jobs") or []:
        if not isinstance(j, dict):
            continue
        title = str(j.get("jobTitle") or "").strip()
        company = str(j.get("companyName") or "").strip()
        desc = clean_text(str(j.get("jobExcerpt") or j.get("jobDescription") or ""), 280)
        vertical = match_vertical(f"{title} {desc}", cfg)
        if not vertical:
            continue
        sal_max = float(j.get("annualSalaryMax") or 0)
        sal_min = float(j.get("annualSalaryMin") or 0)
        cur = str(j.get("salaryCurrency") or "USD").upper()
        out.append({
            "signal_type": "lead",
            "source": "jobicy",
            "vertical": vertical,
            "query": "",
            "title": f"{company}: {title}" if company else title,
            "snippet": desc,
            "url": str(j.get("url") or "").strip(),
            "budget_min": sal_min if sal_min <= 250000 else 0.0,
            "budget_max": sal_max if sal_max <= 250000 else 0.0,
            "currency": cur,
            "bid_count": 0,
            "published_at": j.get("pubDate") or "",
            "_weight_bonus": weight_bonus,
            "meta": {"company": clean_text(company, 60)},
        })
    return out


def parse_remoteok_jobs(data: Any, cfg: dict[str, Any], weight_bonus: int = 0) -> list[dict[str, Any]]:
    rows = data[1:] if isinstance(data, list) and len(data) > 1 else []
    out: list[dict[str, Any]] = []
    for j in rows:
        if not isinstance(j, dict):
            continue
        title = str(j.get("position") or "").strip()
        tags = " ".join(str(t) for t in (j.get("tags") or []))
        desc = clean_text(str(j.get("description") or ""), 240)
        vertical = match_vertical(f"{title} {tags} {desc[:120]}", cfg)
        if not vertical:
            continue
        company = str(j.get("company") or "").strip()
        s_min = float(j.get("salary_min") or 0)
        s_max = float(j.get("salary_max") or 0)
        out.append({
            "signal_type": "lead",
            "source": "remoteok",
            "vertical": vertical,
            "query": tags[:40],
            "title": f"{company}: {title}" if company else title,
            "snippet": desc,
            "url": str(j.get("url") or j.get("apply_url") or "").strip(),
            "budget_min": s_min if s_min <= 250000 else 0.0,
            "budget_max": s_max if s_max <= 250000 else 0.0,
            "currency": "USD",
            "bid_count": 0,
            "published_at": j.get("date") or "",
            "_weight_bonus": weight_bonus,
            "meta": {"company": clean_text(company, 60)},
        })
    return out


def parse_rss_or_atom(
    xml_text: str,
    source: str,
    signal_type: str,
    default_vertical: str,
    cfg: dict[str, Any],
    bonus: int = 0,
    keyword_filter: list[str] | None = None,
    match_lead_vertical: bool = False,
) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    items = root.findall(".//item") + root.findall(".//{*}entry") + root.findall(".//{*}item")
    out: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    kw_l = [k.lower() for k in (keyword_filter or []) if k]

    for el in items:
        title = clean_text(el.findtext("title") or el.findtext("{*}title") or "", 180)
        link = (el.findtext("link") or "").strip()
        if not link:
            link_el = el.find("{*}link")
            if link_el is not None:
                link = (link_el.attrib.get("href") or link_el.text or "").strip()
        if not link:
            for l_el in el.findall("{*}link"):
                if l_el.attrib.get("rel", "alternate") == "alternate" and l_el.attrib.get("href"):
                    link = l_el.attrib["href"].strip()
                    break
        desc = clean_text(
            el.findtext("description")
            or el.findtext("{*}description")
            or el.findtext("{*}summary")
            or el.findtext("{*}content")
            or "",
            280,
        )
        pub = (
            el.findtext("pubDate")
            or el.findtext("{*}updated")
            or el.findtext("{*}published")
            or ""
        ).strip()
        if not title or not link or link in seen_urls:
            continue
        hay = f"{title} {desc}".lower()
        if kw_l and not any(contains_keyword(hay, k) for k in kw_l):
            continue
        vertical = default_vertical
        if match_lead_vertical:
            vertical = match_vertical(hay, cfg, fallback="")
            if not vertical:
                continue
        seen_urls.add(link)
        b_min, b_max = parse_budget_usd(hay) if signal_type == "lead" else (0.0, 0.0)
        entry: dict[str, Any] = {
            "signal_type": signal_type,
            "source": source,
            "vertical": vertical,
            "query": "",
            "title": title,
            "snippet": desc,
            "url": link,
            "budget_min": b_min,
            "budget_max": b_max,
            "currency": "USD",
            "bid_count": 0,
            "published_at": pub,
            "meta": {},
        }
        if signal_type == "intel":
            entry["_authority_bonus"] = bonus
        else:
            entry["_weight_bonus"] = bonus
        out.append(entry)
    return out


def parse_federal_register(data: dict[str, Any], vertical: str, term: str, authority_bonus: int = 42) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for doc in data.get("results") or []:
        if not isinstance(doc, dict):
            continue
        title = str(doc.get("title") or "").strip()
        url = str(doc.get("html_url") or "").strip()
        if not title or not url:
            continue
        abstract = str(doc.get("abstract") or "")
        title_l = title.lower()
        hay = f"{title} {abstract}".lower()
        if any(contains_keyword(title_l, nk) for nk in FR_TITLE_NOISE_KWS) and not any(
            contains_keyword(title_l, ok) for ok in ("accessibility", "wcag", "section 508", "pdf/ua", "title ii")
        ):
            continue
        is_core_a11y = any(contains_keyword(hay, k) for k in FR_CORE_A11Y_KWS) or (
            "americans with disabilities act" in hay
            and any(contains_keyword(hay, k) for k in ("website", "web", "digital", "document", "electronic", "mobile"))
        )
        if not is_core_a11y:
            continue
        out.append({
            "signal_type": "intel",
            "source": "federal_register",
            "vertical": vertical,
            "query": term,
            "title": title,
            "snippet": abstract,
            "url": url,
            "budget_min": 0.0,
            "budget_max": 0.0,
            "currency": "USD",
            "bid_count": 0,
            "published_at": str(doc.get("publication_date") or ""),
            "_authority_bonus": authority_bonus,
            "meta": {"doc_type": str(doc.get("type") or ""), "doc_number": str(doc.get("document_number") or "")},
        })
    return out


def parse_github_releases_atom(xml_text: str, repo: str, vertical: str = "intel", authority_bonus: int = 32) -> list[dict[str, Any]]:
    rows = parse_rss_or_atom(xml_text, "github_releases", "intel", vertical, {}, bonus=authority_bonus)
    for r in rows[:3]:
        if repo.lower() not in r["title"].lower():
            r["title"] = f"{repo} {r['title']}"
        r["query"] = repo
        r["meta"] = {"repo": repo}
    return rows[:3]


NYC_PHYSICAL_NOISE_KWS = (
    "pedestrian signal",
    "signalized intersection",
    "asphalt",
    "pavement",
    "sidewalk",
    "hvac",
    "boiler",
    "elevator",
    "roofing",
    "plumbing",
    "audio video equipment",
    "hardware only",
    "construction",
    "renovation",
)


def parse_ocds_releases(
    data: dict[str, Any],
    source: str,
    default_vertical: str,
    cfg: dict[str, Any],
    bonus: int = 6,
    keyword_filter: list[str] | None = None,
    notice_url_template: str = "",
    strip_seq_suffix: bool = False,
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    """Parse UK Contracts Finder / Find a Tender OCDS releases (active tenders only)."""
    now_ref = now_dt or datetime.now(timezone.utc)
    kw_l = [str(k).lower() for k in (keyword_filter or []) if str(k).strip()]
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for rel in data.get("releases") or []:
        if not isinstance(rel, dict):
            continue
        tender = rel.get("tender") or {}
        if not isinstance(tender, dict):
            continue
        status = str(tender.get("status") or "").strip().lower()
        if status and status != "active":
            continue
        period = tender.get("tenderPeriod") or {}
        end_iso = parse_timestamp_iso(period.get("endDate") or "")
        if end_iso:
            try:
                if datetime.fromisoformat(end_iso.replace("Z", "+00:00")) < now_ref:
                    continue
            except Exception:
                pass
        title = clean_text(tender.get("title") or "", 180)
        desc = clean_text(tender.get("description") or "", 280)
        rel_id = str(rel.get("id") or tender.get("id") or "").strip()
        if not title or not rel_id or rel_id in seen_ids:
            continue
        hay = f"{title} {desc}".lower()
        if kw_l and not any(contains_keyword(hay, k) for k in kw_l):
            continue
        notice_id = rel_id
        if strip_seq_suffix and "-" in rel_id:
            head, tail = rel_id.rsplit("-", 1)
            if tail.isdigit() and len(tail) <= 8:
                notice_id = head
        url = notice_url_template.format(id=urllib.parse.quote(notice_id, safe="-")) if notice_url_template else ""
        if not url:
            continue
        val = tender.get("value") or {}
        raw_amt = float(val.get("amount") or 0) if isinstance(val, dict) else 0.0
        # Contracts Finder uses placeholder 1 GBP when value is undisclosed
        b_amt = raw_amt if raw_amt >= 10 else 0.0
        cur = str((val.get("currency") if isinstance(val, dict) else "") or "GBP").upper()[:12]
        vertical = match_vertical(hay, cfg, fallback=default_vertical) or default_vertical
        seen_ids.add(rel_id)
        out.append({
            "signal_type": "lead",
            "source": source,
            "vertical": vertical,
            "query": "",
            "title": title,
            "snippet": desc,
            "url": url,
            "budget_min": b_amt,
            "budget_max": b_amt,
            "currency": cur,
            "bid_count": 0,
            "published_at": str(rel.get("date") or ""),
            "_weight_bonus": bonus,
            "meta": {"ocid": str(rel.get("ocid") or ""), "end_date": end_iso},
        })
    return out


def parse_socrata_nyc_notices(
    data: Any,
    source: str,
    default_vertical: str,
    cfg: dict[str, Any],
    bonus: int = 6,
    keyword_filter: list[str] | None = None,
    notice_url_template: str = "https://a856-cityrecord.nyc.gov/RequestDetail/{id}",
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    """Parse NYC City Record Online Socrata dg92-zbpx JSON rows (open solicitations only)."""
    if not isinstance(data, list):
        return []
    now_ref = now_dt or datetime.now(timezone.utc)
    kw_l = [str(k).lower() for k in (keyword_filter or []) if str(k).strip()]
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for row in data:
        if not isinstance(row, dict):
            continue
        req_id = str(row.get("request_id") or "").strip()
        notice_type = str(row.get("type_of_notice_description") or "").strip().lower()
        if not req_id or req_id in seen_ids:
            continue
        if "solicitation" not in notice_type and "rfp" not in notice_type:
            continue
        end_iso = parse_timestamp_iso(row.get("end_date") or "")
        if end_iso:
            try:
                if datetime.fromisoformat(end_iso.replace("Z", "+00:00")) < now_ref:
                    continue
            except Exception:
                pass
        title = clean_text(row.get("short_title") or "", 180)
        agency = clean_text(row.get("agency_name") or "", 80)
        section = clean_text(row.get("section_name") or "", 60)
        desc = clean_text(f"{agency} · {section} · {row.get('additional_description_1') or ''}", 280)
        if not title:
            continue
        hay = f"{title} {desc}".lower()
        if any(contains_keyword(hay, nk) for nk in NYC_PHYSICAL_NOISE_KWS):
            continue
        if kw_l and not any(contains_keyword(hay, k) for k in kw_l):
            continue
        vertical = match_vertical(hay, cfg, fallback=default_vertical) or default_vertical
        seen_ids.add(req_id)
        out.append({
            "signal_type": "lead",
            "source": source,
            "vertical": vertical,
            "query": "",
            "title": f"[NYC] {title}"[:180],
            "snippet": desc,
            "url": notice_url_template.format(id=urllib.parse.quote(req_id, safe="")),
            "budget_min": 0.0,
            "budget_max": 0.0,
            "currency": "USD",
            "bid_count": 0,
            "published_at": str(row.get("start_date") or ""),
            "_weight_bonus": bonus,
            "meta": {"request_id": req_id, "agency": agency, "end_date": end_iso},
        })
    return out


def discourse_json_url(raw_url: str, allowed_hosts: set[str]) -> tuple[str, str] | None:
    """Validate an HTTPS Discourse topic URL against an explicit host allowlist."""
    u = str(raw_url or "").strip()
    if not u.startswith("https://") or not allowed_hosts:
        return None
    try:
        parsed = urllib.parse.urlsplit(u)
    except Exception:
        return None
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    host = parsed.hostname.strip().lower()
    if host not in allowed_hosts:
        return None
    m = DISCOURSE_TOPIC_PATH_RE.match(parsed.path or "")
    if not m:
        return None
    return host, f"https://{host}/t/{m.group(1)}.json"


def _has_external_email(text: str) -> bool:
    for m in EMAIL_PII_RE.findall(str(text or "")):
        domain = m.rsplit("@", 1)[-1].strip().lower()
        if not any(domain == d or domain.endswith("." + d) for d in L15_IGNORED_EMAIL_DOMAINS):
            return True
    return False


def analyze_discourse_l15(
    topic_json: dict[str, Any],
    host: str,
    title: str,
    cfg: dict[str, Any],
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Classify a Discourse topic .json into KEEP / SOFT_P2 / DROP with zero PII stored."""
    now_ref = now_dt or datetime.now(timezone.utc)
    enr = cfg.get("enrichment") or {}
    auto_closed_hosts = {str(h).strip().lower() for h in (enr.get("auto_closed_hosts") or []) if str(h).strip()}
    crowded_drop = int(enr.get("crowded_replies_drop", 25))
    crowded_soft = int(enr.get("crowded_replies_soft", 12))
    max_age_soft = int(enr.get("max_age_days_soft", 30))
    max_age_drop = int(enr.get("max_age_days_drop", 90))
    neg_kws = [str(k).lower() for k in (cfg.get("negative_keywords") or []) if str(k).strip()]

    posts_count = max(1, int(topic_json.get("posts_count") or 1))
    replies = max(0, posts_count - 1)
    closed = bool(topic_json.get("closed"))
    archived = bool(topic_json.get("archived"))
    pinned = bool(topic_json.get("pinned") or topic_json.get("pinned_globally"))
    created_iso = parse_timestamp_iso(topic_json.get("created_at") or "")
    age_days: float | None = None
    if created_iso:
        try:
            cdt = datetime.fromisoformat(created_iso.replace("Z", "+00:00"))
            age_days = max(0.0, (now_ref - cdt).total_seconds() / 86400.0)
        except Exception:
            age_days = None

    posts = ((topic_json.get("post_stream") or {}).get("posts")) or []
    p0 = posts[0] if posts and isinstance(posts[0], dict) else {}
    cooked = str(p0.get("cooked") or "")
    plain_raw = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", cooked))).strip()
    plain_l = plain_raw.lower()
    combined = f"{title} {plain_raw}"

    has_email = _has_external_email(plain_raw)
    has_form = bool(L15_FORM_URL_RE.search(cooked))
    if has_email:
        contact_channel = "email"
    elif has_form:
        contact_channel = "form"
    elif host.lower() in auto_closed_hosts:
        contact_channel = "dm"
    else:
        contact_channel = "reply_or_dm"

    hard_reasons: list[str] = []
    if archived or pinned:
        hard_reasons.append("archived_or_pinned")
    if closed and host.lower() not in auto_closed_hosts:
        hard_reasons.append("closed_topic")
    if replies >= crowded_drop:
        hard_reasons.append("crowded_replies")
    if age_days is not None and age_days > max_age_drop:
        hard_reasons.append("stale_gt_90d")
    if L15_APPLICANT_TITLE_RE.search(title) or L15_APPLICANT_BODY_RE.search(plain_raw):
        hard_reasons.append("applicant_or_self_promo")
    if any(contains_keyword(plain_l, nk) for nk in neg_kws) or L15_HARD_COMP_RE.search(plain_raw):
        hard_reasons.append("hard_negative_body")
    has_contract_cue = bool(L15_CONTRACT_CUE_RE.search(combined))
    if L15_FULLTIME_HARD_RE.search(combined):
        hard_reasons.append("fulltime_or_hybrid")
    elif L15_FULLTIME_SOFT_RE.search(plain_raw) and not has_contract_cue:
        hard_reasons.append("fulltime_employee")

    soft_reasons: list[str] = []
    if L15_GEOLOCK_RE.search(combined):
        soft_reasons.append("geo_lock")
    if crowded_soft <= replies < crowded_drop:
        soft_reasons.append("moderately_crowded")
    if age_days is not None and max_age_soft < age_days <= max_age_drop:
        soft_reasons.append("aging_gt_30d")
    if L15_FULLTIME_SOFT_RE.search(plain_raw) and has_contract_cue:
        soft_reasons.append("ambiguous_fulltime")

    if hard_reasons:
        verdict = "DROP"
    elif soft_reasons:
        verdict = "SOFT_P2"
    else:
        verdict = "KEEP"

    return {
        "verdict": verdict,
        "replies": replies,
        "closed": closed,
        "auto_closed_host": host.lower() in auto_closed_hosts,
        "age_days": round(age_days, 1) if age_days is not None else None,
        "has_email": has_email,
        "has_form": has_form,
        "contact_channel": contact_channel,
        "hard_reasons": hard_reasons,
        "soft_reasons": soft_reasons,
    }


def enrich_signals_l15(
    signals: list[dict[str, Any]],
    cfg: dict[str, Any],
    fetcher=None,
    now_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int], Counter[str]]:
    """Lightweight 0-Token Discourse .json enrichment for P0/P1 leads only."""
    stats = {"enriched": 0, "dropped": 0, "soft_p2": 0, "errors": 0}
    l15_filtered: Counter[str] = Counter()
    enr = cfg.get("enrichment")
    if not isinstance(enr, dict) or not enr.get("enabled", False):
        return signals, stats, l15_filtered

    allowed_hosts = {str(h).strip().lower() for h in (enr.get("discourse_hosts") or []) if str(h).strip()}
    if not allowed_hosts:
        return signals, stats, l15_filtered

    target_tiers = {str(t).upper() for t in (enr.get("tiers") or ["P0", "P1"])}
    max_fetches = max(0, int(enr.get("max_fetches_per_run", 25)))
    timeout_sec = max(1, int(enr.get("timeout_sec", 10)))
    th = cfg.get("thresholds") or {}
    p0_min = int(th.get("p0_min_score", 85))
    p1_min = int(th.get("p1_min_score", 65))
    fetch_fn = fetcher or (lambda u, t: _http_get_json(u, timeout=t))

    out: list[dict[str, Any]] = []
    fetches_done = 0
    for sig in signals:
        if sig.get("signal_type") != "lead" or str(sig.get("tier") or "").upper() not in target_tiers:
            out.append(sig)
            continue
        parsed = discourse_json_url(str(sig.get("url") or ""), allowed_hosts)
        if not parsed or fetches_done >= max_fetches:
            out.append(sig)
            continue
        host, json_url = parsed
        fetches_done += 1
        meta = dict(sig.get("meta") or {}) if isinstance(sig.get("meta"), dict) else {}
        try:
            topic_json = fetch_fn(json_url, timeout_sec)
            if not isinstance(topic_json, dict):
                raise ValueError("non_dict_discourse_json")
        except Exception as exc:
            meta["l15_error"] = type(exc).__name__
            stats["errors"] += 1
            out.append({**sig, "meta": meta})
            continue

        res = analyze_discourse_l15(topic_json, host, str(sig.get("title") or ""), cfg, now_dt=now_dt)
        stats["enriched"] += 1
        meta["l15"] = res
        updated = {**sig, "meta": meta, "bid_count": max(int(sig.get("bid_count") or 0), int(res["replies"]))}

        if res["verdict"] == "DROP":
            stats["dropped"] += 1
            l15_filtered[str(sig.get("source") or "unknown")] += 1
            continue
        if res["verdict"] == "SOFT_P2":
            new_score = min(max(0, int(sig.get("score") or 0) - 15), max(0, p1_min - 1))
            updated["score"] = new_score
            updated["tier"] = "P2"
            stats["soft_p2"] += 1
            out.append(updated)
            continue

        # KEEP: small actionability boost when direct email or form is present
        new_score = int(sig.get("score") or 0)
        if res["has_email"] or res["has_form"]:
            new_score = min(100, new_score + 3)
        updated["score"] = new_score
        if new_score >= p0_min:
            updated["tier"] = "P0"
        elif new_score >= p1_min:
            updated["tier"] = "P1"
        else:
            updated["tier"] = "P2"
        out.append(updated)

    tier_rank = {"P0": 3, "P1": 2, "P2": 1}
    out.sort(key=lambda r: (tier_rank.get(r["tier"], 0), r["score"], -r["bid_count"], r["budget_max"]), reverse=True)
    return out, stats, l15_filtered


# ---------------- Live Source Runners (isolated graceful degradation) ----------------

def _run_source(
    source: str,
    signal_type: str,
    fn,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    t0 = time.monotonic()
    try:
        items, partial_err = fn()
        dt = int((time.monotonic() - t0) * 1000)
        ok = len(items) > 0 or not partial_err
        return items, {
            "source": source,
            "signal_type": signal_type,
            "ok": ok,
            "fetched_count": len(items),
            "kept_count": 0,
            "filtered_count": 0,
            "error": partial_err or "",
            "latency_ms": dt,
        }
    except Exception as exc:
        dt = int((time.monotonic() - t0) * 1000)
        return [], {
            "source": source,
            "signal_type": signal_type,
            "ok": False,
            "fetched_count": 0,
            "kept_count": 0,
            "filtered_count": 0,
            "error": f"{type(exc).__name__}: {str(exc)[:120]}",
            "latency_ms": dt,
        }


LAST_L15_STATS: dict[str, int] = {"enriched": 0, "dropped": 0, "soft_p2": 0, "errors": 0}


def scan_all_sources(
    cfg: dict[str, Any],
    timeout: int = 12,
    enable_l15: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    sources_cfg = cfg.get("sources") or {}
    all_raw: list[dict[str, Any]] = []
    health_list: list[dict[str, Any]] = []
    errors: list[str] = []

    def add_result(src: str, sig_type: str, fn) -> None:
        items, h = _run_source(src, sig_type, fn)
        all_raw.extend(items)
        health_list.append(h)
        if not h["ok"] and h["error"]:
            errors.append(f"{src}:{h['error']}")

    # 1. Freelancer
    fl = sources_cfg.get("freelancer") or {}
    if fl.get("enabled"):
        def _fl():
            out, errs = [], []
            for vertical, qs in (fl.get("queries") or {}).items():
                for q in qs:
                    params = urllib.parse.urlencode({"query": q, "limit": "10", "compact": "true", "project_types[]": "fixed"})
                    url = f"https://www.freelancer.com/api/projects/0.1/projects/active/?{params}"
                    try:
                        out.extend(parse_freelancer_projects(_http_get_json(url, timeout=timeout), vertical, q, int(fl.get("weight_bonus") or 0)))
                    except Exception as exc:
                        errs.append(f"{vertical}/{q}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("freelancer", "lead", _fl)

    # 2. HN Lead
    hnl = sources_cfg.get("hn_lead") or {}
    if hnl.get("enabled"):
        def _hnl():
            out, errs = [], []
            lookback_days = int(hnl.get("lookback_days") or 14)
            since_ts = int(time.time()) - lookback_days * 86400
            for spec in hnl.get("queries") or []:
                q = spec.get("q") or ""
                v = spec.get("vertical") or "b2bops"
                params = urllib.parse.urlencode({
                    "query": q,
                    "tags": "(story,comment)",
                    "numericFilters": f"created_at_i>{since_ts}",
                    "hitsPerPage": "10",
                })
                url = f"https://hn.algolia.com/api/v1/search_by_date?{params}"
                try:
                    out.extend(parse_hn_algolia(_http_get_json(url, timeout=timeout), "hn_lead", "lead", v, q, int(hnl.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{v}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("hn_lead", "lead", _hnl)

    # 3. Remotive
    rm = sources_cfg.get("remotive") or {}
    if rm.get("enabled"):
        def _rm():
            out, errs = [], []
            for kw in rm.get("search_terms") or []:
                url = f"https://remotive.com/api/remote-jobs?search={urllib.parse.quote(kw)}&limit=15"
                try:
                    out.extend(parse_remotive_jobs(_http_get_json(url, timeout=timeout), cfg, int(rm.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{kw}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("remotive", "lead", _rm)

    # 4. Jobicy
    jb = sources_cfg.get("jobicy") or {}
    if jb.get("enabled"):
        def _jb():
            out, errs = [], []
            for tag in jb.get("tags") or []:
                url = f"https://jobicy.com/api/v2/remote-jobs?count=25&tag={urllib.parse.quote(tag)}"
                try:
                    out.extend(parse_jobicy_jobs(_http_get_json(url, timeout=timeout), cfg, int(jb.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{tag}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("jobicy", "lead", _jb)

    # 5. RemoteOK
    rok = sources_cfg.get("remoteok") or {}
    if rok.get("enabled"):
        add_result("remoteok", "lead", lambda: (parse_remoteok_jobs(_http_get_json(str(rok.get("url") or "https://remoteok.com/api"), timeout=timeout), cfg, int(rok.get("weight_bonus") or 0)), ""))

    # 6. WeWorkRemotely RSS
    wwr = sources_cfg.get("weworkremotely") or {}
    if wwr.get("enabled"):
        add_result("weworkremotely", "lead", lambda: (parse_rss_or_atom(_http_get_text(str(wwr.get("url") or "https://weworkremotely.com/remote-jobs.rss"), timeout=timeout), "weworkremotely", "lead", "video", cfg, bonus=int(wwr.get("weight_bonus") or 0), match_lead_vertical=True), ""))

    # 7. Federal Register (Regulatory Intel)
    fr = sources_cfg.get("federal_register") or {}
    if fr.get("enabled"):
        def _fr():
            out, errs = [], []
            lookback = int(fr.get("lookback_days") or 30)
            since_day = (datetime.now(timezone.utc) - timedelta(days=lookback)).strftime("%Y-%m-%d")
            for term in fr.get("terms") or []:
                params = urllib.parse.urlencode({
                    "conditions[term]": term,
                    "conditions[publication_date][gte]": since_day,
                    "per_page": "5",
                })
                url = f"https://www.federalregister.gov/api/v1/documents.json?{params}"
                try:
                    out.extend(parse_federal_register(_http_get_json(url, timeout=timeout), str(fr.get("vertical") or "a11y"), term, int(fr.get("authority_bonus") or 42)))
                except Exception as exc:
                    errs.append(f"{term}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("federal_register", "intel", _fr)

    # 8. W3C WAI RSS
    w3c = sources_cfg.get("w3c_wai") or {}
    if w3c.get("enabled"):
        add_result("w3c_wai", "intel", lambda: (parse_rss_or_atom(_http_get_text(str(w3c.get("url") or "https://www.w3.org/WAI/feed.xml"), timeout=timeout), "w3c_wai", "intel", str(w3c.get("vertical") or "a11y"), cfg, bonus=int(w3c.get("authority_bonus") or 38))[:8], ""))

    # 9. GitHub Releases Atom
    ghr = sources_cfg.get("github_releases") or {}
    if ghr.get("enabled"):
        def _ghr():
            out, errs = [], []
            for repo in ghr.get("repos") or []:
                url = f"https://github.com/{repo}/releases.atom"
                try:
                    out.extend(parse_github_releases_atom(_http_get_text(url, timeout=timeout), repo, str(ghr.get("vertical") or "intel"), int(ghr.get("authority_bonus") or 32)))
                except Exception as exc:
                    errs.append(f"{repo}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("github_releases", "intel", _ghr)

    # 10. HN Intel
    hni = sources_cfg.get("hn_intel") or {}
    if hni.get("enabled"):
        def _hni():
            out, errs = [], []
            min_pts = int(hni.get("min_points") or 15)
            for q in hni.get("queries") or []:
                params = urllib.parse.urlencode({"query": q, "tags": "story", "numericFilters": f"points>={min_pts}", "hitsPerPage": "5"})
                url = f"https://hn.algolia.com/api/v1/search_by_date?{params}"
                try:
                    v = match_vertical(q, cfg, fallback=str(hni.get("vertical") or "intel"))
                    out.extend(parse_hn_algolia(_http_get_json(url, timeout=timeout), "hn_intel", "intel", v, q, int(hni.get("authority_bonus") or 28)))
                except Exception as exc:
                    errs.append(f"{q}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        add_result("hn_intel", "intel", _hni)

    # 11. Product Hunt RSS
    ph = sources_cfg.get("product_hunt") or {}
    if ph.get("enabled"):
        add_result("product_hunt", "intel", lambda: (parse_rss_or_atom(_http_get_text(str(ph.get("url") or "https://www.producthunt.com/feed"), timeout=timeout), "product_hunt", "intel", str(ph.get("vertical") or "intel"), cfg, bonus=int(ph.get("authority_bonus") or 24), keyword_filter=list(ph.get("keywords") or [])), ""))

    # 12. Custom RSS feeds added via feedback sync
    for feed in sources_cfg.get("custom_rss") or []:
        if not isinstance(feed, dict) or not feed.get("enabled", True):
            continue
        f_name = str(feed.get("name") or "").strip()
        f_url = str(feed.get("url") or "").strip()
        if not f_name or not f_url.startswith("https://"):
            continue
        f_type = "lead" if feed.get("signal_type") == "lead" else "intel"
        f_vert = str(feed.get("vertical") or "intel")
        f_kws = list(feed.get("keywords") or [])
        f_bonus = int(feed.get("weight_bonus") or 6) if f_type == "lead" else int(feed.get("authority_bonus") or 26)
        add_result(f_name, f_type, lambda u=f_url, n=f_name, t=f_type, v=f_vert, k=f_kws, b=f_bonus: (parse_rss_or_atom(_http_get_text(u, timeout=timeout), n, t, v, cfg, bonus=b, keyword_filter=k or None, match_lead_vertical=(t == "lead" and not k)), ""))

    # 13. Custom OCDS JSON procurement endpoints (UK Contracts Finder / Find a Tender)
    for feed in sources_cfg.get("custom_ocds") or []:
        if not isinstance(feed, dict) or not feed.get("enabled", True):
            continue
        f_name = str(feed.get("name") or "").strip()
        base_url = str(feed.get("url") or "").strip()
        if not f_name or not base_url.startswith("https://"):
            continue
        lookback = int(feed.get("lookback_days") or 7)
        limit = int(feed.get("limit") or 100)
        since_param = str(feed.get("since_param") or "publishedFrom").strip()
        since_iso = (datetime.now(timezone.utc) - timedelta(days=lookback)).strftime("%Y-%m-%dT00:00:00Z")
        sep = "&" if "?" in base_url else "?"
        f_url = f"{base_url}{sep}{urllib.parse.urlencode({'stages': 'tender', since_param: since_iso, 'limit': str(limit)})}"
        f_vert = str(feed.get("vertical") or "a11y")
        f_kws = list(feed.get("keywords") or [])
        f_bonus = int(feed.get("weight_bonus") or 6)
        f_tmpl = str(feed.get("notice_url_template") or "")
        f_strip = bool(feed.get("strip_seq_suffix", False))
        add_result(f_name, "lead", lambda u=f_url, n=f_name, v=f_vert, k=f_kws, b=f_bonus, tm=f_tmpl, st=f_strip: (parse_ocds_releases(_http_get_json(u, timeout=timeout), n, v, cfg, bonus=b, keyword_filter=k or None, notice_url_template=tm, strip_seq_suffix=st), ""))

    # 14. Custom Socrata open-data JSON solicitation endpoints (NYC City Record)
    for feed in sources_cfg.get("custom_socrata") or []:
        if not isinstance(feed, dict) or not feed.get("enabled", True):
            continue
        f_name = str(feed.get("name") or "").strip()
        base_url = str(feed.get("url") or "").strip()
        if not f_name or not base_url.startswith("https://"):
            continue
        lookback = int(feed.get("lookback_days") or 14)
        limit = int(feed.get("limit") or 100)
        since_day = (datetime.now(timezone.utc) - timedelta(days=lookback)).strftime("%Y-%m-%dT00:00:00.000")
        where_clause = f"start_date >= '{since_day}' AND type_of_notice_description like '%Solicitation%'"
        sep = "&" if "?" in base_url else "?"
        f_url = f"{base_url}{sep}{urllib.parse.urlencode({'$where': where_clause, '$order': 'start_date DESC', '$limit': str(limit)})}"
        f_vert = str(feed.get("vertical") or "a11y")
        f_kws = list(feed.get("keywords") or [])
        f_bonus = int(feed.get("weight_bonus") or 6)
        f_tmpl = str(feed.get("notice_url_template") or "https://a856-cityrecord.nyc.gov/RequestDetail/{id}")
        add_result(f_name, "lead", lambda u=f_url, n=f_name, v=f_vert, k=f_kws, b=f_bonus, tm=f_tmpl: (parse_socrata_nyc_notices(_http_get_json(u, timeout=timeout), n, v, cfg, bonus=b, keyword_filter=k or None, notice_url_template=tm), ""))

    global LAST_L15_STATS
    signals, filtered_counts = apply_filters_and_rank(all_raw, cfg)
    if enable_l15:
        signals, LAST_L15_STATS, l15_filtered = enrich_signals_l15(signals, cfg)
        for src, cnt in l15_filtered.items():
            filtered_counts[src] += cnt
        if LAST_L15_STATS.get("errors"):
            errors.append(f"l15_enrich:errors={LAST_L15_STATS['errors']}")
    else:
        LAST_L15_STATS = {"enriched": 0, "dropped": 0, "soft_p2": 0, "errors": 0}
    kept_counts = Counter(s["source"] for s in signals)
    for h in health_list:
        h["kept_count"] = kept_counts.get(h["source"], 0)
        h["filtered_count"] = filtered_counts.get(h["source"], 0)
    return signals, health_list, errors


def fetch_edge_counts(edge_url: str, bridge_token: str, hours: int = 24) -> dict[str, Any]:
    """Read aggregate telemetry counts only (never logs customer emails or PII)."""
    base = edge_url.rstrip("/")
    if not base or not bridge_token:
        return {"enabled": False}
    headers = {"Authorization": f"Bearer {bridge_token}"}
    out: dict[str, Any] = {"enabled": True, "hours": hours}
    try:
        ev = _http_get_json(f"{base}/api/bridge/events?hours={hours}&limit=20", headers=headers)
        rows = ev.get("events") or []
        out["hot_slugs_count"] = len(rows)
        out["a11y_wl_downloads"] = sum(int(r.get("a11y_wl_download") or 0) for r in rows)
        out["fb_pricing_clicks"] = sum(int(r.get("fb_pricing") or 0) for r in rows)
    except Exception as exc:
        out["events_error"] = type(exc).__name__
    try:
        ld = _http_get_json(f"{base}/api/bridge/leads?hours={hours}&limit=50", headers=headers)
        out["leads_24h"] = len(ld.get("leads") or [])
    except Exception as exc:
        out["leads_error"] = type(exc).__name__
    try:
        lg = _http_get_json(f"{base}/api/bridge/ledger?hours={hours}", headers=headers)
        summary = lg.get("summary") or {}
        out["jobs_24h"] = int(summary.get("jobs_count") or 0)
        out["credits_tx_24h"] = int(summary.get("credits_tx_count") or 0)
        out["credits_net_delta_24h"] = int(summary.get("credits_net_delta") or 0)
    except Exception as exc:
        out["ledger_error"] = type(exc).__name__
    return out


def build_ingest_payload(
    signals: list[dict[str, Any]],
    source_health: list[dict[str, Any]],
    edge: dict[str, Any],
    cfg: dict[str, Any],
    force_digest: bool = False,
) -> dict[str, Any]:
    th = cfg.get("thresholds") or {}
    payload: dict[str, Any] = {
        "signals": signals[:200],
        "source_health": source_health,
        "dispatch_notifications": True,
        "force_digest": force_digest,
        "digest_utc_hour_start": int(th.get("digest_utc_hour_start", 0)),
        "digest_utc_hour_end": int(th.get("digest_utc_hour_end", 2)),
    }
    if edge.get("enabled") and not edge.get("events_error") and not edge.get("leads_error") and not edge.get("ledger_error"):
        payload["edge_snapshot"] = {
            "leads_24h": int(edge.get("leads_24h") or 0),
            "a11y_wl_downloads": int(edge.get("a11y_wl_downloads") or 0),
            "credits_tx_24h": int(edge.get("credits_tx_24h") or 0),
            "jobs_24h": int(edge.get("jobs_24h") or 0),
            "credits_net_delta_24h": int(edge.get("credits_net_delta_24h") or 0),
        }
    return payload


def post_radar_ingest(edge_url: str, bridge_token: str, payload: dict[str, Any]) -> dict[str, Any]:
    url = f"{edge_url.rstrip('/')}/api/bridge/radar/ingest"
    status, data = _http_post_json(url, payload, headers={"Authorization": f"Bearer {bridge_token}"}, timeout=25)
    if status < 200 or status >= 300 or not data.get("ok"):
        raise RuntimeError(f"ingest failed status={status} err={data.get('error', 'unknown')}")
    return data


def build_direct_webhook_payload(webhook_url: str, report: dict[str, Any]) -> dict[str, Any]:
    leads = [x for x in report["signals"] if x["signal_type"] == "lead" and x["tier"] == "P0"][:5]
    lines = [
        f"24h Cloud Radar v2 ({report['generated_at']})",
        f"Leads: {report['lead_count']} | Intel: {report['intel_count']} | P0: {report['p0_count']}",
    ]
    edge = report.get("edge") or {}
    if edge.get("enabled"):
        lines.append(
            f"Edge 24h: leads={'ERR' if edge.get('leads_error') else edge.get('leads_24h', 0)}, "
            f"wl_dl={'ERR' if edge.get('events_error') else edge.get('a11y_wl_downloads', 0)}, "
            f"jobs={'ERR' if edge.get('ledger_error') else edge.get('jobs_24h', 0)}"
        )
    for item in leads:
        lines.append(f"[{item['score']}] {item['vertical']}/{item['source']} · {redact_pii(item['title'])[:60]} {item['url']}")
    text = "\n".join(lines)
    host = (urllib.parse.urlsplit(webhook_url).hostname or "").lower()
    if host in ("open.feishu.cn", "open.larksuite.com"):
        return {"msg_type": "text", "content": {"text": text}}
    if host in ("oapi.dingtalk.com", "qyapi.weixin.qq.com"):
        return {"msgtype": "text", "text": {"content": text}}
    return {"text": text}


def render_summary_md(report: dict[str, Any], cfg: dict[str, Any] | None = None) -> str:
    esc = (cfg or {}).get("escalation") or {}
    tac_min = int(esc.get("tactical_min_score", 80))
    tac_max = int(esc.get("tactical_max_items", 5))
    leads = [s for s in report["signals"] if s["signal_type"] == "lead"]
    intel = [s for s in report["signals"] if s["signal_type"] == "intel"]

    lines = [
        "# 24h Cloud Radar v2 Summary",
        "",
        f"- Run UTC: `{report['generated_at']}`",
        f"- Leads: **`{len(leads)}`** | Intel: **`{len(intel)}`** | P0: **`{report['p0_count']}`** | P1: **`{report['p1_count']}`** | Errors: `{len(report['errors'])}`",
    ]
    l15 = report.get("l15_stats") or {}
    if l15:
        lines.append(
            f"- L1.5 Enrichment: enriched=`{l15.get('enriched', 0)}` dropped=`{l15.get('dropped', 0)}` "
            f"soft_p2=`{l15.get('soft_p2', 0)}` errors=`{l15.get('errors', 0)}`"
        )
    ing = report.get("d1_ingest") or {}
    if ing:
        lines.append(
            f"- D1 Watermark: new=`{ing.get('inserted_new', '?')}` updated=`{ing.get('updated_existing', '?')}` "
            f"p0_pushed=`{ing.get('p0_pushed', False)}` digest_sent=`{ing.get('digest_sent', False)}` unhealthy=`{ing.get('unhealthy_sources', 0)}`"
        )
    edge = report.get("edge") or {}
    if edge.get("enabled"):
        ev_err = bool(edge.get("events_error"))
        ld_err = bool(edge.get("leads_error"))
        lg_err = bool(edge.get("ledger_error"))
        lines += [
            "",
            "## Edge Telemetry (24h counts only)",
            f"- Hot slugs: `{'ERR' if ev_err else edge.get('hot_slugs_count', '?')}` | WL downloads: `{'ERR' if ev_err else edge.get('a11y_wl_downloads', '?')}` | Pricing clicks: `{'ERR' if ev_err else edge.get('fb_pricing_clicks', '?')}`",
            f"- Intake leads: `{'ERR' if ld_err else edge.get('leads_24h', '?')}` | Self-check jobs: `{'ERR' if lg_err else edge.get('jobs_24h', '?')}` | Credit tx: `{'ERR' if lg_err else edge.get('credits_tx_24h', '?')}` (net `{'ERR' if lg_err else edge.get('credits_net_delta_24h', '?')}`)",
        ]

    lines += ["", "## Source Health", "| Source | Type | Status | Fetched | Kept | Filtered | Latency | Error |", "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for h in report.get("source_health") or []:
        status = "OK" if h.get("ok") else "FAIL"
        err = redact_pii(str(h.get("error") or ""))[:60]
        lines.append(
            f"| `{h['source']}` | {h['signal_type']} | {status} | {h['fetched_count']} | {h['kept_count']} | {h['filtered_count']} | {h['latency_ms']}ms | {err} |"
        )

    lines += ["", "## Lead Track (Top P0/P1)"]
    if not leads:
        lines.append("- No qualified buyer-intent leads in this window.")
    else:
        for s in leads[:15]:
            btxt = f"`{s['currency']} {s['budget_min']:.0f}-{s['budget_max']:.0f}` · " if s["budget_max"] > 0 else ""
            l15_meta = (s.get("meta") or {}).get("l15") if isinstance(s.get("meta"), dict) else None
            if isinstance(l15_meta, dict):
                ch_tag = str(l15_meta.get("contact_channel") or "")
                rep_tag = f"{int(l15_meta.get('replies') or 0)} rep"
                soft_tag = f" soft:{','.join(l15_meta.get('soft_reasons') or [])}" if l15_meta.get("soft_reasons") else ""
                l15_txt = f"`{ch_tag}` · `{rep_tag}{soft_tag}` · "
            else:
                l15_txt = ""
            lines.append(f"- `[{s['tier']}/{s['score']}]` **{s['vertical']}** (`{s['source']}`) · {s['title']} · {btxt}{l15_txt}`{s['bid_count']} bids` · {s['url']}")

    lines += ["", "## Intel Track (Regulatory / Stack / Market)"]
    if not intel:
        lines.append("- No notable regulatory/stack updates in this window.")
    else:
        for s in intel[:12]:
            lines.append(f"- `[{s['tier']}/{s['score']}]` **{s['vertical']}** (`{s['source']}`) · {s['title']} · {s['url']}")

    tactical = [s for s in report["signals"] if s["score"] >= tac_min][:tac_max]
    lines += ["", "## L2 Escalation: Local `deep-research` Tactical Queue"]
    if not tactical:
        lines.append("- None above tactical threshold this cycle.")
    else:
        for s in tactical:
            lines.append(f"- Verify `{s['signal_type']}` `[{s['score']}]` **{s['source']}**: {s['title']} — {s['url']}")

    v_counts = Counter(s["vertical"] for s in report["signals"])
    top_v = ", ".join(f"{k}:{v}" for k, v in v_counts.most_common(4)) or "none"
    bad_srcs = [h["source"] for h in (report.get("source_health") or []) if not h.get("ok")]
    lines += [
        "",
        "## L3 Escalation: Gemini App Deep Research Prompt",
        "```markdown",
        f"你是我的海外自由职业与 SaaS 情报分析员。当前云端雷达本轮命中垂类分布：{top_v}；异常信源：{', '.join(bad_srcs) or '无'}。",
        "请调研过去 30 天内高客单低竞争的公开信息渠道（RSS/Atom/免 Key API，跳过 403/反爬墙），覆盖 PDF 无障碍 (ADA/Section 508/WCAG)、文档自动化 (ACX/EPUB/OCR)、n8n/RevOps、短视频播客剪辑。",
        "输出 1 页结论并在文末严格附带以下 JSON 代码块以便本地脚本自动回灌：",
        "```",
        "```json radar-patch",
        '{"add_freelancer_queries":{},"add_hn_queries":[],"add_negative_keywords":[],"add_github_repos":[],"add_rss_sources":[],"disable_sources":[],"enable_sources":[],"adjust_thresholds":{}}',
        "```",
        "",
    ]
    return "\n".join(lines)


def _run_self_test() -> int:
    cfg = load_config()
    now_fixed = datetime(2026, 12, 31, 1, 0, 0, tzinfo=timezone.utc)
    recent_iso = "2026-12-30T20:00:00Z"

    # 1. Freelancer + PII redaction + dedup + bid cap
    fl = parse_freelancer_projects({
        "result": {"projects": [
            {"id": 101, "title": "ADA PDF 30p contact bob@city.gov +1-555-234-5678", "bid_stats": {"bid_count": 4}, "budget": {"minimum": 300, "maximum": 600}, "currency": {"code": "USD"}, "seo_url": "a11y-101"},
            {"id": 102, "title": "Crowded job", "bid_stats": {"bid_count": 25}, "budget": {"minimum": 500, "maximum": 900}, "currency": {"code": "USD"}, "seo_url": "a11y-102"},
            {"id": 103, "title": "Unpaid internship PDF help", "bid_stats": {"bid_count": 1}, "budget": {"minimum": 200, "maximum": 300}, "currency": {"code": "USD"}, "seo_url": "a11y-103"},
            {"id": 104, "title": "Low budget PDF fix", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 10, "maximum": 30}, "currency": {"code": "USD"}, "seo_url": "a11y-104"},
        ]}
    }, "a11y", "pdf accessibility", weight_bonus=4)

    # 2. HN Lead + Intel
    hn_l = parse_hn_algolia({"hits": [{"objectID": "99", "title": "Looking for video editor ($500 budget)", "created_at": recent_iso, "points": 3}]}, "hn_lead", "lead", "video", "video editor", bonus=6)
    hn_i = parse_hn_algolia({"hits": [{"objectID": "100", "title": "WCAG 2.2 PDF/UA Title II enforcement deadline", "url": "https://example.org/wcag?utm_source=hn", "created_at": recent_iso, "points": 42}]}, "hn_intel", "intel", "a11y", "WCAG", bonus=28)

    # 3. Remotive + Jobicy + RemoteOK
    rm = parse_remotive_jobs({"jobs": [{"title": "n8n Automation Engineer", "company_name": "Acme", "description": "Build workflow automation", "url": "https://remotive.com/j1", "category": "DevOps", "salary": "$500", "publication_date": recent_iso}]}, cfg, weight_bonus=4)
    jb = parse_jobicy_jobs({"jobs": [{"jobTitle": "Short Form Video Editor", "companyName": "ClipCo", "jobExcerpt": "Edit reels", "url": "https://jobicy.com/j2", "annualSalaryMax": 60000, "pubDate": recent_iso}]}, cfg, weight_bonus=3)
    rok = parse_remoteok_jobs([{"legal": "header"}, {"position": "Podcast Editor", "company": "PodInc", "tags": ["podcast"], "url": "https://remoteok.com/j3", "date": recent_iso}], cfg, weight_bonus=3)

    # 4. Federal Register + W3C WAI + GitHub Releases + Product Hunt + WWR RSS
    fr = parse_federal_register({"results": [{"title": "DOJ Title II ADA Web Accessibility Rule", "html_url": "https://www.federalregister.gov/d/1", "publication_date": "2026-12-29"}]}, "a11y", "ADA", authority_bonus=42)
    w3c_xml = """<rss><channel><item><title>WCAG Update</title><link>https://www.w3.org/WAI/u1</link><description>Standards update</description><pubDate>Tue, 29 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>"""
    w3c = parse_rss_or_atom(w3c_xml, "w3c_wai", "intel", "a11y", cfg, bonus=38)
    gh_atom = """<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>v1.30.5</title><link rel="alternate" href="https://github.com/veraPDF/veraPDF-library/releases/tag/v1.30.5"/><updated>2026-12-30T12:00:00Z</updated></entry></feed>"""
    gh = parse_github_releases_atom(gh_atom, "veraPDF/veraPDF-library")
    ph_xml = """<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>PDF Checker Pro</title><link rel="alternate" href="https://www.producthunt.com/posts/pdf-pro"/><summary>WCAG PDF automation</summary><updated>2026-12-30T15:00:00Z</updated></entry></feed>"""
    ph = parse_rss_or_atom(ph_xml, "product_hunt", "intel", "intel", cfg, bonus=24, keyword_filter=["pdf", "wcag"])
    wwr_xml = """<rss><channel><item><title>StudioX: Senior Video Editor</title><link>https://weworkremotely.com/r1</link><description>Remotion and short form</description></item></channel></rss>"""
    wwr = parse_rss_or_atom(wwr_xml, "weworkremotely", "lead", "video", cfg, bonus=3, match_lead_vertical=True)

    # Duplicate URL with utm stripped should dedup
    dup_i = parse_hn_algolia({"hits": [{"objectID": "101", "title": "WCAG 2.2 PDF/UA Title II enforcement deadline", "url": "https://example.org/wcag", "created_at": recent_iso, "points": 20}]}, "hn_intel", "intel", "a11y", "WCAG", bonus=28)

    signals, filt = apply_filters_and_rank(fl + hn_l + hn_i + dup_i + rm + jb + rok + fr + w3c + gh + ph + wwr, cfg, now_dt=now_fixed)
    assert filt["freelancer"] == 3, f"Expected 3 filtered freelancer items (bidcap+neg+lowbudget), got {filt}"
    assert any(s["source"] == "freelancer" and "[redacted-email]" in s["title"] and "[redacted-phone]" in s["title"] for s in signals)
    assert sum(1 for s in signals if s["source"] == "hn_intel") == 1, "Expected cross-URL utm dedup"
    assert any(s["source"] == "federal_register" and s["signal_type"] == "intel" and s["tier"] in ("P0", "P1") for s in signals)
    assert any(s["source"] == "github_releases" and "veraPDF/veraPDF-library" in s["title"] for s in signals)
    assert any(s["source"] == "remotive" and s["vertical"] == "b2bops" for s in signals)
    assert any(s["source"] == "weworkremotely" and s["vertical"] == "video" for s in signals)
    assert any(s["source"] == "product_hunt" for s in signals)

    report = {
        "generated_at": "2026-12-31T01:00:00Z",
        "signals": signals,
        "lead_count": sum(1 for s in signals if s["signal_type"] == "lead"),
        "intel_count": sum(1 for s in signals if s["signal_type"] == "intel"),
        "p0_count": sum(1 for s in signals if s["tier"] == "P0"),
        "p1_count": sum(1 for s in signals if s["tier"] == "P1"),
        "source_health": [
            {"source": "freelancer", "signal_type": "lead", "ok": True, "fetched_count": 4, "kept_count": 1, "filtered_count": 3, "error": "", "latency_ms": 120},
            {"source": "bad_src", "signal_type": "lead", "ok": False, "fetched_count": 0, "kept_count": 0, "filtered_count": 0, "error": "HTTPError 403", "latency_ms": 50},
        ],
        "errors": ["bad_src:HTTPError 403"],
        "edge": {"enabled": True, "hot_slugs_count": 1, "a11y_wl_downloads": 0, "fb_pricing_clicks": 0, "leads_error": "HTTPError", "jobs_24h": 2, "credits_tx_24h": 0, "credits_net_delta_24h": 0},
        "d1_ingest": {"inserted_new": len(signals), "updated_existing": 0, "p0_pushed": True, "digest_sent": True, "unhealthy_sources": 1},
    }
    md = render_summary_md(report, cfg)
    assert "Source Health" in md and "Lead Track" in md and "Intel Track" in md and "json radar-patch" in md
    assert "Intake leads: `ERR`" in md and "bob@city.gov" not in md
    ing_payload = build_ingest_payload(signals, report["source_health"], report["edge"], cfg, force_digest=False)
    assert "edge_snapshot" not in ing_payload  # Do not send partial ERR snapshot to reset watermark

    # 5. Regression tests for the 5 precision fixes
    reg_fl = parse_freelancer_projects({
        "result": {"projects": [
            {"id": 201, "title": "PDF OCR cleanup", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 600, "maximum": 1500}, "currency": {"code": "INR"}, "seo_url": "reg-201"},
            {"id": 202, "title": "Commission Sales Partner for College Software", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 500, "maximum": 900}, "currency": {"code": "USD"}, "seo_url": "reg-202"},
            {"id": 203, "title": "General business consulting", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 500, "maximum": 900}, "currency": {"code": "USD"}, "seo_url": "reg-203"},
        ]}
    }, "docfix", "pdf to excel ocr", weight_bonus=4)
    reg_kept, reg_filt = apply_filters_and_rank(reg_fl, cfg, now_dt=now_fixed)
    assert not reg_kept and reg_filt["freelancer"] == 3, f"Expected FX+neg+vertical gates to drop 3, got kept={reg_kept} filt={reg_filt}"

    reg_rok = parse_remoteok_jobs([
        {"legal": "header"},
        {"position": "Insider Threat Investigator", "company": "Robinhood", "tags": ["security"], "description": "Focus on micro-services and democracy workflows", "url": "https://remoteok.com/r-204", "date": recent_iso},
    ], cfg, weight_bonus=3)
    assert not reg_rok, f"Expected word-boundary check to block 'ocr' in micro/democracy, got {reg_rok}"

    reg_hn = parse_hn_algolia({"hits": [
        {"objectID": "301", "title": "Looking for video editor", "created_at": "2019-06-01T00:00:00Z", "points": 2},
        {"objectID": "302", "title": "Ask HN: Feedback on Flowtru ($10k MRR)", "created_at": recent_iso, "points": 5},
        {"objectID": "303", "title": "Ask HN: Who wants to be hired? (December 2026)", "created_at": recent_iso, "points": 5},
        {"objectID": "304", "title": "Need a video editor for $10k MRR SaaS", "created_at": recent_iso, "points": 2},
    ]}, "hn_lead", "lead", "video", "video editor", bonus=6)
    assert {r["url"].split("id=")[-1] for r in reg_hn} == {"301", "304"}, f"Expected 301 & 304 before date gate, got {reg_hn}"
    reg_hn_by_id = {r["url"].split("id=")[-1]: r for r in reg_hn}
    assert reg_hn_by_id["304"]["budget_max"] == 0.0, f"Expected no false budget on 304, got {reg_hn_by_id['304']}"
    reg_hn_kept, reg_hn_filt = apply_filters_and_rank(reg_hn, cfg, now_dt=now_fixed)
    assert len(reg_hn_kept) == 1 and reg_hn_kept[0]["url"].endswith("id=304") and reg_hn_filt["hn_lead"] == 1, f"Expected 2019 hn_lead filtered, got {reg_hn_kept} {reg_hn_filt}"

    reg_fr = parse_federal_register({"results": [
        {"title": "NHTSA Workshop on Aftermarket Modifications and ADAS Performance", "html_url": "https://www.federalregister.gov/d/401", "abstract": "Reasonable accommodation available.", "publication_date": "2026-12-07"},
        {"title": "Sunshine Act Meeting Notice", "html_url": "https://www.federalregister.gov/d/402", "abstract": "ADA accessible venue.", "publication_date": "2026-12-15"},
        {"title": "DOJ Nondiscrimination on the Basis of Disability: Accessibility of Web Information and Services (Title II)", "html_url": "https://www.federalregister.gov/d/403", "abstract": "WCAG 2.1 AA compliance deadline.", "publication_date": "2026-12-29"},
    ]}, "a11y", "ADA Title II", authority_bonus=42)
    assert len(reg_fr) == 1 and reg_fr[0]["url"].endswith("/403"), f"Expected only genuine Title II FR doc, got {reg_fr}"

    # 6. Regression tests for OCDS + Socrata connectors and noise guards
    reg_ocds = parse_ocds_releases({"releases": [
        {"id": "uuid-abc-12345", "ocid": "ocds-1", "date": recent_iso, "tender": {"title": "WCAG PDF Remediation Services", "description": "Accessible PDF tagging", "status": "active", "value": {"amount": 1, "currency": "GBP"}, "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
        {"id": "uuid-old-99999", "ocid": "ocds-2", "date": recent_iso, "tender": {"title": "WCAG Audit Completed", "status": "complete", "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
        {"id": "uuid-exp-88888", "ocid": "ocds-3", "date": recent_iso, "tender": {"title": "WCAG Expired Tender", "status": "active", "tenderPeriod": {"endDate": "2026-12-01T17:00:00Z"}}},
        {"id": "uuid-irrel-777", "ocid": "ocds-4", "date": recent_iso, "tender": {"title": "Grounds Maintenance", "status": "active", "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
    ]}, "uk_contracts_finder_ocds", "a11y", cfg, bonus=6, keyword_filter=["wcag", "pdf"], notice_url_template="https://www.contractsfinder.service.gov.uk/Notice/{id}", strip_seq_suffix=True, now_dt=now_fixed)
    assert len(reg_ocds) == 1 and reg_ocds[0]["url"].endswith("/Notice/uuid-abc") and reg_ocds[0]["budget_max"] == 0.0, f"Unexpected OCDS result: {reg_ocds}"

    reg_soc = parse_socrata_nyc_notices([
        {"request_id": "20261230001", "type_of_notice_description": "Solicitation", "short_title": "PDF Accessibility & WCAG Remediation Services", "agency_name": "DoITT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230002", "type_of_notice_description": "Public Hearings", "short_title": "PDF Accessibility Hearing", "agency_name": "DoITT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230003", "type_of_notice_description": "Solicitation", "short_title": "Retrofit of Signalized Intersections Accessible Pedestrian Signals", "agency_name": "DOT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230004", "type_of_notice_description": "Solicitation", "short_title": "Video Captioning Services", "agency_name": "DCAS", "start_date": "2026-12-01T00:00:00.000", "end_date": "2026-12-10T00:00:00.000"},
    ], "nyc_city_record_socrata", "a11y", cfg, bonus=6, keyword_filter=["accessibility", "wcag", "pdf", "captioning"], now_dt=now_fixed)
    assert len(reg_soc) == 1 and reg_soc[0]["url"].endswith("/RequestDetail/20261230001"), f"Unexpected Socrata result: {reg_soc}"

    reg_noise, reg_noise_filt = apply_filters_and_rank([
        {"signal_type": "lead", "source": "freelancer", "vertical": "b2bops", "title": "Commission-Only B2B ERP Sales Representative", "url": "https://example.com/1", "budget_min": 150, "budget_max": 750, "currency": "USD"},
        {"signal_type": "lead", "source": "make_community_hire_help", "vertical": "b2bops", "title": "AI Lead Capture — White-Label Friendly", "snippet": "I'm an AI automation specialist", "url": "https://example.com/2", "published_at": recent_iso},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "Jobs Category Guidelines: Posting and Applying", "url": "https://example.com/3", "published_at": recent_iso},
    ], cfg, now_dt=now_fixed)
    assert not reg_noise and sum(reg_noise_filt.values()) == 3, f"Expected 3 noisy items blocked, got kept={reg_noise} filt={reg_noise_filt}"

    # 7. Regression tests for L1.5 Discourse enrichment & layered filtering (zero PII)
    mock_topics = {
        "https://community.n8n.io/t/336010.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-14T01:08:53Z",
            "post_stream": {"posts": [{"cooked": "<p>Phase 1 fixed price ($200-$300) Docker + n8n audit microservice.</p>"}]},
        },
        "https://community.n8n.io/t/340912.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-28T01:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>I bring in international B2B clients (US/UK/AU) and need white-label project work.</p>"}]},
        },
        "https://community.n8n.io/t/341078.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-28T02:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>I'm based in France building an AI automation agency. Fixed price per project.</p>"}]},
        },
        "https://community.n8n.io/t/341358.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-28T03:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Paid pilot. Email botproof@muse.ai to apply.</p>"}]},
        },
        "https://community.make.com/t/118999.json": {
            "posts_count": 35, "closed": True, "archived": False, "pinned": False, "created_at": "2026-11-02T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Fixed-fee per build $300-$900.</p>"}]},
        },
        "https://community.n8n.io/t/337469.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-17T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Halo @Sash, saya mencoba mengirim DM terkait lowongan Anda.</p>"}]},
        },
        "https://community.n8n.io/t/334241.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-07T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Location: Remote Employment Type: Full-Time, Entry-Level</p>"}]},
        },
        "https://community.n8n.io/t/339879.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-24T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Location: Central, Hong Kong Flexible Hybrid (must be Hong Kong-based)</p>"}]},
        },
        "https://community.make.com/t/124168.json": {
            "posts_count": 1, "closed": False, "archived": False, "pinned": False, "created_at": "2026-12-30T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Compensation: Initially commission-based. U.S.-based individuals preferred.</p>"}]},
        },
        "https://community.make.com/t/124428.json": {
            "posts_count": 2, "closed": False, "archived": False, "pinned": False, "created_at": "2026-12-30T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>We are hiring two part-time contractors based in Vietnam.</p>"}]},
        },
        "https://community.n8n.io/t/340599.json": {
            "posts_count": 1, "closed": True, "archived": False, "pinned": False, "created_at": "2026-12-26T00:00:00Z",
            "post_stream": {"posts": [{"cooked": "<p>Contractor to build workflows in n8n for local SMBs.</p>"}]},
        },
    }
    l15_candidates = [
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "[Hiring] Docker + Self-Hosted n8n Audit Microservice", "url": "https://community.n8n.io/t/docker-audit/336010", "score": 74, "tier": "P1", "budget_min": 200, "budget_max": 300, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "[HIRING] Remote n8n Automation Builder for US/UK/AU Service Businesses", "url": "https://community.n8n.io/t/us-uk-au/340912", "score": 77, "tier": "P1", "budget_min": 150, "budget_max": 300, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "[HIRING] AI Automation Developer — Long-Term Collaboration (Remote)", "url": "https://community.n8n.io/t/france-agency/341078", "score": 67, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "Hiring 10 agent owners for a paid pilot: EUR 45 research packs", "url": "https://community.n8n.io/t/botproof/341358", "score": 67, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "make_community_hire_help", "vertical": "b2bops", "title": "Looking for Make.com contractors for ongoing project work", "url": "https://community.make.com/t/make-contractors/118999", "score": 82, "tier": "P1", "budget_min": 300, "budget_max": 900, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "Application for Phase 1 Docker, self-hosted n8n and Playwright audit", "url": "https://community.n8n.io/t/app/337469", "score": 74, "tier": "P1", "budget_min": 200, "budget_max": 300, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "HIRING - AI Product Associate for Paid Ads Academy", "url": "https://community.n8n.io/t/paid-ads/334241", "score": 82, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "[Hiring][Hong Kong / Hybrid] Corporate Operations Manager", "url": "https://community.n8n.io/t/hk/339879", "score": 82, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "make_community_hire_help", "vertical": "b2bops", "title": "AI Video Production & Automation Specialist", "url": "https://community.make.com/t/startup/124168", "score": 70, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "make_community_hire_help", "vertical": "b2bops", "title": "Hiring in Vietnam: two remote contracts", "url": "https://community.make.com/t/vietnam/124428", "score": 74, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "[Hiring] AI Automation Specialist (contract, remote in BC, Canada)", "url": "https://community.n8n.io/t/bc/340599", "score": 67, "tier": "P1", "budget_min": 0, "budget_max": 0, "currency": "USD", "bid_count": 0, "meta": {}},
    ]
    enriched, l15_st, l15_filt = enrich_signals_l15(
        l15_candidates,
        cfg,
        fetcher=lambda u, _t: mock_topics[u],
        now_dt=now_fixed,
    )
    by_id = {s["url"].rsplit("/", 1)[-1]: s for s in enriched}
    assert set(by_id) == {"336010", "340912", "341078", "341358", "124428", "340599"}, f"Unexpected L1.5 kept set: {sorted(by_id)}"
    assert l15_st["dropped"] == 5 and l15_st["soft_p2"] == 2 and l15_st["enriched"] == 11, f"Bad L1.5 stats: {l15_st}"
    assert sum(l15_filt.values()) == 5
    for gid in ("336010", "340912", "341078"):
        assert by_id[gid]["tier"] == "P1" and by_id[gid]["meta"]["l15"]["verdict"] == "KEEP", f"Golden lead {gid} harmed: {by_id[gid]}"
    assert by_id["336010"]["meta"]["l15"]["contact_channel"] == "dm"
    assert by_id["341358"]["meta"]["l15"]["has_email"] is True and by_id["341358"]["meta"]["l15"]["contact_channel"] == "email"
    for sid in ("124428", "340599"):
        assert by_id[sid]["tier"] == "P2" and by_id[sid]["score"] < 65 and "geo_lock" in by_id[sid]["meta"]["l15"]["soft_reasons"], f"Expected soft geo_lock P2 for {sid}: {by_id[sid]}"
    # Zero PII leak in enriched meta or rendered summary
    assert "botproof@muse.ai" not in json.dumps(enriched)
    assert "botproof@muse.ai" not in render_summary_md({**report, "signals": enriched, "l15_stats": l15_st}, cfg)

    print(f"CLOUD_RADAR_V2_SELF_TEST_PASS (signals={len(signals)}, filtered={sum(filt.values())}, l15_drop={l15_st['dropped']}, l15_soft={l15_st['soft_p2']})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="24h config-driven multi-source Lead & Intel radar")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    ap.add_argument("--policy", default=str(DEFAULT_POLICY_PATH))
    ap.add_argument("--out-json", default="radar_report.json")
    ap.add_argument("--out-md", default="radar_summary.md")
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--force-digest", action="store_true")
    ap.add_argument("--no-l15", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        if args.config != str(DEFAULT_CONFIG_PATH):
            load_config(Path(args.config))
        if args.policy and Path(args.policy).exists():
            json.loads(Path(args.policy).read_text(encoding="utf-8"))
        return _run_self_test()

    cfg = apply_policy_overrides(load_config(Path(args.config)), Path(args.policy) if args.policy else None)
    run_timeout = int(cfg.get("_policy_radar_timeout_sec") or 12)
    signals, source_health, errors = scan_all_sources(cfg, timeout=run_timeout, enable_l15=not args.no_l15)
    l15_stats = dict(LAST_L15_STATS)
    edge_url = os.getenv("EDGE_API_URL", "").strip()
    bridge_token = os.getenv("BRIDGE_TOKEN", "").strip()
    edge = fetch_edge_counts(edge_url, bridge_token, hours=args.hours)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signals": signals,
        "lead_count": sum(1 for s in signals if s["signal_type"] == "lead"),
        "intel_count": sum(1 for s in signals if s["signal_type"] == "intel"),
        "p0_count": sum(1 for s in signals if s["tier"] == "P0"),
        "p1_count": sum(1 for s in signals if s["tier"] == "P1"),
        "source_health": source_health,
        "errors": errors,
        "edge": edge,
        "l15_stats": l15_stats,
    }

    ok_sources = sum(1 for h in source_health if h.get("ok"))
    exit_code = 0
    if source_health and ok_sources == 0:
        print(f"FATAL: all enabled radar sources failed ({len(source_health)}/{len(source_health)})", file=sys.stderr)
        exit_code = 2
    elif edge_url and bridge_token:
        try:
            payload = build_ingest_payload(signals, source_health, edge, cfg, force_digest=args.force_digest)
            ing_res = post_radar_ingest(edge_url, bridge_token, payload)
            report["d1_ingest"] = ing_res
            print(
                f"d1_ingest=ok new={ing_res.get('inserted_new', 0)} updated={ing_res.get('updated_existing', 0)} "
                f"p0_pushed={ing_res.get('p0_pushed', False)} digest_sent={ing_res.get('digest_sent', False)}"
            )
            if ing_res.get("p0_push_error") or ing_res.get("digest_error"):
                print("ERROR: Worker webhook notification delivery failed", file=sys.stderr)
                exit_code = 3
        except Exception as exc:
            report["d1_ingest_error"] = f"{type(exc).__name__}: {str(exc)[:140]}"
            print(f"ERROR: D1 radar ingest failed: {report['d1_ingest_error']}", file=sys.stderr)
            exit_code = 3
    else:
        webhook = os.getenv("ALERT_WEBHOOK_URL", "").strip()
        if webhook.startswith("https://") and report["p0_count"] > 0:
            try:
                status, _ = _http_post_json(webhook, build_direct_webhook_payload(webhook, report), timeout=10)
                print(f"direct_webhook_status={status}")
                if status < 200 or status >= 300:
                    exit_code = 3
            except Exception as exc:
                print(f"ERROR: direct webhook failed: {type(exc).__name__}", file=sys.stderr)
                exit_code = 3

    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_summary_md(report, cfg), encoding="utf-8")
    print(
        f"sources_ok={ok_sources}/{len(source_health)} leads={report['lead_count']} "
        f"intel={report['intel_count']} p0={report['p0_count']} p1={report['p1_count']} errors={len(errors)}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
