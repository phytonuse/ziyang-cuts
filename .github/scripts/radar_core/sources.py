"""Layer 1: Ingestion / Sources — Connectors, Pull/Push Envelope, Circuit Breaker & Concurrent Runner."""

from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import time
from typing import Any, Callable
import urllib.parse
import xml.etree.ElementTree as ET

from .http_utils import (
    contains_keyword,
    http_get_json,
    http_get_text,
    match_vertical,
    parse_budget_usd,
    parse_iso_utc,
    parse_timestamp_iso,
)
from .normalize import clean_text, redact_pii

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

DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 3
DEFAULT_CIRCUIT_COOLDOWN_HOURS = 12.0


@dataclass(frozen=True, slots=True)
class ConnectorSpec:
    """Declarative source connector unit for concurrent, isolated execution."""

    name: str
    signal_type: str  # "lead" | "intel"
    source_category: str  # "buyer_intent" | "tender_open_data" | "regulatory_intel" | "stack_intel" | "market_intel"
    runner: Callable[[], tuple[list[dict[str, Any]], str]]


# ---------------- Pure Parsers (deterministic unit-testable) ----------------


def parse_freelancer_projects(
    data: dict[str, Any],
    vertical: str,
    query: str,
    weight_bonus: int = 0,
) -> list[dict[str, Any]]:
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
            "source_category": "buyer_intent",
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


def parse_hn_algolia(
    data: dict[str, Any],
    source: str,
    signal_type: str,
    vertical: str,
    query: str,
    bonus: int = 0,
) -> list[dict[str, Any]]:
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
            "source_category": "buyer_intent" if signal_type == "lead" else "market_intel",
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
            "meta": {
                "points": int(hit.get("points") or 0),
                "comments": int(hit.get("num_comments") or 0),
                "hn_url": hn_url,
            },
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
            "source_category": "buyer_intent",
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
            "source_category": "buyer_intent",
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
            "source_category": "buyer_intent",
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
            "source_category": "buyer_intent" if signal_type == "lead" else "market_intel",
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


def parse_federal_register(
    data: dict[str, Any],
    vertical: str,
    term: str,
    authority_bonus: int = 42,
) -> list[dict[str, Any]]:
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
            "source_category": "regulatory_intel",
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


def parse_github_releases_atom(
    xml_text: str,
    repo: str,
    vertical: str = "intel",
    authority_bonus: int = 32,
) -> list[dict[str, Any]]:
    rows = parse_rss_or_atom(xml_text, "github_releases", "intel", vertical, {}, bonus=authority_bonus)
    for r in rows[:3]:
        if repo.lower() not in r["title"].lower():
            r["title"] = f"{repo} {r['title']}"
        r["query"] = repo
        r["source_category"] = "stack_intel"
        r["meta"] = {"repo": repo}
    return rows[:3]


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
            end_dt = parse_iso_utc(end_iso)
            if end_dt is not None and end_dt < now_ref:
                continue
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
            "source_category": "tender_open_data",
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
            end_dt = parse_iso_utc(end_iso)
            if end_dt is not None and end_dt < now_ref:
                continue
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
            "source_category": "tender_open_data",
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


# ---------------- Push Envelope & Per-Source Circuit Breaker ----------------


def build_push_signal_envelope(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tag externally pushed webhook/event items so they enter the exact same Layer 2-5 pipeline."""
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append({**item, "ingest_mode": "push"})
    return out


def evaluate_circuit_breaker(
    source: str,
    prev_health: dict[str, dict[str, Any]] | None,
    *,
    now_dt: datetime | None = None,
    failure_threshold: int = DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
    cooldown_hours: float = DEFAULT_CIRCUIT_COOLDOWN_HOURS,
) -> tuple[str, str]:
    """Decide whether a source runs normally (CLOSED), skips (SKIP_OPEN), or probes (HALF_OPEN_PROBE)."""
    if not prev_health or source not in prev_health:
        return "CLOSED", ""
    rec = prev_health[source]
    if not isinstance(rec, dict):
        return "CLOSED", ""
    status = str(rec.get("status") or "OK").upper()
    failures = int(rec.get("consecutive_failures") or 0)
    if status != "CIRCUIT_OPEN" and failures < failure_threshold:
        return "CLOSED", ""

    now_ref = now_dt or datetime.now(timezone.utc)
    last_run_dt = parse_iso_utc(str(rec.get("last_run_at") or ""))
    if last_run_dt is None:
        return "HALF_OPEN_PROBE", ""

    elapsed_h = max(0.0, (now_ref - last_run_dt).total_seconds() / 3600.0)
    if elapsed_h < cooldown_hours:
        rem = round(max(0.1, cooldown_hours - elapsed_h), 1)
        prev_err = str(rec.get("last_error") or "consecutive_failures")[:80]
        return "SKIP_OPEN", f"circuit_open({failures}x, cooldown {rem}h rem): {prev_err}"
    return "HALF_OPEN_PROBE", ""


# ---------------- Declarative Connector Registry & Concurrent Runner ----------------


def build_connector_specs(cfg: dict[str, Any], timeout: int = 12) -> list[ConnectorSpec]:
    """Compile enabled config entries into uniform ConnectorSpec items."""
    sources_cfg = cfg.get("sources") or {}
    specs: list[ConnectorSpec] = []

    fl = sources_cfg.get("freelancer") or {}
    if fl.get("enabled"):
        def _fl() -> tuple[list[dict[str, Any]], str]:
            out, errs = [], []
            for vertical, qs in (fl.get("queries") or {}).items():
                for q in qs:
                    params = urllib.parse.urlencode({"query": q, "limit": "10", "compact": "true", "project_types[]": "fixed"})
                    url = f"https://www.freelancer.com/api/projects/0.1/projects/active/?{params}"
                    try:
                        out.extend(parse_freelancer_projects(http_get_json(url, timeout=timeout), vertical, q, int(fl.get("weight_bonus") or 0)))
                    except Exception as exc:
                        errs.append(f"{vertical}/{q}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("freelancer", "lead", "buyer_intent", _fl))

    hnl = sources_cfg.get("hn_lead") or {}
    if hnl.get("enabled"):
        def _hnl() -> tuple[list[dict[str, Any]], str]:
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
                    out.extend(parse_hn_algolia(http_get_json(url, timeout=timeout), "hn_lead", "lead", v, q, int(hnl.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{v}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("hn_lead", "lead", "buyer_intent", _hnl))

    rm = sources_cfg.get("remotive") or {}
    if rm.get("enabled"):
        def _rm() -> tuple[list[dict[str, Any]], str]:
            out, errs = [], []
            for kw in rm.get("search_terms") or []:
                url = f"https://remotive.com/api/remote-jobs?search={urllib.parse.quote(kw)}&limit=15"
                try:
                    out.extend(parse_remotive_jobs(http_get_json(url, timeout=timeout), cfg, int(rm.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{kw}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("remotive", "lead", "buyer_intent", _rm))

    jb = sources_cfg.get("jobicy") or {}
    if jb.get("enabled"):
        def _jb() -> tuple[list[dict[str, Any]], str]:
            out, errs = [], []
            for tag in jb.get("tags") or []:
                url = f"https://jobicy.com/api/v2/remote-jobs?count=25&tag={urllib.parse.quote(tag)}"
                try:
                    out.extend(parse_jobicy_jobs(http_get_json(url, timeout=timeout), cfg, int(jb.get("weight_bonus") or 0)))
                except Exception as exc:
                    errs.append(f"{tag}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("jobicy", "lead", "buyer_intent", _jb))

    rok = sources_cfg.get("remoteok") or {}
    if rok.get("enabled"):
        rok_url = str(rok.get("url") or "https://remoteok.com/api")
        rok_bonus = int(rok.get("weight_bonus") or 0)
        specs.append(ConnectorSpec(
            "remoteok", "lead", "buyer_intent",
            lambda u=rok_url, b=rok_bonus: (parse_remoteok_jobs(http_get_json(u, timeout=timeout), cfg, b), ""),
        ))

    wwr = sources_cfg.get("weworkremotely") or {}
    if wwr.get("enabled"):
        wwr_url = str(wwr.get("url") or "https://weworkremotely.com/remote-jobs.rss")
        wwr_bonus = int(wwr.get("weight_bonus") or 0)
        specs.append(ConnectorSpec(
            "weworkremotely", "lead", "buyer_intent",
            lambda u=wwr_url, b=wwr_bonus: (
                parse_rss_or_atom(http_get_text(u, timeout=timeout), "weworkremotely", "lead", "video", cfg, bonus=b, match_lead_vertical=True),
                "",
            ),
        ))

    fr = sources_cfg.get("federal_register") or {}
    if fr.get("enabled"):
        def _fr() -> tuple[list[dict[str, Any]], str]:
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
                    out.extend(parse_federal_register(http_get_json(url, timeout=timeout), str(fr.get("vertical") or "a11y"), term, int(fr.get("authority_bonus") or 42)))
                except Exception as exc:
                    errs.append(f"{term}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("federal_register", "intel", "regulatory_intel", _fr))

    w3c = sources_cfg.get("w3c_wai") or {}
    if w3c.get("enabled"):
        w3c_url = str(w3c.get("url") or "https://www.w3.org/WAI/feed.xml")
        w3c_vert = str(w3c.get("vertical") or "a11y")
        w3c_bonus = int(w3c.get("authority_bonus") or 38)
        specs.append(ConnectorSpec(
            "w3c_wai", "intel", "regulatory_intel",
            lambda u=w3c_url, v=w3c_vert, b=w3c_bonus: (
                parse_rss_or_atom(http_get_text(u, timeout=timeout), "w3c_wai", "intel", v, cfg, bonus=b)[:8],
                "",
            ),
        ))

    ghr = sources_cfg.get("github_releases") or {}
    if ghr.get("enabled"):
        def _ghr() -> tuple[list[dict[str, Any]], str]:
            out, errs = [], []
            for repo in ghr.get("repos") or []:
                url = f"https://github.com/{repo}/releases.atom"
                try:
                    out.extend(parse_github_releases_atom(http_get_text(url, timeout=timeout), repo, str(ghr.get("vertical") or "intel"), int(ghr.get("authority_bonus") or 32)))
                except Exception as exc:
                    errs.append(f"{repo}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("github_releases", "intel", "stack_intel", _ghr))

    hni = sources_cfg.get("hn_intel") or {}
    if hni.get("enabled"):
        def _hni() -> tuple[list[dict[str, Any]], str]:
            out, errs = [], []
            min_pts = int(hni.get("min_points") or 15)
            for q in hni.get("queries") or []:
                params = urllib.parse.urlencode({"query": q, "tags": "story", "numericFilters": f"points>={min_pts}", "hitsPerPage": "5"})
                url = f"https://hn.algolia.com/api/v1/search_by_date?{params}"
                try:
                    v = match_vertical(q, cfg, fallback=str(hni.get("vertical") or "intel"))
                    out.extend(parse_hn_algolia(http_get_json(url, timeout=timeout), "hn_intel", "intel", v, q, int(hni.get("authority_bonus") or 28)))
                except Exception as exc:
                    errs.append(f"{q}:{type(exc).__name__}")
            return out, "; ".join(errs[:4]) if errs and not out else ""
        specs.append(ConnectorSpec("hn_intel", "intel", "market_intel", _hni))

    ph = sources_cfg.get("product_hunt") or {}
    if ph.get("enabled"):
        ph_url = str(ph.get("url") or "https://www.producthunt.com/feed")
        ph_vert = str(ph.get("vertical") or "intel")
        ph_bonus = int(ph.get("authority_bonus") or 24)
        ph_kws = list(ph.get("keywords") or [])
        specs.append(ConnectorSpec(
            "product_hunt", "intel", "market_intel",
            lambda u=ph_url, v=ph_vert, b=ph_bonus, k=ph_kws: (
                parse_rss_or_atom(http_get_text(u, timeout=timeout), "product_hunt", "intel", v, cfg, bonus=b, keyword_filter=k),
                "",
            ),
        ))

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
        # Keep custom_rss lead default weight_bonus=6 (verified scoring calibration)
        f_bonus = int(feed.get("weight_bonus") or 6) if f_type == "lead" else int(feed.get("authority_bonus") or 26)
        f_cat = "buyer_intent" if f_type == "lead" else "market_intel"
        specs.append(ConnectorSpec(
            f_name, f_type, f_cat,
            lambda u=f_url, n=f_name, t=f_type, v=f_vert, k=f_kws, b=f_bonus: (
                parse_rss_or_atom(http_get_text(u, timeout=timeout), n, t, v, cfg, bonus=b, keyword_filter=k or None, match_lead_vertical=(t == "lead" and not k)),
                "",
            ),
        ))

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
        specs.append(ConnectorSpec(
            f_name, "lead", "tender_open_data",
            lambda u=f_url, n=f_name, v=f_vert, k=f_kws, b=f_bonus, tm=f_tmpl, st=f_strip: (
                parse_ocds_releases(http_get_json(u, timeout=timeout), n, v, cfg, bonus=b, keyword_filter=k or None, notice_url_template=tm, strip_seq_suffix=st),
                "",
            ),
        ))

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
        specs.append(ConnectorSpec(
            f_name, "lead", "tender_open_data",
            lambda u=f_url, n=f_name, v=f_vert, k=f_kws, b=f_bonus, tm=f_tmpl: (
                parse_socrata_nyc_notices(http_get_json(u, timeout=timeout), n, v, cfg, bonus=b, keyword_filter=k or None, notice_url_template=tm),
                "",
            ),
        ))

    return specs


def execute_connector(
    spec: ConnectorSpec,
    *,
    prev_health: dict[str, dict[str, Any]] | None = None,
    now_dt: datetime | None = None,
    failure_threshold: int = DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
    cooldown_hours: float = DEFAULT_CIRCUIT_COOLDOWN_HOURS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run one connector with per-source circuit breaker and graceful degradation."""
    decision, skip_reason = evaluate_circuit_breaker(
        spec.name,
        prev_health,
        now_dt=now_dt,
        failure_threshold=failure_threshold,
        cooldown_hours=cooldown_hours,
    )
    if decision == "SKIP_OPEN":
        return [], {
            "source": spec.name,
            "signal_type": spec.signal_type,
            "source_category": spec.source_category,
            "ok": False,
            "skipped_by_circuit": True,
            "circuit_state": "CIRCUIT_SKIPPED",
            "fetched_count": 0,
            "kept_count": 0,
            "filtered_count": 0,
            "error": redact_pii(skip_reason)[:140],
            "latency_ms": 0,
        }

    t0 = time.monotonic()
    try:
        items, partial_err = spec.runner()
        dt = int((time.monotonic() - t0) * 1000)
        ok = len(items) > 0 or not partial_err
        circuit_state = (
            "HALF_OPEN_RECOVERED" if (decision == "HALF_OPEN_PROBE" and ok)
            else ("DEGRADED" if not ok else "CLOSED")
        )
        return items, {
            "source": spec.name,
            "signal_type": spec.signal_type,
            "source_category": spec.source_category,
            "ok": ok,
            "skipped_by_circuit": False,
            "circuit_state": circuit_state,
            "fetched_count": len(items),
            "kept_count": 0,
            "filtered_count": 0,
            "error": redact_pii(partial_err or "")[:140],
            "latency_ms": dt,
        }
    except Exception as exc:
        dt = int((time.monotonic() - t0) * 1000)
        return [], {
            "source": spec.name,
            "signal_type": spec.signal_type,
            "source_category": spec.source_category,
            "ok": False,
            "skipped_by_circuit": False,
            "circuit_state": "CIRCUIT_OPEN" if decision == "HALF_OPEN_PROBE" else "DEGRADED",
            "fetched_count": 0,
            "kept_count": 0,
            "filtered_count": 0,
            "error": redact_pii(f"{type(exc).__name__}: {str(exc)[:120]}")[:140],
            "latency_ms": dt,
        }


def collect_all_sources(
    cfg: dict[str, Any],
    *,
    timeout: int = 12,
    prev_health: dict[str, dict[str, Any]] | None = None,
    max_workers: int = 6,
    now_dt: datetime | None = None,
    specs_override: list[ConnectorSpec] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Run all enabled connectors concurrently while preserving deterministic source ordering."""
    cb_cfg = cfg.get("circuit_breaker") if isinstance(cfg.get("circuit_breaker"), dict) else {}
    fail_threshold = int(cb_cfg.get("failure_threshold") or DEFAULT_CIRCUIT_FAILURE_THRESHOLD)
    cooldown_h = float(cb_cfg.get("cooldown_hours") or DEFAULT_CIRCUIT_COOLDOWN_HOURS)
    specs = specs_override if specs_override is not None else build_connector_specs(cfg, timeout=timeout)

    if not specs:
        return [], [], []

    workers = max(1, min(max_workers, len(specs)))
    results_by_idx: dict[int, tuple[list[dict[str, Any]], dict[str, Any]]] = {}

    if workers == 1:
        for idx, spec in enumerate(specs):
            results_by_idx[idx] = execute_connector(
                spec,
                prev_health=prev_health,
                now_dt=now_dt,
                failure_threshold=fail_threshold,
                cooldown_hours=cooldown_h,
            )
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            fut_map = {
                pool.submit(
                    execute_connector,
                    spec,
                    prev_health=prev_health,
                    now_dt=now_dt,
                    failure_threshold=fail_threshold,
                    cooldown_hours=cooldown_h,
                ): idx
                for idx, spec in enumerate(specs)
            }
            for fut in concurrent.futures.as_completed(fut_map):
                idx = fut_map[fut]
                spec = specs[idx]
                try:
                    results_by_idx[idx] = fut.result()
                except Exception as exc:
                    results_by_idx[idx] = ([], {
                        "source": spec.name,
                        "signal_type": spec.signal_type,
                        "source_category": spec.source_category,
                        "ok": False,
                        "skipped_by_circuit": False,
                        "circuit_state": "DEGRADED",
                        "fetched_count": 0,
                        "kept_count": 0,
                        "filtered_count": 0,
                        "error": redact_pii(f"{type(exc).__name__}: {str(exc)[:120]}")[:140],
                        "latency_ms": 0,
                    })

    all_raw: list[dict[str, Any]] = []
    health_list: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx in range(len(specs)):
        items, health = results_by_idx[idx]
        all_raw.extend(items)
        health_list.append(health)
        if not health["ok"] and not health.get("skipped_by_circuit") and health.get("error"):
            errors.append(f"{health['source']}:{health['error']}")

    return all_raw, health_list, errors
