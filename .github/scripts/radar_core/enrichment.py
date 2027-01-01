"""Layer 4: Pluggable Signal Enrichment (Discourse L1.5 + Contact Channel) & L2/L3 Escalation."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import html
import re
from typing import Any
import urllib.parse

from .http_utils import contains_keyword, http_get_json, parse_iso_utc, parse_timestamp_iso
from .normalize import TAG_RE, WS_RE, has_external_email
from .scoring import route_for_tier

DISCOURSE_TOPIC_PATH_RE = re.compile(r"^/t/(?:[^/]+/)?(\d+)(?:/\d+)?/?$")
L15_FORM_URL_RE = re.compile(
    r"(?:forms\.gle|docs\.google\.com/forms|typeform\.com|airtable\.com/(?:app|shr|pag)|"
    r"tally\.so|jotform\.com|calendly\.com|cal\.com|notion\.site|fillout\.com|"
    r"paperform\.co|greenhouse\.io|lever\.co|ashbyhq\.com|workable\.com)",
    re.I,
)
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
# Match ONLY applicant/contractor geo restrictions, not client markets or poster self-location.
L15_GEOLOCK_RE = re.compile(
    r"(?:\b(?:hiring|recruiting)\s+in\s+(?:US|U\.S\.|USA|UK|EU|Canada|Vietnam|India|Philippines|Europe|Australia|Hong\s+Kong|Singapore|Germany|France|Brazil|Mexico|[A-Z][a-z]+)\b"
    r"|\bremote\s+in\s+[A-Z][A-Za-z.]+(?:,\s*[A-Z][A-Za-z.]+)?\b"
    r"|\b(?:must\s+be|need\s+to\s+be|should\s+be)\s+(?:located\s+in|based\s+in|in)\s+(?:the\s+)?(?:US|U\.S\.|USA|United\s+States|UK|United\s+Kingdom|Canada|Hong\s+Kong|Vietnam|Australia|Europe|EU|[A-Z][a-z]+)\b"
    r"|\b(?:must\s+be|candidates?|applicants?|contractors?|freelancers?|developers?|individuals?)\s+(?:who\s+are\s+)?(?:US|U\.S\.|USA|UK|EU|Canada|Hong\s+Kong|Vietnam|Australia|[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)-based\b"
    r"|\b(?:contractors?|freelancers?|candidates?|applicants?|developers?)\s+based\s+in\s+[A-Z]"
    r"|\b(?:US|U\.S\.|USA|UK|EU|Canada|Canadian|Australian|local)\s+(?:residents?|citizens?)\s+only\b"
    r"|\b(?:authorized|eligible)\s+to\s+work\s+in\s+(?:the\s+)?(?:US|U\.S\.|USA|UK|Canada|EU|Australia)\b)",
)

SOURCE_DEFAULT_CHANNEL: dict[str, str] = {
    "freelancer": "marketplace_bid",
    "hn_lead": "thread",
    "remotive": "job_apply",
    "jobicy": "job_apply",
    "remoteok": "job_apply",
    "weworkremotely": "job_apply",
    "wordpress_jobs": "job_apply",
    "n8n_community_jobs": "dm",
    "make_community_hire_help": "reply_or_dm",
    "la_county_open_bids": "tender_portal",
    "eib_procurements": "tender_portal",
    "uk_contracts_finder_ocds": "tender_portal",
    "uk_find_a_tender_ocds": "tender_portal",
    "nyc_city_record_socrata": "tender_portal",
}

CHANNEL_ALIAS_MAP: dict[str, str] = {
    "forum_dm": "dm",
}


def _normalize_channel_name(raw: str) -> str:
    ch = str(raw or "web").strip().lower()
    return CHANNEL_ALIAS_MAP.get(ch, ch)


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

    # Discourse posts_count includes the OP; reply count is strictly posts_count - 1
    posts_count = max(1, int(topic_json.get("posts_count") or 1))
    replies = max(0, posts_count - 1)
    closed = bool(topic_json.get("closed"))
    archived = bool(topic_json.get("archived"))
    pinned = bool(topic_json.get("pinned") or topic_json.get("pinned_globally"))
    created_iso = parse_timestamp_iso(topic_json.get("created_at") or "")
    age_days: float | None = None
    if created_iso:
        cdt = parse_iso_utc(created_iso)
        if cdt is not None:
            age_days = max(0.0, (now_ref - cdt).total_seconds() / 86400.0)

    posts = ((topic_json.get("post_stream") or {}).get("posts")) or []
    p0 = posts[0] if posts and isinstance(posts[0], dict) else {}
    cooked = str(p0.get("cooked") or "")
    plain_raw = WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", cooked))).strip()
    plain_l = plain_raw.lower()
    combined = f"{title} {plain_raw}"

    has_email = has_external_email(plain_raw)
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

    verdict = "DROP" if hard_reasons else ("SOFT_P2" if soft_reasons else "KEEP")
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
    fetch_fn = fetcher or (lambda u, t: http_get_json(u, timeout=t))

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
        meta["contact_channel"] = res["contact_channel"]
        updated = {**sig, "meta": meta, "bid_count": max(int(sig.get("bid_count") or 0), int(res["replies"]))}

        if res["verdict"] == "DROP":
            stats["dropped"] += 1
            l15_filtered[str(sig.get("source") or "unknown")] += 1
            continue
        if res["verdict"] == "SOFT_P2":
            new_score = min(max(0, int(sig.get("score") or 0) - 15), max(0, p1_min - 1))
            updated["score"] = new_score
            updated["tier"] = "P2"
            updated["route"] = route_for_tier("P2")
            stats["soft_p2"] += 1
            out.append(updated)
            continue

        # KEEP: defer channel gating/boosting to apply_channel_gate_and_boost (single source of truth)
        new_score = int(sig.get("score") or 0)
        updated["score"] = new_score
        updated["tier"] = "P0" if new_score >= p0_min else ("P1" if new_score >= p1_min else "P2")
        updated["route"] = route_for_tier(updated["tier"])
        out.append(updated)

    tier_rank = {"P0": 3, "P1": 2, "P2": 1}
    out.sort(key=lambda r: (tier_rank.get(r["tier"], 0), r["score"], -r["bid_count"], r["budget_max"]), reverse=True)
    return out, stats, l15_filtered


def annotate_contact_channel(signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """0-network enricher: ensure every lead carries a normalized `meta.contact_channel` tag."""
    out: list[dict[str, Any]] = []
    for sig in signals:
        if sig.get("signal_type") != "lead":
            out.append(sig)
            continue
        meta = dict(sig.get("meta") or {}) if isinstance(sig.get("meta"), dict) else {}
        if not meta.get("contact_channel"):
            l15 = meta.get("l15") if isinstance(meta.get("l15"), dict) else None
            if l15 and l15.get("contact_channel"):
                meta["contact_channel"] = str(l15["contact_channel"])
            elif meta.get("inline_email_detected"):
                meta["contact_channel"] = "email"
            elif L15_FORM_URL_RE.search(str(sig.get("url") or "")):
                meta["contact_channel"] = "form"
            else:
                meta["contact_channel"] = SOURCE_DEFAULT_CHANNEL.get(str(sig.get("source") or ""), "web")
        out.append({**sig, "meta": meta})
    return out


def apply_channel_gate_and_boost(
    signals: list[dict[str, Any]],
    cfg: dict[str, Any] | None = None,
    *,
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    """Gate-Then-Score: enforce reachability gates before applying high-conversion channel boosts."""
    now_ref = now_dt or datetime.now(timezone.utc)
    cfg_d = cfg or {}
    th = cfg_d.get("thresholds") or {}
    p0_min = int(th.get("p0_min_score", 85))
    p1_min = int(th.get("p1_min_score", 65))
    cp = cfg_d.get("channel_policy") if isinstance(cfg_d.get("channel_policy"), dict) else {}

    raw_blocked = cp.get("blocked_channels") if "blocked_channels" in cp else ["dm"]
    blocked_channels = {_normalize_channel_name(c) for c in (raw_blocked or []) if str(c).strip()}
    blocked_penalty = min(0, int(cp.get("blocked_penalty", -10)))
    blocked_tier_cap = str(cp.get("blocked_tier_cap") or "P1").strip().upper()
    if blocked_tier_cap not in ("P1", "P2"):
        blocked_tier_cap = "P1"

    email_bonus = max(0, int(cp.get("email_bonus", 8)))
    form_bonus = max(0, int(cp.get("form_bonus", 6)))
    early_bid_bonus = max(0, int(cp.get("early_bid_bonus", 5)))
    early_bid_max = max(0, int(cp.get("early_bid_max_count", 3)))
    unlocked_fresh_h = max(0.0, float(cp.get("unlocked_forum_fresh_hours", 12)))
    unlocked_fresh_bonus = max(0, int(cp.get("unlocked_forum_fresh_bonus", 4)))

    out: list[dict[str, Any]] = []
    for sig in signals:
        if sig.get("signal_type") != "lead":
            out.append(sig)
            continue

        meta = dict(sig.get("meta") or {}) if isinstance(sig.get("meta"), dict) else {}
        l15 = meta.get("l15") if isinstance(meta.get("l15"), dict) else {}
        is_soft_p2 = l15.get("verdict") == "SOFT_P2"
        ch = _normalize_channel_name(str(meta.get("contact_channel") or "web"))
        meta["contact_channel"] = ch

        base_score = int(sig.get("score") or 0)
        bd = dict(meta.get("score_breakdown") or {}) if isinstance(meta.get("score_breakdown"), dict) else {}

        if ch in blocked_channels:
            new_score = max(0, min(100, base_score + blocked_penalty))
            bd["channel_gate"] = blocked_penalty
            meta["channel_gate"] = f"BLOCKED_CAP_{blocked_tier_cap}"
            tier = "P0" if new_score >= p0_min else ("P1" if new_score >= p1_min else "P2")
            if tier == "P0" and blocked_tier_cap == "P1":
                tier = "P1"
            elif blocked_tier_cap == "P2":
                tier = "P2"
        else:
            meta["channel_gate"] = "OPEN"
            delta = 0
            if ch == "email":
                # Avoid double-counting scoring.py's inline_email_detected actionability (+3)
                prior_act = max(0, int(bd.get("actionability") or 0))
                delta = max(0, email_bonus - prior_act)
            elif ch == "form":
                delta = form_bonus
            elif ch == "marketplace_bid" and 0 <= int(sig.get("bid_count") or 0) <= early_bid_max:
                delta = early_bid_bonus
            elif ch in ("dm", "reply_or_dm") and unlocked_fresh_bonus > 0:
                age_h: float | None = None
                pub_dt = parse_iso_utc(str(sig.get("published_at") or ""))
                if pub_dt is not None:
                    age_h = max(0.0, (now_ref - pub_dt).total_seconds() / 3600.0)
                elif isinstance(l15.get("age_days"), (int, float)):
                    age_h = max(0.0, float(l15["age_days"]) * 24.0)
                if age_h is not None and age_h <= unlocked_fresh_h:
                    delta = unlocked_fresh_bonus
            if delta > 0:
                bd["channel_boost"] = delta
            new_score = max(0, min(100, base_score + delta))
            tier = "P0" if new_score >= p0_min else ("P1" if new_score >= p1_min else "P2")

        if is_soft_p2:
            tier = "P2"
            new_score = min(new_score, max(0, p1_min - 1))

        meta["score_breakdown"] = bd
        updated = {**sig, "score": new_score, "tier": tier, "route": route_for_tier(tier), "meta": meta}
        out.append(updated)

    tier_rank = {"P0": 3, "P1": 2, "P2": 1}
    out.sort(key=lambda r: (tier_rank.get(r["tier"], 0), r["score"], -r["bid_count"], r["budget_max"]), reverse=True)
    return out


def run_enrichment_pipeline(
    signals: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    enable_l15: bool = True,
    fetcher=None,
    now_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int], Counter[str]]:
    """Run all configured enrichment stages in sequence (L1.5 Discourse -> channel tag -> Gate-Then-Score)."""
    if enable_l15:
        enriched, l15_stats, l15_filtered = enrich_signals_l15(signals, cfg, fetcher=fetcher, now_dt=now_dt)
    else:
        enriched = list(signals)
        l15_stats = {"enriched": 0, "dropped": 0, "soft_p2": 0, "errors": 0}
        l15_filtered = Counter()
    enriched = annotate_contact_channel(enriched)
    enriched = apply_channel_gate_and_boost(enriched, cfg, now_dt=now_dt)
    return enriched, l15_stats, l15_filtered


def build_escalation_plan(
    signals: list[dict[str, Any]],
    source_health: list[dict[str, Any]],
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build structured L2 tactical verification queue & L3 strategic Deep Research triggers."""
    esc = (cfg or {}).get("escalation") or {}
    tac_min = int(esc.get("tactical_min_score", 80))
    tac_max = int(esc.get("tactical_max_items", 5))
    cluster_min = int(esc.get("cluster_min_count", 2))

    tactical = [
        {
            "fingerprint": s.get("fingerprint", ""),
            "signal_type": s.get("signal_type", "lead"),
            "tier": s.get("tier", "P2"),
            "score": int(s.get("score") or 0),
            "vertical": s.get("vertical", "intel"),
            "source": s.get("source", "unknown"),
            "contact_channel": ((s.get("meta") or {}).get("contact_channel") if isinstance(s.get("meta"), dict) else "") or "",
            "title": s.get("title", ""),
            "url": s.get("url", ""),
        }
        for s in signals
        if int(s.get("score") or 0) >= tac_min
    ][:tac_max]

    vert_counts = Counter(str(s.get("vertical") or "intel") for s in signals)
    hot_clusters = [f"{k}:{v}" for k, v in vert_counts.most_common(5) if v >= cluster_min]

    unhealthy_sources = [
        str(h["source"]) for h in source_health
        if (not h.get("ok")) or h.get("circuit_state") in ("CIRCUIT_OPEN", "CIRCUIT_SKIPPED", "DEGRADED")
    ]
    zero_yield_sources = [
        str(h["source"]) for h in source_health
        if h.get("ok") and int(h.get("kept_count") or 0) == 0
    ]
    low_snr_sources = [
        str(h["source"]) for h in source_health
        if h.get("ok") and int(h.get("fetched_count") or 0) >= 5 and float(h.get("snr_pct") or 0.0) < 15.0
    ]

    return {
        "l2_tactical": tactical,
        "l3_triggers": {
            "hot_clusters": hot_clusters,
            "unhealthy_sources": unhealthy_sources,
            "zero_yield_sources": zero_yield_sources,
            "low_snr_sources": low_snr_sources,
        },
    }
