"""Layer 3: Hard Filters, Explainable Weighted Scorecard, Tier Routing & SNR Metrics."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .http_utils import budget_to_usd, contains_keyword, match_vertical, parse_iso_utc
from .normalize import (
    apply_incremental_cursors,
    deduplicate_signals,
    normalize_raw_signal,
    strip_internal_fields,
)

ROUTE_BY_TIER: dict[str, str] = {
    "P0": "immediate_push",
    "P1": "daily_digest",
    "P2": "archive_only",
}


def route_for_tier(tier: str) -> str:
    return ROUTE_BY_TIER.get(str(tier or "P2").upper(), "archive_only")


def compute_bayesian_source_overrides(
    feedback_stats: dict[str, dict[str, Any]] | None,
    *,
    min_n: int = 10,
    prior_a: float = 2.0,
    prior_b: float = 8.0,
    max_abs_delta: int = 6,
) -> dict[str, int]:
    """Compute bounded [-6, +6] source|vertical score deltas via Beta(2,8) shrinkage (n >= 10 only)."""
    if not isinstance(feedback_stats, dict) or not feedback_stats:
        return {}
    prior_total = max(0.01, float(prior_a) + float(prior_b))
    prior_mean = float(prior_a) / prior_total
    cap = max(1, int(max_abs_delta))
    overrides: dict[str, int] = {}
    for key, rec in feedback_stats.items():
        if not isinstance(rec, dict):
            continue
        won = max(0, int(rec.get("won") or 0))
        contacted = max(0, int(rec.get("contacted") or 0))
        dismissed = max(0, int(rec.get("dismissed") or 0))
        n = won + contacted + dismissed
        if n < int(min_n):
            continue
        pos = min(float(n), won * 1.0 + contacted * 0.35)
        post_mean = (float(prior_a) + pos) / (prior_total + n)
        diff = post_mean - prior_mean
        if diff >= 0:
            raw_delta = (diff / 0.35) * cap
        else:
            raw_delta = (diff / max(0.05, prior_mean)) * cap
        delta = max(-cap, min(cap, int(round(raw_delta))))
        if delta != 0:
            overrides[str(key)] = delta
    return overrides


def score_signal_with_breakdown(
    item: dict[str, Any],
    cfg: dict[str, Any],
    now_dt: datetime | None = None,
) -> tuple[int, str, dict[str, int]]:
    """Compute bounded [0..100] score, P0/P1/P2 tier, and transparent component breakdown."""
    now = now_dt or datetime.now(timezone.utc)
    th = cfg.get("thresholds") or {}
    vbw = cfg.get("vertical_base_weight") or {}
    sig_type = str(item.get("signal_type") or "lead")
    vertical = str(item.get("vertical") or "intel")
    title_l = str(item.get("title") or "").lower()
    meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}

    fresh_bonus = 0
    pub_dt = parse_iso_utc(str(item.get("published_at") or ""))
    if pub_dt is not None:
        age_h = (now - pub_dt).total_seconds() / 3600.0
        if age_h <= 24:
            fresh_bonus = 10
        elif age_h <= 72:
            fresh_bonus = 6
        elif age_h <= 168:
            fresh_bonus = 3

    cross_sources = meta.get("also_seen_in") if isinstance(meta.get("also_seen_in"), list) else []
    cross_bonus = min(6, len(cross_sources) * 3)

    if sig_type == "intel":
        base = int(vbw.get(vertical, vbw.get("intel", 16)))
        authority = int(item.get("_authority_bonus") or 24)
        impact_kws = cfg.get("intel_impact_keywords") or []
        hits = sum(1 for kw in impact_kws if contains_keyword(title_l, kw))
        impact = min(24, hits * 8)
        raw_score = base + authority + impact + fresh_bonus + cross_bonus
        score = min(100, max(0, raw_score))
        breakdown = {
            "base": base,
            "authority": authority,
            "impact": impact,
            "freshness": fresh_bonus,
            "cross_source": cross_bonus,
        }
        intel_p0 = int(th.get("intel_p0_min_score", 92))
        p1_min = int(th.get("p1_min_score", 65))
        tier = "P0" if score >= intel_p0 else ("P1" if score >= p1_min else "P2")
        return score, tier, breakdown

    # Lead scoring
    base = int(vbw.get(vertical, 12))
    source_bonus = int(item.get("_weight_bonus") or 0)
    bid_count = int(item.get("bid_count") or 0)
    if item.get("source") == "freelancer" or bid_count > 0:
        if bid_count <= 5:
            comp_pts = 36
        elif bid_count <= 12:
            comp_pts = 28
        elif bid_count <= 18:
            comp_pts = 18
        else:
            comp_pts = 8
    else:
        comp_pts = 26  # Non-auction direct posts have lower bidding crowding

    cur = str(item.get("currency") or "USD").upper()
    b_min = budget_to_usd(float(item.get("budget_min") or 0), cur)
    b_max = budget_to_usd(float(item.get("budget_max") or item.get("budget_min") or 0), cur)
    est = (b_min + b_max) / 2.0 if b_max > 0 else b_min
    if est >= 500:
        budget_pts = 32
    elif est >= 200:
        budget_pts = 24
    elif est >= 80:
        budget_pts = 16
    elif est >= 30:
        budget_pts = 8
    else:
        budget_pts = 14  # Unlisted B2B/remote budgets should not auto-collapse to P2

    # Direct email detected inline (before PII stripping) gives a small actionability lift
    actionability = 3 if meta.get("inline_email_detected") else 0

    # Empirical Bayes feedback bonus from D1 labeled outcomes (source|vertical, n>=10, [-6..+6])
    overrides = cfg.get("_source_weight_overrides") if isinstance(cfg.get("_source_weight_overrides"), dict) else {}
    ov_key = f"{item.get('source') or 'unknown'}|{vertical}"
    fb_delta = max(-6, min(6, int(overrides.get(ov_key) or 0)))

    raw_score = base + source_bonus + comp_pts + budget_pts + fresh_bonus + cross_bonus + actionability + fb_delta
    score = min(100, max(0, raw_score))
    breakdown = {
        "base": base,
        "source_bonus": source_bonus,
        "competition": comp_pts,
        "budget": budget_pts,
        "freshness": fresh_bonus,
        "cross_source": cross_bonus,
        "actionability": actionability,
    }
    if fb_delta != 0:
        breakdown["feedback_bonus"] = fb_delta
    p0_min = int(th.get("p0_min_score", 85))
    p1_min = int(th.get("p1_min_score", 65))
    tier = "P0" if score >= p0_min else ("P1" if score >= p1_min else "P2")
    return score, tier, breakdown


def score_signal(item: dict[str, Any], cfg: dict[str, Any], now_dt: datetime | None = None) -> tuple[int, str]:
    """Backward-compatible wrapper returning (score, tier)."""
    score, tier, _ = score_signal_with_breakdown(item, cfg, now_dt=now_dt)
    return score, tier


def filter_score_and_route(
    raw_items: list[dict[str, Any]],
    cfg: dict[str, Any],
    *,
    now_dt: datetime | None = None,
    cursors: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], Counter[str], dict[str, Any]]:
    """Run Layer 2 (normalize + cursor + cross-source dedup) & Layer 3 (hard filter + score + route)."""
    th = cfg.get("thresholds") or {}
    max_bids = int(th.get("max_bids_cap", 25))
    min_budgets = cfg.get("min_budget_usd_by_vertical") or {}
    neg_kws = [str(k).lower() for k in (cfg.get("negative_keywords") or []) if str(k).strip()]
    hn_lookback_days = int(((cfg.get("sources") or {}).get("hn_lead") or {}).get("lookback_days") or 14)
    now_ref = now_dt or datetime.now(timezone.utc)

    filtered_by_source: Counter[str] = Counter()
    drop_reasons: Counter[str] = Counter()
    normalized: list[dict[str, Any]] = []

    for raw in raw_items:
        src = str((raw or {}).get("source") or "unknown") if isinstance(raw, dict) else "unknown"
        norm = normalize_raw_signal(raw) if isinstance(raw, dict) else None
        if norm is None:
            filtered_by_source[src] += 1
            drop_reasons["missing_title_or_url"] += 1
            continue
        normalized.append(norm)

    # Incremental cursor pass (skips strictly-older intel duplicates if cursors supplied)
    after_cursor, cursor_skipped, next_cursors = apply_incremental_cursors(
        normalized, cursors=cursors, now_dt=now_ref
    )
    for src, cnt in cursor_skipped.items():
        filtered_by_source[src] += cnt
        drop_reasons["cursor_older"] += cnt

    # Hard quality filters before cross-source dedup so noisy items never shadow clean ones
    passed_hard: list[dict[str, Any]] = []
    for sig in after_cursor:
        source = sig["source"]
        sig_type = sig["signal_type"]
        vertical = sig["vertical"]
        blob_l = f"{sig['title']} {sig.get('snippet', '')}".lower()

        if any(contains_keyword(blob_l, nk) for nk in neg_kws):
            filtered_by_source[source] += 1
            drop_reasons["negative_keyword"] += 1
            continue

        if sig_type == "lead" and sig["bid_count"] >= max_bids:
            filtered_by_source[source] += 1
            drop_reasons["bid_cap"] += 1
            continue

        min_req = float(min_budgets.get(vertical) or 0)
        b_max_usd = budget_to_usd(sig["budget_max"], sig["currency"])
        if sig_type == "lead" and sig["budget_max"] > 0 and min_req > 0 and (b_max_usd == 0.0 or b_max_usd < min_req):
            filtered_by_source[source] += 1
            drop_reasons["low_budget_or_fx"] += 1
            continue

        if source == "freelancer":
            vkws = (cfg.get("vertical_match_keywords") or {}).get(vertical) or []
            if vkws and not any(contains_keyword(blob_l, kw) for kw in vkws):
                filtered_by_source[source] += 1
                drop_reasons["vertical_mismatch"] += 1
                continue

        if source == "hn_lead":
            pub_dt = parse_iso_utc(sig["published_at"])
            if pub_dt is None or (now_ref - pub_dt).total_seconds() > hn_lookback_days * 86400:
                filtered_by_source[source] += 1
                drop_reasons["hn_stale_or_no_ts"] += 1
                continue
            if not match_vertical(blob_l, cfg, fallback=""):
                filtered_by_source[source] += 1
                drop_reasons["vertical_mismatch"] += 1
                continue

        passed_hard.append(sig)

    # Cross-source deduplication (URL + normalized title + stripped listing prefix)
    deduped, dup_by_source = deduplicate_signals(passed_hard)
    for src, cnt in dup_by_source.items():
        filtered_by_source[src] += cnt
        drop_reasons["duplicate"] += cnt

    # Explainable scoring & routing
    kept: list[dict[str, Any]] = []
    for sig in deduped:
        score, tier, breakdown = score_signal_with_breakdown(sig, cfg, now_dt=now_ref)
        sig["score"] = score
        sig["tier"] = tier
        sig["route"] = route_for_tier(tier)
        meta = dict(sig.get("meta") or {})
        meta["score_breakdown"] = breakdown
        sig["meta"] = meta
        kept.append(strip_internal_fields(sig))

    tier_rank = {"P0": 3, "P1": 2, "P2": 1}
    kept.sort(key=lambda r: (tier_rank.get(r["tier"], 0), r["score"], -r["bid_count"], r["budget_max"]), reverse=True)

    diagnostics = {
        "raw_count": len(raw_items),
        "normalized_count": len(normalized),
        "after_cursor_count": len(after_cursor),
        "after_hard_filter_count": len(passed_hard),
        "after_dedup_count": len(kept),
        "drop_reasons": dict(drop_reasons),
        "next_cursors": next_cursors,
    }
    return kept, filtered_by_source, diagnostics


def apply_filters_and_rank(
    raw_items: list[dict[str, Any]],
    cfg: dict[str, Any],
    now_dt: datetime | None = None,
) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Backward-compatible wrapper returning (kept_signals, filtered_by_source)."""
    kept, filtered_by_source, _ = filter_score_and_route(raw_items, cfg, now_dt=now_dt)
    return kept, filtered_by_source
