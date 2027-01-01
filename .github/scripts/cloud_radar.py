#!/usr/bin/env python3
"""Public 24h modular 5-layer Lead & Intel radar entrypoint (stdlib only).

Thin orchestrator over `radar_core/` preserving full CLI and module-import compatibility
for GitHub Actions (`radar-24h.yml`), `radar_feedback_sync.py`, and `tune_policy.py`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

# Ensure sibling `radar_core` package resolves when invoked from any working directory
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from radar_core import RADAR_CORE_VERSION
from radar_core.enrichment import (
    analyze_discourse_l15,
    annotate_contact_channel,
    apply_channel_gate_and_boost,
    build_escalation_plan,
    discourse_json_url,
    enrich_signals_l15,
    run_enrichment_pipeline,
)
from radar_core.http_utils import (
    FX_TO_USD,
    MAX_HTTP_BYTES,
    USER_AGENT,
    budget_to_usd,
    contains_keyword,
    http_get_bytes as _http_get_bytes,
    http_get_json as _http_get_json,
    http_get_text as _http_get_text,
    http_post_json as _http_post_json,
    match_vertical,
    parse_budget_usd,
    parse_timestamp_iso,
)
from radar_core.normalize import (
    CANONICAL_SCHEMA_VERSION,
    apply_incremental_cursors,
    clean_text,
    deduplicate_signals,
    make_fingerprint,
    normalize_cross_source_title_key,
    normalize_raw_signal,
    normalize_title_key,
    normalize_url_for_fp,
    redact_pii,
    sanitize_url_for_public,
)
from radar_core.observability import (
    build_daily_policy_and_prune_card,
    build_direct_webhook_payload,
    build_ingest_payload,
    build_observability_summary,
    fetch_edge_counts,
    fetch_edge_ledger_window,
    fetch_remote_radar_bundle,
    fetch_remote_radar_state,
    finalize_source_health,
    post_radar_ingest,
    render_summary_md,
)
from radar_core.scoring import (
    apply_filters_and_rank,
    compute_bayesian_source_overrides,
    filter_score_and_route,
    route_for_tier,
    score_signal,
    score_signal_with_breakdown,
)
from radar_core.sources import (
    ConnectorSpec,
    build_connector_specs,
    build_push_signal_envelope,
    collect_all_sources,
    evaluate_circuit_breaker,
    execute_connector,
    parse_federal_register,
    parse_freelancer_projects,
    parse_github_releases_atom,
    parse_hn_algolia,
    parse_jobicy_jobs,
    parse_ocds_releases,
    parse_remoteok_jobs,
    parse_remotive_jobs,
    parse_rss_or_atom,
    parse_socrata_nyc_notices,
)

DEFAULT_CONFIG_PATH = _SCRIPT_DIR / "radar_config.json"
DEFAULT_POLICY_PATH = _SCRIPT_DIR / "policy.json"

LAST_L15_STATS: dict[str, int] = {"enriched": 0, "dropped": 0, "soft_p2": 0, "errors": 0}
LAST_DIAGNOSTICS: dict[str, Any] = {}
LAST_OBSERVABILITY: dict[str, Any] = {}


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


def scan_all_sources(
    cfg: dict[str, Any],
    timeout: int = 12,
    enable_l15: bool = True,
    *,
    prev_health: dict[str, dict[str, Any]] | None = None,
    cursors: dict[str, str] | None = None,
    max_workers: int = 6,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Run all 5 layers end-to-end: Ingest -> Normalize/State -> Filter/Score/Route -> Enrich -> Observe."""
    global LAST_L15_STATS, LAST_DIAGNOSTICS, LAST_OBSERVABILITY
    t0 = time.monotonic()

    # Layer 1: Concurrent isolated ingestion with per-source circuit breaker
    all_raw, health_list, errors = collect_all_sources(
        cfg,
        timeout=timeout,
        prev_health=prev_health,
        max_workers=max_workers,
    )

    # Layer 2 & 3: Canonical normalize, incremental cursor, cross-source dedup, hard filter, score & route
    signals, filtered_counts, diagnostics = filter_score_and_route(
        all_raw,
        cfg,
        cursors=cursors,
    )

    # Layer 4: Pluggable enrichment (Discourse L1.5 + universal contact channel)
    signals, l15_stats, l15_filtered = run_enrichment_pipeline(
        signals,
        cfg,
        enable_l15=enable_l15,
    )
    for src, cnt in l15_filtered.items():
        filtered_counts[src] += cnt
    if l15_stats.get("errors"):
        errors.append(f"l15_enrich:errors={l15_stats['errors']}")

    # Layer 5: Finalize per-source SNR/health + run-level funnel observability
    health_list = finalize_source_health(health_list, signals, filtered_counts)
    total_ms = int((time.monotonic() - t0) * 1000)
    LAST_L15_STATS = dict(l15_stats)
    LAST_DIAGNOSTICS = diagnostics
    LAST_OBSERVABILITY = build_observability_summary(
        health_list, diagnostics, signals, l15_stats, total_duration_ms=total_ms
    )
    return signals, health_list, errors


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
    hn_i = parse_hn_algolia({"hits": [{"objectID": "100", "title": "WCAG 2.2 PDF/UA Title II enforcement deadline", "url": "https://example.org/wcag?utm_source=hn&token=secret123", "created_at": recent_iso, "points": 42}]}, "hn_intel", "intel", "a11y", "WCAG", bonus=28)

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

    # Duplicate URL with utm stripped should dedup; sensitive query param stripped
    dup_i = parse_hn_algolia({"hits": [{"objectID": "101", "title": "WCAG 2.2 PDF/UA Title II enforcement deadline", "url": "https://example.org/wcag", "created_at": recent_iso, "points": 20}]}, "hn_intel", "intel", "a11y", "WCAG", bonus=28)

    signals, filt, diag = filter_score_and_route(
        fl + hn_l + hn_i + dup_i + rm + jb + rok + fr + w3c + gh + ph + wwr, cfg, now_dt=now_fixed
    )
    signals = annotate_contact_channel(signals)
    assert filt["freelancer"] == 3, f"Expected 3 filtered freelancer items (bidcap+neg+lowbudget), got {filt}"
    fl_sig = next(s for s in signals if s["source"] == "freelancer")
    assert "[redacted-email]" in fl_sig["title"] and "[redacted-phone]" in fl_sig["title"]
    assert fl_sig["meta"]["contact_channel"] == "email" and fl_sig["meta"]["score_breakdown"]["actionability"] == 3
    assert fl_sig["route"] == route_for_tier(fl_sig["tier"])
    assert sum(1 for s in signals if s["source"] == "hn_intel") == 1, "Expected cross-URL utm dedup"
    assert all("token=secret123" not in s["url"] for s in signals), "Sensitive query param leaked"
    assert any(s["source"] == "federal_register" and s["signal_type"] == "intel" and s["tier"] in ("P0", "P1") for s in signals)
    assert any(s["source"] == "github_releases" and "veraPDF/veraPDF-library" in s["title"] for s in signals)
    assert any(s["source"] == "remotive" and s["vertical"] == "b2bops" and s["meta"]["contact_channel"] == "job_apply" for s in signals)
    assert any(s["source"] == "weworkremotely" and s["vertical"] == "video" for s in signals)
    assert any(s["source"] == "product_hunt" for s in signals)
    assert diag["drop_reasons"]["bid_cap"] == 1 and diag["drop_reasons"]["negative_keyword"] == 1 and diag["drop_reasons"]["low_budget_or_fx"] == 1

    # 5. Precision regressions (FX + word boundary + HN lookback + FR noise)
    reg_fl = parse_freelancer_projects({
        "result": {"projects": [
            {"id": 201, "title": "PDF OCR cleanup", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 600, "maximum": 1500}, "currency": {"code": "INR"}, "seo_url": "reg-201"},
            {"id": 202, "title": "Commission Sales Partner for College Software", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 500, "maximum": 900}, "currency": {"code": "USD"}, "seo_url": "reg-202"},
            {"id": 203, "title": "General business consulting", "bid_stats": {"bid_count": 2}, "budget": {"minimum": 500, "maximum": 900}, "currency": {"code": "USD"}, "seo_url": "reg-203"},
        ]}
    }, "docfix", "pdf to excel ocr", weight_bonus=4)
    reg_kept, reg_filt = apply_filters_and_rank(reg_fl, cfg, now_dt=now_fixed)
    assert not reg_kept and reg_filt["freelancer"] == 3

    reg_rok = parse_remoteok_jobs([
        {"legal": "header"},
        {"position": "Insider Threat Investigator", "company": "Robinhood", "tags": ["security"], "description": "Focus on micro-services and democracy workflows", "url": "https://remoteok.com/r-204", "date": recent_iso},
    ], cfg, weight_bonus=3)
    assert not reg_rok

    reg_hn = parse_hn_algolia({"hits": [
        {"objectID": "301", "title": "Looking for video editor", "created_at": "2019-06-01T00:00:00Z", "points": 2},
        {"objectID": "302", "title": "Ask HN: Feedback on Flowtru ($10k MRR)", "created_at": recent_iso, "points": 5},
        {"objectID": "303", "title": "Ask HN: Who wants to be hired? (December 2026)", "created_at": recent_iso, "points": 5},
        {"objectID": "304", "title": "Need a video editor for $10k MRR SaaS", "created_at": recent_iso, "points": 2},
    ]}, "hn_lead", "lead", "video", "video editor", bonus=6)
    assert {r["url"].split("id=")[-1] for r in reg_hn} == {"301", "304"}
    assert {r["url"].split("id=")[-1]: r for r in reg_hn}["304"]["budget_max"] == 0.0
    reg_hn_kept, reg_hn_filt = apply_filters_and_rank(reg_hn, cfg, now_dt=now_fixed)
    assert len(reg_hn_kept) == 1 and reg_hn_kept[0]["url"].endswith("id=304") and reg_hn_filt["hn_lead"] == 1

    reg_fr = parse_federal_register({"results": [
        {"title": "NHTSA Workshop on Aftermarket Modifications and ADAS Performance", "html_url": "https://www.federalregister.gov/d/401", "abstract": "Reasonable accommodation available.", "publication_date": "2026-12-07"},
        {"title": "Sunshine Act Meeting Notice", "html_url": "https://www.federalregister.gov/d/402", "abstract": "ADA accessible venue.", "publication_date": "2026-12-15"},
        {"title": "DOJ Nondiscrimination on the Basis of Disability: Accessibility of Web Information and Services (Title II)", "html_url": "https://www.federalregister.gov/d/403", "abstract": "WCAG 2.1 AA compliance deadline.", "publication_date": "2026-12-29"},
    ]}, "a11y", "ADA Title II", authority_bonus=42)
    assert len(reg_fr) == 1 and reg_fr[0]["url"].endswith("/403")

    # 6. OCDS + Socrata + noise guards
    reg_ocds = parse_ocds_releases({"releases": [
        {"id": "uuid-abc-12345", "ocid": "ocds-1", "date": recent_iso, "tender": {"title": "WCAG PDF Remediation Services", "description": "Accessible PDF tagging", "status": "active", "value": {"amount": 1, "currency": "GBP"}, "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
        {"id": "uuid-old-99999", "ocid": "ocds-2", "date": recent_iso, "tender": {"title": "WCAG Audit Completed", "status": "complete", "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
        {"id": "uuid-exp-88888", "ocid": "ocds-3", "date": recent_iso, "tender": {"title": "WCAG Expired Tender", "status": "active", "tenderPeriod": {"endDate": "2026-12-01T17:00:00Z"}}},
        {"id": "uuid-irrel-777", "ocid": "ocds-4", "date": recent_iso, "tender": {"title": "Grounds Maintenance", "status": "active", "tenderPeriod": {"endDate": "2027-01-15T17:00:00Z"}}},
    ]}, "uk_contracts_finder_ocds", "a11y", cfg, bonus=6, keyword_filter=["wcag", "pdf"], notice_url_template="https://www.contractsfinder.service.gov.uk/Notice/{id}", strip_seq_suffix=True, now_dt=now_fixed)
    assert len(reg_ocds) == 1 and reg_ocds[0]["url"].endswith("/Notice/uuid-abc") and reg_ocds[0]["budget_max"] == 0.0

    reg_soc = parse_socrata_nyc_notices([
        {"request_id": "20261230001", "type_of_notice_description": "Solicitation", "short_title": "PDF Accessibility & WCAG Remediation Services", "agency_name": "DoITT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230002", "type_of_notice_description": "Public Hearings", "short_title": "PDF Accessibility Hearing", "agency_name": "DoITT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230003", "type_of_notice_description": "Solicitation", "short_title": "Retrofit of Signalized Intersections Accessible Pedestrian Signals", "agency_name": "DOT", "start_date": "2026-12-30T00:00:00.000", "end_date": "2027-01-20T00:00:00.000"},
        {"request_id": "20261230004", "type_of_notice_description": "Solicitation", "short_title": "Video Captioning Services", "agency_name": "DCAS", "start_date": "2026-12-01T00:00:00.000", "end_date": "2026-12-10T00:00:00.000"},
    ], "nyc_city_record_socrata", "a11y", cfg, bonus=6, keyword_filter=["accessibility", "wcag", "pdf", "captioning"], now_dt=now_fixed)
    assert len(reg_soc) == 1 and reg_soc[0]["url"].endswith("/RequestDetail/20261230001")

    reg_noise, reg_noise_filt = apply_filters_and_rank([
        {"signal_type": "lead", "source": "freelancer", "vertical": "b2bops", "title": "Commission-Only B2B ERP Sales Representative", "url": "https://example.com/1", "budget_min": 150, "budget_max": 750, "currency": "USD"},
        {"signal_type": "lead", "source": "make_community_hire_help", "vertical": "b2bops", "title": "AI Lead Capture — White-Label Friendly", "snippet": "I'm an AI automation specialist", "url": "https://example.com/2", "published_at": recent_iso},
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "Jobs Category Guidelines: Posting and Applying", "url": "https://example.com/3", "published_at": recent_iso},
    ], cfg, now_dt=now_fixed)
    assert not reg_noise and sum(reg_noise_filt.values()) == 3

    # 7. L1.5 Discourse enrichment & layered filtering (zero PII)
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
    enriched, l15_st, l15_filt = run_enrichment_pipeline(
        l15_candidates, cfg, enable_l15=True, fetcher=lambda u, _t: mock_topics[u], now_dt=now_fixed
    )
    by_id = {s["url"].rsplit("/", 1)[-1]: s for s in enriched}
    assert set(by_id) == {"336010", "340912", "341078", "341358", "124428", "340599"}
    assert l15_st["dropped"] == 5 and l15_st["soft_p2"] == 2 and l15_st["enriched"] == 11
    assert sum(l15_filt.values()) == 5
    for gid in ("336010", "340912", "341078"):
        assert by_id[gid]["meta"]["l15"]["verdict"] == "KEEP"
        assert by_id[gid]["meta"]["channel_gate"] == "BLOCKED_CAP_P1"
    assert by_id["336010"]["meta"]["l15"]["contact_channel"] == "dm" and by_id["336010"]["score"] == 64
    assert by_id["340912"]["tier"] == "P1" and by_id["340912"]["score"] == 67
    assert by_id["341358"]["meta"]["l15"]["has_email"] is True and by_id["341358"]["score"] == 75 and by_id["341358"]["meta"]["channel_gate"] == "OPEN"
    for sid in ("124428", "340599"):
        assert by_id[sid]["tier"] == "P2" and by_id[sid]["score"] < 65 and "geo_lock" in by_id[sid]["meta"]["l15"]["soft_reasons"]
    assert "botproof@muse.ai" not in json.dumps(enriched)

    # 7b. Gate-Then-Score high-conversion contract (blocked DM capped at P1; unlocked <12h DM boosted; direct email/form & early bid boosted)
    gts_inputs = annotate_contact_channel([
        {"signal_type": "lead", "source": "n8n_community_jobs", "vertical": "b2bops", "title": "High budget n8n", "url": "https://community.n8n.io/t/hb/901", "score": 95, "tier": "P0", "bid_count": 0, "budget_max": 500, "published_at": recent_iso, "meta": {}},
        {"signal_type": "lead", "source": "custom_rss", "vertical": "b2bops", "title": "Direct email lead", "url": "https://acme.com/j1", "score": 78, "tier": "P1", "bid_count": 0, "budget_max": 500, "published_at": recent_iso, "meta": {"inline_email_detected": True, "score_breakdown": {"actionability": 3}}},
        {"signal_type": "lead", "source": "custom_rss", "vertical": "b2bops", "title": "Direct form lead", "url": "https://forms.gle/abc123", "score": 79, "tier": "P1", "bid_count": 0, "budget_max": 400, "published_at": recent_iso, "meta": {}},
        {"signal_type": "lead", "source": "freelancer", "vertical": "a11y", "title": "Early bid PDF UA", "url": "https://freelancer.com/p/1", "score": 80, "tier": "P1", "bid_count": 2, "budget_max": 600, "published_at": recent_iso, "meta": {}},
        {"signal_type": "lead", "source": "freelancer", "vertical": "a11y", "title": "Late bid PDF UA", "url": "https://freelancer.com/p/2", "score": 80, "tier": "P1", "bid_count": 6, "budget_max": 600, "published_at": recent_iso, "meta": {}},
    ])
    gts_blocked = {s["url"]: s for s in apply_channel_gate_and_boost(gts_inputs, cfg, now_dt=now_fixed)}
    assert gts_blocked["https://community.n8n.io/t/hb/901"]["tier"] == "P1" and gts_blocked["https://community.n8n.io/t/hb/901"]["score"] == 85
    assert gts_blocked["https://community.n8n.io/t/hb/901"]["route"] == "daily_digest"
    assert gts_blocked["https://acme.com/j1"]["score"] == 83 and gts_blocked["https://acme.com/j1"]["meta"]["score_breakdown"]["channel_boost"] == 5
    assert gts_blocked["https://forms.gle/abc123"]["score"] == 85 and gts_blocked["https://forms.gle/abc123"]["tier"] == "P0"
    assert gts_blocked["https://freelancer.com/p/1"]["score"] == 85 and gts_blocked["https://freelancer.com/p/1"]["tier"] == "P0"
    assert gts_blocked["https://freelancer.com/p/2"]["score"] == 80 and gts_blocked["https://freelancer.com/p/2"]["tier"] == "P1"

    unlocked_cfg = json.loads(json.dumps(cfg))
    unlocked_cfg.setdefault("channel_policy", {})["blocked_channels"] = []
    gts_open = {s["url"]: s for s in apply_channel_gate_and_boost(gts_inputs, unlocked_cfg, now_dt=now_fixed)}
    assert gts_open["https://community.n8n.io/t/hb/901"]["tier"] == "P0" and gts_open["https://community.n8n.io/t/hb/901"]["score"] == 99
    assert gts_open["https://community.n8n.io/t/hb/901"]["meta"]["score_breakdown"]["channel_boost"] == 4

    # 7c. Empirical Bayes source|vertical dynamic overrides (n>=10, Beta(2,8), clamped [-6..+6])
    fb_overrides = compute_bayesian_source_overrides({
        "new_src|a11y": {"won": 3, "contacted": 0, "dismissed": 0},          # n=3 < 10 -> ignored
        "noisy_src|b2bops": {"won": 1, "contacted": 0, "dismissed": 19},     # n=20, 5% -> negative penalty
        "gold_src|a11y": {"won": 10, "contacted": 5, "dismissed": 5},        # n=20, strong -> positive lift
    })
    assert "new_src|a11y" not in fb_overrides, fb_overrides
    assert -6 <= fb_overrides["noisy_src|b2bops"] <= -1, fb_overrides
    assert 1 <= fb_overrides["gold_src|a11y"] <= 6, fb_overrides
    cfg_fb = json.loads(json.dumps(cfg))
    cfg_fb["_source_weight_overrides"] = fb_overrides
    sample_lead = {"signal_type": "lead", "source": "noisy_src", "vertical": "b2bops", "title": "n8n help", "url": "https://ex.com/1", "budget_min": 200, "budget_max": 200, "currency": "USD", "bid_count": 0, "published_at": recent_iso}
    s_base, _, _ = score_signal_with_breakdown(sample_lead, cfg, now_dt=now_fixed)
    s_pen, _, bd_pen = score_signal_with_breakdown(sample_lead, cfg_fb, now_dt=now_fixed)
    assert s_pen == s_base + fb_overrides["noisy_src|b2bops"] and bd_pen["feedback_bonus"] == fb_overrides["noisy_src|b2bops"]

    # 8. v3 Modular tests: Circuit Breaker (OPEN skip + HALF_OPEN recovery), Incremental Cursor, Cross-Source Dedup & Push Envelope
    prev_health = {
        "open_src": {"status": "CIRCUIT_OPEN", "consecutive_failures": 4, "last_run_at": "2026-12-30T22:00:00Z", "last_error": "HTTP 503"},
        "stale_open_src": {"status": "CIRCUIT_OPEN", "consecutive_failures": 4, "last_run_at": "2026-12-30T08:00:00Z", "last_error": "Timeout"},
    }
    invoked: list[str] = []
    cb_specs = [
        ConnectorSpec("open_src", "lead", "buyer_intent", lambda: (invoked.append("open_src") or [], "")),
        ConnectorSpec("stale_open_src", "intel", "market_intel", lambda: (invoked.append("stale_open_src") or [{"signal_type": "intel", "source": "stale_open_src", "vertical": "a11y", "title": "WCAG release note", "url": "https://example.org/r1", "published_at": recent_iso}], "")),
    ]
    cb_raw, cb_health, cb_errs = collect_all_sources(cfg, prev_health=prev_health, max_workers=2, now_dt=now_fixed, specs_override=cb_specs)
    assert invoked == ["stale_open_src"], f"Expected open_src skipped and stale_open_src probed, got {invoked}"
    assert cb_health[0]["skipped_by_circuit"] is True and cb_health[0]["circuit_state"] == "CIRCUIT_SKIPPED"
    assert cb_health[1]["ok"] is True and cb_health[1]["circuit_state"] == "HALF_OPEN_RECOVERED"
    assert not cb_errs and len(cb_raw) == 1

    # Incremental cursor skips strictly older intel (keeps same-day date-only items & rejects bogus 2099 future cursor)
    cross_items = build_push_signal_envelope([
        {"signal_type": "intel", "source": "w3c_wai", "vertical": "a11y", "title": "DOJ Title II PDF/UA Guidance Released", "url": "https://w3.org/a", "published_at": "2026-12-20T00:00:00Z"},
        {"signal_type": "intel", "source": "w3c_wai", "vertical": "a11y", "title": "Same-Day Late Publication Must Not Drop", "url": "https://w3.org/same", "published_at": "2026-12-25T00:00:00Z"},
        {"signal_type": "intel", "source": "w3c_wai", "vertical": "a11y", "title": "WCAG 2.2 PDF Tagging Enforcement Deadline", "url": "https://w3.org/b", "published_at": "2026-12-30T10:00:00Z"},
        {"signal_type": "intel", "source": "w3c_wai", "vertical": "a11y", "title": "Future Bogus Feed Date Guard", "url": "https://w3.org/future", "published_at": "2099-01-01T00:00:00Z"},
        {"signal_type": "intel", "source": "hn_intel", "vertical": "a11y", "title": "[Hiring] WCAG 2.2 PDF Tagging Enforcement Deadline", "url": "https://hn.example/c", "published_at": "2026-12-30T11:00:00Z"},
    ])
    c_kept, c_filt, c_diag = filter_score_and_route(
        cross_items, cfg, now_dt=now_fixed, cursors={"w3c_wai": "2026-12-25T00:00:00Z"}
    )
    assert len(c_kept) == 3 and all(x["ingest_mode"] == "push" for x in c_kept)
    corroborated = next(x for x in c_kept if x["url"] == "https://w3.org/b")
    assert corroborated["meta"].get("also_seen_in") == ["hn_intel"]
    assert corroborated["meta"]["score_breakdown"]["cross_source"] == 3
    assert c_diag["drop_reasons"]["cursor_older"] == 1 and c_diag["drop_reasons"]["duplicate"] == 1
    assert c_diag["next_cursors"]["w3c_wai"] == "2026-12-30T10:00:00Z"  # 2099 bogus date clamped out

    # 9. Layer 5 Observability + Summary MD + Ingest Payload
    health_fin = finalize_source_health(
        [
            {"source": "freelancer", "signal_type": "lead", "ok": True, "skipped_by_circuit": False, "circuit_state": "CLOSED", "fetched_count": 4, "error": "", "latency_ms": 120},
            {"source": "bad_src", "signal_type": "lead", "ok": False, "skipped_by_circuit": False, "circuit_state": "DEGRADED", "fetched_count": 0, "error": "HTTPError 403", "latency_ms": 50},
        ],
        signals,
        filt,
    )
    obs = build_observability_summary(health_fin, diag, signals, l15_st, total_duration_ms=420)
    assert obs["sources_ok"] == 1 and obs["sources_total"] == 2 and obs["funnel"]["raw"] == diag["raw_count"]
    report = {
        "schema_version": CANONICAL_SCHEMA_VERSION,
        "generated_at": "2026-12-31T01:00:00Z",
        "signals": signals,
        "lead_count": sum(1 for s in signals if s["signal_type"] == "lead"),
        "intel_count": sum(1 for s in signals if s["signal_type"] == "intel"),
        "p0_count": sum(1 for s in signals if s["tier"] == "P0"),
        "p1_count": sum(1 for s in signals if s["tier"] == "P1"),
        "source_health": health_fin,
        "observability": obs,
        "escalation": build_escalation_plan(signals, health_fin, cfg),
        "errors": ["bad_src:HTTPError 403"],
        "edge": {"enabled": True, "hot_slugs_count": 1, "a11y_wl_downloads": 0, "fb_pricing_clicks": 0, "leads_error": "HTTPError", "jobs_24h": 2, "credits_tx_24h": 0, "credits_net_delta_24h": 0},
        "d1_ingest": {"inserted_new": len(signals), "updated_existing": 0, "p0_pushed": True, "digest_sent": True, "unhealthy_sources": 1},
    }
    md = render_summary_md(report, cfg)
    assert "Source Health" in md and "Lead Track" in md and "Intel Track" in md and "json radar-patch" in md
    assert "Pipeline Funnel:" in md and "Intake leads: `ERR`" in md and "bob@city.gov" not in md
    assert "botproof@muse.ai" not in render_summary_md({**report, "signals": enriched, "l15_stats": l15_st}, cfg)

    # 9b. Daily Shadow Policy & Prune Card (breaks int deadlock 3->2 on high burn, flags >=5 fails, 0-PII)
    pol_obj = json.loads(DEFAULT_POLICY_PATH.read_text(encoding="utf-8")) if DEFAULT_POLICY_PATH.exists() else {}
    dpc = build_daily_policy_and_prune_card(
        signals,
        health_fin,
        pol_obj,
        ledger_7d={"source": "d1_ledger", "hours": 168, "jobs_count": 200, "compute_ms_total": 18_000_000.0},
        feedback_stats={"noisy_src|b2bops": {"won": 1, "contacted": 0, "dismissed": 9}},
        prev_health={"dead_src": {"consecutive_failures": 6, "status": "CIRCUIT_OPEN"}},
    )
    assert dpc["ledger_source"] == "d1_ledger" and dpc["prune_candidates"] == ["dead_src"]
    assert any(p["key"] == "compute_budget.self_check_ip_daily_limit" and p["proposed"] == 2 and p["action"] == "ADJUST" for p in dpc["proposals"])
    assert any(p["key"] == "radar.p1_min_score" and p["action"] == "ADJUST" for p in dpc["proposals"])
    md_dpc = render_summary_md({**report, "daily_policy_card": dpc}, cfg)
    assert "Daily Shadow Policy & Prune Card" in md_dpc and "--sync-edge --dry-run" in md_dpc and "dead_src" in md_dpc
    ing_payload = build_ingest_payload(signals, health_fin, report["edge"], cfg, force_digest=False, cursors=c_diag["next_cursors"])
    assert "edge_snapshot" not in ing_payload and ing_payload["cursors"]["w3c_wai"] == "2026-12-30T10:00:00Z"

    print(
        f"CLOUD_RADAR_V3_SELF_TEST_PASS (core={RADAR_CORE_VERSION}, signals={len(signals)}, "
        f"filtered={sum(filt.values())}, l15_drop={l15_st['dropped']}, l15_soft={l15_st['soft_p2']}, cb_skip=1)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="24h modular 5-layer Lead & Intel radar")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    ap.add_argument("--policy", default=str(DEFAULT_POLICY_PATH))
    ap.add_argument("--out-json", default="radar_report.json")
    ap.add_argument("--out-md", default="radar_summary.md")
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--force-digest", action="store_true")
    ap.add_argument("--daily-policy-card", action="store_true")
    ap.add_argument("--no-l15", action="store_true")
    ap.add_argument("--no-circuit-sync", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        if args.config != str(DEFAULT_CONFIG_PATH):
            load_config(Path(args.config))
        if args.policy and Path(args.policy).exists():
            json.loads(Path(args.policy).read_text(encoding="utf-8"))
        return _run_self_test()

    policy_path = Path(args.policy) if args.policy else None
    policy_obj: dict[str, Any] = {}
    if policy_path and policy_path.exists():
        try:
            loaded_pol = json.loads(policy_path.read_text(encoding="utf-8"))
            if isinstance(loaded_pol, dict):
                policy_obj = loaded_pol
        except Exception:
            policy_obj = {}
    cfg = apply_policy_overrides(load_config(Path(args.config)), policy_path)
    run_timeout = int(cfg.get("_policy_radar_timeout_sec") or 12)
    edge_url = os.getenv("EDGE_API_URL", "").strip()
    bridge_token = os.getenv("BRIDGE_TOKEN", "").strip()

    prev_health: dict[str, dict[str, Any]] = {}
    stored_cursors: dict[str, str] = {}
    feedback_stats: dict[str, dict[str, Any]] = {}
    if edge_url and bridge_token and not args.no_circuit_sync:
        prev_health, stored_cursors, feedback_stats = fetch_remote_radar_bundle(edge_url, bridge_token, timeout=run_timeout)
    source_weight_overrides = compute_bayesian_source_overrides(feedback_stats)
    if source_weight_overrides:
        cfg["_source_weight_overrides"] = source_weight_overrides

    signals, source_health, errors = scan_all_sources(
        cfg,
        timeout=run_timeout,
        enable_l15=not args.no_l15,
        prev_health=prev_health,
        cursors=stored_cursors,
        max_workers=max(1, min(12, int(args.workers))),
    )
    l15_stats = dict(LAST_L15_STATS)
    next_cursors = dict(LAST_DIAGNOSTICS.get("next_cursors") or {})
    observability = dict(LAST_OBSERVABILITY)
    escalation = build_escalation_plan(signals, source_health, cfg)
    edge = fetch_edge_counts(edge_url, bridge_token, hours=args.hours, timeout=run_timeout)

    now_utc = datetime.now(timezone.utc)
    th = cfg.get("thresholds") or {}
    d_start = int(th.get("digest_utc_hour_start", 0))
    d_end = int(th.get("digest_utc_hour_end", 2))
    emit_daily_card = bool(args.daily_policy_card or args.force_digest or (d_start <= now_utc.hour <= d_end))
    daily_policy_card: dict[str, Any] | None = None
    if emit_daily_card:
        ledger_7d = fetch_edge_ledger_window(edge_url, bridge_token, hours=168, timeout=run_timeout)
        daily_policy_card = build_daily_policy_and_prune_card(
            signals,
            source_health,
            policy_obj,
            ledger_7d=ledger_7d,
            feedback_stats=feedback_stats,
            prev_health=prev_health,
        )

    report: dict[str, Any] = {
        "schema_version": CANONICAL_SCHEMA_VERSION,
        "core_version": RADAR_CORE_VERSION,
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signals": signals,
        "lead_count": sum(1 for s in signals if s["signal_type"] == "lead"),
        "intel_count": sum(1 for s in signals if s["signal_type"] == "intel"),
        "p0_count": sum(1 for s in signals if s["tier"] == "P0"),
        "p1_count": sum(1 for s in signals if s["tier"] == "P1"),
        "source_health": source_health,
        "observability": observability,
        "escalation": escalation,
        "cursors": next_cursors,
        "source_weight_overrides": source_weight_overrides,
        "errors": errors,
        "edge": edge,
        "l15_stats": l15_stats,
    }
    if daily_policy_card is not None:
        report["daily_policy_card"] = daily_policy_card

    ok_sources = sum(1 for h in source_health if h.get("ok"))
    active_sources = sum(1 for h in source_health if not h.get("skipped_by_circuit"))
    exit_code = 0
    if source_health and ok_sources == 0:
        print(f"FATAL: zero healthy radar sources (ok=0, active={active_sources}/{len(source_health)})", file=sys.stderr)
        exit_code = 2
    elif edge_url and bridge_token:
        try:
            payload = build_ingest_payload(
                signals, source_health, edge, cfg, force_digest=args.force_digest, cursors=next_cursors
            )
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
        f"sources_ok={ok_sources}/{len(source_health)} skipped={len(source_health) - active_sources} "
        f"leads={report['lead_count']} intel={report['intel_count']} p0={report['p0_count']} "
        f"p1={report['p1_count']} snr={observability.get('global_snr_pct', 0)}% errors={len(errors)}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
