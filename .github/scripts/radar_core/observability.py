"""Layer 5: Observability, Per-Source Health/SNR Metrics, Worker Ingest & Markdown Rendering."""

from __future__ import annotations

from collections import Counter
from typing import Any
import urllib.parse

from .enrichment import build_escalation_plan
from .http_utils import http_get_json, http_post_json
from .normalize import redact_pii


def finalize_source_health(
    health_list: list[dict[str, Any]],
    signals: list[dict[str, Any]],
    filtered_by_source: Counter[str],
) -> list[dict[str, Any]]:
    """Attach kept_count, filtered_count, p01_count, and SNR% to every source health record."""
    kept_counts = Counter(str(s.get("source") or "unknown") for s in signals)
    p01_counts = Counter(
        str(s.get("source") or "unknown")
        for s in signals
        if str(s.get("tier") or "") in ("P0", "P1")
    )
    out: list[dict[str, Any]] = []
    for h in health_list:
        src = str(h.get("source") or "unknown")
        fetched = max(0, int(h.get("fetched_count") or 0))
        kept = kept_counts.get(src, 0)
        filtered = filtered_by_source.get(src, 0)
        p01 = p01_counts.get(src, 0)
        snr_pct = round((kept / fetched) * 100.0, 1) if fetched > 0 else 0.0
        out.append({
            **h,
            "kept_count": kept,
            "filtered_count": filtered,
            "p01_count": p01,
            "snr_pct": snr_pct,
        })
    return out


def build_observability_summary(
    health_list: list[dict[str, Any]],
    diagnostics: dict[str, Any],
    signals: list[dict[str, Any]],
    l15_stats: dict[str, int],
    *,
    total_duration_ms: int = 0,
) -> dict[str, Any]:
    """Compute run-level funnel, SNR, health rate, and drop-reason distribution."""
    total_sources = len(health_list)
    ok_sources = sum(1 for h in health_list if h.get("ok"))
    skipped_sources = sum(1 for h in health_list if h.get("skipped_by_circuit"))
    failed_sources = total_sources - ok_sources - skipped_sources
    total_fetched = sum(int(h.get("fetched_count") or 0) for h in health_list)
    kept_total = len(signals)
    p0_cnt = sum(1 for s in signals if s.get("tier") == "P0")
    p1_cnt = sum(1 for s in signals if s.get("tier") == "P1")
    p2_cnt = sum(1 for s in signals if s.get("tier") == "P2")

    drop_reasons = dict(diagnostics.get("drop_reasons") or {})
    if int(l15_stats.get("dropped") or 0) > 0:
        drop_reasons["l15_drop"] = int(l15_stats["dropped"])

    return {
        "total_duration_ms": max(0, int(total_duration_ms)),
        "sources_total": total_sources,
        "sources_ok": ok_sources,
        "sources_circuit_skipped": skipped_sources,
        "sources_failed": failed_sources,
        "health_rate_pct": round((ok_sources / total_sources) * 100.0, 1) if total_sources > 0 else 100.0,
        "global_snr_pct": round((kept_total / total_fetched) * 100.0, 1) if total_fetched > 0 else 0.0,
        "p01_share_pct": round(((p0_cnt + p1_cnt) / kept_total) * 100.0, 1) if kept_total > 0 else 0.0,
        "funnel": {
            "raw": int(diagnostics.get("raw_count") or total_fetched),
            "normalized": int(diagnostics.get("normalized_count") or 0),
            "after_cursor": int(diagnostics.get("after_cursor_count") or 0),
            "after_hard_filter": int(diagnostics.get("after_hard_filter_count") or 0),
            "after_dedup": int(diagnostics.get("after_dedup_count") or 0),
            "after_enrichment": kept_total,
            "routed_p0": p0_cnt,
            "routed_p1": p1_cnt,
            "routed_p2": p2_cnt,
        },
        "drop_reasons": drop_reasons,
    }


def fetch_edge_counts(edge_url: str, bridge_token: str, hours: int = 24, timeout: int = 12) -> dict[str, Any]:
    """Read aggregate telemetry counts only (never logs customer emails or PII)."""
    base = edge_url.rstrip("/")
    if not base or not bridge_token:
        return {"enabled": False}
    headers = {"Authorization": f"Bearer {bridge_token}"}
    out: dict[str, Any] = {"enabled": True, "hours": hours}
    try:
        ev = http_get_json(f"{base}/api/bridge/events?hours={hours}&limit=20", headers=headers, timeout=timeout)
        rows = ev.get("events") or []
        out["hot_slugs_count"] = len(rows)
        out["a11y_wl_downloads"] = sum(int(r.get("a11y_wl_download") or 0) for r in rows)
        out["fb_pricing_clicks"] = sum(int(r.get("fb_pricing") or 0) for r in rows)
    except Exception as exc:
        out["events_error"] = type(exc).__name__
    try:
        ld = http_get_json(f"{base}/api/bridge/leads?hours={hours}&limit=50", headers=headers, timeout=timeout)
        out["leads_24h"] = len(ld.get("leads") or [])
    except Exception as exc:
        out["leads_error"] = type(exc).__name__
    try:
        lg = http_get_json(f"{base}/api/bridge/ledger?hours={hours}", headers=headers, timeout=timeout)
        summary = lg.get("summary") or {}
        out["jobs_24h"] = int(summary.get("jobs_count") or 0)
        out["credits_tx_24h"] = int(summary.get("credits_tx_count") or 0)
        out["credits_net_delta_24h"] = int(summary.get("credits_net_delta") or 0)
    except Exception as exc:
        out["ledger_error"] = type(exc).__name__
    return out


def fetch_edge_ledger_window(
    edge_url: str,
    bridge_token: str,
    *,
    hours: int = 168,
    timeout: int = 12,
) -> dict[str, Any]:
    """Fetch 7-day aggregate job/compute ledger counts from Worker D1 (zero PII)."""
    base = edge_url.rstrip("/")
    if not base or not bridge_token:
        return {"source": "unavailable", "hours": int(hours), "jobs_count": 0, "compute_ms_total": 0.0}
    headers = {"Authorization": f"Bearer {bridge_token}"}
    try:
        data = http_get_json(f"{base}/api/bridge/ledger?hours={int(hours)}", headers=headers, timeout=timeout)
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        return {
            "source": "d1_ledger",
            "hours": int(hours),
            "jobs_count": int(summary.get("jobs_count") or 0),
            "compute_ms_total": float(summary.get("compute_ms_total") or 0.0),
            "credits_tx_count": int(summary.get("credits_tx_count") or 0),
            "credits_net_delta": int(summary.get("credits_net_delta") or 0),
        }
    except Exception as exc:
        return {"source": "error", "error": type(exc).__name__, "hours": int(hours), "jobs_count": 0, "compute_ms_total": 0.0}


def _clamp_int_step(cur: int, target: int, lo: int, hi: int, cap_pct: float = 20.0) -> int:
    max_step = max(1, int(abs(cur) * (min(20.0, max(0.0, cap_pct)) / 100.0)))
    stepped = max(cur - max_step, min(cur + max_step, int(target)))
    return max(int(lo), min(int(hi), stepped))


def build_daily_policy_and_prune_card(
    signals: list[dict[str, Any]],
    source_health: list[dict[str, Any]],
    policy: dict[str, Any] | None,
    *,
    ledger_7d: dict[str, Any] | None = None,
    feedback_stats: dict[str, dict[str, Any]] | None = None,
    prev_health: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read-only daily shadow policy backtest + source prune card (0-PII, safe for public Summary)."""
    pol = policy if isinstance(policy, dict) else {}
    knobs = pol.get("knobs") if isinstance(pol.get("knobs"), dict) else {}
    bounds = pol.get("bounds") if isinstance(pol.get("bounds"), dict) else {}
    cap = float(pol.get("step_cap_pct", 20.0))
    rk = knobs.get("radar") if isinstance(knobs.get("radar"), dict) else {}
    cb = knobs.get("compute_budget") if isinstance(knobs.get("compute_budget"), dict) else {}

    cur_p1 = int(rk.get("p1_min_score", 65))
    cur_bids = int(rk.get("max_bids_cap", 25))
    cur_l15 = int(rk.get("l15_max_fetches_per_run", 25))
    cur_ip = int(cb.get("self_check_ip_daily_limit", 3))
    monthly_cap = float(cb.get("modal_monthly_cap_usd", 30.0))

    p01_all = sum(1 for s in signals if int(s.get("score") or 0) >= cur_p1)
    p01_leads = [s for s in signals if s.get("signal_type") == "lead" and int(s.get("score") or 0) >= cur_p1]
    l15_tot = 0
    l15_keep = 0
    direct_leads = 0
    for s in p01_leads:
        meta = s.get("meta") if isinstance(s.get("meta"), dict) else {}
        l15 = meta.get("l15") if isinstance(meta.get("l15"), dict) else None
        if isinstance(l15, dict) and l15.get("verdict"):
            l15_tot += 1
            if l15.get("verdict") == "KEEP":
                l15_keep += 1
        ch = str(meta.get("contact_channel") or "").lower()
        if ch in ("email", "form"):
            direct_leads += 1

    l15_snr = round((l15_keep / l15_tot) * 100.0, 1) if l15_tot > 0 else None
    direct_pct = round((direct_leads / len(p01_leads)) * 100.0, 1) if p01_leads else None

    fb_won = fb_contacted = fb_dismissed = 0
    for rec in (feedback_stats or {}).values():
        if isinstance(rec, dict):
            fb_won += int(rec.get("won") or 0)
            fb_contacted += int(rec.get("contacted") or 0)
            fb_dismissed += int(rec.get("dismissed") or 0)
    fb_labeled = fb_won + fb_contacted + fb_dismissed
    fb_dismiss_pct = round((fb_dismissed / fb_labeled) * 100.0, 1) if fb_labeled > 0 else None

    # Radar proposals
    t_p1, t_bids = cur_p1, cur_bids
    r_p1 = f"l15_snr={l15_snr if l15_snr is not None else 'unverified'}, direct={direct_leads}/{len(p01_leads)}, vol={p01_all}"
    r_bids = "bid cap healthy"
    if l15_snr is not None and l15_snr < 60.0:
        t_p1, t_bids = cur_p1 + 5, cur_bids - 4
        r_p1, r_bids = f"l15_snr={l15_snr}% < 60% — tighten", "tighten bid cap"
    elif fb_labeled >= 5 and fb_dismiss_pct is not None and fb_dismiss_pct > 60.0:
        t_p1, t_bids = cur_p1 + 4, cur_bids - 3
        r_p1, r_bids = f"dismiss_rate={fb_dismiss_pct}% ({fb_dismissed}/{fb_labeled}) > 60% — tighten", "tighten bid cap"
    elif p01_all > 25:
        t_p1 = cur_p1 + 3
        r_p1 = f"P0+P1 vol={p01_all} > 25 — gentle tighten"
    elif p01_all < 3 and signals:
        t_p1 = cur_p1 - 4
        r_p1 = f"P0+P1 vol={p01_all} < 3 — gentle explore"

    b_p1 = bounds.get("radar.p1_min_score", [50, 80])
    b_bids = bounds.get("radar.max_bids_cap", [10, 40])
    b_ip = bounds.get("compute_budget.self_check_ip_daily_limit", [1, 10])
    b_l15 = bounds.get("radar.l15_max_fetches_per_run", [10, 60])

    p0_ceil = min(int(rk.get("p0_min_score", 85)) - 1, int(rk.get("intel_p0_min_score", 92)) - 1)
    prop_p1 = _clamp_int_step(cur_p1, t_p1, b_p1[0], min(b_p1[1], p0_ceil), cap)
    prop_bids = _clamp_int_step(cur_bids, t_bids, b_bids[0], b_bids[1], cap)

    # Compute burn proposal from live 7d D1 ledger
    lg = ledger_7d if isinstance(ledger_7d, dict) else {"source": "unavailable", "jobs_count": 0, "compute_ms_total": 0.0}
    jobs_7d = int(lg.get("jobs_count") or 0)
    ms_7d = float(lg.get("compute_ms_total") or 0.0)
    if ms_7d <= 0 and jobs_7d > 0:
        ms_7d = jobs_7d * 8000.0
    proj_mo = round(((ms_7d / 1000.0) * 0.0005) * (30.0 / 7.0), 3)
    burn_pct = round((proj_mo / monthly_cap) * 100.0, 1) if monthly_cap > 0 else 0.0

    proposals = [
        {"key": "radar.p1_min_score", "current": cur_p1, "proposed": prop_p1, "action": "ADJUST" if prop_p1 != cur_p1 else "HOLD", "reason": r_p1},
        {"key": "radar.max_bids_cap", "current": cur_bids, "proposed": prop_bids, "action": "ADJUST" if prop_bids != cur_bids else "HOLD", "reason": r_bids},
    ]
    if lg.get("source") == "d1_ledger" and proj_mo > monthly_cap * 0.70:
        prop_ip = _clamp_int_step(cur_ip, max(1, cur_ip - 1), b_ip[0], b_ip[1], cap)
        prop_l15 = _clamp_int_step(cur_l15, int(cur_l15 * 0.8), b_l15[0], b_l15[1], cap)
        proposals.append({"key": "compute_budget.self_check_ip_daily_limit", "current": cur_ip, "proposed": prop_ip, "action": "ADJUST" if prop_ip != cur_ip else "HOLD", "reason": f"proj_burn={burn_pct}% > 70% cap"})
        proposals.append({"key": "radar.l15_max_fetches_per_run", "current": cur_l15, "proposed": prop_l15, "action": "ADJUST" if prop_l15 != cur_l15 else "HOLD", "reason": f"proj_burn={burn_pct}% > 70% cap"})
    else:
        ip_reason = f"ledger={lg.get('source', 'unavailable')}, proj_burn=${proj_mo:.3f}/mo ({burn_pct}%)"
        proposals.append({"key": "compute_budget.self_check_ip_daily_limit", "current": cur_ip, "proposed": cur_ip, "action": "HOLD", "reason": ip_reason})

    prune_candidates = sorted({
        str(src) for src, rec in (prev_health or {}).items()
        if isinstance(rec, dict) and int(rec.get("consecutive_failures") or 0) >= 5
    })
    low_snr_sources = sorted({
        str(h["source"]) for h in source_health
        if h.get("ok") and int(h.get("fetched_count") or 0) >= 5 and float(h.get("snr_pct") or 0.0) < 15.0
    })
    sets = [f"--set {p['key']}={p['proposed']}" for p in proposals if p["action"] == "ADJUST"]
    apply_hint = f"python tune_policy.py apply {' '.join(sets)} --sync-edge --dry-run" if sets else ""
    return {
        "mode": "read_only_shadow",
        "ledger_source": str(lg.get("source") or "unavailable"),
        "metrics": {
            "p01_all": p01_all,
            "p01_leads": len(p01_leads),
            "l15_verified_keep": l15_keep,
            "l15_verified_total": l15_tot,
            "l15_snr_pct": l15_snr,
            "direct_channel_leads": direct_leads,
            "direct_channel_pct": direct_pct,
            "feedback_won": fb_won,
            "feedback_contacted": fb_contacted,
            "feedback_dismissed": fb_dismissed,
            "jobs_7d": jobs_7d,
            "projected_monthly_usd": proj_mo,
            "burn_pct_of_cap": burn_pct,
        },
        "proposals": proposals,
        "prune_candidates": prune_candidates,
        "low_snr_sources": low_snr_sources,
        "apply_hint": apply_hint,
    }


def fetch_remote_radar_bundle(
    edge_url: str,
    bridge_token: str,
    *,
    timeout: int = 12,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], dict[str, dict[str, Any]]]:
    """Pull prior D1 source health, incremental cursors (`cursor:*`), and labeled `feedback_stats` in 1 call."""
    base = edge_url.rstrip("/")
    if not base or not bridge_token:
        return {}, {}, {}
    headers = {"Authorization": f"Bearer {bridge_token}"}
    try:
        data = http_get_json(f"{base}/api/bridge/radar/summary?days=1&limit=1", headers=headers, timeout=timeout)
    except Exception:
        return {}, {}, {}

    prev_health: dict[str, dict[str, Any]] = {}
    for row in data.get("source_health") or []:
        if isinstance(row, dict) and row.get("source"):
            prev_health[str(row["source"])] = row

    cursors: dict[str, str] = {}
    state_map = data.get("state") if isinstance(data.get("state"), dict) else {}
    for key, rec in state_map.items():
        if str(key).startswith("cursor:"):
            src = str(key)[len("cursor:"):].strip()
            val = str(rec.get("value") if isinstance(rec, dict) else rec or "").strip()
            if src and val:
                cursors[src] = val

    raw_fb = data.get("feedback_stats")
    feedback_stats = raw_fb if isinstance(raw_fb, dict) else {}
    return prev_health, cursors, feedback_stats


def fetch_remote_radar_state(
    edge_url: str,
    bridge_token: str,
    *,
    timeout: int = 12,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Backward-compatible wrapper returning (prev_health, cursors)."""
    prev_health, cursors, _ = fetch_remote_radar_bundle(edge_url, bridge_token, timeout=timeout)
    return prev_health, cursors


def build_ingest_payload(
    signals: list[dict[str, Any]],
    source_health: list[dict[str, Any]],
    edge: dict[str, Any],
    cfg: dict[str, Any],
    force_digest: bool = False,
    *,
    cursors: dict[str, str] | None = None,
    ingest_mode: str = "pull",
) -> dict[str, Any]:
    th = cfg.get("thresholds") or {}
    payload: dict[str, Any] = {
        "ingest_mode": "push" if ingest_mode == "push" else "pull",
        "signals": signals[:200],
        "source_health": source_health,
        "dispatch_notifications": True,
        "force_digest": force_digest,
        "digest_utc_hour_start": int(th.get("digest_utc_hour_start", 0)),
        "digest_utc_hour_end": int(th.get("digest_utc_hour_end", 2)),
    }
    if cursors:
        payload["cursors"] = {str(k)[:64]: str(v)[:64] for k, v in cursors.items() if k and v}
    if edge.get("enabled") and not edge.get("events_error") and not edge.get("leads_error") and not edge.get("ledger_error"):
        payload["edge_snapshot"] = {
            "leads_24h": int(edge.get("leads_24h") or 0),
            "a11y_wl_downloads": int(edge.get("a11y_wl_downloads") or 0),
            "credits_tx_24h": int(edge.get("credits_tx_24h") or 0),
            "jobs_24h": int(edge.get("jobs_24h") or 0),
            "credits_net_delta_24h": int(edge.get("credits_net_delta_24h") or 0),
        }
    return payload


def post_radar_ingest(edge_url: str, bridge_token: str, payload: dict[str, Any], timeout: int = 25) -> dict[str, Any]:
    url = f"{edge_url.rstrip('/')}/api/bridge/radar/ingest"
    status, data = http_post_json(url, payload, headers={"Authorization": f"Bearer {bridge_token}"}, timeout=timeout)
    if status < 200 or status >= 300 or not data.get("ok"):
        raise RuntimeError(f"ingest failed status={status} err={data.get('error', 'unknown')}")
    return data


def build_direct_webhook_payload(webhook_url: str, report: dict[str, Any]) -> dict[str, Any]:
    leads = [x for x in report["signals"] if x["signal_type"] == "lead" and x["tier"] == "P0"][:5]
    lines = [
        f"24h Cloud Radar v3 ({report['generated_at']})",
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
    leads = [s for s in report["signals"] if s["signal_type"] == "lead"]
    intel = [s for s in report["signals"] if s["signal_type"] == "intel"]
    obs = report.get("observability") or {}
    funnel = obs.get("funnel") or {}

    lines = [
        "# 24h Cloud Radar v3 Summary",
        "",
        f"- Run UTC: `{report['generated_at']}`",
        f"- Leads: **`{len(leads)}`** | Intel: **`{len(intel)}`** | P0: **`{report['p0_count']}`** | P1: **`{report['p1_count']}`** | Errors: `{len(report['errors'])}`",
    ]
    if obs:
        lines.append(
            f"- Observability: health=`{obs.get('health_rate_pct', 0)}%` "
            f"(ok={obs.get('sources_ok', 0)}/{obs.get('sources_total', 0)}, skipped={obs.get('sources_circuit_skipped', 0)}) | "
            f"SNR=`{obs.get('global_snr_pct', 0)}%` | P0/P1 share=`{obs.get('p01_share_pct', 0)}%` | "
            f"duration=`{obs.get('total_duration_ms', 0)}ms`"
        )
    if funnel:
        lines.append(
            f"- Pipeline Funnel: raw=`{funnel.get('raw', 0)}` -> norm=`{funnel.get('normalized', 0)}` -> "
            f"cursor=`{funnel.get('after_cursor', 0)}` -> filter=`{funnel.get('after_hard_filter', 0)}` -> "
            f"dedup=`{funnel.get('after_dedup', 0)}` -> enriched=`{funnel.get('after_enrichment', 0)}`"
        )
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

    lines += [
        "",
        "## Source Health",
        "| Source | Type | Status | Circuit | Fetched | Kept | SNR | Filtered | Latency | Error |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for h in report.get("source_health") or []:
        if h.get("skipped_by_circuit"):
            status = "SKIP"
        else:
            status = "OK" if h.get("ok") else "FAIL"
        circuit = str(h.get("circuit_state") or ("CLOSED" if h.get("ok") else "DEGRADED"))
        snr = f"{float(h.get('snr_pct') or 0.0):.0f}%"
        err = redact_pii(str(h.get("error") or ""))[:60]
        lines.append(
            f"| `{h['source']}` | {h['signal_type']} | {status} | {circuit} | "
            f"{h['fetched_count']} | {h['kept_count']} | {snr} | {h['filtered_count']} | {h['latency_ms']}ms | {err} |"
        )

    lines += ["", "## Lead Track (Top P0/P1)"]
    if not leads:
        lines.append("- No qualified buyer-intent leads in this window.")
    else:
        for s in leads[:15]:
            btxt = f"`{s['currency']} {s['budget_min']:.0f}-{s['budget_max']:.0f}` · " if s["budget_max"] > 0 else ""
            meta = s.get("meta") if isinstance(s.get("meta"), dict) else {}
            l15_meta = meta.get("l15") if isinstance(meta.get("l15"), dict) else None
            if isinstance(l15_meta, dict):
                ch_tag = str(l15_meta.get("contact_channel") or "")
                rep_tag = f"{int(l15_meta.get('replies') or 0)} rep"
                soft_tag = f" soft:{','.join(l15_meta.get('soft_reasons') or [])}" if l15_meta.get("soft_reasons") else ""
                ch_txt = f"`{ch_tag}` · `{rep_tag}{soft_tag}` · "
            elif meta.get("contact_channel"):
                ch_txt = f"`{meta['contact_channel']}` · "
            else:
                ch_txt = ""
            lines.append(
                f"- `[{s['tier']}/{s['score']}]` **{s['vertical']}** (`{s['source']}`) · {s['title']} · "
                f"{btxt}{ch_txt}`{s['bid_count']} bids` · {s['url']}"
            )

    lines += ["", "## Intel Track (Regulatory / Stack / Market)"]
    if not intel:
        lines.append("- No notable regulatory/stack updates in this window.")
    else:
        for s in intel[:12]:
            lines.append(f"- `[{s['tier']}/{s['score']}]` **{s['vertical']}** (`{s['source']}`) · {s['title']} · {s['url']}")

    esc_plan = report.get("escalation") or build_escalation_plan(report["signals"], report.get("source_health") or [], cfg)
    tactical = esc_plan.get("l2_tactical") or []
    lines += ["", "## L2 Escalation: Local `deep-research` Tactical Queue"]
    if not tactical:
        lines.append("- None above tactical threshold this cycle.")
    else:
        for s in tactical:
            lines.append(f"- Verify `{s['signal_type']}` `[{s['score']}]` **{s['source']}**: {s['title']} — {s['url']}")

    dpc = report.get("daily_policy_card")
    if isinstance(dpc, dict) and dpc.get("proposals"):
        m = dpc.get("metrics") or {}
        l15_txt = f"{m.get('l15_verified_keep', 0)}/{m.get('l15_verified_total', 0)} ({m.get('l15_snr_pct')}%)" if m.get("l15_snr_pct") is not None else "unverified"
        lines += [
            "",
            "## Daily Shadow Policy & Prune Card (Read-Only)",
            f"- Ledger (`{dpc.get('ledger_source', 'unavailable')}`): `jobs_7d={m.get('jobs_7d', 0)}` | proj_monthly=`${float(m.get('projected_monthly_usd') or 0):.3f}` (`{m.get('burn_pct_of_cap', 0)}%` of cap)",
            f"- Funnel Quality: `l15_verified={l15_txt}` | `direct_channel={m.get('direct_channel_leads', 0)}/{m.get('p01_leads', 0)}` (`{m.get('direct_channel_pct')}%`) | `feedback=W:{m.get('feedback_won', 0)}/C:{m.get('feedback_contacted', 0)}/D:{m.get('feedback_dismissed', 0)}`",
            f"- Prune candidates (`>=5` fails): `{', '.join(dpc.get('prune_candidates') or []) or 'none'}` | Low-SNR (`<15%`): `{', '.join(dpc.get('low_snr_sources') or []) or 'none'}`",
            "",
            "| Knob | Current | Proposed | Action | Reason |",
            "| --- | ---: | ---: | --- | --- |",
        ]
        for p in dpc["proposals"]:
            lines.append(f"| `{p['key']}` | `{p['current']}` | `{p['proposed']}` | **{p['action']}** | {redact_pii(str(p.get('reason') or ''))} |")
        if dpc.get("apply_hint"):
            lines.append(f"- Local apply (dry-run first): `{dpc['apply_hint']}`")
        else:
            lines.append("- Action: **All knobs HOLD — zero intervention required.**")

    l3 = esc_plan.get("l3_triggers") or {}
    v_counts = Counter(s["vertical"] for s in report["signals"])
    top_v = ", ".join(f"{k}:{v}" for k, v in v_counts.most_common(4)) or "none"
    bad_srcs = l3.get("unhealthy_sources") or [h["source"] for h in (report.get("source_health") or []) if not h.get("ok")]
    low_snr = l3.get("low_snr_sources") or []
    lines += [
        "",
        "## L3 Escalation: Gemini App Deep Research Prompt",
        "```markdown",
        f"你是我的海外自由职业与 SaaS 情报分析员。当前云端雷达本轮命中垂类分布：{top_v}；异常信源：{', '.join(bad_srcs) or '无'}；低信噪比信源：{', '.join(low_snr) or '无'}。",
        "请调研过去 30 天内高客单低竞争的公开信息渠道（RSS/Atom/免 Key API，跳过 403/反爬墙），覆盖 PDF 无障碍 (ADA/Section 508/WCAG)、文档自动化 (ACX/EPUB/OCR)、n8n/RevOps、短视频播客剪辑。",
        "输出 1 页结论并在文末严格附带以下 JSON 代码块以便本地脚本自动回灌：",
        "```",
        "```json radar-patch",
        '{"add_freelancer_queries":{},"add_hn_queries":[],"add_negative_keywords":[],"add_vertical_keywords":{},"add_github_repos":[],"add_rss_sources":[],"disable_sources":[],"enable_sources":[],"adjust_thresholds":{}}',
        "```",
        "",
    ]
    return "\n".join(lines)
