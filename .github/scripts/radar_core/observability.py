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
