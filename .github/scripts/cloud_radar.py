#!/usr/bin/env python3
"""Public 24h multi-vertical opportunity & edge telemetry radar (stdlib only).

Designed for GitHub Actions public repo scheduled runs (zero pip dependencies).
Strictly redacts PII/emails from public summaries and filters red-ocean bids (>=25).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import urllib.parse
import urllib.request
from typing import Any

MAX_BIDS_CAP = 25
HIGH_SCORE_THRESHOLD = 70
EMAIL_PII_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_PII_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{6,}\d)(?!\w)")


def redact_pii(text: str) -> str:
    """Strip emails and phone-like sequences before writing to public summaries/artifacts."""
    cleaned = EMAIL_PII_RE.sub("[redacted-email]", str(text or ""))
    return PHONE_PII_RE.sub("[redacted-phone]", cleaned)

VERTICAL_QUERIES: dict[str, list[str]] = {
    "a11y": ["pdf accessibility", "wcag pdf", "ada pdf remediation", "pdf/ua"],
    "docfix": ["acx audiobook mastering", "kdp epub", "pdf to excel ocr", "ats resume"],
    "b2bops": ["n8n automation", "zapier migration", "b2b lead list"],
    "video": ["podcast video editor", "short form video editor"],
}

VERTICAL_BASE_WEIGHT: dict[str, int] = {
    "a11y": 24,
    "docfix": 20,
    "b2bops": 18,
    "video": 14,
}


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ZiyangCloudRadar/1.0", "Accept": "application/json", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw)


def score_project(project: dict[str, Any], vertical: str) -> int:
    """Return 0-100 score; higher budget, fewer bids, and higher-value vertical rank first."""
    bid_stats = project.get("bid_stats") or {}
    bid_count = int(bid_stats.get("bid_count") or 0)
    budget = project.get("budget") or {}
    b_min = float(budget.get("minimum") or 0)
    b_max = float(budget.get("maximum") or b_min or 0)
    est = (b_min + b_max) / 2.0 if b_max > 0 else b_min

    score = VERTICAL_BASE_WEIGHT.get(vertical, 12)
    # Competition bonus
    if bid_count <= 5:
        score += 36
    elif bid_count <= 12:
        score += 28
    elif bid_count <= 18:
        score += 18
    else:
        score += 8

    # Budget bonus
    if est >= 500:
        score += 36
    elif est >= 200:
        score += 28
    elif est >= 80:
        score += 18
    elif est >= 30:
        score += 10
    return min(100, max(0, score))


def filter_and_rank_projects(raw_batches: list[tuple[str, str, list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    seen_ids: set[int] = set()
    kept: list[dict[str, Any]] = []
    for vertical, query, projects in raw_batches:
        for p in projects:
            pid = int(p.get("id") or 0)
            if not pid or pid in seen_ids:
                continue
            bid_stats = p.get("bid_stats") or {}
            bid_count = int(bid_stats.get("bid_count") or 0)
            if bid_count >= MAX_BIDS_CAP:
                continue
            seen_ids.add(pid)
            budget = p.get("budget") or {}
            currency = (p.get("currency") or {}).get("code") or "USD"
            seo_url = str(p.get("seo_url") or "").strip().lstrip("/")
            full_url = f"https://www.freelancer.com/projects/{seo_url}" if seo_url else f"https://www.freelancer.com/projects/{pid}"
            kept.append({
                "id": pid,
                "vertical": vertical,
                "query": query,
                "title": redact_pii(str(p.get("title") or "").strip())[:140],
                "bid_count": bid_count,
                "budget_min": float(budget.get("minimum") or 0),
                "budget_max": float(budget.get("maximum") or 0),
                "currency": currency,
                "score": score_project(p, vertical),
                "url": full_url,
            })
    kept.sort(key=lambda r: (r["score"], -r["bid_count"], r["budget_max"]), reverse=True)
    return kept


def scan_freelancer(timeout: int = 12) -> tuple[list[dict[str, Any]], list[str]]:
    batches: list[tuple[str, str, list[dict[str, Any]]]] = []
    errors: list[str] = []
    for vertical, queries in VERTICAL_QUERIES.items():
        for q in queries:
            params = urllib.parse.urlencode({
                "query": q,
                "limit": "10",
                "compact": "true",
                "project_types[]": "fixed",
            })
            url = f"https://www.freelancer.com/api/projects/0.1/projects/active/?{params}"
            try:
                data = _http_get_json(url, timeout=timeout)
                projects = ((data.get("result") or {}).get("projects")) or []
                batches.append((vertical, q, projects))
            except Exception as exc:
                errors.append(f"{vertical}:{q}:{type(exc).__name__}")
    return filter_and_rank_projects(batches), errors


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


def render_summary_md(report: dict[str, Any]) -> str:
    lines = [
        "# 24h Cloud Radar Summary",
        "",
        f"- Run UTC: `{report['generated_at']}`",
        f"- Qualified opportunities (`bids < {MAX_BIDS_CAP}`): **`{len(report['opportunities'])}`** (high-score `>={HIGH_SCORE_THRESHOLD}`: **`{report['high_score_count']}`**)",
        f"- Query errors: `{len(report['errors'])}`",
    ]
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
    lines += ["", "## Top Opportunities"]
    top = report["opportunities"][:15]
    if not top:
        lines.append("- No qualified low-competition projects in this window.")
    else:
        for item in top:
            lines.append(
                f"- `[{item['score']}]` **{item['vertical']}** · {item['title']} · "
                f"`{item['currency']} {item['budget_min']:.0f}-{item['budget_max']:.0f}` · "
                f"`{item['bid_count']} bids` · {item['url']}"
            )
    lines.append("")
    return "\n".join(lines)


def build_webhook_payload(webhook_url: str, report: dict[str, Any]) -> dict[str, Any]:
    top = [x for x in report["opportunities"] if x["score"] >= HIGH_SCORE_THRESHOLD][:5]
    edge = report.get("edge") or {}
    lines = [
        f"24h Cloud Radar ({report['generated_at']})",
        f"Qualified: {len(report['opportunities'])} | High-score: {report['high_score_count']}",
    ]
    if edge.get("enabled"):
        ev_err = bool(edge.get("events_error"))
        ld_err = bool(edge.get("leads_error"))
        lg_err = bool(edge.get("ledger_error"))
        lines.append(
            f"Edge 24h: leads={'ERR' if ld_err else edge.get('leads_24h', 0)}, "
            f"wl_dl={'ERR' if ev_err else edge.get('a11y_wl_downloads', 0)}, "
            f"jobs={'ERR' if lg_err else edge.get('jobs_24h', 0)}, "
            f"credits_delta={'ERR' if lg_err else edge.get('credits_net_delta_24h', 0)}"
        )
    for item in top:
        lines.append(f"[{item['score']}] {item['vertical']} | {redact_pii(item['title'])[:60]} ({item['bid_count']} bids) {item['url']}")
    text = "\n".join(lines)
    host = urllib.parse.urlsplit(webhook_url).hostname or ""
    host = host.lower()
    if host in ("open.feishu.cn", "open.larksuite.com"):
        return {"msg_type": "text", "content": {"text": text}}
    if host in ("oapi.dingtalk.com", "qyapi.weixin.qq.com"):
        return {"msgtype": "text", "text": {"content": text}}
    return {"text": text, "high_score_count": report["high_score_count"]}


def send_webhook(webhook_url: str, report: dict[str, Any]) -> bool:
    if not webhook_url.startswith("https://"):
        return False
    edge = report.get("edge") or {}
    has_hot_edge = bool(
        int(edge.get("leads_24h") or 0) > 0
        or int(edge.get("a11y_wl_downloads") or 0) > 0
        or int(edge.get("credits_tx_24h") or 0) > 0
    )
    if report["high_score_count"] == 0 and not has_hot_edge:
        return False
    payload = build_webhook_payload(webhook_url, report)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _run_self_test() -> int:
    mock_batches = [
        ("a11y", "pdf accessibility", [
            {"id": 101, "title": "Remediate 30-page ADA PDF contact bob@city.gov +1-555-234-5678", "bid_stats": {"bid_count": 4}, "budget": {"minimum": 300, "maximum": 600}, "currency": {"code": "USD"}, "seo_url": "a11y-101"},
            {"id": 102, "title": "Crowded PDF job", "bid_stats": {"bid_count": 25}, "budget": {"minimum": 500, "maximum": 800}, "currency": {"code": "USD"}, "seo_url": "a11y-102"},
            {"id": 101, "title": "Duplicate 30-page ADA PDF", "bid_stats": {"bid_count": 4}, "budget": {"minimum": 300, "maximum": 600}, "currency": {"code": "USD"}, "seo_url": "a11y-101"},
        ]),
        ("docfix", "acx audiobook mastering", [
            {"id": 201, "title": "ACX mastering 2 hours", "bid_stats": {"bid_count": 7}, "budget": {"minimum": 90, "maximum": 150}, "currency": {"code": "USD"}, "seo_url": "docfix-201"},
        ]),
    ]
    ranked = filter_and_rank_projects(mock_batches)
    assert len(ranked) == 2, f"Expected 2 kept after dedup and >=25 bid filter, got {ranked}"
    assert ranked[0]["id"] == 101 and ranked[0]["score"] >= HIGH_SCORE_THRESHOLD, ranked
    assert "bob@city.gov" not in ranked[0]["title"] and "555-234-5678" not in ranked[0]["title"]
    assert "[redacted-email]" in ranked[0]["title"] and "[redacted-phone]" in ranked[0]["title"]
    report = {
        "generated_at": "2026-12-31T00:00:00Z",
        "opportunities": ranked,
        "high_score_count": sum(1 for r in ranked if r["score"] >= HIGH_SCORE_THRESHOLD),
        "errors": [],
        "edge": {"enabled": True, "hot_slugs_count": 2, "a11y_wl_downloads": 1, "fb_pricing_clicks": 0, "leads_error": "HTTPError", "jobs_24h": 3, "credits_tx_24h": 1, "credits_net_delta_24h": 100},
    }
    md = render_summary_md(report)
    assert "Remediate 30-page ADA PDF" in md and "Crowded PDF job" not in md and "net `100`" in md
    assert "Intake leads: `ERR`" in md
    fs_payload = build_webhook_payload("https://open.feishu.cn/open-apis/bot/v2/hook/demo", report)
    assert fs_payload.get("msg_type") == "text" and "leads=ERR" in fs_payload["content"]["text"]
    print("CLOUD_RADAR_SELF_TEST_PASS (5/5)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="24h public cloud opportunity & edge telemetry radar")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--out-json", default="radar_report.json")
    ap.add_argument("--out-md", default="radar_summary.md")
    ap.add_argument("--hours", type=int, default=24)
    args = ap.parse_args()
    if args.self_test:
        return _run_self_test()

    opps, errors = scan_freelancer()
    edge_url = os.getenv("EDGE_API_URL", "").strip()
    bridge_token = os.getenv("BRIDGE_TOKEN", "").strip()
    edge = fetch_edge_counts(edge_url, bridge_token, hours=args.hours)
    report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "opportunities": opps,
        "high_score_count": sum(1 for r in opps if r["score"] >= HIGH_SCORE_THRESHOLD),
        "errors": errors,
        "edge": edge,
    }
    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_summary_md(report)
    Path(args.out_md).write_text(md, encoding="utf-8")

    total_queries = sum(len(qs) for qs in VERTICAL_QUERIES.values())
    if total_queries > 0 and len(errors) >= total_queries:
        print(f"FATAL: all radar queries failed ({len(errors)}/{total_queries})", file=sys.stderr)
        return 2

    webhook = os.getenv("ALERT_WEBHOOK_URL", "").strip()
    if webhook:
        has_hot_edge = bool(
            int(edge.get("leads_24h") or 0) > 0
            or int(edge.get("a11y_wl_downloads") or 0) > 0
            or int(edge.get("credits_tx_24h") or 0) > 0
        )
        should_notify = report["high_score_count"] > 0 or has_hot_edge
        sent = send_webhook(webhook, report)
        print(f"webhook_sent={sent}")
        if should_notify and not sent:
            print("ERROR: webhook delivery failed", file=sys.stderr)
            return 3
    print(f"opportunities={len(opps)} high_score={report['high_score_count']} errors={len(errors)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
