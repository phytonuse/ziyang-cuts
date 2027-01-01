"""Modular 5-layer Cloud Radar core (stdlib only, zero pip dependencies).

Layers:
  1. sources.py       - Connectors (lead + intel), circuit breaker, concurrent pull & push envelope
  2. normalize.py     - Canonical schema, PII redaction & public/private split, cursors, cross-source dedup
  3. scoring.py       - Hard filters, drop-reason tracking, explainable scorecard, tier routing, SNR
  4. enrichment.py    - Pluggable enrichers (Discourse L1.5 + contact channel) & L2/L3 escalation planner
  5. observability.py - Funnel metrics, per-source health, Worker ingest payload & Markdown summary
"""

from __future__ import annotations

RADAR_CORE_VERSION = "3.0"

__all__ = ["RADAR_CORE_VERSION"]
