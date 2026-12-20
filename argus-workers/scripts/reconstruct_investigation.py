#!/usr/bin/env python3
"""Reconstruct an assessment from persisted records without inventing events.

Reads only what Argus actually persisted for an engagement:

* the engagement ``audit-bundle.json`` (audit log, phases, findings,
  degradations);
* any Blitz ``execution-timeline.json`` artefacts written for the engagement.

It never reconstructs unrecorded activity: a window with no recorded event is
reported as an unexplained gap with its duration and the exact evidence that
was missing. This is intentionally a read-only forensic tool.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: An event-free window longer than this is reported as a gap.
GAP_THRESHOLD_SECONDS = 60.0


def _iso(epoch_ms: float | None) -> str:
    if epoch_ms is None:
        return ""
    try:
        return datetime.fromtimestamp(float(epoch_ms) / 1000.0, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _vulnbank_engagement_ids(argus_home: Path) -> list[str]:
    db = argus_home / "argus.db"
    if not db.exists():
        return []
    try:
        connection = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        rows = connection.execute(
            "select id from engagements where target like '%vulnbank%' "
            "and (updated_at - created_at) < 86400000 "
            "order by updated_at asc"
        ).fetchall()
        connection.close()
    except sqlite3.Error:
        return []
    return [str(row[0]) for row in rows]


def _load_blitz_timelines(argus_home: Path, engagement_id: str) -> list[dict[str, Any]]:
    root = argus_home / "artifacts" / "engagements" / engagement_id / "blitz"
    if not root.exists():
        return []
    documents: list[dict[str, Any]] = []
    for path in sorted(root.rglob("execution-timeline.json")):
        try:
            documents.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return documents


def reconstruct_engagement(argus_home: Path, engagement_id: str) -> dict[str, Any]:
    directory = argus_home / "engagements" / engagement_id
    bundle_path = directory / "audit-bundle.json"
    report_path = directory / "report.md"
    bundle: dict[str, Any] = {}
    if bundle_path.exists():
        try:
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            bundle = {}

    events: list[dict[str, Any]] = []
    for entry in bundle.get("auditLog") or []:
        created = entry.get("createdAt")
        if not isinstance(created, (int, float)):
            continue
        events.append(
            {
                "ts_ms": float(created),
                "timestamp": _iso(float(created)),
                "source": "audit-bundle.auditLog",
                "event": str(entry.get("eventType") or ""),
                "detail": str(entry.get("message") or "")[:400],
                "phase": "",
            }
        )
    for document in _load_blitz_timelines(argus_home, engagement_id):
        for entry in document.get("events") or []:
            ts = entry.get("ts")
            if not isinstance(ts, (int, float)):
                continue
            events.append(
                {
                    "ts_ms": float(ts) * 1000.0,
                    "timestamp": _iso(float(ts) * 1000.0),
                    "source": "blitz.execution-timeline",
                    "event": str(entry.get("event") or ""),
                    "detail": "",
                    "phase": str(entry.get("phase") or ""),
                    "agent_id": str(entry.get("agent_id") or ""),
                    "tool": str(entry.get("tool") or ""),
                    "execution_id": str(entry.get("execution_id") or ""),
                }
            )
    events.sort(key=lambda item: item["ts_ms"])

    gaps: list[dict[str, Any]] = []
    if self_span := [item["timestamp"] for item in events]:
        for previous, current in zip(events, events[1:]):
            delta = (current["ts_ms"] - previous["ts_ms"]) / 1000.0
            if delta > GAP_THRESHOLD_SECONDS:
                gaps.append(
                    {
                        "start": previous["timestamp"],
                        "end": current["timestamp"],
                        "seconds": round(delta, 3),
                        "between_events": [previous["event"], current["event"]],
                        "note": "no recorded event; unexplained",
                    }
                )
    span_seconds = (
        round((events[-1]["ts_ms"] - events[0]["ts_ms"]) / 1000.0, 3)
        if len(events) > 1
        else 0.0
    )

    phases = bundle.get("phases") or []
    return {
        "engagement_id": engagement_id,
        "target": bundle.get("target") or "",
        "target_class": "vulnbank",
        "records_available": {
            "audit_bundle": str(bundle_path) if bundle_path.exists() else "",
            "report": str(report_path) if report_path.exists() else "",
            "blitz_timeline_documents": len(_load_blitz_timelines(argus_home, engagement_id)),
            "encrypted_engagement_db": str(directory / "engagement.db")
            if (directory / "engagement.db").exists()
            else "",
        },
        "recorded_span_seconds": span_seconds,
        "event_count": len(events),
        "events": events,
        "gaps": gaps,
        "gaps_total_seconds": round(sum(float(gap["seconds"]) for gap in gaps), 3),
        "phases": phases,
        "findings": {
            "in_memory_reported": (bundle.get("findings") or {}).get("inMemoryReported"),
            "persisted": (bundle.get("findings") or {}).get("persisted"),
            "verified": 0 if not bundle else None,
        },
        "degradations": bundle.get("degradations") or [],
        "not_recorded": [
            "per-tool invocation and completion timings",
            "HTTP request/response classification",
            "per-tool status and retry events",
            "model/planning call durations",
            "scheduler and agent waiting time",
            "hypothesis lifecycle and verification attempts with timestamps",
            "execution budget consumption over time",
        ],
        "note": (
            "Reconstructed only from persisted audit records. Nothing is "
            "inferred for event-free windows; they remain unexplained."
        ),
    }


def render_markdown(reconstruction: dict[str, Any]) -> str:
    lines = [
        f"# Investigation reconstruction — {reconstruction['engagement_id']}",
        "",
        f"- Target: `{reconstruction['target']}`",
        f"- Recorded events: {reconstruction['event_count']}",
        f"- Recorded span: {reconstruction['recorded_span_seconds']}s",
        f"- Total unexplained gap time: {reconstruction['gaps_total_seconds']}s",
        "",
        "## Chronological events",
        "",
        "| Timestamp (UTC) | Source | Event | Detail |",
        "|---|---|---|---|",
    ]
    for event in reconstruction["events"]:
        detail = str(event.get("detail") or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {event['timestamp']} | {event['source']} | {event['event']} | {detail[:200]} |"
        )
    lines.extend(["", "## Explicit telemetry gaps", ""])
    if not reconstruction["gaps"]:
        lines.append("- No gap over the reporting threshold was observed.")
    for gap in reconstruction["gaps"]:
        lines.append(
            f"- {gap['start']} → {gap['end']}: {gap['seconds']}s between "
            f"`{gap['between_events'][0]}` and `{gap['between_events'][1]}` "
            "(no recorded event; unexplained)"
        )
    lines.extend(["", "## Not recorded by the historical run", ""])
    for item in reconstruction["not_recorded"]:
        lines.append(f"- {item}")
    lines.extend(["", reconstruction["note"], ""])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--argus-home", default=str(Path.home() / ".argus"))
    parser.add_argument("--engagement-id", action="append", default=[])
    parser.add_argument(
        "--all-vulnbank",
        action="store_true",
        help="reconstruct every VulnBank engagement under 24h",
    )
    parser.add_argument("--out", required=True, help="output JSON path")
    parser.add_argument("--markdown", help="optional markdown output path")
    args = parser.parse_args(argv)

    argus_home = Path(args.argus_home).expanduser()
    engagement_ids = list(args.engagement_id)
    if args.all_vulnbank:
        engagement_ids = _vulnbank_engagement_ids(argus_home)
    if not engagement_ids:
        parser.error("no engagement ids selected")

    reconstructions = [
        reconstruct_engagement(argus_home, engagement_id)
        for engagement_id in engagement_ids
    ]
    totals = {
        "engagements": len(reconstructions),
        "events": sum(item["event_count"] for item in reconstructions),
        "recorded_span_seconds": round(
            sum(item["recorded_span_seconds"] for item in reconstructions), 3
        ),
        "unexplained_gap_seconds": round(
            sum(item["gaps_total_seconds"] for item in reconstructions), 3
        ),
        "engagements_without_audit_bundle": [
            item["engagement_id"]
            for item in reconstructions
            if not item["records_available"]["audit_bundle"]
        ],
    }
    document = {
        "programme": "ARGUS-INVESTIGATION-RECONSTRUCTION",
        "generated_at": datetime.now(UTC).isoformat(),
        "gap_threshold_seconds": GAP_THRESHOLD_SECONDS,
        "totals": totals,
        "engagements": reconstructions,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(document, indent=2, default=str), encoding="utf-8")
    if args.markdown:
        markdown_path = Path(args.markdown)
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        sections = [
            "# VulnBank accumulated investigation reconstruction",
            "",
            f"- Engagements reconstructed: {totals['engagements']}",
            f"- Recorded events: {totals['events']}",
            f"- Recorded span: {totals['recorded_span_seconds']}s",
            f"- Unexplained gap time: {totals['unexplained_gap_seconds']}s",
            "",
        ]
        for item in reconstructions:
            sections.append(render_markdown(item))
        markdown_path.write_text("\n".join(sections), encoding="utf-8")
    print(json.dumps(totals, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
