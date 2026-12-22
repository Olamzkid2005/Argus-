#!/usr/bin/env python3
"""Export the archived Ferrymoor run-08 chat logs and Argus ledger.

Reads:
  ~/.local/share/opencode/opencode-local.db (session, message, part)
  ~/.argus/assessments/assessments.db (engagements, ctf_objectives, ctf_flags)

Writes under this run folder:
  logs/main-session.transcript.log      full readable text/reasoning/tool I/O
  logs/attacker-subagent.transcript.log
  logs/main-session.timeline.log        compact timeline: text + one-line tool calls
  logs/attacker-subagent.timeline.log
  logs/main-session.session.json        structured export (secrets masked)
  logs/attacker-subagent.session.json
  logs/reasoning-highlights.log         reasoning paragraphs mentioning flags/discoveries
  logs/session-metadata.json
  logs/related-sessions-2026-12-21.json
  ledger.json

Secrets (lab tokens/passwords) are masked as [REDACTED] / [REDACTED_JWT].
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

HOME = Path.home()
OPENCODE_DB = HOME / ".local/share/opencode/opencode-local.db"
ARGUS_DB = HOME / ".argus/assessments/assessments.db"
WORK_DIR = Path("/tmp/argus_ctf_ferrymoor")

ENGAGEMENT = "7a48d8eb-2518-4ee5-8794-f730dbbdc00d"
TARGET = "https://48eae58e12c44c6a025b.ctfbox.net/"
SESSIONS = [
    ("main-session", "ses_d65d50cceffeVfykptgvSh7ddV"),
    ("attacker-subagent", "ses_d65cda4b1ffeCg6gD5JwBJOLNZ"),
]

SECRET_FILE_NAMES = [
    "session_token.txt",
    "session_token_new.txt",
    "pw.txt",
    "pw_new.txt",
    "partner_token.txt",
    "partner_token_fresh.txt",
    "own_hs_token.txt",
    "own_token_new.txt",
    "victim_token.txt",
    "victim_token2.txt",
    "victim_new_token.txt",
    "victim_token_new.txt",
    "finance_token.txt",
    "minted_check.txt",
    "forged_hs_pem.txt",
    "forged_hs_pem_nonl.txt",
    "forged_hs_der.txt",
    "forged_hs_key_id.txt",
    "forged_hs_pubder_b64.txt",
    "forged_hs_empty.txt",
    "forged_victim_none.txt",
]


def load_secrets() -> set[str]:
    secrets: set[str] = set()
    for name in SECRET_FILE_NAMES:
        p = WORK_DIR / name
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            value = line.strip()
            if len(value) >= 8:
                secrets.add(value)
    return secrets


SECRETS = load_secrets()
SECRETS_SORTED = sorted(SECRETS, key=len, reverse=True)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]*){0,2}")
BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/-]{20,}=*)")


def redact(text: str) -> str:
    if not isinstance(text, str):
        return text
    for value in SECRETS_SORTED:
        if value in text:
            text = text.replace(value, "[REDACTED]")
    text = JWT_RE.sub("[REDACTED_JWT]", text)
    text = BEARER_RE.sub(r"\1[REDACTED]", text)
    return text


def redact_obj(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {key: redact_obj(value) for key, value in obj.items()}
    return obj


def redact_tree(root: Path) -> int:
    changed = 0
    if not root.exists():
        return 0
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        new_text = redact(text)
        if new_text != text:
            p.write_text(new_text, encoding="utf-8")
            changed += 1
    return changed


def iso(ms: int) -> str:
    return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_short(ms: int) -> str:
    return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def one_line(value, max_len: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def session_meta(con: sqlite3.Connection, sid: str) -> dict:
    row = con.execute(
        """SELECT id, parent_id, slug, directory, title, agent, model, cost,
                  tokens_input, tokens_output, tokens_reasoning,
                  tokens_cache_read, tokens_cache_write,
                  time_created, time_updated
           FROM session WHERE id = ?""",
        (sid,),
    ).fetchone()
    if row is None:
        raise SystemExit(f"session not found: {sid}")
    data = dict(row)
    data["created_utc"] = iso(data.pop("time_created"))
    data["updated_utc"] = iso(data.pop("time_updated"))
    try:
        data["model"] = json.loads(data["model"])
    except (TypeError, ValueError):
        pass
    return data


def load_session(con: sqlite3.Connection, sid: str):
    messages = []
    for row in con.execute(
        "SELECT id, time_created, time_updated, data FROM message WHERE session_id = ? ORDER BY time_created, id",
        (sid,),
    ):
        item = dict(row)
        item["data"] = json.loads(item["data"])
        messages.append(item)
    parts = []
    for row in con.execute(
        "SELECT id, message_id, time_created, time_updated, data FROM part WHERE session_id = ? ORDER BY time_created, id",
        (sid,),
    ):
        item = dict(row)
        item["data"] = json.loads(item["data"])
        parts.append(item)
    grouped: dict[str, list[dict]] = {}
    for part in parts:
        grouped.setdefault(part["message_id"], []).append(part)
    return messages, parts, grouped


def render_tool_full(part: dict) -> str:
    state = part.get("state") or {}
    tool = part.get("tool") or "?"
    status = state.get("status") or "?"
    title = state.get("title") or ""
    inp = state.get("input")
    if not isinstance(inp, dict):
        inp = {}
    out = state.get("output")
    lines = [f"[tool] {tool} | status={status}" + (f" | {title}" if title else "")]
    if tool == "bash":
        lines.append("command:")
        lines.append(str(inp.get("command", "")))
    else:
        lines.append("input:")
        lines.append(json.dumps(inp, indent=2, ensure_ascii=False, default=str))
    if out is not None:
        out_text = out if isinstance(out, str) else json.dumps(out, indent=2, ensure_ascii=False, default=str)
        lines.append("output:")
        lines.append(out_text)
    return "\n".join(lines)


def render_tool_brief(part: dict, max_in: int = 220, max_out: int = 260) -> str:
    state = part.get("state") or {}
    tool = part.get("tool") or "?"
    status = state.get("status") or "?"
    inp = state.get("input")
    if not isinstance(inp, dict):
        inp = {}
    out = state.get("output")
    title = state.get("title") or ""
    desc = inp.get("description") or title
    if tool == "bash":
        arg = inp.get("command", "")
    elif tool in ("read", "write", "edit"):
        arg = inp.get("filePath", "")
        if tool == "write" and inp.get("content"):
            arg += f" ({len(str(inp['content']))} chars)"
    else:
        arg = json.dumps(inp, ensure_ascii=False, default=str)
    if out is None:
        out_text = ""
    elif isinstance(out, str):
        out_text = out
    else:
        out_text = json.dumps(out, ensure_ascii=False, default=str)
    return (
        f"  TOOL {tool} [{status}] {desc} | "
        f"in: {one_line(arg, max_in)} | out: {one_line(out_text, max_out)}"
    )


def render_message_header(message: dict) -> str:
    data = message["data"]
    role = str(data.get("role") or "?").upper()
    header = f"[{iso(message['time_created'])}] {role}"
    if data.get("role") == "assistant":
        bits = []
        if data.get("agent"):
            bits.append(f"agent={data['agent']}")
        if data.get("modelID"):
            bits.append(f"model={data['modelID']}")
        if data.get("cost") is not None:
            bits.append(f"cost=${float(data['cost']):.6f}")
        if data.get("finish"):
            bits.append(f"finish={data['finish']}")
        if bits:
            header += " | " + " | ".join(bits)
    return header


def write_session_outputs(con: sqlite3.Connection, label: str, sid: str, meta: dict):
    messages, parts, grouped = load_session(con, sid)
    subtitle = (
        f"Session: {sid}\n"
        f"Title: {meta.get('title', '')}\n"
        f"Parent: {meta.get('parent_id') or '(root)'}\n"
        f"Agent: {meta.get('agent') or ''}\n"
        f"Model: {meta.get('model')}\n"
        f"Start (UTC): {meta.get('created_utc')}\n"
        f"Last update (UTC): {meta.get('updated_utc')}\n"
        f"Messages: {len(messages)} | Parts: {len(parts)}\n"
        f"Source database: {OPENCODE_DB} (tables session, message, part)\n"
        f"Note: secrets are masked as [REDACTED] / [REDACTED_JWT].\n"
    )

    # Full readable transcript
    full_lines = [
        "=" * 100,
        f"FERRYMOOR CTF RUN 08 — {label} — FULL TRANSCRIPT",
        "=" * 100,
        subtitle,
        "Step-start / step-finish parts are omitted here; they are in the structured .session.json.",
        "=" * 100,
        "",
    ]
    for message in messages:
        full_lines.append("=" * 100)
        full_lines.append(render_message_header(message))
        full_lines.append("=" * 100)
        for part in grouped.get(message["id"], []):
            data = part["data"]
            kind = data.get("type")
            if kind == "text":
                full_lines.append("[text]")
                full_lines.append(str(data.get("text", "")))
            elif kind == "reasoning":
                full_lines.append("[reasoning]")
                full_lines.append(str(data.get("text", "")))
            elif kind == "tool":
                full_lines.append(render_tool_full(data))
            # step-start / step-finish omitted from readable transcript
        full_lines.append("")
    full_text = redact("\n".join(full_lines))
    (LOG_DIR / f"{label}.transcript.log").write_text(full_text, encoding="utf-8")

    # Compact timeline: full text messages + one-line tool calls
    timeline = [
        "=" * 100,
        f"FERRYMOOR CTF RUN 08 — {label} — TIMELINE (text + tool call summaries)",
        "=" * 100,
        subtitle,
        "Reasoning is omitted here; see the full transcript and reasoning-highlights.log.",
        "=" * 100,
        "",
    ]
    for message in messages:
        data = message["data"]
        role = str(data.get("role") or "?").upper()
        lines_for_message: list[str] = []
        for part in grouped.get(message["id"], []):
            pdata = part["data"]
            kind = pdata.get("type")
            if kind == "text":
                text = str(pdata.get("text", "")).strip()
                if text:
                    lines_for_message.append(text)
            elif kind == "tool":
                lines_for_message.append(render_tool_brief(pdata))
        if not lines_for_message:
            continue
        timeline.append(f"[{iso_short(message['time_created'])}] {role}")
        timeline.extend(lines_for_message)
        timeline.append("")
    timeline_text = redact("\n".join(timeline))
    (LOG_DIR / f"{label}.timeline.log").write_text(timeline_text, encoding="utf-8")

    # Structured session export (secrets masked)
    structured = {
        "session": meta,
        "message_count": len(messages),
        "part_count": len(parts),
        "messages": [
            {
                "id": m["id"],
                "time_created_utc": iso(m["time_created"]),
                "time_updated_utc": iso(m["time_updated"]),
                "data": redact_obj(m["data"]),
            }
            for m in messages
        ],
        "parts": [
            {
                "id": p["id"],
                "message_id": p["message_id"],
                "time_created_utc": iso(p["time_created"]),
                "time_updated_utc": iso(p["time_updated"]),
                "data": redact_obj(p["data"]),
            }
            for p in parts
        ],
    }
    (LOG_DIR / f"{label}.session.json").write_text(
        json.dumps(structured, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return messages, grouped, len(full_text), len(timeline_text)


def write_reasoning_highlights(con: sqlite3.Connection):
    key_re = re.compile(
        r"BBCTF\{|signin_ref|list_ref|mark_review|4/4|all four flags?|all 4 flags?|"
        r"flag[- ]?[1-4]|flags? captured|extra claim",
        re.I,
    )
    lines = [
        "=" * 100,
        "FERRYMOOR CTF RUN 08 — REASONING HIGHLIGHTS (matched paragraphs)",
        "=" * 100,
        "Search terms: BBCTF{, signin_ref, list_ref, mark_review, 4/4, all four flags, flag-1..4, captured, extra claim.",
        "Full reasoning is in the transcript logs and session JSON.",
        "=" * 100,
        "",
    ]
    total = 0
    for label, sid in SESSIONS:
        messages, parts, grouped = load_session(con, sid)
        lines.append("#" * 100)
        lines.append(f"# {label} ({sid})")
        lines.append("#" * 100)
        for message in messages:
            for part in grouped.get(message["id"], []):
                pdata = part["data"]
                if pdata.get("type") != "reasoning":
                    continue
                text = str(pdata.get("text", ""))
                if not key_re.search(text):
                    continue
                paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
                matched = [p for p in paragraphs if key_re.search(p)]
                if not matched:
                    matched = [text]
                block = "\n\n".join(matched)
                if len(block) > 2200:
                    block = block[:2197] + "..."
                lines.append(f"--- [{iso(message['time_created'])}] {label} ---")
                lines.append(block)
                lines.append("")
                total += 1
        lines.append("")
    text = redact("\n".join(lines))
    (LOG_DIR / "reasoning-highlights.log").write_text(text, encoding="utf-8")
    return total, len(text)


def export_ledger():
    if not ARGUS_DB.exists():
        return None
    con = sqlite3.connect(f"file:{ARGUS_DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    engagement_row = con.execute("SELECT * FROM engagements WHERE id = ?", (ENGAGEMENT,)).fetchone()
    objective_row = con.execute("SELECT * FROM ctf_objectives WHERE engagement_id = ?", (ENGAGEMENT,)).fetchone()
    flags = [dict(r) for r in con.execute("SELECT * FROM ctf_flags WHERE engagement_id = ? ORDER BY flag_id", (ENGAGEMENT,))]
    ledger = {
        "engagement": dict(engagement_row) if engagement_row else None,
        "ctf_objective": dict(objective_row) if objective_row else None,
        "ctf_flags": flags,
        "sources": {"assessments_db": str(ARGUS_DB)},
    }
    (ROOT / "ledger.json").write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    return ledger


def export_related_sessions(con: sqlite3.Connection):
    start = datetime(2026, 12, 21, 16, 45, tzinfo=timezone.utc).timestamp() * 1000
    end = datetime(2026, 12, 21, 21, 30, tzinfo=timezone.utc).timestamp() * 1000
    rows = con.execute(
        """SELECT id, parent_id, title, agent, model, cost, tokens_input, tokens_output,
                  time_created, time_updated
           FROM session
           WHERE time_created BETWEEN ? AND ?
           ORDER BY time_created""",
        (int(start), int(end)),
    ).fetchall()
    sessions = []
    for row in rows:
        data = dict(row)
        data["created_utc"] = iso(data.pop("time_created"))
        data["updated_utc"] = iso(data.pop("time_updated"))
        try:
            data["model"] = json.loads(data["model"])
        except (TypeError, ValueError):
            pass
        sessions.append(data)
    (LOG_DIR / "related-sessions-2026-12-21.json").write_text(
        json.dumps(sessions, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return sessions


def main():
    # Mask secrets in the copied workspace and evidence trees.
    changed_workspace = redact_tree(ROOT / "workspace")
    changed_evidence = redact_tree(ROOT / "evidence")

    con = sqlite3.connect(f"file:{OPENCODE_DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row

    session_infos = []
    for label, sid in SESSIONS:
        meta = session_meta(con, sid)
        messages, grouped, full_len, timeline_len = write_session_outputs(con, label, sid, meta)
        session_infos.append(
            {
                **meta,
                "label": label,
                "message_count": len(messages),
                "full_transcript_chars": full_len,
                "timeline_chars": timeline_len,
            }
        )

    highlight_count, highlight_chars = write_reasoning_highlights(con)
    related = export_related_sessions(con)
    ledger = export_ledger()

    metadata = {
        "run": ROOT.name,
        "target": TARGET,
        "engagement_id": ENGAGEMENT,
        "exported_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sessions": session_infos,
        "related_session_count": len(related),
        "sources": {
            "opencode_db": str(OPENCODE_DB),
            "assessments_db": str(ARGUS_DB),
            "workspace_original": str(WORK_DIR),
        },
        "redaction": {
            "workspace_files_changed": changed_workspace,
            "evidence_files_changed": changed_evidence,
            "mask": "[REDACTED] / [REDACTED_JWT]",
        },
        "files": {
            "main_transcript": "logs/main-session.transcript.log",
            "attacker_transcript": "logs/attacker-subagent.transcript.log",
            "main_timeline": "logs/main-session.timeline.log",
            "attacker_timeline": "logs/attacker-subagent.timeline.log",
            "main_json": "logs/main-session.session.json",
            "attacker_json": "logs/attacker-subagent.session.json",
            "reasoning_highlights": "logs/reasoning-highlights.log",
            "ledger": "ledger.json",
        },
        "ctf_flags": ledger.get("ctf_flags") if ledger else [],
    }
    (LOG_DIR / "session-metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print("Exported sessions:")
    for info in session_infos:
        print(
            f"- {info['label']}: {info['id']} | messages={info['message_count']} | "
            f"full_chars={info['full_transcript_chars']} | timeline_chars={info['timeline_chars']} | "
            f"{info['created_utc']} -> {info['updated_utc']}"
        )
    print(f"Reasoning highlights: {highlight_count} blocks, {highlight_chars} chars")
    print(f"Related sessions: {len(related)}")
    print(f"Ledger flags: {len(ledger.get('ctf_flags', [])) if ledger else 0}")
    print(f"Redacted workspace files: {changed_workspace}; evidence files: {changed_evidence}")


if __name__ == "__main__":
    main()
