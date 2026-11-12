"""Change 62 (plan in the log, 2026-11-11 night): the rule writer's evidence list.

The hand-off measure (`eval/handoff_funnel.py`, log 2026-11-11 evening) found that the rule writer uses the candidate
patterns, given as a list with their log source and quote, and largely not the analysis's indicators, given as a JSON
dump further down (a final rule held 12 of 17 expert values given as patterns, 3 of 32 given as indicators). Here
both reach the writer as one numbered list. Each item says what it is, the log source that records it (named by the
stage that proposed it, checked against SigmaHQ's table in code) and the quote it came from. Items marked as
recorded by no log source are left out and counted. Code records the items, those a final rule holds and the reasons
the writer gives under `### Notes` for the items it leaves out.
"""

from __future__ import annotations

import re

from backend.pipeline.indicator_use import _detection_values, _matches, _norm
from backend.pipeline.stage_attack_vector import describe_telemetry

MAX_PATTERNS = 10          # as the candidate-pattern list had (Change 12)
INFERRED = "inferred_from_class"
NOTES_KEPT = 4000          # characters of the writer's notes kept in the record
MAX_RANGE = 200
# A line naming one item, a range or a list of items, then the reason: "E2: ...", "E18-E20: ...", "E3, E5: ...".
# The item's string may follow in brackets, with or without a colon after it ("- E5 (`X`) is not ...").
# The line may name it as evidence first ("- Evidence E10 (`X`) is not ...", the probe of 2026-11-12).
_REASON_RE = re.compile(r"^\s*(?:[-*]\s*)?\**(?:evidence\s+)?(E\d+(?:\s*(?:[-–—,]|and|to)\s*E?\d+)*)\**"
                        r"(?:\s*\([^)\n]*\))?\s*(?:[:.\-–—]\s*|\s+(?=\S))(.+?)\s*$",
                        re.IGNORECASE | re.MULTILINE)
_PART_RE = re.compile(r"(\d+)(?:\s*(?:[-–—]|to)\s*E?(\d+))?", re.IGNORECASE)


def _key(value) -> str:
    """Two strings are the same item when they differ only in case and backslashes."""
    return str(value or "").strip().lower().replace("\\", "")


def evidence_items(attack_vector: dict, indicators: list) -> dict:
    """{"items": [...], "left_out": n}: the attack-vector stage's candidate patterns (the first 10 not marked `none`),
    then the analysis's indicators not marked `none`, each string once, numbered from 1."""
    items, seen = [], set()

    def add(entry: dict) -> None:
        key = _key(entry["value"])
        if not key or key in seen:
            return
        seen.add(key)
        items.append({"n": len(items) + 1, **entry})

    signatures = [s for s in (attack_vector or {}).get("payload_signatures") or [] if isinstance(s, dict)]
    logged = [s for s in signatures if s.get("log_source") != "none"]
    left_out = len(signatures) - len(logged)
    for s in logged[:MAX_PATTERNS]:
        inferred = s.get("derived_from") == INFERRED
        add({"value": str(s.get("pattern") or ""), "from": "pattern", "kind": str(s.get("where") or ""),
             "log_source": s.get("log_source"), "on_table": s.get("log_source_on_table"),
             "quote": "" if inferred else str(s.get("derived_from") or ""), "inferred": inferred})
    for indicator in indicators or []:
        if not isinstance(indicator, dict):
            continue
        if indicator.get("log_source") == "none":
            left_out += 1
            continue
        add({"value": str(indicator.get("value") or ""), "from": "indicator", "kind": str(indicator.get("type") or ""),
             "log_source": indicator.get("log_source"), "on_table": indicator.get("log_source_on_table"),
             "quote": str(indicator.get("context") or ""), "inferred": False})
    return {"items": items, "left_out": left_out}


def _what(item: dict) -> str:
    kind = item.get("kind") or ""
    if item["from"] == "pattern":
        return f"seen in {kind or 'an unnamed place'}"
    kind = kind or "string"
    return f"{'an' if kind[:1].lower() in 'aeiou' else 'a'} {kind}"


def _recorded(item: dict) -> str:
    if item.get("on_table") is True:
        return f"; recorded by {describe_telemetry(item.get('log_source'))}"
    if item.get("on_table") is False:
        return f"; `{item.get('log_source')}` is not a log source SigmaHQ's rules use"
    return ""


def format_evidence(evidence: dict) -> str:
    """The numbered list for the rule writer's prompt."""
    items = (evidence or {}).get("items") or []
    n = (evidence or {}).get("left_out") or 0
    note = (f"({n} item{'s' if n != 1 else ''} that no log source records (as the earlier stages say) "
            f"{'were' if n != 1 else 'was'} left out.)") if n else ""
    if not items:
        return "No evidence strings identified." + (f" {note}" if note else "")
    lines = []
    for item in items:
        if item.get("inferred"):
            source = "inferred from the kind of attack, not something this report shows"
        elif item["from"] == "pattern":
            source = f'"{item["quote"]}"' if item.get("quote") else "no quote"
        else:
            source = item.get("quote") or "no context"
        lines.append(f"E{item['n']}. `{item['value']}` ({_what(item)}{_recorded(item)}) — {source}")
    if note:
        lines.append(note)
    return "\n".join(lines)


def evidence_reasons(notes: str) -> dict:
    """{item number: reason} from lines `E<number>: <why>` in the rule writer's notes, a range (`E18-E20`) or a list
    (`E3, E5`) counting for each item it names; the first reason per number."""
    reasons = {}
    for match in _REASON_RE.finditer(notes or ""):
        why = match.group(2).strip()
        for part in _PART_RE.finditer(match.group(1)):
            first = int(part.group(1))
            last = int(part.group(2)) if part.group(2) else first
            for n in range(first, min(max(first, last), first + MAX_RANGE) + 1):
                reasons.setdefault(n, why)
    return reasons


def evidence_use(evidence: dict, rule_texts: list, notes: str) -> dict:
    """What the record keeps: the items given, those a final rule's detection holds (the matching `indicator_use`
    uses), how many were left out as recorded by no log source, and the writer's reasons by item number."""
    items = (evidence or {}).get("items") or []
    values = [v for text in rule_texts or [] for v in _detection_values(text)]
    held = [item["n"] for item in items
            if len(_norm(item["value"])) >= 3 and any(_matches(_norm(item["value"]), v) for v in values)]
    return {"given": [{"n": i["n"], "from": i["from"], "value": i["value"], "log_source": i.get("log_source"),
                       "on_table": i.get("on_table")} for i in items],
            "left_out": (evidence or {}).get("left_out") or 0,
            "in_final_rule": held,
            "reasons": evidence_reasons(notes),
            "notes": (notes or "")[:NOTES_KEPT]}
