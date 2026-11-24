"""Tests for the record of every step (the user, 2026-11-23: "I want to show every step done my AI assistant like each
output made by the assistant"; "I want fresh runs for both attacks"): each run row also keeps the PoC step's notes and
the references the pipeline retrieved. Measurement only - the rules a user gets are unchanged.

Why: a saved row kept the output of every model step but one. Of the PoC step it kept only the count of code pieces
(`poc_snippets_found`), not its notes (the behaviours it read in the code and the attack flow), which the later steps
are given. And it kept none of what the pipeline looked up: the similar Sigma rules and the Sysmon notes the rule
writer is shown, and the ATT&CK techniques the analysis is shown. Offline.
"""

from __future__ import annotations

from backend.pipeline.orchestrator import PipelineOrchestrator
from eval.run_eval import DIAGNOSIS_FIELDS, _record_result

GOLD = {"title": "Gold", "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"sel": {"Image|endswith": "cmd.exe"}, "condition": "sel"}}
RULE = ("title: t\nlogsource:\n  category: process_creation\n  product: windows\n"
        "detection:\n  sel:\n    Image|endswith: cmd.exe\n  condition: sel\n")
BEHAVIOURS = [{"behavior": "starts a process", "indicator": "ProcessBuilder"}]
FLOW = "message -> class built -> XML fetched -> process started"
RETRIEVED = {"sigma": ["title: a similar rule"], "mitre": ["T1190 Exploit Public-Facing Application"],
             "sysmon": ["Event ID 1: process creation"]}


def _result(context=RETRIEVED):
    result = {"rule": f"```yaml\n{RULE}```",
              "pipeline_metadata": {"poc_snippets_found": 2, "poc_behavioral_indicators": BEHAVIOURS,
                                    "poc_attack_flow": FLOW}}
    if context is not None:
        result["context"] = context
    return result


def test_the_pipeline_hands_the_poc_steps_notes_to_the_metadata():
    meta = PipelineOrchestrator._pipeline_metadata(
        {"poc_analysis": {"snippets_found": 2, "behavioral_indicators": BEHAVIOURS, "attack_flow": FLOW}})
    assert meta["poc_behavioral_indicators"] == BEHAVIOURS
    assert meta["poc_attack_flow"] == FLOW


def test_the_harness_keeps_the_poc_steps_notes():
    assert "poc_behavioral_indicators" in DIAGNOSIS_FIELDS and "poc_attack_flow" in DIAGNOSIS_FIELDS


def test_a_row_keeps_the_poc_notes_next_to_the_count():
    row = {}
    _record_result(row, _result(), GOLD)
    assert row["pipeline"]["poc_snippets_found"] == 2
    assert row["pipeline"]["poc_behavioral_indicators"] == BEHAVIOURS
    assert row["pipeline"]["poc_attack_flow"] == FLOW


def test_a_row_keeps_what_the_pipeline_retrieved():
    row = {}
    _record_result(row, _result(), GOLD)
    assert row["retrieved"] == RETRIEVED


def test_a_row_without_references_says_none_were_retrieved():
    row = {}
    _record_result(row, _result(context=None), GOLD)
    assert row["retrieved"] == {"sigma": [], "mitre": [], "sysmon": []}


def test_the_rules_and_their_scores_are_recorded_as_before():
    row = {}
    _record_result(row, _result(), GOLD)
    assert row["n_rules"] == 1 and row["rules_yaml"] == [RULE.strip()]
    assert row["scores"]["validity"]["parses"] is True
    assert row["error"] is None
