"""Change 62 (plan in the log, 2026-11-11 night, approved): one evidence list for the rule writer.

The analysis names each indicator's log source (code checks it against SigmaHQ's table); the attack-vector stage's
candidate patterns and the analysis's indicators reach the rule writer as one numbered list, each item with what it
is, the log source that records it and its quote; instruction 3 asks for a rule on each item the report supports and
a log records, or a reason under Notes; code records the items, those a final rule holds and the reasons.
Offline: fake clients; no model."""

from __future__ import annotations

import json

from backend.pipeline import prompts
from backend.pipeline.evidence import evidence_items, evidence_reasons, evidence_use, format_evidence
from backend.pipeline.orchestrator import PipelineOrchestrator
from backend.pipeline.stage_analysis import normalize_indicators
from backend.pipeline.stage_generate import GenerateStage


def _sig(pattern, where="process_cmdline", log_source="process_creation", quote="the report says so"):
    s = {"pattern": pattern, "where": where, "derived_from": quote}
    if log_source is not None:
        s["log_source"] = log_source
        s["log_source_on_table"] = log_source not in ("none", "exploit_attempt")
    return s


def _ind(value, kind="file_path", log_source="process_creation", context="named in the report"):
    i = {"value": value, "type": kind, "context": context, "confidence": "high"}
    if log_source is not None:
        i["log_source"] = log_source
        i["log_source_on_table"] = log_source not in ("none", "exploit_attempt")
    return i


RULE = """title: X
id: 11111111-2222-3333-4444-555555555555
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\GRB_NET.exe'
    condition: selection
"""


# --- 1. the analysis names each indicator's log source ---------------------------------------------------------------

def test_each_indicators_log_source_is_checked_against_sigmahqs_table():
    out = normalize_indicators([_ind("a.exe", log_source="Process_Creation"), _ind("b", log_source="none"),
                                _ind("c", log_source="exploit_attempt"), {"value": "d", "type": "other"}, "bare"])
    assert out[0]["log_source"] == "process_creation" and out[0]["log_source_on_table"] is True
    assert out[1]["log_source_on_table"] is False and out[2]["log_source_on_table"] is False
    assert out[3]["log_source_on_table"] is None                      # no log source given: an older answer
    assert out[4] == "bare"                                           # anything else is passed on as it was


def test_the_analysis_prompt_asks_for_each_indicators_log_source_from_part_3s_tables():
    text = prompts.COMBINED_ANALYSIS
    part1 = text[text.index("## PART 1"):text.index("## PART 2")]
    assert "`log_source`" in part1 and "`none`" in part1 and "PART 3" in part1
    output = text[text.index("### Output Format"):]
    assert '"log_source": "' in output.split('"attack_summary"')[0]


def test_the_analysis_stage_records_each_indicators_check():
    class _Client:
        model_name = "fake"

        def generate(self, prompt, **kwargs):
            return json.dumps({"indicators": [{"value": "GRB_NET.exe", "type": "process", "context": "q",
                                               "confidence": "high", "log_source": "process_creation"}],
                               "attack_summary": "s", "ttp_mappings": [], "logsource_suggestions": []})

    from backend.pipeline.stage_analysis import AnalysisStage
    context = AnalysisStage(_Client(), "fake", _NoRag()).run({
        "preprocessed": {"combined_text": "A report."}, "attack_vector": {}, "original_query": "x"})
    assert context["extraction"]["indicators"][0]["log_source_on_table"] is True


# --- 2. one evidence list ---------------------------------------------------------------------------------------------

def test_patterns_come_first_then_indicators_numbered_with_duplicates_merged():
    ev = evidence_items({"payload_signatures": [_sig("C:\\Temp\\GT_NET.exe"), _sig("whoami /priv")]},
                        [_ind("c:\\\\temp\\\\gt_net.exe"), _ind("GRB_NET.exe")])
    assert [(i["n"], i["value"], i["from"]) for i in ev["items"]] == [
        (1, "C:\\Temp\\GT_NET.exe", "pattern"), (2, "whoami /priv", "pattern"), (3, "GRB_NET.exe", "indicator")]


def test_items_no_log_source_records_are_left_out_and_counted_from_both_lists():
    ev = evidence_items({"payload_signatures": [_sig("IOCTL_KS_PROPERTY", "network_payload", "none")]},
                        [_ind("evil.example.com", "domain", "none"), _ind("GRB_NET.exe")])
    assert [i["value"] for i in ev["items"]] == ["GRB_NET.exe"] and ev["left_out"] == 2


def test_the_limits_stay_ten_patterns_and_every_indicator():
    ev = evidence_items({"payload_signatures": [_sig(f"p{i}.exe") for i in range(14)]},
                        [_ind(f"i{i}.dll") for i in range(12)])
    assert sum(i["from"] == "pattern" for i in ev["items"]) == 10
    assert sum(i["from"] == "indicator" for i in ev["items"]) == 12


def test_each_item_shows_what_it_is_its_log_source_and_its_quote():
    ev = evidence_items({"payload_signatures": [_sig("whoami /priv", quote="it runs whoami /priv")]},
                        [_ind("GRB_NET.exe", "process", context="the scanner GRB_NET.exe")])
    text = format_evidence(ev)
    lines = text.splitlines()
    assert lines[0].startswith("E1. `whoami /priv` (seen in process_cmdline; recorded by Sigma logsource category "
                               "`process_creation`)") and "it runs whoami /priv" in lines[0]
    assert lines[1].startswith("E2. `GRB_NET.exe` (a process; recorded by Sigma logsource category "
                               "`process_creation`)") and "the scanner GRB_NET.exe" in lines[1]
    assert "pattern" not in lines[1] and "indicator" not in lines[0]


def test_an_item_off_sigmahqs_table_says_so_and_one_inferred_from_the_class_keeps_its_mark():
    ev = evidence_items({"payload_signatures": [_sig("abc.exe", "other", "exploit_attempt"),
                                                _sig("$(", "request_uri", "webserver", "inferred_from_class")]}, [])
    text = format_evidence(ev)
    assert "`exploit_attempt` is not a log source SigmaHQ's rules use" in text
    assert "inferred from the kind of attack, not something this report shows" in text


def test_an_item_without_a_log_source_is_shown_without_one():
    text = format_evidence(evidence_items({"payload_signatures": [_sig("certutil -decode", log_source=None)]}, []))
    assert text.startswith("E1. `certutil -decode` (seen in process_cmdline)")


def test_an_empty_list_says_so_and_counts_what_was_left_out():
    text = format_evidence(evidence_items({}, [_ind("x.example.com", "domain", "none")]))
    assert text.startswith("No evidence strings identified.") and "1 item that no log source records" in text


# --- 3. the rule writer's prompt and instruction 3 --------------------------------------------------------------------

def test_the_prompt_has_one_evidence_block_and_no_separate_pattern_or_indicator_block():
    import string
    text = prompts.RULE_GENERATION
    slots = {name for _, name, _, _ in string.Formatter().parse(text) if name}
    assert "evidence" in slots and "payload_signatures" not in slots and "indicators" not in slots
    assert "### Evidence" in text and "### Candidate patterns" not in text and "### Extracted Threat Indicators" not in text
    assert "use those the report supports" in text


def test_instruction_3_asks_for_a_rule_on_each_logged_item_or_a_reason():
    instr = prompts.RULE_GENERATION.split("### Instructions")[1]
    third = instr[instr.index("\n3. "):instr.index("\n4. ")]
    assert "should be matched by a rule" in third and "may share one rule as a list of values" in third
    assert "`E<number>: <why>`" in third and "### Notes" in third
    assert "A string from inside a script, a file or a request body is not in the command line or the URL" in third
    assert "Prefer the candidate patterns" not in prompts.RULE_GENERATION


def test_instructions_7_and_12_keep_no_minimum_and_point_at_the_evidence_list():
    lines = prompts.RULE_GENERATION.splitlines()
    seventh = next(l for l in lines if l.startswith("7. "))
    twelfth = next(l for l in lines if l.startswith("12. "))
    assert "No minimum number of rules" in seventh and "all of selection_*" in seventh
    assert "evidence list" in twelfth and "extracted indicators" not in twelfth


class _CapturingClient:
    model_name = "fake"

    def __init__(self, answer=None):
        self.prompts = []
        self.answer = answer or f"### Rule 1: the scanner\n```yaml\n{RULE}```\n\n### Notes\nE2: no log records it\n"

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        return self.answer


class _NoRag:
    def search(self, *args, **kwargs):
        return {}


def _generate(vector, indicators):
    client = _CapturingClient()
    context = GenerateStage(client, "fake", _NoRag()).run({
        "original_query": "https://example.com/a", "history": [],
        "preprocessed": {"url_content": [], "combined_text": "text"},
        "extraction": {"attack_summary": "summary", "indicators": indicators},
        "ttp_mapping": {"mappings": []}, "logsource_suggestion": {"suggestions": []}, "attack_vector": vector})
    return client.prompts[0], context


def test_the_rule_writer_gets_the_indicators_in_the_list_and_not_as_json():
    prompt, context = _generate({"payload_signatures": [_sig("whoami /priv")]},
                                [_ind("GRB_NET.exe", "process", context="the scanner")])
    block = prompt[prompt.index("### Evidence"):prompt.index("### Host footprint")]
    assert "E1. `whoami /priv`" in block and "E2. `GRB_NET.exe`" in block
    assert '"value": "GRB_NET.exe"' not in prompt
    assert [i["value"] for i in context["evidence_list"]["items"]] == ["whoami /priv", "GRB_NET.exe"]


# --- 4. the record ----------------------------------------------------------------------------------------------------

def test_the_notes_reasons_are_read_by_item_number():
    notes = "Some text.\nE2: no log records it\n- E4 — same as E1\n**E5**: too broad on its own\nE: nothing\n"
    assert evidence_reasons(notes) == {2: "no log records it", 4: "same as E1", 5: "too broad on its own"}


def test_reasons_for_a_range_or_a_list_of_items_count_for_each_of_them():
    # Seen in the first live check (2026-11-11): "E18-E20: ..." was read as item 18 only.
    notes = "E18-E20: scripts used in watering hole attacks\nE21–E29: web exploitation\nE3, E5: same as E1\n"
    reasons = evidence_reasons(notes)
    assert sorted(reasons) == [3, 5, 18, 19, 20] + list(range(21, 30))
    assert reasons[19] == "scripts used in watering hole attacks" and reasons[5] == "same as E1"


def test_a_reason_written_after_the_items_string_in_brackets_is_read_too():
    # Seen in the second live check (2026-11-11): "- E5 (`X`) is not ..." - no colon after the number.
    notes = ("- E5 (IOCTL_KS_PROPERTY) is not directly detectable via process creation logs.\n"
             "- E3 (`ipv4.dll`) is detected via `file_event`.\n"
             "- No rule is written for the entry point.\n")
    reasons = evidence_reasons(notes)
    assert sorted(reasons) == [3, 5]
    assert reasons[5] == "is not directly detectable via process creation logs."
    assert reasons[3] == "is detected via `file_event`."


def test_a_reason_whose_line_names_the_item_as_evidence_is_read_too():
    # Seen in the probe on qwen3-coder-next (2026-11-12): "- Evidence E10 (`X`) is not ..." - none was read.
    notes = ("- Rule 1 uses `GrantedAccess|contains` with hex strings.\n"
             "- Evidence E10 (`\\Device\\KsSynchronousIoControlDevice`) is not directly observable in host logs.\n"
             "- Evidence E11–E14 (driver paths/services) are covered in Rule 2 (`ImageLoaded` for drivers).\n"
             "**Evidence E3**: too broad on its own\n")
    reasons = evidence_reasons(notes)
    assert sorted(reasons) == [3, 10, 11, 12, 13, 14]
    assert reasons[10] == "is not directly observable in host logs."
    assert reasons[12] == "are covered in Rule 2 (`ImageLoaded` for drivers)."
    assert reasons[3] == "too broad on its own"


def test_a_line_that_mentions_an_item_mid_sentence_is_not_a_reason():
    notes = "- Rule 2 uses the evidence E5 as its parent image.\n- The list's E7 is in Rule 1.\n"
    assert evidence_reasons(notes) == {}


def test_the_record_keeps_the_writers_notes_cut_at_4000_characters():
    use = evidence_use({"items": [], "left_out": 0}, [], "E1: x\n" + "y" * 5000)
    assert use["notes"].startswith("E1: x") and len(use["notes"]) == 4000


def test_the_record_says_which_items_a_final_rule_holds_and_why_others_were_left_out():
    ev = evidence_items({"payload_signatures": [_sig("whoami /priv")]}, [_ind("GRB_NET.exe", "process")])
    use = evidence_use(ev, [RULE], "E1: the command line is not in the recording\n")
    assert use["in_final_rule"] == [2] and use["reasons"] == {1: "the command line is not in the recording"}
    assert use["given"] == [{"n": 1, "from": "pattern", "value": "whoami /priv", "log_source": "process_creation",
                             "on_table": True},
                            {"n": 2, "from": "indicator", "value": "GRB_NET.exe", "log_source": "process_creation",
                             "on_table": True}]
    assert use["left_out"] == 0


def test_the_row_records_the_evidence_list():
    meta = PipelineOrchestrator._pipeline_metadata({"evidence_use": {"given": [], "left_out": 1, "in_final_rule": [],
                                                                     "reasons": {}}})
    assert meta["evidence_list"]["left_out"] == 1
    assert PipelineOrchestrator._pipeline_metadata({})["evidence_list"] is None
