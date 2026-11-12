"""Change 59 (plan in the log, 2026-11-10): the rule writer is asked for a rule for each step the report shows, in
the log that records it, and for nothing else.

1. no rule per tactic; 2. a rule on the entry point only when a log records it, and its absence no longer
regenerates the rules; 3. candidate patterns from places no log records are context, and the coverage check does not
ask for them; 4. a rule for each footprint step with a quote, actor and target from the same step.
Offline: prompt text and code only; no model."""

from __future__ import annotations

from backend.pipeline import domain_knowledge as dk
from backend.pipeline import prompts
from backend.pipeline.orchestrator import PipelineOrchestrator
from backend.pipeline import stage_attack_vector
from backend.pipeline.stage_attack_vector import AttackVectorStage, normalize_signatures

RULE = """title: Shell started by the service
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\\java.exe'
        CommandLine|contains: 'whoami /priv'
    condition: selection
"""


def _sig(pattern, where, log_source=None):
    """A candidate pattern; with `log_source`, normalised as the stage does (its check against SigmaHQ's table)."""
    signature = {"pattern": pattern, "where": where, "derived_from": "a quote"}
    if log_source is not None:
        signature["log_source"] = log_source
        signature = normalize_signatures([signature])[0]
    return signature


def _check(patterns=(), stages=("initial_access", "execution", "persistence"), entry_point="/api/never/in/a/rule"):
    vector = {"payload_signatures": [_sig(p, w) for p, w in patterns], "kill_chain_stages": list(stages),
              "entry_point": entry_point, "incidental_artifacts": []}
    return AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])


# --- 1. no rule per tactic --------------------------------------------------------------------------------------

def test_the_rule_writer_is_no_longer_told_to_write_a_rule_per_stage():
    text = prompts.RULE_GENERATION
    assert "AT LEAST N rules" not in text and "MULTI-STAGE EXPLOITS MUST BE MULTIPLE RULES" not in text
    assert "No minimum number of rules" in text
    assert "not for a tactic because it is listed" in text


def test_the_tactics_block_names_them_as_context_not_as_a_number_of_rules():
    block = dk.format_kill_chain_requirement(["initial_access", "execution", "persistence"])
    assert "MANDATORY" not in block and "AT LEAST" not in block and "PER stage" not in block
    assert "`initial_access`, `execution`, `persistence`" in block
    assert "not a number of rules to reach" in block
    assert "different steps" in block                       # the sentence against ANDing them stays
    assert dk.format_kill_chain_requirement([]) == ""


def test_one_tactic_gets_the_same_plain_block():
    block = dk.format_kill_chain_requirement(["execution"])
    assert "`execution`" in block and "sufficient" not in block and "not a number of rules to reach" in block


def test_fewer_rules_than_tactics_is_no_longer_a_gap():
    result = _check(patterns=[("whoami /priv", "process_cmdline")])
    assert result["kill_chain_gap"] is None
    assert not any("kill-chain stages" in w for w in result["warnings"])


# --- 2. a rule on the entry point only when a log records it ---------------------------------------------------

def test_the_entry_point_rule_is_asked_for_only_when_a_log_records_it():
    text = prompts.RULE_GENERATION
    assert "MUST target the PRIMARY ATTACK VECTOR" not in text and "Initial-access detection is MANDATORY" not in text
    assert "anchor at least ONE rule on this" not in text
    assert "only when a log source on SigmaHQ's tables records it" in text


def test_an_uncovered_entry_point_is_still_noted_for_the_analyst():
    result = _check()
    assert result["initial_access_covered"] is False
    assert any("primary attack vector" in w for w in result["warnings"])


def _orchestrator_says_regenerate(coverage: dict, vector: dict) -> tuple:
    orchestrator = PipelineOrchestrator(None, "fake", vector_store=None)
    context = {"attack_vector": dict(vector, confidence=0.9), "generation": {"rules": [{"yaml_content": RULE}]},
               "coverage_check": coverage}
    return orchestrator._should_regenerate_for_coverage(context), context.get("coverage_triggers")


def test_an_uncovered_entry_point_alone_no_longer_regenerates_the_rules():
    coverage = _check()
    assert _orchestrator_says_regenerate(coverage, {"payload_signatures": []}) == (False, None)


def test_the_retrys_feedback_no_longer_demands_an_entry_point_rule():
    feedback = dk.format_coverage_feedback({"warnings": ["x"], "initial_access_covered": False,
                                            "payload_signatures_missed": ["abc"]})
    assert "primary attack vector" not in feedback and "MUST match the entry point" not in feedback
    assert "`abc`" in feedback


# --- 3. patterns from places no log records are context ------------------------------------------------------------

def test_the_pipeline_keeps_no_list_of_places_of_its_own():
    """Second adjustment (log 2026-11-11): the fixed list of places was a judgement in code, and wrong for file
    names filed under file_content; the model names the log source, code checks it against SigmaHQ's table."""
    assert not hasattr(stage_attack_vector, "UNLOGGED_PLACES")


def test_a_patterns_log_source_is_checked_against_sigmahqs_table():
    on, svc, off, none, missing = normalize_signatures([
        {"pattern": "a", "where": "process_cmdline", "log_source": " Process_Creation "},
        {"pattern": "b", "where": "other", "log_source": "windows/security"},
        {"pattern": "c", "where": "other", "log_source": "exploit_attempt"},
        {"pattern": "d", "where": "request_body", "log_source": "None"},
        {"pattern": "e", "where": "request_uri"}])
    assert (on["log_source"], on["log_source_on_table"]) == ("process_creation", True)
    assert svc["log_source_on_table"] is True
    assert (off["log_source"], off["log_source_on_table"]) == ("exploit_attempt", False)
    assert (none["log_source"], none["log_source_on_table"]) == ("none", False)
    assert "log_source" not in missing and missing["log_source_on_table"] is None
    assert normalize_signatures("not a list") == [] and normalize_signatures([1, {"pattern": "x"}])[0]["pattern"] == "x"


def test_the_rule_writers_list_shows_each_patterns_log_source_and_leaves_out_those_marked_none():
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [
        _sig("MoriyaStreamWatchmen.sys", "file_content", "file_event"), _sig("POST /upload", "request_body", "none"),
        _sig("var payload = ", "file_content", "none"), _sig("whoami /priv", "process_cmdline", "process_creation")]})
    assert "`MoriyaStreamWatchmen.sys`" in shown and "recorded by Sigma logsource category `file_event`" in shown
    assert "`whoami /priv`" in shown
    assert "POST /upload" not in shown and "var payload" not in shown
    assert "2 patterns that no log source records (as the attack-vector stage says) were left out" in shown


def test_a_log_source_sigmahq_does_not_use_is_shown_with_a_note():
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [_sig("abc.exe", "other", "exploit_attempt")]})
    assert "`abc.exe`" in shown and "not a log source SigmaHQ's rules use" in shown


def test_a_pattern_without_a_log_source_is_shown_as_before():
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [_sig("abc.exe", "process_cmdline")]})
    assert shown == "- `abc.exe` (in process_cmdline) — a quote"


def test_when_every_pattern_is_marked_none_the_list_says_none_is_left():
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [_sig("IOCTL_KS_PROPERTY", "network_payload", "none")]})
    assert shown.startswith("No explicit payload signatures identified.") and "1 pattern that no log source records" in shown


def test_the_instructions_keep_a_general_sentence_about_strings_from_inside_files():
    text = prompts.RULE_GENERATION
    assert "A string from inside a script, a file or a request body is not in the command line or the URL" in text


def test_the_check_asks_only_for_patterns_whose_log_source_is_on_the_table():
    result = _check(patterns=[])
    vector = {"payload_signatures": [_sig("var payload = ", "file_content", "none"), _sig("abc.exe", "other", "exploit_attempt"),
                                     _sig("whoami /priv", "process_cmdline", "process_creation"),
                                     _sig("certutil -decode", "process_cmdline")],
              "kill_chain_stages": [], "incidental_artifacts": []}
    result = AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])
    assert result["payload_signatures_covered"] == ["whoami /priv"]
    assert result["payload_signatures_missed"] == ["certutil -decode"]          # no log source given: asked as before
    assert result["payload_signatures_unlogged"] == ["var payload = "]
    assert result["payload_signatures_off_table"] == ["abc.exe"]


def test_the_half_unused_trigger_counts_only_the_patterns_the_check_asks_for():
    vector = {"payload_signatures": [_sig("a-file-string", "file_content", "none"), _sig("b-body-string", "request_body", "none"),
                                     _sig("whoami /priv", "process_cmdline", "process_creation")],
              "kill_chain_stages": [], "incidental_artifacts": []}
    coverage = AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])
    assert _orchestrator_says_regenerate(coverage, vector) == (False, None)
    vector["payload_signatures"].append(_sig("certutil -decode", "process_cmdline", "process_creation"))
    coverage = AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])
    assert _orchestrator_says_regenerate(coverage, vector) == (True, ["patterns"])


def test_the_attack_vector_prompt_asks_for_each_patterns_log_source_from_the_tables():
    text = prompts.ATTACK_VECTOR_EXTRACTION
    part = text[text.index("### 3. Payload signatures"):text.index("### 4. Telemetry surfaces")]
    assert "`log_source`" in part and "`none`" in part and "same two tables" in part
    for example in ("Example A", "Example B", "Example C"):
        block = text[text.index(f"**{example}"):]
        block = block[:block.index('"primary_telemetry"')]
        assert block.count('"log_source"') == block.count('"pattern"') > 0


def test_the_stage_records_each_patterns_check(monkeypatch):
    import json as _json

    class _Client:
        model_name = "fake"

        def generate(self, prompt, **kwargs):
            return _json.dumps({"initial_access_vector": "x", "payload_signatures": [
                {"pattern": "whoami", "where": "process_cmdline", "derived_from": "q", "log_source": "process_creation"}]})

    context = AttackVectorStage(_Client(), "fake").run({"preprocessed": {"combined_text": "A report."}, "poc_analysis": {}})
    assert context["attack_vector"]["payload_signatures"][0]["log_source_on_table"] is True


# --- 4. one step, one rule ---------------------------------------------------------------------------------------

def test_the_footprint_instruction_asks_for_a_rule_per_step_with_a_quote_from_one_step_each():
    text = prompts.RULE_GENERATION
    assert "At least one rule MUST detect a step of the HOST FOOTPRINT" not in text
    assert "each step of the HOST FOOTPRINT" in text and "whose evidence is a quote" in text
    assert "from the same step" in text
    for field in ("ParentImage", "ImageLoaded", "TargetFilename"):        # Change 54's field guidance stays
        assert field in text


def test_each_rules_heading_says_which_step_it_detects():
    assert "which step of the attack this rule detects, and what in the report shows it" in prompts.RULE_GENERATION


def test_the_prompt_still_formats_with_the_same_slots():
    import string
    slots = {name for _, name, _, _ in string.Formatter().parse(prompts.RULE_GENERATION) if name}
    # Change 62: the candidate patterns reach the writer in the evidence list (`evidence`), not `payload_signatures`.
    assert {"host_footprint", "evidence", "kill_chain_requirement", "coverage_feedback",
            "first_rule_logsource", "attack_vector_summary"} <= slots
