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
from backend.pipeline.stage_attack_vector import UNLOGGED_PLACES, AttackVectorStage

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


def _sig(pattern, where):
    return {"pattern": pattern, "where": where, "derived_from": "a quote"}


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

def test_the_places_no_log_records_are_the_five_of_the_plan():
    assert UNLOGGED_PLACES == {"file_content", "network_payload", "request_body", "response_body", "response_header"}


def test_such_a_pattern_is_left_out_of_the_rule_writers_list_with_a_line_saying_so():
    """Adjusted after the live check (log 2026-11-11): labelled, such a pattern was still matched in CommandLine."""
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [
        _sig("var payload = ", "file_content"), _sig("POST /upload", "request_body"), _sig("whoami /priv", "process_cmdline")]})
    assert "var payload" not in shown and "POST /upload" not in shown
    assert "`whoami /priv`" in shown
    assert "2 patterns from inside a file, a network payload or a request or response body were left out" in shown


def test_when_every_pattern_is_from_such_a_place_the_list_says_none_is_left():
    shown = AttackVectorStage.format_payload_signatures({"payload_signatures": [_sig("IOCTL_KS_PROPERTY", "network_payload")]})
    assert "IOCTL_KS_PROPERTY" not in shown
    assert shown.startswith("No explicit payload signatures identified.") and "1 pattern from inside" in shown


def test_the_instructions_keep_a_general_sentence_about_strings_from_inside_files():
    text = prompts.RULE_GENERATION
    assert "not recorded by a log" not in text
    assert "A string from inside a script, a file or a request body is not in the command line or the URL" in text


def test_the_check_does_not_count_such_patterns_as_unused():
    result = _check(patterns=[("var payload = ", "file_content"), ("POST /upload", "request_body"),
                              ("whoami /priv", "process_cmdline")])
    assert result["payload_signatures_covered"] == ["whoami /priv"]
    assert result["payload_signatures_missed"] == []
    assert result["payload_signatures_unlogged"] == ["var payload = ", "POST /upload"]
    assert not any("payload signatures were not referenced" in w for w in result["warnings"])


def test_the_half_unused_trigger_counts_only_patterns_from_logged_places():
    vector = {"payload_signatures": [_sig("a-file-string", "file_content"), _sig("b-file-string", "file_content"),
                                     _sig("c-body-string", "request_body"), _sig("whoami /priv", "process_cmdline")],
              "kill_chain_stages": [], "incidental_artifacts": []}
    coverage = AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])
    assert _orchestrator_says_regenerate(coverage, vector) == (False, None)       # 0 of 1 logged pattern unused
    vector["payload_signatures"].append(_sig("certutil -decode", "process_cmdline"))
    coverage = AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": RULE}])
    assert _orchestrator_says_regenerate(coverage, vector) == (True, ["patterns"])       # 1 of 2 unused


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
    assert {"host_footprint", "payload_signatures", "kill_chain_requirement", "coverage_feedback",
            "first_rule_logsource", "attack_vector_summary"} <= slots
