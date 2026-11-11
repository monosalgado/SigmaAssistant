"""Change 57 (plan in the log, 2026-11-10): the pipeline's own checks and plumbing do what they say.

a. the coverage check's "do not use" search reads the rules' detections, not their titles, descriptions, references;
b. candidate patterns are compared with backslashes alike on both sides;
c. an attack-vector answer that is not valid JSON keeps the fields it finished;
d. the PoC step reads linked GitHub code before the page's own blocks;
and, measurement only, the first answer's rules and the regeneration's reason are recorded.
Offline: fake clients and stages; no model, no network."""

from __future__ import annotations

import json

from backend.pipeline.orchestrator import PipelineOrchestrator
from backend.pipeline.stage_attack_vector import AttackVectorStage
from backend.pipeline.stage_poc_analysis import PoCAnalysisStage

RULE = """title: SocGholish second stage started by wscript
description: Seen by the vendor's sandbox team.
references:
    - https://github.com/researcher/notes
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\\wscript.exe'
        CommandLine|contains: 'C:\\Users\\Public\\update.js'
    filter_main:
        User: 'lab-admin'
    condition: selection and not filter_main
"""


def _check(artifacts=(), patterns=(), rules=(RULE,)):
    vector = {"incidental_artifacts": [{"value": v, "reason": "r"} for v in artifacts],
              "payload_signatures": [{"pattern": p, "where": "process_cmdline", "derived_from": "q"} for p in patterns],
              "kill_chain_stages": []}
    return AttackVectorStage.coverage_gap_check(vector, [{"yaml_content": text} for text in rules])


# --- a. the "do not use" search reads the detection ------------------------------------------------------------------

def test_a_listed_string_in_the_title_description_or_references_is_not_a_violation():
    result = _check(artifacts=["SocGholish", "sandbox team", "github.com/researcher"])
    assert result["blacklist_violations"] == []
    assert not any("researcher/patch-workflow" in w for w in result["warnings"])


def test_a_listed_string_in_a_detection_value_or_a_field_name_is_a_violation():
    assert _check(artifacts=["update.js"])["blacklist_violations"] == ["update.js"]
    assert _check(artifacts=["ParentImage"])["blacklist_violations"] == ["ParentImage"]


def test_an_exclusion_is_part_of_the_detection():
    assert _check(artifacts=["lab-admin"])["blacklist_violations"] == ["lab-admin"]


def test_the_condition_is_not_searched():
    assert _check(artifacts=["filter_main"])["blacklist_violations"] == ["filter_main"]      # a selection's name
    assert _check(artifacts=["selection and not"])["blacklist_violations"] == []


def test_a_rule_that_is_not_readable_yaml_is_searched_whole_as_before():
    broken = "title: [SocGholish\ndetection: x"
    assert _check(artifacts=["SocGholish"], rules=[broken])["blacklist_violations"] == ["SocGholish"]


def test_a_listed_string_with_a_backslash_is_found_in_a_detection_value():
    assert _check(artifacts=["Users\\Public"])["blacklist_violations"] == ["Users\\Public"]


# --- b. candidate patterns are compared with backslashes alike ---------------------------------------------------------

def test_a_pattern_with_a_windows_path_is_found_in_a_rule_that_writes_the_path():
    result = _check(patterns=["C:\\Users\\Public\\update.js"])
    assert result["payload_signatures_covered"] == ["C:\\Users\\Public\\update.js"]
    assert result["payload_signatures_missed"] == []


def test_a_pattern_without_backslashes_is_found_as_before_and_an_absent_one_is_missed():
    result = _check(patterns=["update.js", "certutil -decode"])
    assert result["payload_signatures_covered"] == ["update.js"]
    assert result["payload_signatures_missed"] == ["certutil -decode"]


def test_where_a_pattern_may_be_found_is_unchanged_the_whole_rule():
    assert _check(patterns=["sandbox team"])["payload_signatures_covered"] == ["sandbox team"]


# --- c. an attack-vector answer that is not valid JSON keeps what it finished -----------------------------------------

class _Client:
    model_name = "fake"

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        return self.answer


def _vector_for(answer: str) -> dict:
    stage = AttackVectorStage(_Client(answer), "fake")
    context = stage.run({"preprocessed": {"combined_text": "A report about an attack."}, "poc_analysis": {}})
    return context["attack_vector"]


GOOD = {"initial_access_vector": "User opens a script from an archive", "protocol": "email",
        "entry_point": "the script", "attacker_controlled_input": "the archive", "preconditions": "social_engineering",
        "vuln_class": "other", "cwe_hint": "", "cvss_attack_vector": "unknown", "payload_signatures": [],
        "primary_telemetry": "process_creation", "secondary_telemetry": [], "kill_chain_stages": ["execution"],
        "incidental_artifacts": [], "confidence": 0.8, "reasoning": "clear"}


def test_a_valid_answer_is_not_marked_as_salvaged():
    vector = _vector_for(json.dumps(GOOD))
    assert vector["initial_access_vector"] == GOOD["initial_access_vector"] and vector["salvaged"] is None


def test_an_answer_with_a_syntax_error_keeps_the_fields_before_it():
    text = json.dumps(GOOD, indent=1).replace('"primary_telemetry": "process_creation",',
                                              '"primary_telemetry": "process_creation" "oops"')
    vector = _vector_for(text)
    assert vector["initial_access_vector"] == GOOD["initial_access_vector"]
    assert vector["protocol"] == "email" and vector["vuln_class"] == "other"
    assert vector["kill_chain_stages"] == [] and vector["confidence"] == 0.0        # after the error: the defaults
    assert "initial_access_vector" in vector["salvaged"] and "kill_chain_stages" not in vector["salvaged"]
    assert "not valid JSON" in vector["reasoning"]


def test_an_answer_with_nothing_complete_before_the_error_gives_the_empty_vector_as_before():
    vector = _vector_for("this is not JSON at all")
    assert vector["initial_access_vector"] == "" and vector["salvaged"] is None
    assert vector["reasoning"].startswith("Extraction failed")


# --- d. the PoC step reads linked GitHub code first ---------------------------------------------------------------

def _poc_prompt(page_blocks: int) -> str:
    text = "\n".join(f"```python\nprint('page block number {i} of the article')\n```" for i in range(page_blocks))
    client = _Client(json.dumps({"behavioral_indicators": [], "attack_flow": ""}))
    stage = PoCAnalysisStage(client, "fake")
    stage._fetch_github_code = lambda _text: [{"language": "python", "source": "github",
                                               "source_url": "https://github.com/o/r/blob/main/poc.py",
                                               "content": "LINKED_POC_BODY = 1  # the file the page links to"}]
    stage.run({"preprocessed": {"combined_text": text, "segments": []}})
    return client.prompts[0]


def test_linked_github_code_is_the_first_snippet():
    prompt = _poc_prompt(page_blocks=2)
    assert prompt.index("LINKED_POC_BODY") < prompt.index("page block number 0")
    assert "Snippet 1 (python, from github" in prompt


def test_five_or_more_page_blocks_no_longer_push_the_linked_code_out():
    prompt = _poc_prompt(page_blocks=8)
    assert "LINKED_POC_BODY" in prompt
    assert "page block number 3" in prompt and "page block number 4" not in prompt       # still 5 snippets in all


# --- recorded: the first answer's rules and the regeneration's reason ---------------------------------------------

class _Generate:
    """Writes "first" rules, then "second" rules on the retry."""

    def __init__(self):
        self.calls = 0

    def run(self, context):
        self.calls += 1
        context["generation"] = {"rules": [{"yaml_content": f"rule of answer {self.calls}"}], "notes": ""}
        return context


class _Review:
    def __init__(self, valid_first=True):
        self.valid_first, self.calls = valid_first, 0

    def run(self, context):
        self.calls += 1
        valid = self.valid_first or self.calls > 1
        context["validation"] = {"is_valid": valid, "issues": [] if valid else [
            {"severity": "error", "field": "rule[0]", "message": "Invalid Sigma rule"}], "corrected_rules": []}
        context["optimization"] = {"rules": [{"yaml_content": r["yaml_content"] + ", reviewed", "changes_made": []}
                                             for r in context["generation"]["rules"]], "summary": "", "all_changes": []}
        return context


def _run(valid_first=True, vector=None):
    orchestrator = PipelineOrchestrator(None, "fake", vector_store=None)
    orchestrator.generate, orchestrator.review = _Generate(), _Review(valid_first)
    context = {"attack_vector": vector or {}, "extraction": {"indicators": []}}
    list(orchestrator._generation_events(context))
    return orchestrator._pipeline_metadata(context)


def test_a_case_that_is_not_regenerated_records_no_first_answer_and_no_reason():
    meta = _run()
    assert meta["generation_retried"] is False
    assert meta["first_pass_rules"] is None and meta["regeneration_reason"] is None


def test_a_regeneration_for_validation_errors_records_the_first_answers_final_rules():
    meta = _run(valid_first=False)
    assert meta["generation_retried"] is True
    assert meta["first_pass_rules"] == ["rule of answer 1, reviewed"]
    assert meta["regeneration_reason"] == {"kind": "validation", "triggers": []}


def test_a_regeneration_for_coverage_records_which_triggers_fired():
    vector = {"confidence": 0.9, "kill_chain_stages": ["initial_access"], "entry_point": "/never/in/a/rule",
              "payload_signatures": [{"pattern": "absent-pattern", "where": "request_uri", "derived_from": "q"}],
              "incidental_artifacts": [{"value": "rule of answer", "reason": "r"}]}
    meta = _run(vector=vector)
    assert meta["generation_retried"] is True
    assert meta["first_pass_rules"] == ["rule of answer 1, reviewed"]
    # Change 59: an entry point no rule covers is a note, no longer a trigger.
    assert meta["regeneration_reason"] == {"kind": "coverage", "triggers": ["patterns", "do_not_use"]}


def test_the_synchronous_path_records_the_same(monkeypatch):
    orchestrator = PipelineOrchestrator(None, "fake", vector_store=None)
    monkeypatch.setattr(orchestrator, "classify_intent", lambda *a, **k: {"intent": "generate_rule"})
    passthrough = type("Stage", (), {"run": staticmethod(lambda context: context)})()
    for name in ("preprocess", "poc_analysis", "web_enrich", "attack_vector", "analysis"):
        setattr(orchestrator, name, passthrough)
    orchestrator.generate, orchestrator.review = _Generate(), _Review(valid_first=False)
    meta = orchestrator.run_sync("https://example.com/report")["pipeline_metadata"]
    assert meta["first_pass_rules"] == ["rule of answer 1, reviewed"]
    assert meta["regeneration_reason"] == {"kind": "validation", "triggers": []}
