"""Change 60 (plan in the log, 2026-11-10): review returns its findings and only the rules it changes.

The rules go to review numbered; it answers in text - issues, then each changed rule complete under `### Rule N`
in a yaml block, then a summary. Code puts a returned rule in its place and applies Change 55's check to it; a rule
review does not return stays exactly as written. Offline: a fake client; no model."""

from __future__ import annotations

from backend.pipeline import prompts
from backend.pipeline.orchestrator import PipelineOrchestrator
from backend.pipeline.stage_review import ReviewStage, parse_review


def _rule(title, image):
    return f"""title: {title}
id: 0b0e1a9c-6d0c-4c0e-9a55-1f0c3c1d2e3f
status: experimental
description: Detects {title}.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\{image}'
    condition: selection
level: high
"""


ONE, TWO, THREE = _rule("First", "one.exe"), _rule("Second", "two.exe"), _rule("Third", "three.exe")
TWO_CHANGED = TWO.replace("'\\two.exe'", "'\\two-fixed.exe'")
TWO_BROKEN = TWO.replace("condition: selection", "condition: selection_ *")

ANSWER = f"""### Issues
- [warning] rule 2: the file name was misspelled
- [info] rule 3: a false positive entry would help

### Rule 2: corrected the file name
```yaml
{TWO_CHANGED}```

### Summary
One rule corrected.
"""


# --- reading the answer -------------------------------------------------------------------------------------------

def test_issues_are_read_with_their_severity_rule_and_message():
    review = parse_review(ANSWER, 3)
    assert review["issues"] == [
        {"severity": "warning", "field": "rule[1]", "message": "the file name was misspelled"},
        {"severity": "info", "field": "rule[2]", "message": "a false positive entry would help"}]


def test_none_is_no_issue_and_an_unknown_severity_or_a_bare_line_is_a_warning():
    assert parse_review("### Issues\n- none\n\n### Summary\nFine.\n", 2)["issues"] == []
    review = parse_review("### Issues\n- [critical] rule 1: too broad\n- the second rule repeats the first\n", 2)
    assert review["issues"] == [{"severity": "warning", "field": "rule[0]", "message": "too broad"},
                                {"severity": "warning", "field": "rules", "message": "the second rule repeats the first"}]


def test_only_the_rules_review_returns_are_changed_each_with_its_reason():
    review = parse_review(ANSWER, 3)
    assert list(review["changed"]) == [2]
    assert review["changed"][2]["yaml_content"].strip() == TWO_CHANGED.strip()
    assert review["changed"][2]["why"] == "corrected the file name"
    assert review["summary"] == "One rule corrected." and review["readable"] is True


def test_a_rule_number_that_does_not_exist_is_ignored_and_recorded():
    review = parse_review(ANSWER.replace("### Rule 2:", "### Rule 7:"), 3)
    assert review["changed"] == {} and review["ignored"] == [7]


def test_a_rule_heading_without_a_yaml_block_changes_nothing():
    review = parse_review("### Issues\n- none\n\n### Rule 1: looks fine\n\n### Summary\nNothing to change.\n", 2)
    assert review["changed"] == {} and review["ignored"] == []


def test_an_answer_in_another_shape_changes_nothing_and_is_marked_unreadable():
    review = parse_review('{"is_valid": true, "optimized_rules": []}', 3)
    assert review == {"issues": [], "changed": {}, "ignored": [], "summary": "", "readable": False}


# --- the stage ----------------------------------------------------------------------------------------------------

class _Client:
    model_name = "fake"

    def __init__(self, answer):
        self.answer, self.prompts, self.kwargs = answer, [], []

    def generate(self, prompt, **kwargs):
        self.prompts.append(prompt)
        self.kwargs.append(kwargs)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _review(answer, rules=(ONE, TWO, THREE)):
    client = _Client(answer)
    context = {"generation": {"rules": [{"yaml_content": r, "explanation": "why"} for r in rules]},
               "extraction": {"indicators": [], "attack_summary": "An attack."}}
    return ReviewStage(client, "fake", None).run(context), client


def test_a_returned_rule_takes_its_place_and_the_others_stay_exactly_as_written():
    context, _ = _review(ANSWER)
    final = [r["yaml_content"] for r in context["optimization"]["rules"]]
    assert final[0] == ONE and final[2] == THREE
    assert final[1].strip() == TWO_CHANGED.strip()
    assert [r["changes_made"] for r in context["optimization"]["rules"]] == [[], ["corrected the file name"], []]
    assert context["optimization"]["returned"] == [2] and context["optimization"]["all_changes"] == ["corrected the file name"]
    assert context["optimization"]["summary"] == "One rule corrected."


def test_a_returned_rule_that_no_longer_runs_is_dropped_by_change_55s_check():
    context, _ = _review(ANSWER.replace(TWO_CHANGED, TWO_BROKEN))
    assert [r["yaml_content"] for r in context["optimization"]["rules"]] == [ONE, TWO, THREE]
    assert [r["rule"] for r in context["optimization"]["reverted"]] == [2]


def test_reviews_issues_join_the_validation_and_an_error_makes_the_rules_invalid():
    context, _ = _review(ANSWER)
    assert context["validation"]["is_valid"] is True
    assert {"severity": "warning", "field": "rule[1]", "message": "the file name was misspelled"} in context["validation"]["issues"]
    context, _ = _review(ANSWER.replace("[warning] rule 2", "[error] rule 2"))
    assert context["validation"]["is_valid"] is False


def test_the_rules_go_to_review_numbered_each_in_a_yaml_block_and_the_answer_is_not_asked_as_json():
    _, client = _review(ANSWER)
    prompt = client.prompts[0]
    assert "### Rule 1\n```yaml\n" + ONE.strip() + "\n```" in prompt and "### Rule 3\n```yaml\n" in prompt
    assert client.kwargs[0]["json_mode"] is False


def test_an_unreadable_answer_or_a_failed_call_leaves_every_rule_as_written():
    for answer in ("I have no comments.", RuntimeError("timeout")):
        context, _ = _review(answer)
        assert [r["yaml_content"] for r in context["optimization"]["rules"]] == [ONE, TWO, THREE]
        assert context["optimization"]["returned"] == [] and context["optimization"]["readable"] is False
        assert context["validation"]["is_valid"] is True


# --- the prompt and the record --------------------------------------------------------------------------------------

def test_the_review_prompt_asks_for_text_and_only_for_the_rules_it_changes():
    text = prompts.COMBINED_REVIEW
    assert "Respond with JSON only" not in text and "optimized_rules" not in text and "yaml_content" not in text
    assert "only the rules you change" in text and "### Rule <number>:" in text and "### Issues" in text
    assert "Do not return a rule you do not change" in text
    assert "a backslash in a path is written once" in text


def test_review_returns_a_rule_only_to_fix_a_problem_it_lists():
    """Adjusted after the live check (log 2026-11-11): review returned every rule, mostly to rewrite tags."""
    text = prompts.COMBINED_REVIEW
    assert "Return a rule only to fix a problem you list under Issues" in text
    assert "Do not return a rule only to rewrite its tags" in text
    assert "Apply these improvements where beneficial" not in text
    assert "IoC enrichment" not in text and "OPTIONAL detection filters" not in text


def test_review_is_no_longer_asked_to_drop_duplicate_rules():
    assert "Deduplication" not in prompts.COMBINED_REVIEW and "keep the most comprehensive" not in prompts.COMBINED_REVIEW


def test_the_row_records_which_rules_review_returned():
    meta = PipelineOrchestrator._pipeline_metadata({"optimization": {"returned": [2], "ignored": [7], "readable": True}})
    assert meta["review_returned"] == {"rules": [2], "ignored": [7], "readable": True}
    assert PipelineOrchestrator._pipeline_metadata({})["review_returned"] is None
