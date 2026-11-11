"""
Combined Review Stage: Validation + Optimization in a single LLM call.

First does deterministic rule validation via pySigma (no LLM needed),
then a single LLM call for semantic review AND optimization.
Runs on the ECONOMY tier since this is a lighter task.
"""

from __future__ import annotations
import json
import re
from dataclasses import fields as dataclass_fields

import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.validation import SigmaValidator
from sigma.validators.base import SigmaValidationIssueSeverity
from sigma.validators.core import validators as CORE_VALIDATORS

from backend.pipeline.base_stage import PipelineStage
from backend.pipeline import prompts


# pySigma grades issues LOW / MEDIUM / HIGH; the pipeline speaks
# info / warning / error. Only "error" blocks the rule and triggers
# regeneration in orchestrator.py.
_SEVERITY_MAP = {
    SigmaValidationIssueSeverity.HIGH: "error",
    SigmaValidationIssueSeverity.MEDIUM: "warning",
    SigmaValidationIssueSeverity.LOW: "info",
}

# attack.<tactic_name> — normalize Sigma tag form (underscores) to MITRE
# phase_name form (dashes). Example: attack.initial_access -> initial-access.
_TACTIC_TAG_RE = re.compile(r"^attack\.([a-z_]+)$")
# attack.tXXXX or attack.tXXXX.YYY — technique ids.
_TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


class ReviewStage(PipelineStage):
    name = "review"
    description = "Validating and optimizing detection rules"

    def __init__(self, client, model_name: str = "", vector_store=None):
        super().__init__(client, model_name)
        self.vector_store = vector_store
        # Lazy-built cache of {technique_id_upper: set(tactic_phase_names)}
        self._mitre_tactics_cache: dict[str, set[str]] | None = None

    def _load_mitre_tactics_map(self) -> dict[str, set[str]]:
        """Build {external_id: set(tactic_phase_names)} from the MITRE RAG
        collection once. Data-driven — never hardcoded; re-ingestion auto-refreshes.
        """
        if self._mitre_tactics_cache is not None:
            return self._mitre_tactics_cache
        mapping: dict[str, set[str]] = {}
        if self.vector_store is None:
            self._mitre_tactics_cache = mapping
            return mapping
        try:
            col = self.vector_store.mitre_collection
            res = col.get(include=["metadatas"])
            for md in res.get("metadatas", []) or []:
                if not md:
                    continue
                ext_id = (md.get("external_id") or "").upper()
                tactics_str = md.get("tactics") or ""
                if not ext_id:
                    continue
                mapping[ext_id] = {
                    t.strip() for t in tactics_str.split(",") if t.strip()
                }
        except Exception as e:
            print(f"[{self.name}] Could not load MITRE tactic map: {e}")
        self._mitre_tactics_cache = mapping
        return mapping

    def _validate_mitre_tactics(self, rules: list[dict]) -> list[dict]:
        """Return list of issue dicts describing tactic↔technique mismatches
        by cross-referencing the rule's `tags:` block against the authoritative
        MITRE ATT&CK tactic graph (loaded from the RAG collection).
        """
        issues: list[dict] = []
        tactic_map = self._load_mitre_tactics_map()
        if not tactic_map:
            return issues  # no source of truth → skip silently

        for i, rule_data in enumerate(rules):
            yaml_content = rule_data.get("yaml_content", "")
            try:
                parsed = yaml.safe_load(yaml_content)
            except yaml.YAMLError:
                continue
            if not isinstance(parsed, dict):
                continue
            tags = parsed.get("tags", []) or []

            declared_tactics: set[str] = set()
            declared_techniques: list[str] = []
            for tag in tags:
                if not isinstance(tag, str):
                    continue
                tac_m = _TACTIC_TAG_RE.match(tag.strip().lower())
                tech_m = _TECHNIQUE_TAG_RE.match(tag.strip().lower())
                if tech_m:
                    declared_techniques.append(tech_m.group(1).upper())
                elif tac_m:
                    declared_tactics.add(tac_m.group(1).replace("_", "-"))

            if not declared_techniques:
                continue

            for tech_id in declared_techniques:
                legit = tactic_map.get(tech_id)
                if legit is None:
                    issues.append({
                        "severity": "warning",
                        "field": f"rule[{i}].tags",
                        "message": (
                            f"Technique {tech_id} is not in the current MITRE "
                            f"ATT&CK data (may be revoked/deprecated). Consider "
                            f"removing this tag or replacing with an active technique."
                        ),
                    })
                    continue
                # Only flag if rule declared tactics AND none overlap with the
                # technique's legitimate tactics.
                if declared_tactics and not (declared_tactics & legit):
                    issues.append({
                        "severity": "warning",
                        "field": f"rule[{i}].tags",
                        "message": (
                            f"Technique {tech_id} is tagged under tactic(s) "
                            f"{sorted(declared_tactics)} but MITRE defines it "
                            f"only under {sorted(legit)}. Remove the mismatched "
                            f"tactic tag, drop the technique, or choose a "
                            f"technique whose tactic matches the behavior."
                        ),
                    })
        return issues

    def run(self, context: dict) -> dict:
        generation = context["generation"]
        rules = generation.get("rules", [])
        extraction = context.get("extraction", {})

        if not rules:
            context["validation"] = {
                "is_valid": False,
                "issues": [{"severity": "error", "field": "rules", "message": "No rules generated"}],
                "corrected_rules": [],
            }
            context["optimization"] = {"rules": [], "summary": "No rules to review", "all_changes": []}
            return context

        # --- Part 1: Deterministic syntax validation (no LLM) ---
        all_syntax_issues = []
        for i, rule_data in enumerate(rules):
            yaml_content = rule_data.get("yaml_content", "")
            issues = self._validate_rule(yaml_content, i)
            all_syntax_issues.extend(issues)

        has_syntax_errors = any(i["severity"] == "error" for i in all_syntax_issues)

        # If there are syntax errors, skip LLM review - report them for retry
        if has_syntax_errors:
            context["validation"] = {
                "is_valid": False,
                "issues": all_syntax_issues,
                "corrected_rules": [r.get("yaml_content", "") for r in rules],
            }
            context["optimization"] = {
                "rules": [{"yaml_content": r.get("yaml_content", ""), "changes_made": []} for r in rules],
                "summary": "Skipped optimization due to syntax errors",
                "all_changes": [],
            }
            return context

        # --- Part 2: Combined LLM review + optimization (FAST model) ---
        # Change 60: the rules go to review numbered, each in a yaml block, so it can name the ones it changes.
        rules_text = "\n\n".join(f"### Rule {i}\n```yaml\n{(r.get('yaml_content', '') or '').strip()}\n```"
                                 for i, r in enumerate(rules, 1))
        indicators = extraction.get("indicators", [])
        indicators_text = json.dumps(indicators, indent=2) if indicators else "None"

        # Collect IoCs for enrichment
        ioc_types = {"ip_address", "domain", "user_agent", "hash"}
        iocs = [ind for ind in indicators if ind.get("type") in ioc_types]
        iocs_text = json.dumps(iocs, indent=2) if iocs else "No IoCs extracted."

        # Pre-compute MITRE tactic ↔ technique mismatches from the authoritative
        # RAG collection so the LLM can fix them in this same pass.
        tactic_issues = self._validate_mitre_tactics(rules)
        if tactic_issues:
            tactic_block_lines = []
            for iss in tactic_issues:
                tactic_block_lines.append(f"- [{iss['field']}] {iss['message']}")
            tactic_issues_text = "\n".join(tactic_block_lines)
        else:
            tactic_issues_text = "No tactic↔technique mismatches detected."

        prompt = prompts.COMBINED_REVIEW.format(
            rules=rules_text,
            attack_summary=extraction.get("attack_summary", ""),
            indicators=indicators_text,
            iocs=iocs_text,
            tactic_issues=tactic_issues_text,
        )

        # Change 60: review answers in text with its issues and only the rules it changes; a rule it does not return
        # stays exactly as written. (It used to return every rule again inside a JSON string.)
        try:
            response_text = self.llm_call(
                prompt, temperature=0.2, json_mode=False, economy=True
            )
            review = parse_review(response_text, len(rules))
        except Exception as e:
            print(f"[{self.name}] LLM review failed, using rules as-is: {e}")
            review = {"issues": [], "changed": {}, "ignored": [], "summary": "Review skipped due to error",
                      "readable": False}
        if not review["readable"]:
            print(f"[{self.name}] Review answer not in the expected form: every rule kept as written")

        # Unpack into validation context
        llm_issues = review["issues"]
        all_issues = all_syntax_issues + tactic_issues + llm_issues
        is_valid = not any(i["severity"] == "error" for i in all_issues)

        optimized_rules = [
            ({"yaml_content": review["changed"][i]["yaml_content"],
              "changes_made": [review["changed"][i]["why"] or "changed by review"]}
             if i in review["changed"] else {"yaml_content": r.get("yaml_content", ""), "changes_made": []})
            for i, r in enumerate(rules, 1)]
        # Change 55: code checks every rule the model returns; a rule review broke is kept as it was before review.
        optimized_rules, reverted = keep_runnable(rules, optimized_rules)
        if reverted:
            print(f"[{self.name}] Kept {len(reverted)} rule(s) as before review: review broke them")

        # Build corrected_rules list (for potential retry)
        corrected_rules = [r.get("yaml_content", "") for r in optimized_rules] if optimized_rules else [r.get("yaml_content", "") for r in rules]

        context["validation"] = {
            "is_valid": is_valid,
            "issues": all_issues,
            "corrected_rules": corrected_rules,
        }

        # Unpack into optimization context
        all_changes = []
        for rule in optimized_rules:
            all_changes.extend(rule.get("changes_made", []))

        context["optimization"] = {
            "rules": optimized_rules,
            "summary": review["summary"],
            "all_changes": all_changes,
            "reverted": reverted,
            # Change 60: which rules review returned, numbers it named that do not exist, and whether its answer
            # had the expected form.
            "returned": sorted(review["changed"]),
            "ignored": review["ignored"],
            "readable": review["readable"],
        }

        error_count = sum(1 for i in all_issues if i["severity"] == "error")
        warning_count = sum(1 for i in all_issues if i["severity"] == "warning")
        print(f"[{self.name}] Valid: {is_valid}, {error_count} errors, "
              f"{warning_count} warnings, {len(all_changes)} optimizations")
        return context

    def _validate_rule(self, yaml_content: str, rule_index: int) -> list:
        """Deterministic Sigma validation via pySigma (no LLM): `validate_rule_text` (Change 47 moved it out unchanged)."""
        return validate_rule_text(yaml_content, f"rule[{rule_index}]")

    @staticmethod
    def _render_issue(issue) -> str:
        return render_issue(issue)


def _fails(yaml_content: str) -> list:
    return [i["message"] for i in validate_rule_text(yaml_content or "") if i["severity"] == "error"]


_REVIEW_HEADING_RE = re.compile(r"^#{2,4}[ \t]*(.*?)[ \t]*$", re.MULTILINE)
_REVIEW_RULE_RE = re.compile(r"^Rule[ \t]*(\d+)[ \t]*[:.\u2014\u2013-]?[ \t]*(.*)$", re.IGNORECASE)
_REVIEW_FENCE_RE = re.compile(r"```ya?ml[^\n]*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_REVIEW_ISSUE_RE = re.compile(r"^\[(\w+)\][ \t]*(?:rule[ \t]*(\d+)[ \t]*[:.\u2014\u2013-]?)?[ \t]*(.*)$", re.IGNORECASE)
_SEVERITIES = ("error", "warning", "info")


def parse_review(text: str, n_rules: int) -> dict:
    """Review's answer (Change 60): its issues, the rules it changes and its summary.

    The answer is text in three parts: `### Issues` (one `- [severity] rule N: message` per line, or `- none`), then
    for each rule review changes `### Rule N: <what changed>` and the complete rule in a yaml block, then
    `### Summary`. Returns {"issues", "changed": {N: {"yaml_content", "why"}}, "ignored": [numbers of rules that do
    not exist], "summary", "readable"}. An answer in another shape changes nothing and is not readable.
    """
    text = text or ""
    headings = [(m.start(), m.end(), m.group(1)) for m in _REVIEW_HEADING_RE.finditer(text)]
    sections = [(title, text[end:(headings[i + 1][0] if i + 1 < len(headings) else len(text))])
                for i, (_, end, title) in enumerate(headings)]
    issues, changed, ignored, summary, seen = [], {}, [], "", False
    for title, body in sections:
        name = title.strip().rstrip(":").lower()
        rule = _REVIEW_RULE_RE.match(title.strip())
        if name == "issues":
            seen = True
            for line in body.splitlines():
                line = line.strip()
                if not line.startswith(("-", "*")):
                    continue
                item = line.lstrip("-* \t").strip()
                if not item or item.lower().rstrip(".") == "none" or item.startswith("["  ) and "|" in item.split("]")[0]:
                    continue
                m = _REVIEW_ISSUE_RE.match(item)
                if m:
                    severity = m.group(1).lower()
                    issues.append({"severity": severity if severity in _SEVERITIES else "warning",
                                   "field": f"rule[{int(m.group(2)) - 1}]" if m.group(2) else "rules",
                                   "message": m.group(3).strip()})
                else:
                    issues.append({"severity": "warning", "field": "rules", "message": item})
        elif name == "summary":
            seen = True
            summary = body.strip()
        elif rule:
            block = _REVIEW_FENCE_RE.search(body)
            if not block or not block.group(1).strip():
                continue
            seen = True
            number = int(rule.group(1))
            if 1 <= number <= n_rules:
                changed[number] = {"yaml_content": block.group(1).strip() + "\n", "why": rule.group(2).strip()}
            else:
                ignored.append(number)
    return {"issues": issues, "changed": changed, "ignored": ignored, "summary": summary, "readable": seen}


def keep_runnable(before: list, after: list) -> tuple:
    """Change 55 (log 2026-11-09): (the rules to return after review, the reverts). A rule review returns that fails
    `validate_rule_text` while the rule before review at the same position passed is replaced by the rule before
    review, without review's changes; if review changed the number of rules and any returned rule fails, every rule
    before review is kept. Review broke 382 rules and fixed none in the 12 runs that saved both, most by rewriting
    `all of selection_*` as `all of selection_ *`; the rules it receives were checked, the rules it returned were not."""
    after = list(after or [])
    before = list(before or [])
    if len(after) != len(before):
        failed = [i for i, rule in enumerate(after, 1) if _fails(rule.get("yaml_content", ""))]
        if failed:
            return ([{"yaml_content": r.get("yaml_content", ""), "changes_made": []} for r in before],
                    [{"rule": None, "reason": "review changed the number of rules and returned a rule that fails",
                      "failed": failed}])
        return after, []
    final, reverted = [], []
    for i, (old, new) in enumerate(zip(before, after), 1):
        errors = _fails(new.get("yaml_content", ""))
        if errors and not _fails(old.get("yaml_content", "")):
            final.append({"yaml_content": old.get("yaml_content", ""), "changes_made": []})
            reverted.append({"rule": i, "reason": "review broke a rule that passed", "error": errors[0][:300]})
        else:
            final.append(new)
    return final, reverted


def validate_rule_text(yaml_content: str, prefix: str = "rule[0]") -> list:
    """Deterministic Sigma validation via pySigma (no LLM) - the pipeline's review stage and, since Change 47,
    the analyst's YAML editor (`backend/rule_check.py`) share it.

    Three phases:
      1. Parse — structural violations of the Sigma spec raise here.
      2. Condition resolution — catches identifiers referenced in
         `condition:` that were never defined in `detection:`. This is
         NOT caught by parsing or by any of the 31 validators.
      3. Validator suite — the 31 pySigma core validators.
    """
    # --- 1. Parse -------------------------------------------------------
    # The exception surface is not unified: malformed YAML raises
    # yaml.YAMLError, rule problems raise SigmaError, and a non-mapping
    # document leaks a bare AttributeError from inside pySigma.
    try:
        collection = SigmaCollection.from_yaml(yaml_content)
    except yaml.YAMLError as e:
        return [{
            "severity": "error",
            "field": prefix,
            "message": f"Invalid YAML syntax: {e}",
        }]
    except SigmaError as e:
        return [{
            "severity": "error",
            "field": prefix,
            "message": f"Invalid Sigma rule: {e}",
        }]
    except Exception as e:
        return [{
            "severity": "error",
            "field": prefix,
            "message": f"Could not parse as a Sigma rule: {e}",
        }]

    if not collection.rules:
        return [{
            "severity": "error",
            "field": prefix,
            "message": "Document contains no Sigma rule",
        }]

    issues = []

    # --- 2. Condition resolution ----------------------------------------
    for rule in collection.rules:
        for condition in getattr(rule.detection, "parsed_condition", []):
            try:
                condition.parse()
            except SigmaError as e:
                issues.append({
                    "severity": "error",
                    "field": f"{prefix}.detection.condition",
                    "message": f"Condition could not be resolved: {e}",
                })
            except Exception as e:
                issues.append({
                    "severity": "error",
                    "field": f"{prefix}.detection.condition",
                    "message": f"Condition could not be resolved: {e}",
                })

    # --- 3. Validator suite ---------------------------------------------
    # A fresh SigmaValidator per call: instances keep state across
    # validate_rules(), and reuse makes the cross-rule validators
    # (duplicate title, identifier collision) fire as false positives.
    #
    # Some core validators re-parse the condition themselves, so a malformed
    # condition already reported in phase 2 raises again here. Uncaught, it
    # escapes the stage and the orchestrator and discards every rule in the
    # response, the valid ones included. Recorded as its own issue so that
    # an empty validator result is never mistaken for a clean one.
    validator = SigmaValidator(CORE_VALIDATORS.values())
    try:
        validator_issues = validator.validate_rules(collection.rules)
    except Exception as e:
        issues.append({
            "severity": "error",
            "field": f"{prefix}.validators",
            "message": f"Validator suite could not run: {type(e).__name__}: {e}",
        })
        return issues

    for issue in validator_issues:
        issues.append({
            "severity": _SEVERITY_MAP.get(issue.severity, "warning"),
            "field": f"{prefix}.{type(issue).__name__}",
            "message": render_issue(issue),
        })

    return issues


def render_issue(issue) -> str:
    """Human-readable message for a pySigma validation issue.

    `severity` and `description` are ClassVars so dataclass_fields()
    returns only `rules` plus any issue-specific detail fields.
    """
    details = " ".join(
        f"{f.name}={getattr(issue, f.name)}"
        for f in dataclass_fields(issue)
        if f.name != "rules"
    )
    return f"{issue.description} ({details})" if details else issue.description
