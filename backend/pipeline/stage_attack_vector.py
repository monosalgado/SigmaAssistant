"""
Attack Vector Extraction Stage.

Runs BEFORE combined analysis. Forces the pipeline to explicitly identify the
primary attack vector before any IOC extraction, so downstream stages don't
over-index on incidental strings (patch-analysis artifacts, background text,
researcher workflow, etc.).

Key outputs consumed downstream:
  - attack_vector.initial_access_vector  -> anchor for rule generation
  - attack_vector.payload_signatures     -> concrete detection patterns
  - attack_vector.incidental_artifacts   -> BLACKLIST for indicator extraction
  - attack_vector.kill_chain_stages      -> coverage-gap check
  - attack_vector.primary_telemetry      -> log source hint
  - attack_vector.host_footprint         -> where the attack shows in host logs (Change 54)

Generic by design: uses CWE categories + MITRE tactics, no CVE-specific logic.
Uses the PRIMARY model because this single decision anchors the whole pipeline.
"""

from __future__ import annotations
import json

import yaml

from backend.pipeline.base_stage import PipelineStage, salvage_json
from backend.pipeline import prompts
from backend.pipeline.sigma_logsource import format_category_table, format_service_table, load_logsource_table

# Change 51: the guess is written from SigmaHQ's menu - the same two tables the analysis stage gets.
_LOGSOURCE_TABLE = load_logsource_table()
_LOGSOURCE_CATEGORIES = format_category_table(_LOGSOURCE_TABLE)
_LOGSOURCE_SERVICES = format_service_table(_LOGSOURCE_TABLE)


# The stage picks `primary_telemetry` from its own 13 labels (ATTACK_VECTOR_EXTRACTION),
# which are not Sigma's. Later stages copied them into `logsource.category` - in
# baseline v2, 17 of 41 wrong rules used a category no SigmaHQ rule uses (plan 2.1).
# So the summary the analysis and generation stages read shows each label in Sigma's
# terms. The stage's own record (context["attack_vector"]) keeps the raw label.
SIGMA_CATEGORY_FOR_TELEMETRY = {
    "webserver_access_log": "webserver",
    "web_proxy": "proxy",
    "firewall": "firewall",
    "dns": "dns",
    "process_creation": "process_creation",
    "file_event": "file_event",
    "registry_event": "registry_event",
}
# Labels with no single Sigma category (a Sigma logsource for these is set by
# product/service, or does not exist): described in plain words instead.
TELEMETRY_IN_WORDS = {
    "waf": "web application firewall logs",
    "network_ids": "network intrusion-detection alerts",
    "cloud_audit": "cloud audit logs",
    "email_gateway": "email gateway logs",
    "auth_log": "authentication logs",
    "other": "other",
}


def _menu_entry(label, table: dict):
    """A guess on SigmaHQ's menu (Change 51): ("category", name) or ("service", product, service); None if not on it."""
    label = str(label or "").strip().lower()
    if not label:
        return None
    if "/" in label:
        product, service = (part.strip() or None for part in label.split("/", 1))
        if any(r.get("product") == product and r.get("service") == service for r in table["without_category"]):
            return ("service", product, service)
        return None
    if any(r["category"] == label for r in table["with_category"]):
        return ("category", label)
    return None


def telemetry_on_table(label, table: dict = None) -> bool:
    """Is the guess one of SigmaHQ's log sources - a category, or a `product/service` pair (Change 51)? Recorded,
    not enforced."""
    return _menu_entry(label, table if table is not None else _LOGSOURCE_TABLE) is not None


# Change 54 (Diagnosis D1, 2026-11-08): where the attack shows in the logs of the machine it runs on, which is not
# necessarily where its request arrives. Each step: the log source that records it, the program that acts, what it does
# and to what, and the evidence. The model writes the steps; code keeps the well-formed ones and records whether each
# log source is on SigmaHQ's table, without enforcing it.
FOOTPRINT_ACTIONS = ("starts", "writes", "changes", "connects", "loads", "other")
MAX_FOOTPRINT_STEPS = 4


def normalize_footprint(steps, table: dict = None) -> list:
    """The well-formed footprint steps (a log source, and something that acts or is acted on), at most
    MAX_FOOTPRINT_STEPS, each with `on_table`; anything that is not a list gives none."""
    out = []
    for step in steps if isinstance(steps, list) else []:
        if not isinstance(step, dict):
            continue
        clean = {k: str(step.get(k) if step.get(k) is not None else "").strip()
                 for k in ("log_source", "actor", "action", "target", "derived_from")}
        if not clean["log_source"] or not (clean["actor"] or clean["target"]):
            continue
        clean["action"] = clean["action"].lower() if clean["action"].lower() in FOOTPRINT_ACTIONS else "other"
        clean["on_table"] = telemetry_on_table(clean["log_source"], table)
        out.append(clean)
        if len(out) == MAX_FOOTPRINT_STEPS:
            break
    return out


def _rule_logsource(yaml_content: str):
    """(category, product, service) of one rule, lower-cased, or None when it does not parse."""
    try:
        doc = yaml.safe_load(yaml_content or "")
    except yaml.YAMLError:
        return None
    logsource = doc.get("logsource") if isinstance(doc, dict) else None
    if not isinstance(logsource, dict):
        return None
    return tuple((str(logsource.get(k)).strip().lower() or None) if logsource.get(k) else None
                 for k in ("category", "product", "service"))


def footprint_covered(attack_vector: dict, rules: list):
    """Does a rule use the log source of a footprint step on SigmaHQ's table? None when no step is on it
    (Change 54; recorded only)."""
    steps = [s for s in (attack_vector or {}).get("host_footprint") or [] if isinstance(s, dict) and s.get("on_table")]
    if not steps:
        return None
    sources = [_rule_logsource(r.get("yaml_content", "")) for r in rules or [] if isinstance(r, dict)]
    for step in steps:
        entry = _menu_entry(step.get("log_source"), _LOGSOURCE_TABLE)
        for source in sources:
            if source is None or entry is None:
                continue
            if entry[0] == "category" and source[0] == entry[1]:
                return True
            if entry[0] == "service" and source[1] == entry[1] and source[2] == entry[2]:
                return True
    return False


def describe_telemetry(label) -> str:
    """The attack-vector telemetry label in Sigma's terms, for downstream prompts."""
    if not label:
        return "unknown"
    label = str(label).strip().lower()
    if label in SIGMA_CATEGORY_FOR_TELEMETRY:
        return f"Sigma logsource category `{SIGMA_CATEGORY_FOR_TELEMETRY[label]}`"
    entry = _menu_entry(label, _LOGSOURCE_TABLE)          # Change 51: a value from SigmaHQ's menu
    if entry and entry[0] == "category":
        return f"Sigma logsource category `{entry[1]}`"
    if entry:
        product = f"product `{entry[1]}`, " if entry[1] else ""
        return f"Sigma logsource {product}service `{entry[2]}`"
    if label in TELEMETRY_IN_WORDS:
        return f"{TELEMETRY_IN_WORDS[label]} (no single Sigma logsource category)"
    return f"{label.replace('_', ' ')} (not a SigmaHQ log source)"


def normalize_signatures(signatures, table: dict = None) -> list:
    """The candidate patterns, each with its `log_source` checked against SigmaHQ's table (Change 59, second
    adjustment, log 2026-11-11). The model names the log source that records the pattern, or `none`; code checks the
    name and keeps no list of places of its own. `log_source_on_table`: True or False when a log source was given,
    None when the answer gave none (an older answer). Anything that is not a list gives none; a pattern that is not a
    mapping is dropped."""
    out = []
    for signature in signatures if isinstance(signatures, list) else []:
        if not isinstance(signature, dict):
            continue
        clean = dict(signature)
        if signature.get("log_source") is None:
            clean["log_source_on_table"] = None
        else:
            label = str(signature.get("log_source")).strip().lower()
            clean["log_source"] = label
            clean["log_source_on_table"] = label not in ("", "none") and telemetry_on_table(label, table)
        out.append(clean)
    return out


def detection_text(yaml_content) -> str:
    """A rule's detection as text to search, lower-cased: the names of its selections, their field names and their
    values - not the condition, and nothing of the title, description or references (Change 57). A rule that is not
    readable YAML, or has no detection block, is returned whole, so that nothing escapes the search."""
    text = yaml_content or ""
    try:
        rule = yaml.safe_load(text)
    except yaml.YAMLError:
        return text.lower()
    detection = rule.get("detection") if isinstance(rule, dict) else None
    if not isinstance(detection, dict):
        return text.lower()
    parts = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                parts.append(str(key))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif node is not None:
            parts.append(str(node))

    for name, selection in detection.items():
        if str(name).strip().lower() in ("condition", "timeframe"):
            continue
        parts.append(str(name))
        walk(selection)
    return "\n".join(parts).lower()


class AttackVectorStage(PipelineStage):
    name = "attack_vector"
    description = "Identifying the primary attack vector"

    # Default (empty) structure - used when the stage skips or fails. Downstream
    # stages MUST handle these empty defaults gracefully.
    EMPTY_RESULT = {
        "initial_access_vector": "",
        "protocol": "unknown",
        "entry_point": "",
        "attacker_controlled_input": "",
        "preconditions": "unknown",
        "vuln_class": "other",
        "cwe_hint": "",
        "cvss_attack_vector": "unknown",
        "payload_signatures": [],
        "primary_telemetry": "other",
        "secondary_telemetry": [],
        "host_footprint": [],
        "kill_chain_stages": [],
        "incidental_artifacts": [],
        "confidence": 0.0,
        "reasoning": "",
    }

    def run(self, context: dict) -> dict:
        preprocessed = context.get("preprocessed", {})
        combined_text = preprocessed.get("combined_text", "")
        poc = context.get("poc_analysis", {})
        poc_behaviors = poc.get("behavioral_indicators", [])

        # Skip if there's truly nothing to analyze (no text AND no PoC). We still
        # run for short text because classification is cheap and anchors downstream.
        if not combined_text.strip() and not poc_behaviors:
            print(f"[{self.name}] No input text or PoC behaviors; skipping")
            context["attack_vector"] = dict(self.EMPTY_RESULT)
            return context

        # Format PoC behaviors compactly
        if poc_behaviors:
            poc_text = json.dumps(poc_behaviors[:15], indent=2)
        else:
            poc_text = "No PoC behaviors extracted."

        prompt = prompts.ATTACK_VECTOR_EXTRACTION.format(
            text=self.source_text(combined_text),
            poc_behaviors=poc_text,
            logsource_categories=_LOGSOURCE_CATEGORIES,
            logsource_services=_LOGSOURCE_SERVICES,
        )

        salvaged = None
        try:
            # economy=True → Spark/Ollama (qwen3-coder:30b) when tunnel is up,
            # falls back to Gemini fast (gemini-2.0-flash) if Ollama unreachable.
            response_text = self.llm_call(
                prompt, temperature=0.0, json_mode=True, economy=True
            )
            try:
                result = self.parse_json(response_text)
            except json.JSONDecodeError as e:
                # Change 57: an answer that is not valid JSON keeps the fields it finished before the error. Asking
                # again is no remedy - an identical prompt gets the identical answer.
                kept = salvage_json(e.doc[:e.pos])
                if not isinstance(kept, dict) or not kept:
                    raise
                result, salvaged = dict(kept), sorted(kept)
                result["reasoning"] = (f"The answer was not valid JSON ({e.msg} at character {e.pos}); kept the "
                                       f"fields before the error: {', '.join(salvaged)}")
                print(f"[{self.name}] Answer not valid JSON; kept {len(salvaged)} field(s) before the error")
        except Exception as e:
            print(f"[{self.name}] Attack vector extraction failed: {e}")
            result = dict(self.EMPTY_RESULT)
            result["reasoning"] = f"Extraction failed: {e}"

        # Normalize/harden output (LLM can omit keys)
        normalized = dict(self.EMPTY_RESULT)
        for k, default in self.EMPTY_RESULT.items():
            v = result.get(k, default)
            # Basic type coercion
            if isinstance(default, list) and not isinstance(v, list):
                v = []
            if isinstance(default, str) and not isinstance(v, str):
                v = str(v) if v is not None else ""
            normalized[k] = v

        # Confidence clamp
        try:
            c = float(normalized.get("confidence", 0.0) or 0.0)
            normalized["confidence"] = max(0.0, min(1.0, c))
        except (TypeError, ValueError):
            normalized["confidence"] = 0.0

        # Change 51: whether the guess is on SigmaHQ's menu - recorded, not enforced.
        normalized["primary_telemetry_on_table"] = telemetry_on_table(normalized.get("primary_telemetry"))
        # Change 57: the fields kept from an answer that was not valid JSON (None for an answer that was).
        normalized["salvaged"] = salvaged
        # Change 54: the footprint's well-formed steps, each with whether its log source is on the menu.
        normalized["host_footprint"] = normalize_footprint(normalized.get("host_footprint"))
        # Change 59 (second adjustment): each pattern's log source, as the model names it, checked against the table.
        normalized["payload_signatures"] = normalize_signatures(normalized.get("payload_signatures"))
        context["attack_vector"] = normalized

        # Log summary
        av = normalized
        print(
            f"[{self.name}] vector: {av['vuln_class']} via {av['protocol']}; "
            f"entry_point={av['entry_point'] or '-'}; "
            f"payload_signatures={len(av['payload_signatures'])}; "
            f"incidental={len(av['incidental_artifacts'])}; "
            f"confidence={av['confidence']:.2f}"
        )
        return context

    # --- Helpers consumed by downstream stages ---

    @staticmethod
    def format_vector_summary(attack_vector: dict) -> str:
        """Compact human-readable anchor line for downstream prompts.
        Returns empty string if the stage produced nothing useful."""
        if not attack_vector or not attack_vector.get("initial_access_vector"):
            return "No primary attack vector identified. Analyze the text conservatively."

        parts = [
            f"- Initial access vector: {attack_vector['initial_access_vector']}",
            f"- Vulnerability class: {attack_vector.get('vuln_class', 'unknown')}"
            + (f" ({attack_vector['cwe_hint']})" if attack_vector.get("cwe_hint") else ""),
            f"- Protocol: {attack_vector.get('protocol', 'unknown')}",
            f"- Entry point: {attack_vector.get('entry_point') or 'n/a'}",
            f"- Attacker-controlled input: {attack_vector.get('attacker_controlled_input') or 'n/a'}",
            f"- Preconditions: {attack_vector.get('preconditions', 'unknown')}",
            f"- Primary telemetry: {describe_telemetry(attack_vector.get('primary_telemetry'))}",
            f"- Kill-chain stages evidenced: {', '.join(attack_vector.get('kill_chain_stages', [])) or 'n/a'}",
            f"- Extractor confidence: {attack_vector.get('confidence', 0.0):.2f}",
        ]
        return "\n".join(parts)

    @staticmethod
    def format_payload_signatures(attack_vector: dict) -> str:
        """Bullet list of payload signatures for generation prompt."""
        sigs = [s for s in (attack_vector or {}).get("payload_signatures", []) if isinstance(s, dict)]
        # Change 59 (second adjustment, log 2026-11-11): a pattern the attack-vector stage says no log source records
        # is left out; each other pattern is shown with the log source it names, checked against SigmaHQ's table.
        unlogged = [s for s in sigs if s.get("log_source") == "none"]
        kept = [s for s in sigs if s.get("log_source") != "none"]
        left_out = ""
        if unlogged:
            n = len(unlogged)
            left_out = (f"({n} pattern{'s' if n > 1 else ''} that no log source records (as the attack-vector stage "
                        f"says) {'were' if n > 1 else 'was'} left out.)")
        if not kept:
            return "No explicit payload signatures identified." + (f" {left_out}" if left_out else "")
        lines = []
        for s in kept[:10]:
            pattern = s.get("pattern", "")
            where = s.get("where", "")
            derived = s.get("derived_from", "")
            place = where
            if s.get("log_source_on_table") is True:
                place = f"{where}; recorded by {describe_telemetry(s.get('log_source'))}"
            elif s.get("log_source_on_table") is False:
                place = f"{where}; `{s.get('log_source')}` is not a log source SigmaHQ's rules use"
            lines.append(f"- `{pattern}` (in {place}) — {derived}")
        if left_out:
            lines.append(left_out)
        return "\n".join(lines)

    @staticmethod
    def format_host_footprint(attack_vector: dict) -> str:
        """Numbered footprint steps for the generation prompt, each log source in Sigma's terms (Change 54)."""
        steps = (attack_vector or {}).get("host_footprint") or []
        if not steps:
            return "No host footprint identified."
        lines = []
        for i, step in enumerate(steps, 1):
            evidence = step.get("derived_from") or ""
            evidence = ("inferred from the kind of attack" if evidence == "inferred_from_class"
                        else f'"{evidence}"' if evidence else "no quote")
            lines.append(f"{i}. In {describe_telemetry(step.get('log_source'))}: {step.get('actor') or '(not given)'} "
                         f"{step.get('action') or 'other'} {step.get('target') or '(not given)'} - {evidence}")
        return "\n".join(lines)

    @staticmethod
    def format_incidental_blacklist(attack_vector: dict) -> str:
        """Bullet list of strings to EXCLUDE from detection rules."""
        items = (attack_vector or {}).get("incidental_artifacts", [])
        if not items:
            return "None identified."
        lines = []
        for it in items[:20]:
            value = it.get("value", "") if isinstance(it, dict) else str(it)
            reason = it.get("reason", "") if isinstance(it, dict) else ""
            if reason:
                lines.append(f"- `{value}` — {reason}")
            else:
                lines.append(f"- `{value}`")
        return "\n".join(lines)

    @staticmethod
    def coverage_gap_check(attack_vector: dict, generated_rules: list[dict]) -> dict:
        """Deterministic coverage check after generation.

        Returns a dict with:
          - initial_access_covered: bool
          - payload_signatures_covered: list of signatures that ARE referenced
          - payload_signatures_missed:  list of signatures that are NOT referenced
          - blacklist_violations: list of blacklist entries found in any rule
          - warnings: human-readable warning strings for the user
        """
        av = attack_vector or {}
        rules = generated_rules or []

        # Flatten all rule YAML content for substring matching
        all_yaml = "\n".join(
            (r.get("yaml_content", "") or "") for r in rules
        ).lower()
        # Change 57: a pattern is compared without its backslashes, so the rules are too (a Windows path in a pattern
        # was found only in a rule that wrote it without them); and the "do not use" strings are searched in the
        # rules' detections, not in their titles, descriptions and references.
        all_yaml_plain = all_yaml.replace("\\", "")
        all_detections = "\n".join(detection_text(r.get("yaml_content", "")) for r in rules)

        # Check payload signatures
        sigs = av.get("payload_signatures", [])
        covered, missed, unlogged, off_table = [], [], [], []
        for s in sigs:
            pat = (s.get("pattern", "") or "").lower().strip()
            if not pat:
                continue
            # Change 59 (second adjustment): asked for only when its log source is on SigmaHQ's table, or not given.
            if s.get("log_source") == "none":
                unlogged.append(s.get("pattern"))
                continue
            if s.get("log_source_on_table") is False:
                off_table.append(s.get("pattern"))
                continue
            # Strip regex-ish noise to make the substring match forgiving
            simplified = pat.strip("^$.*+?").replace("\\", "")
            if simplified and simplified in all_yaml_plain:
                covered.append(s.get("pattern"))
            else:
                missed.append(s.get("pattern"))

        # Check blacklist violations (strings that shouldn't be in rules)
        blacklist = av.get("incidental_artifacts", [])
        violations = []
        for it in blacklist:
            val = (it.get("value", "") if isinstance(it, dict) else str(it)).lower().strip()
            if not val or len(val) < 4:  # ignore super-short strings to avoid false matches
                continue
            if val in all_detections:
                violations.append(it.get("value") if isinstance(it, dict) else val)

        # Initial-access coverage heuristic: rule references entry_point OR
        # attacker_controlled_input OR any payload signature.
        entry = (av.get("entry_point") or "").lower().strip()
        input_name = (av.get("attacker_controlled_input") or "").lower().strip()
        ia_evidence = bool(covered)  # at least one signature covered
        if entry and len(entry) >= 3 and entry in all_yaml:
            ia_evidence = True
        if input_name and len(input_name) >= 3 and input_name in all_yaml:
            ia_evidence = True
        # If the analyst said there's no initial_access stage, we don't need it.
        needs_ia = "initial_access" in av.get("kill_chain_stages", [])
        initial_access_covered = (not needs_ia) or ia_evidence

        # Change 59: fewer rules than tactics is no longer a gap - the number of rules follows the evidence. The key
        # stays (always None) for the rows and the web app that read it.
        kill_chain_gap = None

        # Bad logsource.version pinning detector. A common mistake is copying the
        # AFFECTED or PATCHED product version into `logsource.version`. That field
        # is only meant for log-format versions, which almost never differ.
        version_pin_violations = []
        for r in rules:
            y = (r.get("yaml_content", "") or "")
            # Cheap, permissive scan — we don't parse YAML here to avoid pulling a dep.
            # Look for `version:` inside a `logsource:` block.
            lo = y.lower()
            if "logsource:" in lo and "version:" in lo:
                # Heuristic: if `version:` appears within ~200 chars of `logsource:`
                # and the value looks like a product semver, flag it.
                idx_ls = lo.find("logsource:")
                idx_v = lo.find("version:", idx_ls)
                if 0 < idx_v - idx_ls < 200:
                    # Grab the version value
                    tail = y[idx_v + len("version:"):].splitlines()[0].strip().strip("'\"")
                    # Flag any value that looks like 1.2.3 / 2.4 / etc.
                    if tail and any(c.isdigit() for c in tail):
                        version_pin_violations.append(tail)

        # NOTE: Previous versions also flagged "wrong" `service:` values using a
        # small whitelist of web-server service names. That check has been
        # removed because it encoded product-specific assumptions (e.g. which
        # service strings are "legitimate" for which product). Validity of
        # `logsource.service` now belongs to the prompt-time taxonomy RAG and
        # to the review stage — both operate on authoritative data, not a
        # hardcoded list.
        warnings = []
        if needs_ia and not initial_access_covered:
            warnings.append(
                "No rule appears to detect the primary attack vector. "
                f"Expected coverage of entry point `{av.get('entry_point') or '?'}` "
                f"or input `{av.get('attacker_controlled_input') or '?'}`."
            )
        if missed and sigs:
            warnings.append(
                f"{len(missed)}/{len(missed) + len(covered)} payload signatures were not referenced by any rule: "
                + ", ".join(f"`{m}`" for m in missed[:5])
                + ("…" if len(missed) > 5 else "")
            )
        if violations:
            warnings.append(
                "Rules reference strings flagged as researcher/patch-workflow artifacts "
                "(these would NOT appear in real attacks): "
                + ", ".join(f"`{v}`" for v in violations[:5])
                + ("…" if len(violations) > 5 else "")
            )
        if kill_chain_gap:
            warnings.append(kill_chain_gap)
        if version_pin_violations:
            warnings.append(
                "Rule(s) set `logsource.version` — this field is for log-format versions, "
                "not product versions. Remove it: "
                + ", ".join(f"`{v}`" for v in version_pin_violations[:3])
            )

        return {
            "initial_access_covered": initial_access_covered,
            # Change 54: recorded only - never a warning, so it never triggers the regeneration.
            "host_footprint_covered": footprint_covered(av, rules),
            "payload_signatures_covered": covered,
            "payload_signatures_missed": missed,
            "payload_signatures_unlogged": unlogged,
            "payload_signatures_off_table": off_table,
            "blacklist_violations": violations,
            "kill_chain_gap": kill_chain_gap,
            "version_pin_violations": version_pin_violations,
            "warnings": warnings,
        }
