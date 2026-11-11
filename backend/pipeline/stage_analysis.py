"""
Combined Analysis Stage: Entity Extraction + TTP Mapping + Log Source Suggestion.

Merges three former stages into a single LLM call to reduce API usage.
Uses the PRIMARY model (gemini-2.5-flash) since this is a critical stage.
"""

from __future__ import annotations
import json
from backend.llm_client import OutputLimitReached
from backend.pipeline.base_stage import PipelineStage, salvage_json
from backend.pipeline.stage_attack_vector import AttackVectorStage, normalize_signatures
from backend.pipeline import prompts
from backend.pipeline.attack_ids import load_attack_ids, split_known
from backend.pipeline.sigma_logsource import (
    format_category_table,
    format_service_table,
    load_known_services,
    load_logsource_table,
    normalise_suggestion,
)

# Loaded once: the (product, service) pairs SigmaHQ uses without a category (Change 25).
_KNOWN_SERVICES = load_known_services()
# Loaded once: every log source SigmaHQ's rules use, for the prompt's tables (Change 28).
_LOGSOURCE_TABLE = load_logsource_table()
_LOGSOURCE_CATEGORIES = format_category_table(_LOGSOURCE_TABLE)
_LOGSOURCE_SERVICES = format_service_table(_LOGSOURCE_TABLE)
# Loaded once: every technique ID in the local ATT&CK data (Change 31).
_ATTACK_IDS = load_attack_ids()


def normalize_indicators(indicators, table: dict = None) -> list:
    """The indicators, each with its `log_source` checked against SigmaHQ's table (Change 62, log 2026-11-11): the
    model names the log source that records the indicator, or `none`; code checks the name as it does a candidate
    pattern's (Change 59) and keeps no list of its own. An item that is not a mapping is passed on as it was."""
    out = []
    for indicator in indicators if isinstance(indicators, list) else []:
        out.extend(normalize_signatures([indicator], table) if isinstance(indicator, dict) else [indicator])
    return out


class AnalysisStage(PipelineStage):
    name = "analysis"
    description = "Extracting indicators, mapping TTPs, and suggesting log sources"

    def __init__(self, client, model_name: str, vector_store):
        super().__init__(client, model_name)
        self.vector_store = vector_store

    def run(self, context: dict) -> dict:
        preprocessed = context["preprocessed"]
        combined_text = preprocessed["combined_text"]

        # 1. RAG: Retrieve MITRE ATT&CK context for better TTP mapping. The query is the attack-vector
        # summary, then the start of the text: the text alone often opens with the input URLs and a site
        # menu (a gold technique in the top 5 in 3 of 42 tuning cases, vs 14 of 42 this way; #1, 2026-10-05).
        mitre_context = "No MITRE context available."
        mitre_docs = []
        mitre_query = (AttackVectorStage.format_vector_summary(context.get("attack_vector") or {})
                       + "\n" + combined_text[:500])
        try:
            results = self.vector_store.search(
                mitre_query, collections=["mitre"], n_results=5
            )
            mitre_docs = results.get("mitre", {}).get("documents", [[]])[0]
            if mitre_docs:
                mitre_context = "\n".join(mitre_docs)
        except Exception as e:
            print(f"[{self.name}] MITRE RAG search failed: {e}")

        context["rag_mitre"] = mitre_docs

        # 2. Pull attack-vector anchor context (may be empty on error/skip)
        attack_vector = context.get("attack_vector", {})
        attack_vector_summary = AttackVectorStage.format_vector_summary(attack_vector)
        incidental_blacklist = AttackVectorStage.format_incidental_blacklist(attack_vector)

        # 3. Single LLM call for combined analysis (ECONOMY → Spark)
        # Routes to qwen3-coder:30b on Spark when tunnel is up; falls back to
        # Gemini fast (gemini-2.0-flash) if Ollama unreachable.
        # The whole source up to SOURCE_TEXT_MAX_CHARS: a 4000-char window held
        # only site navigation on many pages (see base_stage).
        prompt = prompts.COMBINED_ANALYSIS.format(
            text=self.source_text(combined_text),
            attack_vector_summary=attack_vector_summary,
            incidental_blacklist=incidental_blacklist,
            mitre_context=mitre_context,
            logsource_categories=_LOGSOURCE_CATEGORIES,
            logsource_services=_LOGSOURCE_SERVICES,
        )

        try:
            response_text = self.llm_call(
                prompt, temperature=0.0, json_mode=True, economy=True
            )
            result = self.parse_json(response_text)
        except Exception as e:
            print(f"[{self.name}] Combined analysis failed: {e}")
            result = {
                "indicators": [],
                "attack_summary": combined_text[:500],
                "suggested_log_sources": [],
                "ttp_mappings": [],
                "logsource_suggestions": [],
                "logsource_primary": "",
            }
            # Change 52: an answer cut at the limit on every attempt keeps what it finished.
            salvaged = salvage_json(getattr(e, "partial", "")) if isinstance(e, OutputLimitReached) else None
            if isinstance(salvaged, dict):
                result.update(salvaged)
                result["_salvaged"] = {"fields": sorted(salvaged),
                                       "indicators": len(salvaged.get("indicators") or [])}
                print(f"[{self.name}] Salvaged from the cut answer: {result['_salvaged']}")

        # 3. Unpack results into the same context keys the pipeline expects
        indicators = normalize_indicators(result.get("indicators", []))      # Change 62
        attack_summary = result.get("attack_summary", "")
        suggested_log_sources = result.get("suggested_log_sources", [])

        context["extraction"] = {
            "indicators": indicators,
            "attack_summary": attack_summary,
            "suggested_log_sources": suggested_log_sources,
            "salvaged": result.get("_salvaged"),
        }

        # Technique IDs ATT&CK does not have are dropped and recorded, never repaired (Change 31).
        ttp_mappings, dropped_ids = split_known(result.get("ttp_mappings", []), _ATTACK_IDS)
        context["ttp_mapping"] = {"mappings": ttp_mappings, "dropped_ids": dropped_ids}
        if dropped_ids:
            print(f"[{self.name}] Dropped {len(dropped_ids)} technique ID(s) not in ATT&CK: "
                  f"{', '.join(i or '(blank)' for i in dropped_ids[:5])}"
                  f"{'…' if len(dropped_ids) > 5 else ''}")

        # A suggestion with a category carries no service (Sigma's convention); an
        # unknown service without a category is marked for the analyst to confirm.
        logsource_suggestions = [
            normalise_suggestion(s, _KNOWN_SERVICES) if isinstance(s, dict) else s
            for s in result.get("logsource_suggestions", [])
        ]
        logsource_primary = result.get("logsource_primary", "")
        context["logsource_suggestion"] = {
            "suggestions": logsource_suggestions,
            "primary_source": logsource_primary,
        }

        # Log summary
        techniques = [
            f"{m.get('technique_id', '?')} ({m.get('technique_name', '?')})"
            for m in ttp_mappings
        ]
        print(
            f"[{self.name}] {len(indicators)} indicators, "
            f"{len(ttp_mappings)} TTPs ({', '.join(techniques[:3])}), "
            f"primary logsource: {logsource_primary}"
        )
        return context
