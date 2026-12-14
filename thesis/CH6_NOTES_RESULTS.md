# Chapter 6 — Results and Discussion: working notes

**Purpose.** Raw material for writing Chapter 6. Not prose. Organised by the sections of
`OUTLINE.md` §6. The dated, detailed record of each finding is in `ENGINEERING_LOG.md`;
every item below names its log entry or commit so any number can be traced and re-run.
The methodology behind the numbers is in `CH5_NOTES_EVALUATION.md`; limitations are in
`CH7_NOTES_LIMITATIONS.md`.

**Reading rule** (same tags as Chapter 5):
- `[MEASURED]` — produced by running something; date given.
- `[DESIGN]` — a decision, with its justification.
- `[UNMEASURED]` — not yet known. Do not write as fact.
- `[DISCLOSE]` — must appear in the thesis.

Started 2026-09-23.

**Which model made these numbers `[DISCLOSE]` (2026-12-14).** All of them come from `qwen3-coder:30b`, except where a section
names another model (6.5, 6.5i, the image reader of 6.5q). That model may not be used in the final system (CH4 §4.9). So this
chapter's numbers are the history of the development. The final results must come from the new model.

---

## Throughline (a suggestion for framing, the user decides)

Most findings so far share one shape: **the pipeline produced a plausible rule without
having used its source** — the input never reached the stage that needed it (defects 8,
14, 15), a stage's answer was overridden or invented (defects 10, 11), or a failure was
swallowed and the run looked normal (defects 12, 13, 17). None of these was visible in
the output. All surfaced only by measuring. This is the outline's §6.4 argument —
"static review misses grounding failures" — and it now has numbers.

---

## 6.0 Headline — the log-source result, confirmed on unseen cases `[MEASURED] 2026-09-27`

The Phase 2 result, measured on **60 held-out cases no change was designed on** (drawn by committed
code from the 242 never-run corpus cases before any run; pipeline frozen; analysis plan and
exclusion rule fixed in advance; no output read until both runs finished — CH5 "Held-out
confirmation"; log 2026-09-26/27):
- **S3 of the final pipeline: 25 / 55 = 0.455** (95% Wilson 0.330–0.585) against a chance level of
  0.173 — **one-sided exact binomial p = 1.2 × 10⁻⁶**. The pre-registered exit test, applied once.
- **Against baseline v2's code on the same cases, paired: S3 10 → 21 of 50** (14 gained, 3 lost;
  exact McNemar **p = 0.013**); with the one case excluded by the rule put back, 11 → 22 of 51, same p.
  Baseline v2's code alone: 12/55 = 0.218, not distinguishable from chance (p = 0.234).
- On the tuning cases the same pipeline scored 22/52 = 0.423: **the gain held on unseen cases**
  (net +11 cases against +16 there, because baseline v2 happens to score higher on these cases).
- **S4 and S5 did not change** (−0.001, +0.007 on held-out). Phase 2 fixed *where* the rule looks, not
  *what* it looks for.
- `[DISCLOSE]` Baseline v2's code (no output limit) could not finish 2 held-out cases (answers ran to the
  timeout); by the pre-registered rule they are out of the paired comparison. Both were S3-correct in
  the final pipeline, so the exclusion is conservative.
- For the thesis: the throughline turned into a method — find where a correct decision is lost
  between stages, give the model the fact it lacks (generated from SigmaHQ's own rules, nothing
  enforced), measure each link. The chain from suggestion to rule now holds (first rule = suggestion
  48/55 held-out); the remaining limit is the analysis stage's suggestion (web 12/15, host categories
  11/37, service-based 0/6).

### 6.0b What the analyst's log source is worth — the simulated analyst `[MEASURED] 2026-09-27`

Plan 5.3, measurement plan fixed before the run (CH5 5.8; log 2026-09-27). On the **60 tuning cases**
each case was analysed **once**; rules were then generated twice from that same analysis — with no
review (U) and with **the gold rule's log source given as the analyst's choice** (O), when SigmaHQ's
table has it (58 of 60). Only the analyst's decision differs; nothing else from the gold rule
reaches the pipeline. Both files CITABLE (every gate passed). An **upper bound**: what confirming
the log source is worth when the analyst is right (no user study).
- **Primary (pre-registered): S5 detection-field F1 0.388 → 0.531, +0.144, 95% CI [0.056, 0.241]**,
  n = 53 paired (13 higher, 6 lower, 34 the same). The right log source leads to more of the right
  detection fields.
- *Where it comes from* `[MEASURED, post-hoc]` (`eval/s5_by_logsource.py`): **all of it from the 19
  cases whose log source became right** — S5 0.132 → 0.521 (+0.389); right in both runs (25): 0.722
  → 0.711; wrong in both (9): 0.000 → 0.056. The log source is the gate to the detection fields;
  once it is right the model's own field choice is unchanged, and when it is *pushed* to the right
  telemetry its fields reach 0.52, below the 0.72 of cases it got right by itself.
  `[UNMEASURED]` To reconcile: Phase 2's S3 gain did not move S5 on held-out (+0.007, §6.0), yet here
  a log source becoming right carries S5 with it — one possibility is that Phase 2's gains were
  cases turned right by dropping an invented product while the fields already fit; not checked.
- *Adherence* (reported, never as a gain — the review check enforces it): S3 in O **44 / 53**
  (U 25 / 53). The first rule followed the analyst in **46 / 58**; the other 12 got the one
  rewrite, which fixed **3**; **9 still depart** and are shown — in 4 a later rule uses the analyst's
  log source (the model changed the order: the initial-access rule stays first), in 3 the analyst's
  service-form choice (`windows/security`, `firewall`) got a category added, 1 rewrite gave no rules
  (the earlier rules were kept). Overall **49 / 58 follow**. The rewrite is weak (3 of 12).
  (`eval/count_review_checks.py`)
- *Cost:* +4,330 tokens per case (95% CI [−484, 9,317]), +2.8 s (CI [−13.1, 16.5]) — none detectable.
  S1 55 vs 54 of 58; S4 −0.007 (CI [−0.068, 0.052]).
- **Noise floor, as a by-product** (U against `p2g_shared60`: the same code `a6e9157`, the same 60
  cases, another run — Inbox M2): S3 22 vs 24 of 51 (**6 cases flip**, 2/4, McNemar p = 0.688); S1
  52 vs 57 (p = 0.125; the reference lost 3 cases to defect 5); **S5 +0.086, 95% CI [−0.007, 0.187]**;
  S4 +0.046 (CI [−0.039, 0.141]); seconds +23.8 (CI [0.0, 60.2]). Between two runs of identical code
  S5 moves by up to ~0.09 and ~1 case in 8 flips S3 — why every comparison here is paired and
  judged by its interval, and why 5.3 paired both arms on one analysis.

### 6.0c Why the same report gets a good rule one time and a wrong one the next `[MEASURED] 2026-09-28`
The professor's question after the demo. Two runs of **identical code on identical, frozen inputs**
(`p2g_shared60` and the 5.3 unreviewed arm; `eval/list_disagreements.py`):
- **16 of 60 cases disagree** — the first rule parses in one run only, the log source is right in
  one run only, or detection-field F1 differs by ≥ 0.5.
- **The difference grows down the chain:** the runs concluded differently at the attack-vector
  stage in 12 of 60 cases, at the analysis's first log-source suggestion in 15, at the first rule's
  log source in 19. Of the 6 log-source flips, 4 began at the attack-vector stage.
- **Temperature 0 is not deterministic in practice:** that first stage runs at temperature 0, with
  no code or prompt change between the two runs. **Probed 2026-09-29 (P-B, `eval/probe_determinism.py`)
  `[MEASURED]`:** the same prompt sent 18 times — the **first** request's answer was never given again (5 of
  5 prompts), **all 17 repeats were identical**, with or without a seed; requests sent at once were queued
  (10 of 10 batches), so batching is not the cause. `[UNMEASURED]` Mechanism: likely the server's reuse of
  an already-processed prompt; in a run every prompt is new, so its answer may depend on what the server
  processed before. The label the log source follows did not change in these 5 prompts.
  **Follow-up (order controlled) `[MEASURED]`:** asked again right away → one answer per question whatever came
  before (5 of 5); first-time answers differ in wording even after the same preceding question (4 of 5); the
  asked-again answer is not the one from hours earlier (3 of 3). The label held over all 34 answers per question
  today (5 of 5) — **but the two September runs gave different labels for byte-identical prompts** (3 reports),
  a day apart. So: wording varies per ask, the label holds for hours, and changes between sessions. A seed
  or a warm-up does not fix it. **For self-consistency (P-C): back-to-back asks agree by construction** —
  votes need independent samples.
- Example `ad7085ac` (Sourgum): `file_event` → right log source, S5 1.00; in the other run
  `registry_event` → wrong, S5 0.00. An early difference decides the log source, which gates the
  fields (§6.0b).
Two other sources explain the May-vs-later impression: the **system changed** (model, and defects since
fixed — the April library holds a rule on *visits to the report page*, whose page text never reached the
stages, and one with an invented product/service, Changes 25–29), and **inputs differ in difficulty**
(web sources right far more often than host or service ones). *(Corrected 2026-09-28: first written as
defect 8; that chat went through the pipeline, so it was not misrouted.)*

**May reconstructed** `[MEASURED]` (`thesis/MAY_VS_NOW_NOTES.md`; `eval/prompt_history.py`,
`eval/old_sessions.py`; log 2026-09-28):
- **The prompts changed less than the system:** 5 of the 8 prompts in use are unchanged since May; the
  rule writer was Gemini 2.5 Flash with Google search (0–16 extra web sources per April run), now
  qwen3-coder:30b without web search `[UNMEASURED effect]`.
- **The May prompt was tuned on the demo reports:** the attack-vector prompt's worked examples were the
  Citrix and BeyondTrust reports; 7 of the 20 April answers carry their strings, and on 22 April the
  model repeated the example's sentence word for word. Good rules for those reports say nothing about
  new ones.
- **April's rules:** 7 of 56 use a log source SigmaHQ's rules use (0 of 28 from the attack-vector
  pipeline); on the same 60 held-out reports in September, 105/208 (baseline v2 code) → 188/204 (final).
- **The same report, run again in April:** BeyondTrust 5 runs → 5 different first-rule log sources
  (code, prompt and web results also changed between runs).

---

### 6.0d The May code rerun against today's — same model, same pages `[MEASURED] 2026-09-29`
The professor's question, part 2 (how different is now from May?), measured. The May code (`2ec05f6`) and
`main` (`8f6a91c`), **3 runs each on the 60 held-out reports**, same model (qwen3-coder:30b), same saved
pages, web search off; plan fixed before the runs (log 2026-09-28); `eval/compare_arms.py`. Case = mean of
its 3 runs; paired; bootstrap 95% CI; a first rule that does not parse counts as wrong.
| | May code | main | main − May |
|---|---|---|---|
| Log source right (S3u) | 0.072 | 0.439 | **+0.367 [+0.250, +0.489]** |
| Detection-field F1 (S5u) | 0.171 | 0.330 | **+0.158 [+0.096, +0.222]** |
| First rule parses (S1) | 0.711 | 0.950 | +0.239 [+0.167, +0.317] |
| ATT&CK F1 (S4, n = 42) | 0.217 | 0.224 | +0.007 [−0.065, +0.080] |
| **Same first-rule log source in all 3 runs** | **18 / 60** | **43 / 60** | exact McNemar p = 1.1e-05 |
- **Code and prompts matter, on reports they were not tuned on.** With qwen writing its rules, the May code
  is below the chance baseline on the log source (0.072 vs null 0.173); 29% of its first rules do not parse.
- **Consistency is the professor's point in numbers:** the May code gives the same log source in all three
  runs for 18 of 60 reports, today's for 43. Where the runs part (per pair of runs): May at the rule writer,
  32.3 of 60; `main` 13.3. *Interpretation:* Change 26 ties the first rule to the analysis; SigmaHQ's table
  narrows the choices.
- Rules with a log source SigmaHQ's rules use: May 253 of 563, `main` 611 of 651 (sum of 3 runs).
- Cost: same time per case (275 vs 279 s); `main` uses ~20k more tokens per case.
- **Not measured:** the May *system* — its rule writer was Gemini 2.5 Flash with web search (`[UNMEASURED]`).
  This rerun gives the May code qwen, today's retrieval index and today's routing (CH7 item 53).

## 6.1 Baseline system performance — baseline v1 `[MEASURED] 2026-09-19`

`eval/results/baseline60.jsonl` · 60 cases, stratified sample (seed 0) of 303 ·
`qwen3-coder:30b` on every stage, all-local · web enrichment off · log: baseline-run entry
(2026-09-19) and Change 19 (gates).

| Metric | Result | n | Null baseline (chance) |
|---|---|---|---|
| S1 valid Sigma | 0.917 (55/60) | 60 | — |
| S2 validator issues per rule | 1.00 | 55 | — |
| **S3 logsource exact** | **0.145** (8/55), Wilson 95% CI 0.076–0.262 | 55 | **0.173** |
| S4 ATT&CK exact F1 | 0.123 | 37 | 0.092 |
| S5 detection-field F1 | 0.205 | 53 | 0.133 |
| Rules per case | 3.27 (196 total) | 60 | — |

- **S3 is indistinguishable from chance** — the interval contains 0.173. The headline
  weakness; it is what Phase 2 of the plan targets.
- S4 and S5 are above their baselines by modest margins; n is too small for fine
  comparisons.
- Scores use the **first** rule of each response (what a user sees); all rules are
  stored, so best-of-N can be computed later without a rerun. `[DESIGN]`
- The 5 S1 failures: 2 responses with no rule at all (86 characters each — see defect 17
  below), 2 malformed YAML, 1 `contains` modifier on a null value.
- **Clean vs contaminated cases** (Change 18): on the 55 clean cases every metric is
  within 0.008 of the full run (S3 0.140, S4 0.120, S5 0.208) → the headline does not
  depend on the 5 cases whose input already contained a rule.
- Cost (C1/C2): 321 LLM calls, 2,227,584 tokens (mean 37,126/case); per case median
  89.1 s, range 38.7–320.7 s; 101.9 min wall time.
- `[DISCLOSE]` Citability: **CITABLE WITH CAVEATS (2)** under `check_gates`: its PoC
  GitHub inputs were fetched live (before Change 17), and a pipeline crash would not have
  been recorded as one (before Change 14). State both with any number from this run.
- `[DISCLOSE]` It predates Change 12 (the stages now read the whole source), so it
  measures the pipeline *before* the largest grounding fix. Baseline v2 (below) is the
  first run of the current pipeline with every guard in place.

### Baseline v2 — the current reference `[MEASURED] 2026-09-24`

`eval/results/baseline60_v2.jsonl` · the **same 60 cases** as v1 (paired by rule) · same
model and settings · PoC GitHub inputs from snapshots · log: "Baseline v2 (plan 1.5)".
Verdict **CITABLE** — all seven gates pass; the first file without caveats.

| Metric | v2 | n | Null baseline | v1 → v2 on the same cases (paired) |
|---|---|---|---|---|
| S1 valid Sigma | 0.950 (57/60) | 60 | — | 55 → 57; p = 0.73 |
| S2 issues per rule | 1.11 | 57 | — | — |
| **S3 logsource exact** | **0.123** | 57 | **0.173** | 8 → 5 of 52; p = 0.45 |
| S4 ATT&CK exact F1 | 0.175 | 40 | 0.092 | +0.014, 95% CI [−0.048, +0.086], n = 35 |
| S5 detection-field F1 | 0.239 | 56 | 0.133 | +0.003, 95% CI [−0.072, +0.075], n = 51 |
| Rules per case | 4.15 | 60 | — | +0.88, CI [+0.42, +1.38] |
| Tokens per case | 53,803 | 60 | — | **+45%**, CI [+11.8k, +21.5k] |
| Seconds per case (mean / median) | 169.3 / 142 | 60 | — | **+65%**, CI [+42, +99] s |

Paired column: `eval/compare_runs.py eval/results/baseline60.jsonl eval/results/baseline60_v2.jsonl`
(Change 23; reproduces the scratch analysis exactly except the intervals' last digits).

- **No change in rule quality detectable at n = 60** between v1 and v2 — and a measured
  cost of +45% tokens and +65% time per case. S3 is still at chance.
- `[DISCLOSE]` **Read differences between runs paired.** Unpaired, S4 appears to rise
  0.123 → 0.175; on the same cases it is +0.014 with an interval spanning zero. The gap is
  which cases get scored: 5 cases score only in v2 (their first rule now parses; mean
  0.467). A good example for the methodology chapter of why paired analysis matters.
- `[DISCLOSE]` v1 → v2 is **not a single-variable comparison**: Changes 11 and 12, PoC
  inputs from snapshots instead of live, and run-to-run variation.
- `[DISCLOSE]` Not claimed: that the changes have *no* effect. 60 cases cannot detect
  small effects; the S4/S5 intervals allow about ±0.08.
- Clean cases only (55): S3 0.113, S4 0.189, S5 0.238. Flagged (5): too few to read.
- Cost detail: sum of per-case time 169 min (v1: 103 min). The run itself took about
  3 h 30 min of wall time, of which ~41 min was a network outage (CH5 notes).

---

## 6.2 Ablation findings — `[UNMEASURED]`

No ablation arm is wired yet (`--arm` is only a label). Likely core, pending the
contributions agreed with the professor: A1 (no RAG), A5 (single prompt vs the pipeline),
and a naive baseline (most common logsource, no LLM).

One arm-like measurement exists, on one stage only — the source window (§6.4.2).

---

## 6.3 Cost–quality Pareto — blocked `[DISCLOSE]`

Contribution 2 compared cloud (Gemini) and local (Ollama) tiers. The Gemini key was
suspended (2026-09-11) and deleted (2026-09-23), and the user decided to run every stage
on `qwen3-coder:30b`. Without a second tier there is no routing trade-off to measure.
What remains measurable: tokens and time per stage (stage labels since Change 13), and
the cost of each fix — e.g. Change 12: +26% time on its two stages alone; end to end,
v1 → v2 +45% tokens and +65% time per case with no detectable quality change (§6.1).

---

## 6.4 Defects found by systematic evaluation

Grouped by what went wrong. Evaluation-harness problems (defects 12, 14, 16, 17 and the
contamination finding) are in Chapter 5 §5.9; this section is about the **pipeline**.

### 6.4.1 The input never reached the stage — intent misrouting (defect 8) `[MEASURED] 2026-09-13`
- A bare URL (28 of 30 real user inputs in `data/sessions.json`) has no instruction verb,
  and the intent classifier's few-shot examples contained no URL. **17 of 30 (57%)** real
  CTI URLs were routed to "question"/"chat", which answers **without fetching the page**
  — yet still emits a plausible Sigma rule, written from the URL string alone
  (Wilson 95% CI ~36–70%).
- Fix: a deterministic short-circuit for bare URLs before any LLM call. After: **30/30**
  routed correctly; 5/5 regression probes (questions, refinements, a question *about* a
  URL) still classified by the model.
- Consequence: **every harness number from before `8184050` is invalid.**
- Log: Change 8 (`8184050`).

### 6.4.2 The stage read navigation, not the article — fixed source windows (defect 15) `[MEASURED] 2026-09-23`
- The analysis stage read only the first **4,000** characters of the extracted text, the
  attack-vector stage the first **8,000**. Across all 303 cases the text fits entirely in
  those windows in **23 (8%)** and **66 (22%)** cases (median length 19,158 characters,
  max 79,800). On many pages the window held only site navigation (inspected by hand:
  GitHub page chrome, vendor menus, marketing blocks).
- Symptom: the attack-vector stage **reproduced its own prompt's worked examples** —
  e.g. "unauthenticated HTTP POST to /saml/login with a crafted SAMLRequest" for a Windows
  "defrag" rule whose source never mentions SAML. Pre-registered criteria, same 60 cases:
  example content absent from the input in **13/60** outputs (21.7%, CI 13.1–33.6%),
  **11/60 in the attack vector itself**; 37% of cases without PoC code vs 9% with.
- Fix (Change 12): both stages read the whole source up to a stated bound of 100,000
  characters. Re-measured on the same cases, paired: copying **into the attack vector
  11 → 4** (8 fixed, 1 new, **exact McNemar p = 0.039**); anywhere in the output 13 → 10
  (p = 0.55; the rest mostly patch filenames in an "incidental" list). Cost: +26% time on
  those stages; median input 8.5k → 22.4k characters.
- `[DISCLOSE]` Only the attack-vector stage was re-measured; the analysis stage's effect
  on S1–S5 needs baseline v2.
- `[MEASURED] 2026-09-24` Baseline v2 (whole-source stages, all 60 cases): **no detectable
  change on S1–S5** (paired; §6.1), at +45% tokens and +65% time per case. Less copying
  did not measurably improve agreement with the human rules. Copying persists: in v2 a
  Windows kernel-rootkit report still got the `/saml/login` entry point of Example A.
- Why the examples were copyable: the worked examples were written from specific past
  cases — `data/saved_rules.json` holds the real "CVE-2026-3055 Citrix NetScaler SAML …
  NSC_TASS" rule the SAML example came from.
- `[MEASURED] 2026-09-26` **Replacing the example moved the copying** (Change 27;
  `eval/count_example_copies.py`, committed and run on the reference before the run): the old
  SAML example's text in the vector itself **4 → 0**; the new email/ISO/LNK example's text
  **0 → 2** — the Qakbot and Emotet-LNK reports received its initial-access sentence word for
  word and its invented `qx7loader.dll` / `QxUpdate`. Total in the vector itself 4 → 2.
- `[MEASURED] 2026-09-26` The copied names **reach the generated rules** (`in_rules`, added to
  the committed counter the same day; first found by a one-off search): the new example's
  names in the rules of those 2 cases; the old example's strings in the rules of 4 cases in
  baseline v2 and in step (c). **Every example copied into the vector also reached the rules**
  (10 of 10 case-runs). Retrieval is ruled out as a source: no marker occurs in any retrieval
  collection. Detection strings for files that do not exist; S3 cannot see them.
- For the thesis: with this model, a concrete worked example is copied into reports that
  resemble it. Which example is copied depends on which reports look like it; changing the
  example does not remove the behaviour. Defect 15 stays open (options in the plan).
- `[MEASURED] 2026-09-26` **At its cause (Change 30, shared run): copies 0.** The examples keep
  their structure but every invented value is a placeholder, and the prompt says nothing in them
  may be reused: example text in the vector / rules / anywhere 1 / 1 / 6 → **0 / 0 / 0**, and no
  placeholder was copied. `[DISCLOSE]` Shared run with Changes 31–33 (joint S3–S5: no detectable
  change); payload patterns absent from the input (an upper bound on invention) unchanged, 62.
- Log: defect-15 measurement entry and Change 12 (`ac725e1`, `f9b64f1`); "Change 27 measured".; "The shared run measured".

### 6.4.3 A bias the window did not fix — web telemetry for host rules `[MEASURED] 2026-09-23`, reduced 2026-09-26 (Change 27)
- After Change 12, the attack-vector stage still names `webserver_access_log` as primary
  telemetry for **21 of 48** cases whose gold rule is not a web or proxy rule (23 before;
  p = 0.69, unchanged).
- `[UNMEASURED]` Hypothesis: two of the three worked examples are web exploits, and the
  field is defined as where "the initial exploit" is visible, while many gold rules
  detect post-exploitation behaviour on the host. Plan task 2.3.
- `[MEASURED] 2026-09-24` In the full pipeline (baseline v2, plan 2.1): web telemetry for
  **16 of 46** non-web gold cases — and the generated rule lands on web telemetry in the
  same 16 of 46. (Different run and denominator from the 21/48 above; not directly
  comparable.) The bias reaches the rule — see §6.4.4.
- `[MEASURED] 2026-09-24` After Change 22 the bias flows through real category names:
  attack-vector web 18 of 44 non-web cases (unchanged stage; first written "of 46" — corrected
  2026-09-26, log "Correction: two … denominators"), **analysis top suggestion web
  4 → 11**, rule web 18. Fixing the vocabulary made the bias visible; it now has to be fixed
  at its source (plan 2.3, step d).
- `[MEASURED] 2026-09-26` **Change 27 (examples rebalanced, `primary_telemetry` redefined as
  where the described activity is seen), measured** against the Change 26 run
  (`p2d_web_bias60.jsonl`, CITABLE, measures fixed before the run):
  - attack-vector web on non-web gold **18/48 → 14/45** (primary); first rule web
    **16/48 → 8/45**; analysis top suggestion web 10/48 → 7/45;
  - **S3 13 → 13 of 54** (2 gained, 2 lost, p = 1.0); S1, S4, S5 no detectable change; no
    web gold case lost its web label (the risk stated before the run).
  - `[DISCLOSE]` These counts are over cases whose first rule parses, so the denominators
    differ between runs. Read case by case, only 4 cases changed web ↔ non-web (3 off web,
    1 on); the rest of the drop is two web-labelled cases whose first rule stopped parsing.
    Not tested paired.
  - The 2 S3 gains are relabelled cases (web → `process_creation`); the 2 losses are the new
    definition read reasonably ("a dropper drops a DLL" → `file_event`) where the gold rule
    is `process_creation` (read by hand).
  - For the thesis: **the web bias was real and is reduced, but it no longer limited S3.**
    Status: reduced; the remaining S3 limit is the analysis suggestion (plan 2.6).

### 6.4.4 A correct suggestion overridden — generation ignores the logsource suggestion (defect 11), open, measured 2026-09-24

> **Update 2026-10-05 — fixed (Changes 26, 29), measured on eight runs of today's pipeline:** the first rule uses the
> top suggestion exactly in 81–93% of scored cases (47–54 of 55–59); a correct suggestion is overridden in 0–3 per run
> (was 14 of 29 in baseline v2). The remaining log-source error is the analysis's pick: followed while wrong (10–20 per
> run) or right but ranked 2nd–3rd (6–14). (log 2026-10-05, #5)
- `[MEASURED]` Observed live (Bumblebee report, 2026-09-13): the analysis stage suggested
  `process_creation / windows / sysmon` at 0.95 confidence; the generated rule used
  `webserver_access_log` and described an attack the report does not contain. Seen again
  2026-09-14.
- Mechanism (corrected 2026-09-23): the suggestion *does* reach the generation prompt,
  but appended to the end of the Sysmon reference block (`stage_generate.py:273`) —
  buried in reference material, not an instruction.
- `[MEASURED] 2026-09-24` **How often — and why S3 is at chance** (plan 2.1,
  `eval/diagnose_logsource.py` on baseline v2, category level, n = 57, buckets fixed
  before counting):
  - the analysis stage's top suggestion has the right category in **29 of 57**;
  - generation **keeps it in 15 and overrides it in 14** — about half of the correct
    suggestions are lost at the last step;
  - where the analysis is wrong (27), the gold was offered 2nd/3rd in 7; generation
    rescues a wrong suggestion once.
  - The failing field is the category (16/57 right), not the service (alone wrong in 1).
- `[MEASURED]` post-hoc — **two vocabularies**: the rule's category is the attack-vector
  stage's own telemetry label, verbatim, in **24 of 41** wrong rules (10 of the 14
  overrides); **17 of 41** wrong rules use a category no SigmaHQ rule uses
  (`webserver_access_log` 15). The attack-vector stage picks from 13 labels of its own,
  not Sigma categories, and generation copies them. A rule with such a category can never
  match anything.
- `[MEASURED]` post-hoc — **the suggestion is not usable as-is**: had the rule copied the
  top suggestion verbatim, S3 would be **0 of 57** — its `service` is `sysmon` in 44 cases
  (the analysis prompt's only example uses `service: sysmon`; SigmaHQ's Sysmon-based rules
  carry only category and product). Category and product both right in 18 of 57.
- Mechanism `[DESIGN — inspected]`: generation rule 2 makes an initial-access rule
  "MANDATORY" with a logsource matching "the telemetry where that traffic is observed",
  and the attack-vector summary ("Primary telemetry: …") sits near the top of the prompt;
  the analysis suggestion is buried in the Sysmon block. The prompt ranks the attack
  vector above the analysis.
- For the thesis: this is the §6.4 throughline again — a stage got it right and a later
  stage overrode it, silently. Also a prompt-example copy (`service: sysmon`), the same
  pattern as defect 15.
- `[DISCLOSE]` The post-hoc measures were chosen after seeing the data: descriptive, they
  motivate the Phase 2 changes; they do not test a hypothesis.
- `[MEASURED] 2026-09-24` **Change 22 (one vocabulary), measured** — the attack-vector
  label now reaches later stages as a Sigma category (`p2a_vocabulary60_r2.jsonl`, CITABLE,
  paired against v2, measures fixed before the run):
  - wrong rules with a category no SigmaHQ rule uses **17 → 1** (primary measure);
  - generation overrides a correct suggestion **14 → 3**;
  - **S3 exact 6 → 11 of 52 on the same cases, 0 lost, p = 0.062** — one-directional, not
    significant at 0.05. Unpaired 0.208 (11/53) vs chance 0.173: above chance for the
    first time, not distinguishably so;
  - S4 +0.019, S5 +0.030 (both CIs span zero); cost unchanged.
  - For the thesis: a *wording* change between two stages — no new information — removed
    most overrides. The stages were not disagreeing about the attack; they were using
    different words for the same log source.
  - `[DISCLOSE]` S1 fell 57 → 53 (p = 0.22): 3 malformed YAML, 2 generation-JSON parse
    failures (defect 5); none involves the output limit.
- `[MEASURED] 2026-09-25` **Change 25 (no service next to a category), measured** against the
  Change 22 run (`p2b_service60.jsonl`, CITABLE, measures fixed before the run):
  - the suggestion's service matches the human rule **0/53 → 51/58**; S3 had the rule copied the
    suggestion **0/53 → 15/58** — the prerequisite for step (c);
  - S3 paired 11 → 8 of 53 (3 lost, p = 0.25), stated expectation "little change" held within
    noise; 2 of the 3 losses are the rule writer inventing `category: email` over a correct
    suggestion — the override step (c) targets.
  - Finding: the analysis stage never suggests a log source *without* a category; the 6 gold
    rules defined by a service (e.g. Windows Security) are always missed there.
- `[MEASURED] 2026-09-25` **Change 26 (the prompt recommends the analysis's log source for the
  first rule; nothing enforced), measured** (`p2c_first_rule60.jsonl`, CITABLE):
  - first rule follows the suggestion **24/58 → 44/57**; overrides 6 → 2; non-Sigma categories 3 → 0;
  - **S3 9 → 14 of 56, 0 lost (p = 0.062)**; **S5 +0.075, 95% CI [+0.008, +0.146]** — the first
    quality interval that excludes zero; S4 unchanged;
  - cumulative vs baseline v2: **S3 7 → 14 of 55, 0 lost, p = 0.016** — `[DISCLOSE]` four paired
    comparisons in Phase 2, so not conclusive alone (Bonferroni threshold 0.0125); not yet
    tested against the chance level (14/57 = 0.246 vs 0.173).
  - For the thesis: **the stages were right more often than the rules showed** — once the
    rule writer is told to use the analysis's log source, S3 approaches what the suggestion
    allows (16/57). The bottleneck has moved upstream, to the suggestion itself.
  - The model ignored the instruction to explain a departure (0 of 12) — relevant to the
    assistant's promise of explanations: they have to be asked for differently, or produced
    by a separate step.
- `[MEASURED] 2026-09-26` **Change 28 (the analysis prompt's table generated from SigmaHQ's
  main rule set: every category and service-based source, with their fields), measured**
  (`p2e_table60.jsonl`, CITABLE, measures fixed before the run, all 60 rows counted):
  - **top suggestion = gold log source 13 → 23 of 60 (12 gained, 2 lost, exact McNemar
    p = 0.013)** — the step's pre-registered primary; web gold 0 → 9 of 12; suggestions that
    are real SigmaHQ log sources 39 → 59 of 60;
  - **S3 on the rule 12 → 13 of 53 (p = 1.0)**; first rule follows the suggestion 47 → 35;
    S1, S4, S5 no detectable change.
  - Why (read case by case, post-hoc): in 6 of the 9 web gold cases with a right suggestion the
    rule writer **adds a product** (`fortigate`, `iis`, `sitecore`, `webserver`…) — it reads
    `product` as the attacked application, while SigmaHQ's web rules carry none; 2 more first
    rules do not parse. The service form (Windows Security…) was never suggested (0 of 60).
  - For the thesis: the throughline again — the analysis stage is now right far more often,
    and a later stage rewrites part of its answer. `[DISCLOSE]` one run, on the tuning cases.
- `[MEASURED] 2026-09-26` **Change 29 (the first-rule recommendation says what SigmaHQ's rules
  leave out of that log source — generated from the table — plus one sentence on what `product`
  means), measured** (`p2f_product60.jsonl`, CITABLE, measures fixed before the run):
  - **S3 14 → 21 of 55 (8 gained, 1 lost, exact McNemar p = 0.039)** — the pre-registered
    primary; first rules adding a product or service **15 → 0**; first rule on the suggested
    log source 35 → 53 of 56; product field right 31 → 38.
  - All 6 cases reachable in the plan (web rules that lost S3 only to an added product) were
    gained (read case by case); the other gain and the loss followed the analysis stage's own
    run-to-run variation.
  - Cumulative vs baseline v2: **S3 6 → 21 of 54 (16 gained, 1 lost, p < 0.001)**; unpaired
    21/56 = 0.375 against a chance level of 0.173 (descriptive).
  - For the thesis: **the log-source chain now holds from suggestion to rule** — S3 is at the
    ceiling the analysis stage's suggestion sets. The gain came from telling the model a fact
    it lacked (generated from SigmaHQ's own rules), not from enforcing anything.
    `[DISCLOSE]` tuning cases; the claim waits for the held-out confirmation (plan 2.9).

### 6.4.5 A field invented instead of generated — rule identifiers (defect 10) `[MEASURED]`
- The model emitted UUID-shaped ids with non-hex characters
  (`5a3b4c5d-6e7f-8g9h-…`); pySigma rejects the whole rule at parse time, so S1 fails and
  S2–S5 become undefined for a rule whose detection logic may be fine — a
  measurement-integrity problem before a product one.
- Fix: ids validated and assigned in code (Change 9, `73d8446`). One demo run replaced
  9 of 9 ids.
- `[MEASURED] 2026-09-24` The rate, from baseline v2: **186 of 417 generated rules (45%)**
  had their id replaced by code, in 44 of 60 cases. The record counts invalid and missing
  ids together, so how many would have failed to parse without Change 9 is not known (an
  invalid id fails; a missing one does not — `id` is optional in pySigma).

### 6.4.6 One malformed rule lost the whole answer (defect 13) `[MEASURED]`
- A malformed condition (`Expected end of text, found '*'`) made pySigma's validator suite
  raise outside any guard; the request died and all 3 generated rules were lost (Microsoft
  "Prestige" report, 2026-09-14).
- The first recorded mechanism was **wrong**; a reproduction showed the raise came from a
  core validator re-parsing the condition, not from the loop first blamed. Worth one
  sentence: reproduce before recording a mechanism.
- Fix: Change 11 (`663f005`). Frequency: 1 live observation; 0 in 60 harness cases.

### 6.4.7 Found by code audit, before the harness existed `[DISCLOSE]`: quality effect unmeasured
- **pySigma installed but unused** (Change 1, `a1c4f37`): validation was hand-rolled.
  Differential testing against pySigma showed the old code **rejected valid rules**
  (it required `level`, which the Sigma spec makes optional) and missed dangling
  condition references.
- **RAG exemplars were Python dict reprs, not YAML** (Change 2, `d9d9e3f`): the model was
  asked for YAML while every retrieved example was `repr` output. Also: 3,103 of 3,104
  rules carry MITRE tags but the field was never embedded, so no exemplar ever showed one.
- **Corpus filtered to Windows only** (Change 2): the filter excluded **722 of 3,104
  parseable rules (23.3%)** — an earlier verbal estimate of "42%" was wrong. Collection
  2,382 → 3,104 rules.
- All three landed before measurement was possible; write them as *defects identified by
  audit*, not as improvements, unless an ablation measures them.

### 6.4.8 A generation that never ends (defect 19) `[MEASURED — diagnostic]` 2026-09-24, open
- Case `9a2d8b3e` (Check Point "Stealth Falcon") under Change 22: the analysis call never
  finished — 3 × 600 s timeouts, on every attempt across two runs. A streamed probe of the
  same request (first token after 5.3 s, so not queued) produced **116,776 characters in
  722 s** until a 30,000-token cap: 13 real ATT&CK techniques, then **336 invented ones in
  sequence, `T1562.001` … `T1562.339`**. In baseline v2 the same call ended at 4,637 tokens.
- Mechanism: no LLM call sets an output limit, and the prompt asks for an unbounded list.
  At temperature 0 a retry repeats the loop, so the run stops at the same case every time
  (CH7 item 28, now observed). In the web app the user waits ~30 min, then gets rules built
  on an empty analysis.
- `[UNMEASURED]` Likely the same loop, not shown: baseline v2's hung case 52, and two
  analysis calls of ~690 s (a timed-out first attempt, then a normal retry).
- For the thesis: another silent failure, this time of the model rather than the code — and
  a small, meaning-preserving prompt change (Change 22) was enough to trigger it on one case.
- `[DISCLOSE]` The probe is a scratch diagnostic; a committed version must reproduce it
  before its numbers are cited.
- Fix: Change 24 — every answer bounded at 16,384 tokens (above the longest finished
  answer in v2, 12,374), a cut answer retried twice, then recorded as the model's failure
  and measured with the case. Bounds the time; does not prevent the loop. Two follow-ups
  change finished answers and get their own runs: drop technique IDs that do not exist in
  ATT&CK (plan 2.2e), and at most 10 techniques per analysis (2.2f).

### 6.4.9 Open, not yet measured
- Defect 9: page extraction yields near-zero text on some pages; navigation boilerplate
  survives extraction (the extractor removes `nav`/`header` tags, but many sites build
  menus from generic elements). Plan 2.4 — dropped 2026-09-24 (2.1 found nothing pointing
  to it).
- Defect 4: the coverage check that triggers regeneration is substring matching.
- Defect 5: `json_mode=True` on the generation stage (Tam et al. predicts a reasoning
  cost).
- Defect 6: the `fast` tier is dead code.

---

### 6.4.10 The example taught an outdated convention — tactic tags `[MEASURED] 2026-09-26`
- The rule writer's one worked example tagged `attack.credential_access`; SigmaHQ writes
  `attack.credential-access` (3,021 of 3,021 in the main set, 389 of 389 gold tags). Although
  every prompt also carried three real SigmaHQ rules, the rules followed the example: 137 of
  143 tactic tags used the underscore (Change 28 run), and pySigma flagged each.
- Fix (Change 33, shared run, prompt only): the example and instruction 11 use the hyphenated
  form → **tactic tags 141 / 8 → 0 / 144; pySigma tag issues 145 → 2**; S2 (issues per rule)
  0.77 → 0.00.
- For the thesis: evidence of how strongly one hand-written example steers this model — more
  than retrieved real rules. And `[DISCLOSE]` **S2 in every earlier run mostly measured this tag
  style**, not rule defects.

### 6.4.11 One bad escape lost every rule — rules inside JSON strings (defect 5) `[MEASURED] 2026-09-28`, fixed (Change 36)
Generation returned each rule inside a JSON string, so every backslash was escaped twice; one bad
escape (`Invalid \escape`, a Windows path) made the whole answer unreadable and the case lost every
rule — 3 cases in the shared run, 1 in the frozen pipeline's rerun, 0 in another run: rare and
irregular. Change 36 has the rule writer answer with each rule as a ```yaml block, as in a Sigma file.
On the 60 tuning cases, paired against the reference: **cases lost this way 3 → 0, unreadable
generation answers 0 of 91 calls**; S1 52 → 57 (p = 0.125) is the pattern the noise floor also shows,
so it is not claimed; no detectable effect on S3–S5, tokens or time; **+0.52 rules per case**
(CI [0.12, 0.97]). What is claimed: the failure mode is gone at no measured cost. (log 2026-09-28)

### 6.4.12 Rules that cannot run, counted as valid — review breaks conditions (found 2026-11-09) `[MEASURED, post-hoc]`
Found in Change 54's real-attack check (log 2026-11-09): the review step rewrote `all of selection_*` as
`all of selection_ *` in 4 of the 24 rules of 4 runs, and generation once named a selection that does not exist.
pySigma rejects both when it parses the condition, so neither engine can run those rules, but `score_validity` (S1)
loads a rule without parsing its condition and gives `parses: True`; the review stage's own check passed them too. One of
the broken rules was the only one with the expert's logic (React2Shell). **S1's values so far overstate how many rules
can run**. **Measured 2026-11-09 (post-hoc, `eval/runnable_rules.py`):** in the 12 runs that saved the rules before
review, review broke 382 rules and fixed 0 (2,889 rules before review, 67 unable to run before it); in `c53_tuning60`,
38 of 265 final rules cannot run (34 with the stray space), and S1 drops from 0.983 to 0.783 when it must run (12 first
rules; 6 of them still credited by S3). Across 45 runs, 1,627 of 10,401 final rules cannot run (CH7 61). **The fix,
Change 55** (code checks review's output and keeps a rule review broke as it was before review), **simulated on the
saved rows** (exact for the revert, not for what follows it live): `c53_tuning60` 38 → 1 rules that cannot run, S1r
0.783 → 0.983 (+0.200, CI [+0.100, +0.300]), S3u and S5u unchanged; S1r higher in all 11 qwen3-coder runs. Live run
pending (log 2026-11-09).

## 6.5 A negative result — the security-pretrained model (contribution 3, dropped) `[MEASURED] 2026-09-23`

> **Not used in the thesis** (user, 2026-09-25: "We are not going to use Foundation-Sec at all"). Kept as history only; do not write it up.

- The installed `foundation-sec:8b` is the **base** model (completion only, no chat
  template), not Instruct. On the attack-vector stage (3 real cases, the pipeline's own
  prompt): via the chat endpoint it returned only `<|im_end|>`; via raw completion,
  1 empty token; with JSON forced by grammar, **the identical 294-token copy of the
  prompt's first worked example, 3 of 3**, ignoring the source.
- Both variants document a **4,096-token** sequence length. The pipeline's prompts
  (baseline v1, 321 calls): median 4,539 tokens, p90 10,492, max 46,199 — **61% exceed
  4,096**, 24% exceed 8,192. Per stage (18 four-call cases), median prompt: attack vector
  4,405 · analysis 4,056 · generation 8,339 · review 3,008 tokens.
- Outcome: user decision to keep every stage on `qwen3-coder:30b`; contribution 3 off
  the table unless reopened.
- `[DISCLOSE]` This tested the base model with prompts designed for an instruction
  model; it is not evidence about Foundation-Sec-8B-Instruct, which was not installed.
- `[DISCLOSE]` Traceability is weaker than elsewhere: the probe ran from scratch scripts
  that were **not committed**, and the engineering log mentions it only in passing (the
  defect-15 measurement entry). The numbers above are the record. If this result goes
  into the thesis, rerun it from a committed script first (see the plan's Inbox).
- Prompt sizes come from `eval/results/baseline60.jsonl` (`llm_calls[].prompt_tokens`)
  and can be recomputed from it.

## 6.5b A negative result — ranking the log sources by their evidence (Change 38, removed) `[MEASURED]` 2026-10-03

**The room** (tuning set, three runs of today's analysis code; `compare_suggestions.py`,
`alternative_logsources.py`, post-hoc, descriptive): the analysis stage's top log-source pick is the
gold's in 23 / 26 / 26 of 60 and another human-written SigmaHQ rule's for the same report in 9 / 5 / 5,
so **about 25 of 60 picks match no human rule for the report**. A pick in the product + service form
(Windows Security, FortiOS, Zeek) was made 0 of 60 times in every run. The stage reports confidence 0.95
on nearly every pick, right or wrong, so its confidence carries no signal. (log 2026-09-29)

**The idea:** ask the model to recommend the log source that records the attack's most specific
evidence, the one a rule could match with the fewest false positives. Three iterations, all on the
tuning set; the second confirmation set was reserved for a version that moved the picks, and was never run.
- **v1**: the instruction reworded. P (top pick = gold) **25 of 60 vs 23–26 before**: no movement.
  Every suggestion listed evidence, but the top pick stayed the habitual one: in 12 cases the gold's
  category was in the list below the top pick, often with far more specific evidence.
- **v2**: the evidence written first (an inventory, each item marked specific or not), then the ranking.
  Smoke: the specificity labels were calibrated (system processes not specific, 15 attacker domains
  specific), but the ranking ignored them. Within one long answer the model does not rank by its own labels.
- **v3**: a separate short model call orders the candidates by their evidence (code only checks additions
  against SigmaHQ's table and keeps every candidate). One full run: **P 22 of 60, S3u 19 of 60**: the lowest
  of five runs on both (earlier P 23 / 26 / 26, v1 25; S3u 22 / 26 / 26, v1 24); S3u against the three
  earlier runs −0.094, 95% CI [−0.183, −0.017].
- **The ranking step on the same answers** (`ranking_effect.py`; each row keeps the order before the step,
  so this is free of run-to-run variation): it changed the top pick in 17 of 57, **3 towards the gold, 6
  away from it**; P 25 → 22. 8 of the 17 new top picks were `file_event`, and none of those 8 reports' human
  rules uses `file_event`. Where the top changed, the rule writer followed the new pick in 7 and the old
  pick in 7 (defect 11).

**What is claimed:** asking the model to rank log sources by the specificity of their evidence did not
bring its picks closer to the human authors' choices; a separate ranking step moved them away. The
model's "most specific evidence" (an exact path or hash) is not how SigmaHQ's authors chose these
reports' log sources. Change 38 was removed (user, 2026-10-03); the pipeline is back to its earlier
analysis prompt.
`[DISCLOSE]` Three iterations on the tuning set are a researcher degree of freedom; nothing here was
confirmed on unseen reports, and the v3 comparison is one run against three. That the gold rule is the
right answer is the benchmark's assumption, not a fact: a rule on the specific file could be the better
rule. The benchmark cannot tell (R10 false positives, R9 replay). (log 2026-09-29 to 2026-10-03)


## 6.5c Detection values — what limits them, and two changes that did not raise them `[MEASURED]` 2026-10-03/04

**S5 is mostly the log source again.** Within each held-out run of today's code, first-rule S5 is 0.63–0.69 when
the log source is right and 0.04–0.12 when it is wrong (`s5_by_logsource.py`): each log source has its own fields.
**S5v** (new, value-level; definition fixed before use; `scorers.score_detection_values`) compares the values a
detection looks for. Tuning set, log source right: fields mostly right (S5 0.64–0.72), **values mostly wrong (S5v
0.14–0.22)**; 10–24 cases per run use the right fields and none of the human's values (e.g. a Sitecore rule looks
for `cmd=`, `$(nslookup` while the human rule matches the vulnerable page). (`diagnose_detection.py`, post-hoc.)
**Where the human's values come from:** only 29–43% of the human rules' values (≥ 6 characters) occur in the report
itself — the rest is knowledge the human brought. Of those in the report, the first rule uses about a quarter. The
rule writer never sees the report: of the misses, 52–69% were given to it (mostly in the analysis's long indicator
list) and not used, 30–43% were never passed on by any stage (often post-exploitation commands).
**Change 39 (kept):** the attack-vector prompt's six inline example patterns reached rules in 1–4 of 60 reports per
run without being in the report; deleted → 0 in the next run.
**Change 40 (removed):** the indicators shown as "the strings the report gives", next to the payload signatures —
two-arm run, tuning set: S5vu 0.105 → 0.075 (−0.030 [−0.065, +0.003]); the first rule's indicator share 6.8% →
8.2%. Framing was not the obstacle.
**Change 41 (evidence step):** a separate call copies up to 8 strings verbatim; code keeps those the report contains
and adds them to the payload signatures (the short, checked list the rule writer does use). Tuning set: S5vu +0.026
[−0.013, +0.069], gate passed. **Confirmation set 2, 60 fresh cases, k = 3 per arm: S5vu 0.149 vs 0.144, −0.005
[−0.039, +0.025] — not confirmed.** The mechanism moved (the first rule uses 20.0% vs 16.8% of the human's values in
the report; only 4.1% of the "verbatim" strings were not), but the value score against the human rule did not.
**What is claimed:** the value-level gap between generated and human rules is not mainly a hand-off problem inside
the pipeline: most of what the human rules match is not in the report, and passing the report's own strings on more
reliably does not move agreement with the human rule. `[DISCLOSE]` S5v was defined during this work (before it scored
any compared run); it measures agreement with one human rule, not whether a rule detects the attack (R9/R10).


## 6.5d Do the rules fire? A rule evaluator, and a synthetic replay that did not pass validation `[MEASURED]` 2026-10-04/05

**The evaluator** (`rule_matcher.py`: pySigma parses, our matcher evaluates; no new dependency) agrees with SigmaHQ's
own regression recordings on **132 of 136** on the first pass; the 4 disagreements are recordings with more matching
events than their stated count (each checked). It is the tool for scoring rules on real logs (lab detonation).
**Synthetic replay** (events built from the human rules, minimal, nothing invented; design and pass thresholds fixed
before building; amended so a miss is read as "not what the human targeted", not "fails"): V1 builder 419/420 and
134/134, V2 false fires 0.17%, V3 9 of 182,378, V5 null 0.006 — but **V4 failed** (today − May +0.040, CI [−0.017,
+0.098]), so by the plan it is **not used to score our rules**. It is specific but insensitive: on SigmaHQ's real
recordings, minimal events catch only **15 of 44** cases where a different rule fires on the same attack; our rules
fire on the human rules' events in 8.6% of held-out reports (May 4.6%).
**What is claimed:** a replay built only from the human rules' own values cannot tell whether our rules detect the
attack — it inherits the agreement measures' blind spot (CH6 §6.5c); only real attack logs can. `[DISCLOSE]` The
first validation pass crashed on a numeric keyword (fixed with tests, then re-run); two precisions (V5 "far below" =
at most half; V1 in both rule sets) were fixed during the build, before any validation ran. (log 2026-10-04/05)


## 6.5e ATT&CK techniques — a better search, and a limit that was read as a quota `[MEASURED]` 2026-10-06, tuning set

**The search was reading the page header.** The analysis stage searched ATT&CK with the text's first 500
characters — on many pages the site menu. Offline, a gold technique was among the 5 results in 3 of 42 cases;
searching with the attack-vector summary first, 14 of 42 (`probe_mitre_query.py`). **Change 42** made that the query.
**The limit became a quota.** "At most 10 techniques" (Change 32) → exactly 10 in 41–44 of 60 cases per run.
**Change 43** reworded it: "as many as the text gives evidence for and never more than 10; 10 is a limit, not a target".
**Three-arm run** (before / +42 / +42+43; same night, same 60 cases; one run each; gates fixed before):
- **Change 42: S4 +0.019 [−0.047, +0.088]; gate passed narrowly.** But the model's list barely changed: it named a
  gold technique in 17 → 18 of 42 cases (by parent 26 → 26). Better search results did not become better lists — without
  the better search the model already named a gold technique in 17 of 42 (from the report or its own knowledge; which
  one is not measured). Post-hoc: fewer exactly-10 lists, 49 →
  40 of 60. Kept without a confirmation run (user, 2026-10-06) as the fix of a measured retrieval defect;
  its effect on S4 is not shown (one tuning run, never tested on fresh cases).
- **Change 43: S4 −0.035 [−0.102, +0.030]; gate failed.** Exactly-10 lists fell only 40 → 35, and the shorter lists
  dropped right techniques too (gold by parent 26 → 21 of 42).
**What is claimed:** the technique score is not limited by what the search hands the model; and telling the model a
number is a limit, not a target, did not make its lists more precise. `[DISCLOSE]` One run per arm on the tuning set;
run-to-run variation is of the same size (the unchanged pipeline listed exactly 10 in 44 and 49 of 60 on two days).
(log 2026-10-05/06)

---

## 6.5f Web search for a local model — what it returns, and no better rules `[MEASURED]` 2026-10-06 (probe), 2026-10-18 (run)

**Probe** (`probe_web_search.py`, plan fixed before any query; tuning set; Ollama's web search, 5 results per query;
the free account stopped it at ~50 searches — 32 title queries and 18 CVE queries answered):
- **Title query (what the stage sends):** the report itself among the results in **21 of 32**; the **gold rule itself
  in 3 of 32** (by its id — all on rule mirrors, `sigma.controlassurance.com`, `detection.fyi`; a title match
  over-counts, a rule title can be a phrase of the report); **new detection values: of 72 human values the reports
  lack, the pages hold 26 — 15 without leaks and rule pages, in 6 of 32 cases.**
- **CVE query:** vulnerability databases (NVD 28 of 90 results, then Rapid7, cve.org, Microsoft, Tenable); no leak;
  **1 of 37** missing human values. And **22 of 60** tuning reports mention no CVE at all.
**Live checks of the built stage** (2 cases, saved answers, not a measurement): the digest found real detection strings
(Slingshot: the mutex, abused drivers `Goad.sys`/`SpeedFan.sys`/`Sandra.sys`, YARA strings — 46 checked strings) after
three fixes, each from what the live answers showed: an exhaustive digest cut at the output limit (pages now cited by
number, a cut answer keeps its complete items), page numbers written as lists, and real strings hidden by page formatting
(YARA escapes, PDF spacing). For a multi-topic report the digest followed pages about another topic (HiatusRAT for a
CVE-2024-35250 case) — a risk for the log source.
**What is claimed so far:** a title search reaches the human's missing values in about 1 case in 5 and the human rule in
about 1 in 10; a CVE search reaches neither. Whether the rules improve: the two-arm run (S5vu primary), paused
2026-10-06 at 6 of 60 per arm when the Spark went down.
**Result (2026-10-18, redone on today's pipeline; gate fixed 2026-10-06):** web on vs off on the 60 tuning reports — S5vu +0.010 [−0.022, +0.045], but the mechanism does not show: the human values the report lacks, found by the first rule, 4 with web vs 6 without; S3u, S1 not lower; no leak; +55% tokens. The web kept 978 strings (916 new to the report) and the rules used 167 — content, not agreement with the expert. **Not claimed to improve the rules;** kept in the assistant as context for the analyst. The digest in pieces ran 107 requests (≤ 15,987 tokens) without trouble for the Spark. (log 2026-10-18)

---

## 6.5g Honest labels for the attack patterns (Change 48) `[MEASURED]` 2026-10-15, tuning set

**What changed:** the attack-vector stage's patterns were presented to the rule writer as strings "a real attacker MUST
produce", 1–8 required, and the coverage retry ordered each missed one to "MUST literally" appear; 15–18% were not in
the report and the rule writer used them as readily as supported ones (post-hoc, six runs). Change 48 calls them
candidates, allows 0–8, asks the writer to use those the report supports, and lets the retry leave one out.
**Run** (one per arm, same server state, gate fixed before the run — mechanism + no harm): patterns not in the report
that a rule used **24 → 10**; none of S3u, S5u, S5vu, S1, S4 lower with a CI entirely below 0 → **kept**.
**The cost to watch:** the rule writer used fewer candidates of every kind (supported ones 77% → 57%), and S5 (field
names) fell 0.334 → 0.282 (−0.052 [−0.101, −0.005]; S5u −0.044, CI across 0) — within the size two identical runs have
shown (+0.086), so not claimed as an effect. No pattern was marked `inferred_from_class` in either arm: the model
leaves an unsupported pattern out rather than labelling it.
**Claim:** fewer invented strings reach the rules, at no measured cost to the gated scores; a possible small cost in
field coverage is disclosed. (log 2026-10-15)

---

## 6.5h The first guess anchors the log source — two ways to loosen it (Changes 50, 51: both below the bar; 51 merged for its design) `[MEASURED]` 2026-10-16, tuning set

**Finding that motivated it** (post-hoc, committed tool): the attack-vector stage's log-source guess, from 13 labels of
the pipeline's own, is copied by the analysis stage's top pick in ~90% of cases (44 of 49 in today's pipeline); the
guess alone is right about as often as the final pick. **Two alternatives**, one run each on the 60 tuning reports,
against today's pipeline run the day before under the same server state (plan fixed before the runs):
- **C50 — the guess is no longer shown to later stages:** copying falls to 65% (31 of 48); top pick right 26 of 60
  (reference 22).
- **C51 — the guess is written from SigmaHQ's menu:** on the menu 59 of 60; names log sources the old labels could not
  in 8; the guess is right 24 of 60 (reference 19) but is still copied (81%); top pick right 24 of 60.
**Result:** both mechanisms work; neither reaches the pre-set bar (top pick right ≥ 29 of 60, beyond the 22–26 that
earlier runs reach by noise) → **not merged; a negative result**, like 6.5b. Detection-field gains against the
reference (S5u +0.08, CIs above 0) are not claimed: the reference run was a low one on S5 (0.273 vs 0.317–0.351).
**Claim:** the anchor is real and can be removed without measured harm, but the analysis stage's own choice is not
better than its anchor — the log-source problem is in how the model chooses, not only in what it is shown. (log
2026-10-16)
**Decision after the result (user, 2026-10-16):** Change 51 merged on design grounds — one vocabulary, the guess a real
SigmaHQ log source, no measured harm; its effect on the final pick is not claimed. Change 50 not merged.

---

## 6.5i A newer model with thinking (qwen3.6) — better ATT&CK, worse everything else `[MEASURED]` 2026-10-17, tuning set

**Setup:** the same pipeline, `qwen3.6:latest` (36B MoE, newer generation, can "think") instead of `qwen3-coder:30b`,
thinking on for the attack-vector and analysis steps (answer limit 32,768 there); one run on the 60 tuning reports
against the same pipeline on qwen3-coder, same server state; rule fixed before the run: switch only if one score is
better and none worse (95% CIs).
**Result — not switched:** ATT&CK better (S4 +0.112 [+0.035, +0.203]; fewer, more precise techniques: precision
0.129 → 0.221, exactly-10 lists 78% → 25%), but the log source (S3u −0.217), detection fields (S5u −0.150) and valid
rules (S1 −0.083) worse, all with CIs below 0; 2.5× slower. The analysis step's thinking ran to its limit without an
answer in 5 reports; even without those, the log source was right 12 vs 23 times (post-hoc).
**Claim:** a newer model is not automatically better for this task; with prompts tuned for qwen3-coder it lost on the
two things the pipeline exists for (where to look, what to match), and thinking adds a failure mode (runaway reasoning
on long reports). Disclosed: one run; prompts not adapted to the new model. (log 2026-10-17)

---

## 6.5j Fewer indicators — the ones a rule can use (Change 53: missed its gate narrowly, merged by the user's decision) `[MEASURED]` 2026-10-17, tuning set

**Why:** the analysis listed every indicator, explicit and "implicitly referenced" (median 23.5 per report), and rules
used 28% of them — hashes 6%, IPs 4%; the experts' rules for these reports match a hash in none and an IP in one. Long
lists are what overflow the answer limit (report `9a2d8b3e`, CH6 6.6). The model's own additions (indicators not in
the report) matched an expert value 2 times in 60 reports (post-hoc): not the route of the experts' outside knowledge.
**Change:** ask for the indicators a rule could match on — only what the text shows, behaviour first, hashes and IPs
only when nothing else. **Run** (one, against the same pipeline the day before; gate fixed before): lists halved
(median 12.5), used share 28% → 39%, no answer cut, report `9a2d8b3e` finished in a third of the tokens, the
indicators matching expert values all kept — but detection fields (S5u) −0.043 with a CI below 0 → **not merged**.
**Claim:** the list can be halved without losing the indicators that match the experts; whether the small field-score
dip is real or run-to-run noise (identical runs have differed by 0.086) one run cannot say. (log 2026-10-17)
**Decision after the result (user, 2026-10-17):** merged anyway — "the detection fields was worse by a minimum, it could be just because of the run … we don't need too many indicators to begin with". Disclosed as kept against its gate; the S5u dip is not claimed away.

---

## 6.5k Why the rules missed an attack the pipeline understood (Diagnosis D1) `[DEMO]` 2026-11-08
A reading of the 4 saved ActiveMQ runs, stage by stage (`eval/trace_stages.py`; log 2026-11-08), not a rate. The host
behaviour the expert rule caught (the server's `java.exe` starting a shell) is in the inputs and is **understood** by
the analysis step in all 4 runs (process creation suggested second, with `ParentImage`; indicators naming `java.exe` as
the parent). It is lost **when it becomes a rule**: the attack-vector step makes the exploit's delivery the primary
telemetry by design (`network_connection` in all 4 runs), the rule-writing prompt requires a rule on that delivery,
8 of the 15 rules are network rules (4 using `NetworkPayload`, a field Sysmon lacks), the 6 process rules copy strings
from the reports, and **none of the 15 uses `ParentImage`**. Retrieval had the expert rule in its index but its query
(the attack summary, about the network exploit) did not bring it. Candidate changes are in the log; ActiveMQ is a
design case from here, so any change is shown on other cases.

## 6.5l What all the delivered rules look like, without an expert rule (rule health) `[MEASURED, post-hoc]` 2026-11-09, tuning set
`eval/rule_health.py` on `c53_tuning60`, the 42 Windows/Linux cases (log 2026-11-09 evening; summary
`eval/results/rule_health_c53_windows_linux.json`). The run is from 2026-10-17 and older than the measure:
descriptive, one run, before Changes 54 and 55.

| | all rules | first rules | expert rules, same cases |
|---|---|---|---|
| rules | 209 | 42 | 42 |
| run | 179 (0.86) | 33 (0.79) | 42 |
| a field SigmaHQ never uses with that log source | 13 | 5 | 0 (they are the reference) |
| have an exclusion | **0** | 0 | 5 |
| use a parent-process field | 11 (0.05) | 3 (0.07) | 8 (0.19) |
| values (6+ characters) found in the report | 0.58 (385/668) | 0.52 (74/142) | 0.38 (70/185) |
| level | high 176, medium 25, critical 8 | high 40, critical 2 | high 29, critical 10, medium 3 |

- **The number of rules follows the number of tactics.** Median 4 rules per case, max 12; tactics listed by the
  attack-vector step median 4.5, max 12; rules ≥ tactics in 39 of 42 cases. The rule-writing prompt asks for at
  least one rule per tactic.
- **Most cases are regenerated, and the warnings stay.** 26 of 42 regenerated; 25 of those still carry coverage
  warnings; 36 of 42 end with warnings.
- **The check behind the regeneration reads the wrong place.** Of its 13 "do not use" hits, 2 are in a detection and
  11 only in a title, description or reference. `[DISCLOSE]` a bug of the pipeline as run; not fixed in any cited run.
- **Patterns no log records end up in rules.** 56 of the 143 candidate patterns come from file content, a network
  payload, a request or response body or a response header; 32 of them are used by a rule, 12 of those in
  `CommandLine` and 5 in `Image` (from file content). The coverage check asks for unused patterns to be used.
- **Made-up fields sit on web and network rules.** 11 of the 13 rules with a field SigmaHQ never uses are on
  `webserver` or `network_connection`; host rules almost never have one.
- **Form against the experts:** our rules copy more from the report (0.58 against 0.38 of values), never exclude
  anything (0 of 209 against 5 of 42) and seldom name the parent process (0.05 against 0.19). Form, not detection.
- **Four of the 42 cases have no report** (candidates; CH5 §5.9, CH7 62): the saved page is a generic page of the
  site. They still got 2, 12, 2 and 3 rules; two have the log source "right" and three a detection-field F1 of 0.67
  to 1.00. Agreement with the expert rule cannot tell a rule written from a report from one written without it.

## 6.5m Every rule must run, and the host footprint first (Changes 55 and 54) `[MEASURED]` 2026-11-10, tuning set
One session, three arms interleaved one case at a time on the 42 Windows/Linux tuning cases, all CITABLE (log
2026-11-10; a first session on 2026-11-09 is not cited: its checkouts counted tokens wrongly). A = `main`, B = A +
Change 55, C = B + Change 54.

- **Change 55 (a rule that review breaks is replaced by the rule before review):** final rules that cannot run
  **39 of 193 → 1 of 201**; the first rule runs in **30 of 42 → 42 of 42** cases (S1r 0.714 → 1.000). No gated score
  is lower with its interval below 0 (S3u −0.024 [−0.095, +0.048], S5u −0.014 [−0.094, +0.068]). The check reverted
  31 rules in 13 cases. 29 seconds and 3,615 tokens less per case. Keep rule met.
- **Change 54 (the attack's steps on the host, each with its log source, given to the rule writer):** cases with a
  rule on the parent process **10 → 23 of 42** (exact McNemar p = 0.001); a footprint step on SigmaHQ's table in 41
  of 42 cases; a rule in a step's log source in 41 of 41; **of the 40 cases with a "starts" step, 23 have a
  parent-process rule**. No gated score lower with its interval below 0 (S3u +0.024 [0.000, +0.071], S5u −0.041
  [−0.124, +0.037]). 4,640 tokens more per case. Keep rule met.
- `[DISCLOSE]` **Agreement did not rise with either.** No arm's log-source score is above chance on the scope; C's
  detection-field score (0.225) is at chance (0.234). The claim for Change 54 is the mechanism: the rule writer
  follows the footprint. A parent field in a rule does not say the parent is the right one.
- **Rule health, defined before these results** (same entry): what the two changes aimed at moved (rules that run
  154 → 200 → 199; rules with a parent-process field 6 → 13 → 38); what the audit pointed at did not: 23 to 28 of 42
  cases regenerated and almost all still warned, 4 of 47 "do not use" hits in a detection, 27 to 38 patterns from
  places no log records used by a rule, 1 or 2 rules with an exclusion per arm (experts 5 of 42), 167 to 184 rules
  `high`.

- `[DEMO]` **Real-attack check after the run** (log 2026-11-10; one run per arm on one report, not a rate):
  React2Shell is caught by A and by C with the same rule (`node.exe` as the parent of `cmd.exe` or PowerShell; the
  expert's one event, nothing else) and missed by B, whose process rules look for JavaScript source text in the
  command line. **C's catch is not through the footprint:** its attack-vector answer was not valid JSON and the stage
  fell back to an empty vector. As on 2026-11-09, what decides the catch is what the rule writer happened to write.
  Grixba could not be run in the three arms: its analysis call did not end (CH7 64). On today's `main`, later the
  same day, it ran and was **not caught**: the rule for the tool names one of its two file names (the recording
  uses the other) and adds a parent process taken from another step of the footprint. The expert's rule names no
  file; it matches the tool's command-line options. A parent field in a rule is not the right parent.

## 6.5n Four changes in one version: checks that work, one rule per logged step, a review that returns only its edits, the page in its order (Changes 57, 59, 60, 61) `[MEASURED]` 2026-11-11, tuning set
One session, two versions interleaved one case at a time on the 42 Windows/Linux tuning cases, both CITABLE (log
2026-11-11). A = `main`, B = A + the four changes together; the changes' effects on the scores cannot be separated,
only their mechanisms (CH7 42).

- **The gate holds:** S1r 1.000 in both; S3u +0.071 [0.000, +0.167]; S5u −0.023 [−0.098, +0.049]; cases with a
  parent-process rule 19 → 21 (p = 0.774). No rise is claimed; neither version's log-source score is above chance
  on the scope (14/42 and 17/42; 18 needed), and B's detection-field score (0.218) is below chance (0.234).
- **Change 57, the pipeline's own checks:** "do not use" hits 18 → 0 (15 of A's were outside any detection);
  patterns with a backslash reported missed although a final rule holds them 7 → 0; cases regenerated 28 → 15;
  one attack-vector answer that was not valid JSON kept its finished fields instead of becoming an empty vector.
- **Change 59, a rule per footprint step in the log that records it, no quota:** **rules per case 4.69 → 3.33**
  (−1.36 [−1.95, −0.81]). `[DISCLOSE]` **Its second mechanism did not move:** patterns from places no Windows/Linux
  log records that a rule uses anyway, 15 → 18, although the model marked 23 patterns as recorded by no log source
  and those were not shown to the rule writer. How such strings still reach the rules is not measured. Some of the
  18 are host names and addresses matched in network-connection fields (7 such matches in B, 3 in A), which that
  log does record.
- **Change 60, review returns its findings and only the rules it changes:** review's answer tokens per case
  **3,174 → 1,500** (−1,674 [−2,169, −1,207]); rules review broke and the run-check put back **23 → 2**. Review still
  returned 96 of the 140 rules it was given.
- **Change 61, the page in its order:** attack-vector and analysis prompts 405 and 510 tokens shorter per case
  (reported, not gated). The case set is frozen, so it did not move.
- **Cost:** 46 seconds and 9,670 tokens less per case.
- `[DEMO]` **Real-attack check after the run** (one run per report, not a rate): **neither React2Shell nor Grixba is
  caught.** For React2Shell the footprint is right and one rule holds the expert's parent/child logic, but it is
  joined under `all of` with a selection asking `Image` to be `node.exe`: one process cannot be both, so the rule
  never matches. For Grixba the analysis names the tool and both its file names, but the footprint's three steps are
  the intrusion's start, and the rule writer wrote one rule per step and none for the tool. Two observations, not
  measured: every check reads a rule's form, so a rule that can never match passes; the footprint can leave out the
  step the report is named for.

## 6.5o Where the attack is lost between the analysis and the rules `[MEASURED, post-hoc]` 2026-11-11, tuning set
The version now on `main`, one run, the 42 Windows/Linux tuning cases (`eval/handoff_funnel.py`; definitions fixed in
the log before the tool). What the rule writer is given is rebuilt from each row with the pipeline's own formatting.

- **Most expert values are not in the report at all:** 135 of the 222 judged. They are out of reach for any reading
  of these reports, which caps every value score.
- **Of the 87 the report holds, 19 are never given to the rule writer, 44 are given and not written, and 24 reach a
  final rule** (11 the first rule). Review and regeneration lose none. 17 cases lose a value at the writer, 11
  before it.
- **The channel matters:** values given as candidate patterns reach a final rule 12 times in 17, in footprint steps
  7 in 13, as indicators 3 in 32. 29 of the 44 values lost at the writer had been given only as indicators. Two
  cases whose expert rule is a list of file paths hold 16 of the 44; without them, 28 are lost at the writer and 19
  before it.
- **Log source:** named to the writer in 32 of 42 cases, in some final rule in 29, in the first rule in 18.
  **Parent process:** in all 8 cases whose expert rule uses one, the footprint gives a starting step; 4 have a
  rule with a parent field, 2 with the expert's parent value.
- `[DISCLOSE]` Descriptive and post-hoc; the retrieved SigmaHQ rules are not saved; it says nothing about whether
  the rules' logic can match.

## 6.5p One evidence list for the rule writer, the analysis's indicators in it (Change 62, kept against its plan's rule) `[MEASURED]` 2026-11-11, tuning set
**Why:** §6.5o. The writer used the candidate patterns, given as a list with their log source and quote, and largely
not the indicators, given as a JSON dump. **Change:** the analysis names each indicator's log source (checked
against SigmaHQ's table in code); one numbered list (E1, E2, …) of patterns and indicators replaces both blocks; the
writer is told to match each item a log records or say under Notes why not. **Run:** two versions interleaved one
case at a time, the 42 Windows/Linux tuning cases, both CITABLE; measures fixed before the run (log 2026-11-11 night).
- **Primary, not met:** of the 87 expert values the report holds, A has 28 in a final rule and B 32 (only A 5, only
  B 9; exact McNemar p = 0.42). Without the two file-list cases: 24 and 31 (p = 0.065). Per case: more in B 6,
  fewer 4 (sign test p = 0.75).
- **Gate holds:** S3u +0.048 [−0.048, +0.143]; S5u +0.023 [−0.060, +0.110]; S1r 1.000 in both; cases with a
  parent-process rule 15 and 16 (p = 1.0).
- **What moved:** rules per case 3.36 → 4.21 (CI [+0.41, +1.36]). B's rules hold more values, a smaller share of
  them in the report (0.68 → 0.62 over all rules). Of B's 812 list items, 346 are in a final rule, 325 have a reason
  in the Notes, and 141 have neither.
- **Claim:** handing the writer the analysis's indicators as one list with their log sources makes it write more
  rules and more strings, and it accounts for most items it leaves out. It did not measurably bring more of the
  expert's values into the rules.
- `[DISCLOSE]` Two runs of the same code (A here and B of the last session) held 28 and 24 of the same 87 values:
  the run-to-run difference is as large as B's gain, so a change of this size cannot be seen with one run per
  version (CH7 item 66).
**Decision after the result (user, 2026-11-11):** merged — "yes, merge it", after "it generated some good results,
not extremely good but like it went good". Disclosed as kept against its plan's rule: the gate held and the gated
scores and the primary leaned toward B, but the primary was not met and no gain is claimed (a smaller share of B's
rule values is in the report; ATT&CK precision S4prec 0.067 → 0.062). The per-item record (items given, used, the
writer's reasons) is what the next change builds on.

## 6.5q Reading the article's images (Change 56): an accurate reader, few of the expert's missing values in the images, no gain; not kept `[MEASURED]` 2026-11-13/14, gate set
**Why:** report authors often put commands, paths and log lines in screenshots, which a text-only reader never sees.
**Change** (branch `change56-image-reading`): a vision model (qwen3.6, thinking off) copies each article image's
detection text, and the copy is placed where the image was. The evaluation replays one saved reading per image (CH5
§5.5, item 4).
- **The images:** 257 in the 86 cases' articles; 249 downloaded; 246 read, 134 of them technical, in 45 cases (24
  tuning, 21 confirmation set 2).
- **The reader is accurate on a sample** (the user's check, 30 drawn at random from the tuning cases): no invented
  string; 20 of 20 technical readings fully right; 1 of 10 "not technical" images showed detection text (CH7 68).
- **But the images rarely hold what the expert's rule needs.** In the 45 image cases, the expert rules look for 279
  values. 113 of them (at least 6 characters) are not in the page text, in 36 cases. **Only 6 of those 113 are in a
  reading, in 3 cases.**
- **Consequence, by the plan's own rule (fixed 2026-11-09):** fewer than 5 cases have any image-only expert value,
  so a two-version run cannot show the mechanism. It is reported as descriptive, nothing is claimed, and the user
  decides on design grounds.
- **Seen in the live check** (two cases, anecdotes): the readings reach every step's prompt (the attack-vector
  prompt about 3,000 tokens larger), the PoC stage gets code to analyse where it had none, and a case takes about
  50% longer. In the one live-check case with image-only values (ScreenConnect), the rules used neither of them.
- `[DISCLOSE]` The measure counts the expert's exact values. Readings may still help in ways it does not count,
  such as a better understanding of the attack or the PoC stage's analysis. None of that is measured.
- **The A/B on the 45 image cases** `[MEASURED]` (2026-11-14; plan `a03ed33`, log "Change 56's session: the
  result"). One run per version, paired; both CITABLE; A = main, B = main + Change 56 with the saved readings.
  - **Primary, descriptive:** no first rule in either version holds an image-only expert value (0 and 0 of 45). In
    any rule: A 0, B 1.
  - **No harm, by the fixed rules:** every gate passes, so no rerun.
    - S3u 0.422 → 0.378, CI [−0.111, 0.000]: at the gate's edge; 2 cases lost, none gained. The same code twice
      flipped 2 (CH7 67).
    - S5u 0.283 → 0.242, CI [−0.110, +0.021].
    - S1 and S1r 45 → 43 of 45, McNemar p = 0.500.
    - 0 refused prompts and 0 failed calls in both.
  - **Cost:** median time per case 154 → 174 s; +4,953 tokens per case, CI [+1,355, +8,799]. B placed 163 readings,
    and 124 of them reached the PoC stage.
  - `[MEASURED, post-hoc]` **The two first rules that do not parse are one event.** They are the two expert rules of
    one report. The reading copied a PowerShell command correctly (`…DownloadString('http://….ps1'))`). The writer put
    it in single-quoted YAML without doubling the inner quote. The pipeline's validator flagged the error, one
    regeneration left it, and the rule was still delivered first. That behaviour is main's (CH7 69); the image text
    only triggered it.
  - **Decision: kept unmerged** (the user, 2026-11-14, on design grounds as fixed; the run cannot show the
    mechanism, 3 cases < 5). The reader is accurate, but the images rarely hold the expert's missing values, and the
    run found no gain at a cost of time and tokens. It is a measured negative result: built, checked, not kept.

## 6.5r The rule writer cuts a path to its file name (Change 64: built, measured, primary not met, kept unmerged) `[MEASURED]` 2026-11-14, 86 gate cases

- **The measure** (`eval/path_use.py`, definitions fixed in the log before it was built): a path item is an evidence
  item given to the rule writer that begins as a file or registry path and has at least two parts. Against the
  final rules it is kept, cut to the file name, or in no rule.
- **Baseline, the last tuning run of today's pipeline** (42 cases, 812 evidence items): 100 path items; **kept 23,
  cut to the file name 21, in no rule 56.** 9 of 42 cases have at least one cut path. Of the path items a rule
  uses, the share kept: mean 0.661 per case over 22 cases; pooled 23 of 44.
- **Why it matters:** the rule has `\svchost.exe` where the report has `c:\windows\temp\svchost.exe`. The file
  name alone also matches the legitimate program.
- **No-change spread** (one pipeline run twice, 24 cases in both, 16 using a path in both): share kept 0.646 and
  0.523, difference −0.123, 95% CI [−0.333, +0.069]. `[DISCLOSE]` The measure is noisy at this size.
- `[DISCLOSE]` Limits of the measure: a file name at least half as long as its path counts as kept (cuts are
  undercounted); a command line that begins with a path counts as a path item.
- **The change** (built 2026-11-14 on its own branch, `8ad2251`): a new instruction 3b says to keep a path's
  folders, and the Mimikatz example becomes a skeleton with placeholders. The skeleton also shows a `### Notes`
  line, which the old example did not (found after the run; the plan said two things change). Three things in
  one prompt; the run cannot separate them.
- **Live check, two tuning cases, anecdotes:** CITABLE, 10 of 10 rules run, no placeholder text in a rule. One
  case went from 2 paths kept and 4 cut to 5 kept and 0 cut; the other still cuts (4 of its 5 used paths).
- **Result, the session on the 86 gate cases** (A = main, B = A + Change 64; both CITABLE; log 2026-11-14 night):
  - **Primary, not met:** share of used path items kept, 34 cases where both versions use one: A 0.684, B 0.740;
    **+0.056, 95% CI [−0.083, +0.201]**; higher in 7 cases, lower in 6, the same in 21. Inside the no-change spread.
  - Pooled: A 145 path items (kept 51, cut 25, in no rule 69); B 190 (kept 56, cut 23, in no rule 111). Cases with
    a cut path 17 and 14 of 86 (McNemar p = 0.607). **B still cuts 23 paths with the instruction in its prompt.**
  - Placeholder text in a final rule: 0 in both. The guard holds (cases with a kept path 29 and 32).
  - **Gate, all pass:** S3u −0.012 (CI [−0.081, +0.058]); S5u +0.028 (CI [−0.031, +0.089]); S1 and S1r 86 of 86
    in both; cases with a parent-process rule 29 and 30 (p = 1.000); refused prompts 1 and 1, failed calls 0 and 0.
  - **Secondary, no effect shown:** expert values in a final rule 98 and 135 of 258 (value test p < 0.0001), but
    per case 11 more, 11 fewer, 33 the same (sign test p = 1.000). `[MEASURED, post-hoc]` 40 of the 53 values only
    in B are in three cases; without two of them 91 and 96 of 178 (p = 0.511). In one of the two, 17 of 20 values
    were not given to A's writer at all, a difference before the writer. `[DISCLOSE]` Values cluster by case, so the
    value test alone misleads (CH7 70).
  - **Where the mechanism shows:** one case (Sourgum, a tuning case and a live-check case): 1 → 9 of its 9 expert
    values in a final rule, all 8 gained values paths. An anecdote; it is the case the plan's examples came from.
  - **Watched:** rules per case 5.058 and 5.140; rule values the report holds 0.73 and 0.74 (first rules 0.73 and
    0.66); fields SigmaHQ never uses with the log source 21 of 435 and 18 of 439 rules; rules that run 433 of 435
    and 442 of 442.
  - **Seen, not planned (descriptive):** first rules with an invalid ATT&CK tag 2 and 6 of 86 (the old example
    showed real tags, the skeleton describes their form); first rules' level high 84, critical 2 against high 79,
    medium 7 (the old example's level was `high`).
  - `[MEASURED, post-hoc]` **The writer's account of what it leaves out:** items in no rule and with no reason
    475 (A) and 222 (B) of 1,959 and 1,889 given; per case −0.087 (CI [−0.146, −0.028], 81 cases; the no-change
    pair +0.025, CI [−0.114, +0.154], 24 cases). The share of items in a final rule did not move (+0.004). It fits
    the Notes line the skeleton shows. Not a planned measure; whether the reasons are right is not measured.
  - `[DEMO]` **On the recordings, one run per report through B:** React2Shell caught (a `node.exe` parent rule;
    its evidence list has no path item); ActiveMQ not caught (1 of 3 rules testable, as on 2026-11-12); **Grixba
    caught by `Image|endswith: '\GRB_NET.exe'`, a rule that cut its path against the instruction.** The report
    gives `C:\Users\Public\Music\GRB_NET.exe`; in SigmaHQ's recording the tool runs from a `Downloads` folder,
    so a rule with the report's folder would have missed it. `[DISCLOSE]` The recording is a test run of the
    tool, not the intrusion; it shows the trade (a folder is specific and belongs to one intrusion), not a rate.
  - `[DEMO]` **`main` and B, three generations each on the same three reports** (plan logged first): React2Shell
    caught by `main` in 3 of 3 and by B in 2 of 3; Grixba 0 and 0; ActiveMQ 0 and 0. No report that `main`
    catches in most generations and B does not; nothing B catches that `main` misses. In the one generation
    where B kept its paths (21 of 22), its rule names `GRB_NET.exe` **and** asks for the report's folder, and
    misses the recording; the earlier run that cut the path caught it. Counts on three chosen reports.
  - **Decision: kept unmerged** (the user, 2026-11-15, by the plan's rule). No gain in kept paths, no gain on
    the recordings, and one case where following the instruction cost a catch. Replacing the example with a
    skeleton did no measured harm to the rules' form. A measured negative result: built, measured, not kept.
    The measure stays on `main`.
  - **Follow-up planned, not built (Change 65, 2026-11-15):** the Notes line alone, with its measure fixed
    first. `[DISCLOSE]` Read ad hoc before the plan: the same code on two nights differs by +0.064 (CI
    [−0.016, +0.146], 45 cases) on this share, about the size of the post-hoc effect.

## 6.5s The real-attack test on ActiveMQ: two recordings of the user's lab attack `[DEMO]` 2026-11-12 and 2026-11-15
Rules written from Rapid7's analysis post alone, run on the user's recordings of the attack (`eval/attack_on_recording.py`;
log 2026-11-12 R14.3, 2026-11-15 R14.4). ActiveMQ is a design case: a demonstration, read rule by rule, not a rate.
- **Recording 1 (2026-10-23, process events only), three generations of 2026-11-12:** caught in 0 of 3. 4 of the
  11 rules could run; 7 were not testable (6 need network or file events, 1 not converted). The experts' general
  rule "Shell Process Spawned by Java.EXE" catches the first step.
- **Recording 2 (2026-11-15, every Sysmon kind: 4,293 events; 6 processes descend from the server, 139 attack
  events, 93 counted), the same three generations and `main`'s three of 2026-11-14, no new generation:** caught in
  0 of 3 and 0 of 3. 19 of the 20 rules ran (1 not converted). The experts' rule catches again (the first
  `cmd.exe`); Hayabusa's pack catches with it and one more rule. No rule matches the baseline (25 minutes of
  ordinary use, 146,523 events).
  - **Network (6 rules, one per generation):** the broker's port alone. Each matches the two connections the
    server accepts and nothing else. `[DISCLOSE]` Those are the entry process's own events, which the definition
    fixed on 2026-11-12 does not count; if they counted, 6 of 6 generations would catch, through a rule every
    client of the broker also matches. The baseline had no connection to the broker, so its 0 says nothing here.
  - **Process (7):** 4 name `activemq.exe`, which never runs (the server is `java.exe`); 2 name `java.exe` but ask
    for a Java class name in the command line, which no command line holds; none asks for a child of `java.exe`.
  - **File (6):** the server writing its log. Sysmon records a file being created, not a line added to one: 0 of
    35 file creations are the server's.
- **What the second recording settles:** the misses of 2026-11-12 were not only a recording without network and
  file events. With them, the generated rules still miss every process the attack starts.
- `[DISCLOSE]` One attack, run once per recording, one VM; the second run starts fewer processes than the first (6
  against 8).

## 6.5t The real-attack test on TeamCity: the recording read, no rule yet `[DEMO]` 2026-11-15
The user's second lab attack (CVE-2023-42793), the first new one (log 2026-11-15 evening). Nothing here is a result
on rules: whether the recording is development or test is the user's to fix first, and nothing is generated before.
- **The recording:** Sysmon 176,545 events over 75 minutes, every kind; Security 13,202; PowerShell 200. The Sysmon
  configuration is the baseline's.
- **Attack events** (entry: the server, `java.exe`; window: the exploit task's 37 seconds): 6 processes, 143
  events, 97 counted (`cmd.exe` 47, `jjs.exe` 50; one of them an outgoing connection, one a file creation).
- **The server's own events inside the window, shown and never counted: 27.** They hold the exploit's own trace in
  the application: its settings file written twice and 7 connections accepted.
- **The server's ordinary running is in the recording too:** 82 other processes descend from it (2,075 events),
  among them a `cmd.exe` every two minutes. A rule's matches there will be listed.
- `[DISCLOSE]` The Sysmon log was not cleared before the attack and had dropped its oldest events (it begins at
  23:34 while the other logs begin at 18:41); the server's start and the attack are inside what is left.
- **Report:** Rapid7's analysis post; not in the corpus, so the only reference is Hayabusa's pack.

## 6.5u Both attacks again, with a network log: the rules written before, run unchanged `[DEMO]` 2026-12-12
The user's two new recordings (the free Metasploit, on the same VM), each with the Windows logs, a network recording
read by Zeek, and the application's own log (log 2026-12-12 evening, four entries; plans fixed before the runs). Every
rule was written before the recordings. Run by Zircolite, checked with Hayabusa: the same events wherever both can read
the rule (31 and 9 Windows rules; one rule writes a key twice and Hayabusa's converter refuses it).

| rules | ActiveMQ (906,547 events, 4 rounds) | TeamCity (921,090 events, 1 round) |
|---|---|---|
| the user's | rule_2 catches 4 of 4 rounds, no other match; rule_1 nothing | both settings writes (matched at the entry), no other match |
| the experts' "Shell Process Spawned by Java.EXE" | 4 of 4, no other match | the attack's shell, and 3 routine shells |
| SigmaAssistant, Windows rules | 0 of 9 generations; the port rules match at the entry | caught in 2 of 3 runs, by a rule on any `cmd.exe` (15 of 16 matches are not the attack); 2 of 3 runs match at the entry, by the settings file |
| SigmaAssistant, web rules on Zeek's log | 1 rule: 0 matches (it holds the report's example address) | **4 rules: each finds its request, 0 of TeamCity's own 1,034** |
| SigmaHQ's 45 web rules on Zeek's log | 1 fires, on `certutil` | the same one |

- **The log source was the limit for TeamCity's web rules.** They could not run before. With a web log all four work,
  and every one of the three runs finds the attack.
  - `[DISCLOSE]` They need the translation table (without it 0 of 4, with no warning). The table also covers a mistake: the
    rules hold the address in `cs-uri-query`, the field for the part after the question mark. Zeek has one field for both.
    On a log that keeps them apart they would find nothing. SigmaHQ's rules do the same in 48 of the 65 that use it.
- **A rule on the server's behaviour survives a change of payload** (6.5s: `jjs.exe`; here `certutil.exe`). See CH7 74.
- **SigmaAssistant's rules for the talk** come from six runs through the web app (log 2026-11-24): each attack three times, web
  search off, 5 model calls per run, none failed, 78 to 99 seconds per run. ActiveMQ 3, 3 and 3 rules; TeamCity 3, 4 and 3.
  `[DISCLOSE]` In all three TeamCity runs the PoC step's answer was not valid JSON, so its notes were lost without a word.
- **A correlation tuned on one recording did not carry over:** "settings write, then a Java shell, within 10 s" was
  exact in November. Here it fires on a routine shell 2.4 s after the write, and the attack's shell comes at 11.2 s.
- `[DISCLOSE]` Development. The two recordings share 745,434 events of the earlier part of the day, the attack tool ran on
  the same VM, and the rounds are repeats. False alarms are measured on the servers' own work only, never on people
  using them.

## 6.5v Two steps in one alert: Sigma correlation rules, tested by hand `[DEMO]` 2026-12-02 to 2026-12-13
Asked by Dr. Simon. The method is in CH5 ("Correlation rules, tested by hand"); plans in the log before each run.

| the two steps | recording | window | result |
|---|---|---|---|
| TeamCity writes its settings file, then Java starts a shell (both Sysmon) | 15 November | 10 s, in order | 1 alert, exactly the attack; the shell rule alone fires 58 times |
| the same | 15 November | 5 min, any order | 9 alerts; the first is completed by TeamCity's own routine shells alone, so any change of that file would fire it |
| the same | 12 December | 10 s, in order | a false alarm: it joins a routine shell (2.4 s); the attack's shell comes at 11.2 s |
| the request for an admin key, then the request that runs a program (both Zeek) | 12 December, TeamCity | 1 min and 5 min | 1 alert, exactly the attack; 0 at 10 s (they are 12.3 s apart) |
| Java downloads an XML file (Zeek), then Java starts a program (Sysmon) | 12 December, ActiveMQ | 10 s | 1 alert, exactly the attack (0.2 s apart) |

- **What it teaches:** a window fails when one of the two steps is common. With two rare steps, 1 and 5 minutes give the same alert.
- **A rule can join Zeek and Sysmon** with existing software, if both logs have the same clock.
- `[DISCLOSE]` **No gain is shown.** In each pair, at least one of the single rules already found the attack with no other match.
  The pairs were chosen after reading the recordings, one attack of each kind.
- The shell rule's count depends on the engine: 58 in Zircolite (Sysmon only), 116 in Hayabusa (Sysmon and the Security log).
- Controls: no correlation fires on another recording (log 2026-12-02, 2026-12-11, 2026-12-13).

## 6.6 Smaller observations worth a sentence each
- `[MEASURED]` **One report keeps defeating the analysis step** (`9a2d8b3e`, Check Point on CVE-2025-33053 / Stealth
  Falcon; ~40,000 characters): its analysis answer is cut on every attempt in **9 of the 27 runs** that include it, with
  qwen3-coder and with qwen3.6. The one saved cut tail (`c50_tuning60`) shows the model still listing indicators —
  Windows process paths the implants impersonate (`dxdiag.exe`, `WWAHost.exe`, `UserAccessBroker.exe`), each with
  value, type, context and confidence. The report describes many tools of one actor, the prompt asks to "extract ALL
  threat indicators … BOTH explicitly mentioned AND implicitly referenced", and the answer lists them **first**: when
  the list outgrows the limit, the techniques and the log source after it are never written. Not a loop — an
  exhaustive list longer than the space; how long it gets varies by run. (Post-hoc reading of one saved tail; the
  tails of earlier runs were not recorded. Log 2026-10-17.)

- `[MEASURED]` Only **26.6%** (54/203) of the "quotes" the attack-vector stage gives as
  evidence appear verbatim in its input (25.6% after Change 12). An upper bound on
  invention — honest paraphrase also misses — but it motivates checking quotes in code
  (plan 3.3).
- `[MEASURED]` Link rot during the project: 10 of 45 GitHub files linked from the corpus
  were already gone (2026-09-23); earlier, 12 of 437 reference pages returned 404.
- `[MEASURED]` Per-stage cost is now attributable (Change 13): the first stopped live
  run named `analysis, attack_vector, generation, poc_analysis` as the failing stages.
- `[MEASURED]` A stray backslash (a Windows path) once made an analysis answer unreadable, so the case got
  no log-source pick (6 times in three runs' logs; a grep of gitignored logs, not a committed tool).
  Change 37 repairs only an answer that has already failed on an escape. Read twice on identical
  answers (152, the 60 tuning cases), **0 needed it in that run**: the fix is correct by its tests and
  kept, but its benefit is unmeasured. (log 2026-09-29)
