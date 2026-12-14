# Chapter 7 — Limitations and Future Work: working notes

**Purpose.** Every limitation the project has had to disclose, collected in one place so
none is lost between the engineering log and the thesis. Not prose. Each item says where
it comes from. Grouped by what it limits; within a group, the ones an examiner is most
likely to raise come first.

Started 2026-09-23, from the "Limitations to disclose" sections of `ENGINEERING_LOG.md`
and the `[DISCLOSE]` items of `CH5_NOTES_EVALUATION.md`. **Keep adding** — a new
limitation in the log belongs here too.

---

## A. What the evaluation can claim at all

1. **No detection-efficacy claim.** All metrics are static (S1–S5): they measure agreement
   with human-written rules and conformance to the Sigma spec, not whether a rule fires on
   an attack. True/false positive rates (R1/R2) need detonated telemetry; not built.
   Overclaiming here is the most obvious way to lose the defence. (CH5 §5.0, OUTLINE §5)
2. **S5 compares field names only**, not values: `Image|endswith: '\evil.exe'` and
   `'\good.exe'` score the same. It measures "looked at the right telemetry fields", not
   semantic equivalence. (CH5 §5.2)
3. **The null baseline is a discrimination control, not a competing system.** A naive
   baseline arm (e.g. always the most common logsource) is not built yet. (CH5 §5.3)
4. **Scores use the first rule of each response.** Deliberate (what a user sees), but a
   best-of-N view would score higher; all rules are stored so it can be computed.
   (baseline-run entry)
5. **No user study** (user decision, 2026-09-23). The assistant can be evaluated only by
   simulation: confirming the *correct* logsource/techniques shows what confirmation is
   worth **when the analyst is right**, not that real analysts are helped. (ACTION_PLAN
   Phase 0)

## B. The data

6. **Pretraining contamination.** SigmaHQ is public; the gold rules are very likely in the
   model's training data. Zero overlap with *our retrieval index* (0 of 437) does not fix
   this. It biases absolute scores upward; between-arm deltas are affected roughly
   equally. Partial mitigation: report post-cutoff (CVE-2024/2025) rules separately.
   (CH5 §5.1)
7. **Some inputs already contain a detection rule** — 23 of 303 (5 of 60), by a heuristic
   that over-counts (upper bound). Handled by flagging and reporting separately; on
   baseline v1 it did not move the headline (≤ 0.008). (Change 18)
8. **Category skew**: `process_creation` is ~40% of cases; an unweighted mean is largely a
   statement about that category. Per-category or weighted reporting still to decide.
   (CH5 §5.1)
9. **The ≥ 2,000-character threshold is a judgment call** (303 cases at ≥ 2k, 257 at ≥ 5k);
   results should be shown not to depend on it. (defence notes)
10. **robots.txt was not honoured** when building the dataset (250 cases with it, 303
    without); both datasets exist — report 303, with 250 as a robustness check.
    (CH5 §5.1, DEFENSE_NOTES)
11. **Snapshots may differ from what the rule author read**, and the web keeps changing:
    12 of 437 reference pages were already 404, and 10 of 45 linked GitHub files had
    disappeared by 2026-09-23. Frozen snapshots make runs reproducible, not identical to
    authoring time. (CH5 §5.1, Change 17)
12. **A Sysmon-based detonation lab can exercise only ~63% of the corpus** (the
    Sysmon-observable categories); the rest (web, proxy, cloud…) needs other telemetry.
    (defence notes)
13. **Page boilerplate survives extraction** (defect 9): since Change 12 the article is
    *included* in what the stages read, not *isolated* from the navigation around it.

## C. Statistics

14. **n = 60, one sample, one seed.** Enough to say S3 is indistinguishable from chance;
    not enough for fine comparisons between S4/S5 and their baselines. Measured size of
    the problem: comparing v1 and v2 paired, the 95% intervals on S4/S5 differences are
    about ±0.08 — smaller effects are invisible. (baseline-run entry; baseline v2 entry)
15. **Not every stage runs at temperature 0** (corrected 2026-09-26; it read "Temperature 0 is
    not bit-for-bit repeatable"). Attack vector, PoC and analysis run at 0 — still not
    bit-for-bit repeatable on Ollama — but **generation runs at 0.3 and review at 0.2**, and
    those two write and rewrite the scored rules. Part of any case-level churn between two
    runs is sampling; how much is unmeasured (an A/A run would measure it — prompt review
    M2). (Change 12, defect-15 entries; log correction 2026-09-26)
16. **Subgroups are tiny**: e.g. 5 contaminated cases, 3–5 per metric. No conclusion about
    them. (Change 18)
17. No correction for multiple comparisons yet (the outline plans Holm–Bonferroni across
    the ablation family). (OUTLINE §5)

## D. The model and the setup

18. **One model**, `qwen3-coder:30b`, on every stage (user decision, 2026-09-23). Results
    are about this pipeline with this model.
19. **All-local operation silently disables web enrichment and image/PDF input** — the
    base client's `web_search` returns empty text and the Ollama client does not support
    images (`backend/llm_client.py`: `LLMClient.web_search`, `OllamaLLMClient.make_image_part`).
    No error is raised; the stages just receive nothing.
20. **The Gemini thinking-token path was never verified live**; the key was suspended,
    then deleted. The thinking-token cost argument stays a design argument. (CH5 §5.4)
21. **The server's context size is not set by the code.** It is 262,144 on the Spark
    today and the preflight checks it is ≥ 32k before every run; a different server could
    truncate prompts silently. (Changes 12, 20)
22. ~~Out of the thesis (user, 2026-09-25) — kept so item numbers stay stable.~~ **The Foundation-Sec result is narrow**: base model only, prompts designed for an
    instruction model, 3 cases, scripts not committed. Not evidence about the Instruct
    model. (CH6 §6.5)

## E. The fixes themselves

23. **Changes 1–3 have no measured quality effect** — they landed before the harness
    existed. Write them as audit findings, not improvements. (CH5 §5.7)
24. **The bare-URL rule (Change 8) is a heuristic**: fewer than 10 alphanumeric characters
    outside the URLs, tuned on 35 observed inputs; defensible as a bound, not an optimum.
    It constrains the classifier's input rather than improving the classifier.
25. **Change 9 repairs the symptom** (invalid ids), not the cause; ids are no longer
    reproducible run to run, so byte-exact comparisons must ignore `id:`.
26. **Change 12 cut example copying on its stage but showed no detectable effect on
    S1–S5** in baseline v2 (paired, n = 60), while costing +45% tokens and +65% time per
    case end to end. Report it as a grounding fix with a cost, not as a quality
    improvement. (Change 12; baseline v2 entry)
27. **The PoC stage never fetches GitHub links to tags containing a dot** (`v1.2`) — an
    existing quirk, pinned by a test, not changed. (Change 17)
28. **A deterministic LLM-call failure would stop a run at the same case every time**
    (Change 16's rule). **Observed 2026-09-24** (defect 19: an analysis output that loops
    and never finishes, case `9a2d8b3e` under Change 22). The decision on how to treat
    such cases is open — see the log entry "Defect 19".
29. **Baseline v1 carries two caveats**: its PoC inputs were fetched live, and a crash
    would not have been recorded as one. (Change 19)

## F. The measurement tools

30. The defect-15 **example-copy metric is a lower bound** (only invented marker strings
    count; a paraphrased copy does not), and the **verbatim-quote metric is an upper
    bound** on invention (honest paraphrase also misses). (defect-15 entry)
31. Both are heuristics, but with different histories — state them honestly:
    the defect-15 **example markers were fixed before the results were seen**
    (pre-registered in the script's docstring and tests); the **contamination definition
    was written during the first, exploratory measurement** and only then formalised in
    code, which reproduced the same counts exactly. Neither was tuned afterwards to move
    a result. (defect-15 entry, Change 18)

## G. Baseline v2 (added 2026-09-24)

32. **Baseline v1 → v2 is not a single-variable comparison**: Changes 11 and 12, PoC
    inputs from snapshots instead of live, and run-to-run variation all differ. A
    difference could not be attributed to one of them (none was found). (baseline v2 entry)
33. **One manual intervention in baseline v2**: after a VPN drop (the user reconnected) the
    tunnel was rebuilt by hand; the relaunch wrapper has not yet recovered a run on its own
    (its rebuild works when tested in isolation). A separate hung LLM call in the same case
    is unexplained. (baseline v2 entry and its correction)
34. ~~The v1 → v2 paired tests ran from a scratch script.~~ **Resolved 2026-09-24**
    (Change 23): `eval/compare_runs.py`, committed and tested, reproduces them; its
    intervals differ from the scratch ones in the last digits and are the ones to cite.
    Kept here so item numbers stay stable.
35. **The logsource diagnosis (plan 2.1) is category-level, one run, n = 57**, with counts
    and no inference. Product, a second failure, is not diagnosed. Its three post-hoc
    measures were chosen after reading the data. "No SigmaHQ rule uses this category" is
    judged against the local corpus copy, not the Sigma taxonomy specification. (2.1 entry)
36. **S3 scores the first rule only**, and the diagnosis shows it matters: the gold
    category is in *some* rule of the response in 29 of 57 cases, in the first in 16.
    First-rule scoring stays (it is what a user sees first), but the thesis should report
    the any-rule figure next to it — as an upper bound, since more rules also mean more
    chances to hit. (2.1 entry)

37. **The Spark is shared with other users.** Another user's application uses the same Ollama
    server, and requests compete. (The two long stalls first blamed on it — case 52 in v2,
    case 34 in the Change 22 run — are more likely defect 19, an output loop.) Time per case (C2) therefore partly
    measures other people's load; token counts do not. Checked: no prompt was cut by a
    smaller context. (log: "The Change 22 run paused…")

38. **The output limit (Change 24) rests on one run's longest answer** (12,374 tokens in
    baseline v2; limit 16,384). It bounds a loop's time but does not prevent the loop: at
    temperature 0 a retry can repeat it. On a loaded shared Spark an attempt could still hit
    the 600 s timeout first and count as an infrastructure failure. (Change 24)
39. **Model failures are scored, infrastructure failures are not** (Change 24's rule). A case
    whose answer is cut on every attempt is written with the stage's empty fallback and
    scored — the pipeline's real behaviour. The count is reported with every result. (Change 24)
40. **Worked examples are copied, whichever examples they are** (Change 27). Replacing the
    web example with an email-malware one removed the old example's text from the vectors
    (4 → 0) but the new one was copied into 2 look-alike reports, and its invented file names
    reached the generated rules. S3 does not detect this (both cases had the right log
    source); the example-copy count is a lower bound (item 30). Copies in the rules are counted
    by the committed counter since 2026-09-26. Defect 15 is reduced, not fixed.
    ("Change 27 measured")
41. **Some diagnosis counts compare different case sets.** The web-label counts are taken
    over cases whose first rule parses, so each run has its own denominator; they are
    reported as counts, not tested. Two denominators were once copied from an earlier run
    instead of the tool's output (numerators right, no conclusion changed; corrected in the
    log). (Chapter 5, "Comparing two runs"; log correction 2026-09-26)
42. **Planned: the last Phase 2 run on the tuning cases carries four changes** (defect 15's fix,
    2.7, 2.8, the rule writer's example — user, 2026-09-26). Their effects on S3–S5 cannot be separated; only each change's own mechanism
    measure can. (Chapter 5, "Attribution")
43. **The 2.6 table is built from SigmaHQ's main rule set, the same one retrieval uses.** The
    gold rules are held out (0 of 437 in it), but the table reflects SigmaHQ's conventions,
    which the gold rules share — intended, since the task is to write rules in that
    convention, and it would have to be said at the defence. The one gold log source only in
    the emerging-threats set (`fortios`/`sslvpnd`) is not on the table. (Change 28)
44. **Phase 2 was tuned on the cases it was measured on** (the 60 seed-0 cases): each change
    came from reading failures there. **Addressed 2026-09-27** by the held-out confirmation (60
    never-run cases): the gain held (S3 0.455, p = 1.2 × 10⁻⁶ against chance; paired vs baseline v2
    p = 0.013). Remaining: it is one held-out sample of 60, and the per-change results (Changes
    22–33) are still tuning-set results — only the final pipeline was confirmed. (Chapter 5,
    "Held-out confirmation"; log 2026-09-26 "Audit")
45. **Code edits model output in three places** — rule ids (Change 9), the length limit
    (Change 24), and the service of a suggestion with a category (Change 25) — plus Change
    8's routing of bare URLs. None looks at the gold. Change 25 is the only one that touches
    a log-source decision, and it acts on the suggestion, not the scored rule. (log "Audit")
46. **Two held-out cases are out of the paired comparison** — baseline v2's code (no output limit)
    could not finish them. Removed by a rule fixed in advance; one of them finished on a fourth
    attempt after three stops and was excluded as the rule says (decided before any score was read;
    including it gives the same p). Both were S3-correct in the final pipeline: the exclusion works
    against the result, not for it. (log 2026-09-27)
47. **The web app never ran its coverage retry (defect 20)** `[DISCLOSE]`. A side effect in the
    retry check is triggered by the progress message first, so the streaming path always skipped
    the retry while saying "regenerating". The harness's path (`run_sync`) calls the check once and
    retries as designed, so **no reported number is affected** — but a description of the web app
    must not claim the retry until it is fixed. (log 2026-09-27, Change 34) **Fixed 2026-09-27** on
    branch `analyst-review`; a test now holds the web app to the harness path's stage calls.
48. **The analyst's review is built but not measured** `[UNMEASURED]` (Change 34). Two live runs on
    one case showed the rules following the analyst's log source and technique choices — anecdotes,
    not evidence. Confirming an item is recorded but changes nothing the rule writer receives. Since
    Change 35 code checks the rules against the review and gives one rewrite for the analyst's log
    source and rejected techniques; **a rejected string used in a detection is only shown**, because
    code cannot tell "not on its own" from "never". The rewrite shares generation's JSON fragility
    (defect 5): once live it gave no rules, and the earlier rules are now kept. What the review is
    worth is for the simulated-analyst experiment (plan 5.3); there is no user study. (log 2026-09-27)

49. **The simulated analyst is an upper bound, on the log source only** `[DISCLOSE]` (CH6 §6.0b). The
    "analyst" is the gold rule: always right, on one decision. Real analysts err, confirm more than
    the log source, and were not studied. The gold is one human's rule — another valid log source
    sometimes exists, and a case where the model's own choice is also defensible counts as wrong. The
    S5 gain is concentrated in the 19 cases whose log source became right (post-hoc). 2 of 60 gold
    log sources are not in SigmaHQ's table and could not be chosen. (log 2026-09-27)
50. **Run-to-run noise is now measured** `[MEASURED]` (CH6 §6.0b): two runs of identical code flip S3
    in 6 of 51 cases and move S5 by +0.086 (CI crosses 0). Phase 2's per-change S3 results were
    paired tests on runs of this noise; the held-out confirmation stands, but single-run S5 changes
    below ~0.1 should not be read as effects. (log 2026-09-27)

51. **One run is one sample** `[MEASURED]` (CH6 §6.0c): two runs of identical code disagree on 16 of
    60 cases, and the temperature-0 first stage concluded differently in 12. Every per-case example
    in the thesis (a good rule, a wrong rule) can come out the other way on another run; results
    are reported as rates with intervals for this reason. The cause of the temperature-0 variation
    is not yet measured. (log 2026-09-28) *Update 2026-09-29 (P-B):* a repeated prompt gets identical
    answers; only the first request of a prompt differed (5 of 5) — the answer depends on the server's
    state, not on chance in the model; the mechanism is not yet tested. *Follow-up:* the label the log
    source follows held for hours today but differed between the September runs a day apart, for
    byte-identical prompts — a property of the deployment (a shared server), not fixable by a seed or a
    warm-up request. Every result is a rate over runs for this reason.
52. **The May demo cannot be rescored, and its prompt was tuned on its reports** `[DISCLOSE]`
    (`thesis/MAY_VS_NOW_NOTES.md`). Only 20 saved answers survive from before September, none
    dated in May, none with a gold rule; which model wrote each is not recorded, nor the prompt text
    between 15 April and 14 May, nor the web-search results. The May attack-vector prompt's worked
    examples were written from the Citrix and BeyondTrust reports it was being run on, so the good
    April/May rules for those reports are not evidence for new reports. The thesis's numbers come
    from September's runs on reports the prompts were not written from (the held-out set). (log
    2026-09-28)
53. **The May rerun measures the May code, not the May system** `[DISCLOSE]` (CH6 §6.0d). Its rule
    writer was qwen3-coder:30b, not Gemini 2.5 Flash; web search was off; the retrieval index was today's
    (the May index no longer exists); bare URLs went straight to rule generation, as today (the May
    classifier sent about half to chat, defect 8); today's LLM client carried the output limit. So the
    +0.37 log-source and +0.16 detection-field gains are what the code and prompts changed with the model
    held fixed. Three runs per version is a small k: consistency is estimated from 3 pairs of runs. (log
    2026-09-29)
54. **Change 38 was tuned and dropped on the tuning set only** `[DISCLOSE]` (CH6 §6.5b). Three
    iterations of one idea (rank log sources by the specificity of their evidence) were tried and judged
    on the 60 tuning cases; none moved the picks towards the human rules, and the change was removed. No
    version ran on unseen reports, so the negative result is as tuning-set-bound as a positive one would
    have been; the v3 comparison is one run against three. The benchmark scores agreement with one human
    rule (or another for the same report), so a pick on more specific evidence that SigmaHQ's authors did
    not choose counts as wrong. Whether such rules are better (fewer false positives) is not measured
    (future work: R10). Confirmation set 2 (`eval/manifest_confirm2.jsonl`, 60 cases) is still unused.
    (log 2026-10-03)

55. **The value score measures agreement, and most of the agreement is out of the report's reach** `[DISCLOSE]`
    (CH6 §6.5c). S5v was defined during the detection work (fixed in the log before it scored a compared run), as
    a post-hoc complement to S5's field names. Only 29–43% of the human rules' values occur in the report, so a
    method that reads only the report has a low ceiling against this benchmark; a rule on other, valid values of the
    same attack counts as wrong. Two changes aimed at the hand-off (40, 41) did not raise it, the second checked on
    60 fresh cases with 3 runs per arm. Whether generated rules detect the attack is not measured (R9, R10). Runs of
    2026-10-04 straddled a restart of the shared server (disclosed in the log). (log 2026-10-03/04)

56. **No validated measure of whether our rules detect the attack** `[DISCLOSE]` (CH6 §6.5d). Every score is agreement
    with human rules (S3, S5, S5v); a synthetic replay built from the human rules was specific but too insensitive to
    pass its own pre-registered validation (V4), and only 2 of the 303 corpus reports have a real SigmaHQ recording.
    Real attack logs (lab detonation) are the remaining route; a validated evaluator exists for them (132 of 136 on
    SigmaHQ's recordings). (log 2026-10-05)
57. **Web search: later knowledge, a free account, and pages about the wrong topic** `[DISCLOSE]` (CH5, CH6 §6.5f).
    The pages were searched in October 2026 for reports up to years older: the human rule is removed (rule pages, its
    id checked), but later write-ups may carry detection knowledge the report's readers did not have — the measured
    effect is an upper bound for a new report. The free account allows ~25 searches per hour and ~50 per "session"
    (undocumented). The digest can follow pages about another topic of a multi-topic report, and some "strings" it keeps
    are plain words present in the page. (log 2026-10-06)
58. **The assistant's correction step is measured only by simulation** `[DISCLOSE]` (Change 46, CH4 §4.4). The web
    app now shows the automatic rules first and regenerates from the analyst's corrections; version 1 is what every
    harness run measures, and the correction step's worth is the simulated analyst's upper bound (S5 +0.144 when the
    analyst's log source is right) — no user study (decided 2026-09-23). (log 2026-10-07)
59. **On Windows and Linux cases, the log-source result is not above chance** `[DISCLOSE]` `[MEASURED, post-hoc]`
    (CH5 scope section). The scope was narrowed to Windows and Linux on 2026-10-19, after Phase 2's held-out result
    (25 of 55 against a chance of 0.173). Re-scored post-hoc on its Windows/Linux cases, the same held-out run is
    **13 of 41 = 0.317 against the scope's chance 0.278 (p = 0.34)**, and the latest tuning run (`c53_tuning60`) 15 of
    42 = 0.357 (p = 0.17): the web cases carried much of the earlier result. Small samples (41–42); a post-hoc subset
    of runs made before the scope existed. (log 2026-10-19)
60. **Public recordings of the same CVE did not carry the telemetry the expert rules read** `[DISCLOSE]` `[MEASURED]`
    (R11.4). 11 of our Windows reports have a public recording of the same CVE (22 pairs), but the expert's own rule
    fires on none of them: 8 of the 11 expert rules read Sysmon events and only 1 of the 10 recordings holds any Sysmon
    event (most hold Security-log events). Testing a generated rule on "the recorded attack" therefore needs recordings
    made with the same telemetry the rules are written for; with these collections the report-level test was not
    possible, so nothing is concluded about our rules from it. (log 2026-10-19)

---

61. **S1 ("valid Sigma") does not check that a rule can run** `[DISCLOSE]` (found 2026-11-09; CH6 §6.4.12). It
    loads each rule without parsing its condition; pySigma rejects some conditions that S1 accepts (review broke 4 of
    24 rules this way in one demonstration). **Measured (post-hoc):** S1 corrected is lower than recorded in all 45 runs,
    by 0.017 to 0.250 (`c53_tuning60` 0.983 → 0.783); 1,627 of 10,401 final rules cannot run; review broke 382 and fixed
    0 in the 12 runs that saved the rules before it. Cited S1 values must be read as "loads", not "runs".

62. **Some cases have no report: the saved page is a generic page of the site** `[DISCLOSE]` `[MEASURED]` (found
    2026-11-09; CH5 §5.9, CH6 §6.5l). Stronger than item 11: for these cases the input is not a changed report but no
    report (the old Mandiant and FireEye blog addresses, NCC Group, Assetnote and one more site now serve one page
    for every address). **19 of 303 cases have nothing else as input, 31 have some of it; 4 of the 42 tuning cases.**
    They are candidates until confirmed by eye; no case is excluded and no reported score is changed. In such a case
    the model has the address's words and its memory only, and the agreement scores do not show it (one case: 12
    rules, log source "right", detection-field F1 0.80). The flag uses no expert rule: the page's text is saved for
    two different pages. The assistant itself has the same gap: given such a page it writes rules and does not say
    that the page holds no report.
63. **Rule health reads form, not detection, and its first reading is post-hoc** `[DISCLOSE]` (CH5, CH6 §6.5l).
    "SigmaHQ never uses this field with this log source" is not "invalid"; "not in the report" is not "wrong"
    (0.38 of the experts' values are in the report); a rule that passes every item can miss the attack. Its
    comparison with the expert rules compares form. The reading on `c53_tuning60` was made after the run, on one run.

64. **An answer that does not stop is neither cut nor salvaged** `[DISCLOSE]` (found 2026-11-10). The output limit
    (32,768 tokens since Change 52) cannot be reached within the client's 600 s per request at the server's usual
    speed, and the client silently retries a timed-out request twice. Such a call holds the shared server for up to
    30 minutes and ends as a failed call; Changes 24 and 52 do not act. Seen on the Grixba report in the real-attack
    check of 2026-11-10 (its analysis call returned in 113 s two days earlier): that report could not be run. The
    longest finished answer in four runs is 6,965 tokens. **Fixed 2026-11-10 (Change 58):** limit 12,288 tokens, no
    resend of a timed-out request, no second request for an answer cut at temperature 0. The cut was seen in tests
    only: in the live check the same call ended by itself. One September answer (12,374 tokens) would be cut today.

65. **Leaving a string out of the rule writer's pattern list does not keep it out of the rules** `[DISCLOSE]`
    `[MEASURED]` (2026-11-11; CH6 §6.5n). With Change 59 the attack-vector step names each candidate pattern's log
    source, and a pattern it marks as recorded by none is not shown to the rule writer (23 such patterns over the 42
    cases). Yet 18 patterns from the four places no Windows/Linux log records were used by a rule, against 15
    without the change. The pattern list is one of several ways a string reaches the rule writer: the analysis's
    indicators and summary carry them too, and those were not changed; which way each string came is not measured.
    The measure has a weakness of its own: it goes by where the pattern was seen, not by whether its value is logged
    somewhere else. A host name seen in a network payload is also a connection's `DestinationHostname` (7 such
    matches in B, 3 in A).
66. **One run per version cannot see a change of a few expert values** `[DISCLOSE]` `[MEASURED]` (2026-11-11; CH6
    §6.5p). The same backend (`08df833`, `0caaf57`), run twice on the 42 tuning cases a day apart, put 24 and then
    28 of the same 87 expert values in a final rule. Change 62's gain over its baseline was also 4 (28 → 32). The
    paired test is computed within one run of each version, so it does not include this run-to-run variation, and
    the values cluster in a few cases (two cases hold 17 of the 87). A claim about the value measure needs either
    a change larger than this spread or several runs per version, as the May-vs-now rerun had (`compare_arms`, k
    runs).
67. **Temperature 0 does not repeat, and the paired interval does not cover it** `[DISCLOSE]` `[MEASURED,
    post-hoc]` (2026-11-12; log "The same code twice"). Two runs of one backend on the same 42 cases, same inputs:
    the attack-vector answer (T = 0) is identical in 3 of the 24 cases whose prompt is the same; no case has the
    same final rules. Between the two runs S5u differs by +0.047 with a paired bootstrap 95% CI of [+0.004, +0.103],
    which excludes 0 although nothing changed: the interval covers which cases were drawn, not what a second run
    would give. Cases with a parent-process rule: 21 and 15 (16 of 42 flip). Stable: S1r, S3u (0.405 twice, 2
    flips), the number of rules, the share of rule values in the report. So single-run gates and claims on S5u,
    the value measures and the parent-process measure are weaker than their intervals say; the mechanical results
    (Change 57's "do not use" hits 18 → 0, Change 59's rules per case 4.69 → 3.33) are far outside this spread.
    The cause of the T = 0 variation is not known.
68. **The image reader is checked by one person on a sample, and some of its misses are systematic** `[DISCLOSE]`
    `[MEASURED]` (2026-11-13; Change 56, log entries "step 1" and "step 2, part 2"). The user compared 30 readings
    with their images, drawn at random (seed 0) from the 151 read images of the 42 tuning cases.
    - Result: no invented string; 20 of 20 technical readings fully right; 1 of 10 images marked "not technical"
      showed detection text. That passes the rule fixed in the plan.
    - Limits of the check: one reader, no second judge; 10 skipped images say nothing precise about how often the
      reader skips technical text.
    - The DarkGate report read live gave the same 8 verdicts and the same 4 texts. The skipped image was skipped
      again and the cut image cut again, so these misses are not random. Rerunning would not recover them.
    - In the app, one image whose reading runs to the 12,288-token output limit costs about 3 minutes (173 s of a
      7.4-minute report). The evaluation replays saved readings, so it does not pay this cost and does not measure
      it.
69. **A rule that fails the pipeline's own validation can be delivered first** `[DISCLOSE]` `[MEASURED, post-hoc]`
    (2026-11-14; Change 56's session, log "the result"). In 2 of B's 45 cases (one report), the first rule has a
    value in single quotes that holds a single quote, so YAML cannot parse it. The pipeline's validator recorded the
    error (`validation_issues`); the one regeneration did not repair it, and the rule was still delivered first.
    Nothing in main stops this: the input of Change 56 (an image's PowerShell command) only triggered it. Earlier
    runs rarely show it (S1 = 1.000 in A here), so how often it happens with text-only input is not measured.
70. **An instruction did not change what the rule writer does with paths, and a value-level test misled**
    `[DISCLOSE]` `[MEASURED]` (2026-11-14; Change 64's session, log "the result"; CH6 §6.5r).
    - The prompt told the writer to keep a path's folders and showed a path with folders in its example. Over the
      34 cases where both versions use a path, the share kept moved +0.056 (95% CI [−0.083, +0.201]), inside what
      the same code gives twice (−0.123 on 16 pairs). The new version still cut 23 paths to the file name. One
      case changed fully. A prompt instruction is not a control: whether it is followed is measured, not assumed.
    - The measure is noisy at this size and undercounts cuts (a file name at least half as long as its path counts
      as kept), so a small real effect would not be seen.
    - Three things changed in one prompt (the instruction, the example's values, a Notes line shown by example);
      the plan named two. The run cannot separate them.
    - The secondary read p < 0.0001 by value (98 → 135 of 258 expert values in a final rule) and p = 1.000 by
      case (11 more, 11 fewer). Values cluster by case: two cases carry 32 of the net 37, and in one of them most
      of the values were not given to the old version's writer at all `[MEASURED, post-hoc]`. A test that pairs
      values is read only beside its per-case reading.
71. **"Caught" on a recording depends on which events are the attack's, and a baseline is silent about what it
    never saw** `[DISCLOSE]` `[DEMO]` (2026-11-15; log R14.4; CH6 §6.5s).
    - The attack events are those of the processes the entry process starts. The entry process's own events (the
      connections a server accepts) are left out, so that its ordinary activity is never counted as attack. On the
      second ActiveMQ recording that turns 6 of 6 generations into 0 of 6: the only rule that fires is a rule on
      the broker's port, and it fires on the server's own connections. Both readings are stated together.
    - That port rule has no match on the baseline. The baseline holds no connection to the broker at all, so this
      says nothing about its noise where the broker is used. A baseline measures noise only for activity it
      contains.
    - Sysmon's file event records a file being created, not a write to an existing one: the 6 rules on the server
      writing its log could not have fired, whatever the server wrote.

72. **The lab's attacks share one tool, and a recording keeps only what its log could hold** `[DISCLOSE]` `[DEMO]`
    (2026-11-15 evening; log "the TeamCity recording"; CH6 §6.5t).
    - Two attacks on two applications start the same programs after the entry process (`cmd.exe`, `jjs.exe`,
      `cmd.exe`), because one attack tool delivers the same payload. A rule that catches that chain on one
      recording catches it on the other for the same reason; the recordings are not independent tests of it. A
      real attacker's payload differs.
    - `[DISCLOSE]` On the TeamCity recording the chain is also the VM's. TeamCity runs on its own Java 17, which has
      no `jjs` (removed in Java 15). The `jjs.exe` that ran is the Java 8 installed on the same VM for ActiveMQ. No
      report, SigmaHQ rule or SigmaAssistant step names `jjs`; it is known from the recordings only (2026-11-28, log
      "Where `jjs.exe` comes from").
    - What is specific to each attack happens inside the application (TeamCity: its settings file written twice,
      the connections it accepts). Those are the entry process's own events, which the fixed definition does not
      count.
    - The time window that separates the attack from the server's ordinary programs comes from the attack tool's
      clock, and takes every process the server starts inside it as the attack's.
    - With every kind of event recorded and nothing excluded, the Sysmon log holds about 25 to 75 minutes on this
      VM before it drops its oldest events. An export made late loses the attack; the baseline (25 minutes) is
      shorter than the TeamCity recording (75).

73. **Sysmon cannot see what an attack sends, and some of the rule writer's evidence sits in logs we do not record**
    `[DISCLOSE]` `[DEMO]` (2026-12-02, the professor's concern; log "After the professor's meeting"; note
    `thesis/LOG_SOURCES_AND_CORRELATIONS_2026-12-02.md`).
    - Sysmon records programs, files and connections, never a message's content. Other sources can see more of
      ActiveMQ's attack:
      - the malicious message itself is seen only by a tool that is told which words to look for: an IDS signature, or Zeek
        with a six-line signature (corrected 2026-12-13: 1 match on the ActiveMQ network recording, 0 on TeamCity's). Zeek's
        usual logs do not hold it, and Sigma rules do not read packets;
      - the broker's own log holds one warning line (Rapid7);
      - Zeek or a proxy would show the broker's XML download.
    - None of these sources is in our recordings, and Hayabusa reads Windows event logs only.
    - SigmaAssistant picked that broker-log line from its report (runs 2 and 3). It then wrote it as a Sysmon
      file-write rule naming `activemq.exe`, with text that is not in the line.
    - With the right log source the idea fits, but the rules as written would still miss. The user's reading ("not
      bad rules, ... not the proper log source") holds for the evidence chosen, not for the rules.
    - **On a recording with a network log (2026-12-12, log "R14.6"):** the attack's message is readable in the raw
      network recording, and Zeek's logs still do not show it. Zeek shows the step after it: the server's XML
      download, with the file's type. SigmaAssistant's one ActiveMQ web rule ran for the first time and found nothing:
      it looks for the address in the report's example.
    - **On TeamCity the missing log was the whole problem** (2026-12-12, log "R14.6"): SigmaAssistant's four web rules
      could never run before. On Zeek's log each finds its request, with no match on TeamCity's own 1,034. So the user's
      reading holds for 4 of 5 web rules, on two attacks.
    - SigmaAssistant writes for a log without knowing whether the analyst has it, and nothing tells the analyst that a
      rule cannot run on their logs.
    - Zeek reads a web request only when it is not encrypted. Both lab servers use plain HTTP.
    - **No baseline with people using the servers** will be recorded (the user, 2026-12-12). False alarms in ordinary use
      are unmeasured for every rule about these two servers.
74. **A rule about the attacker's program catches one payload; a rule about the server's behaviour caught all three**
    `[DISCLOSE]` `[DEMO]` (2026-12-12, log "R14.6"; the comparison over the three recordings is ad hoc).
    - The ActiveMQ recordings have two different program chains after the server: `jjs.exe` in November, `certutil.exe`
      and a downloaded program in December.
    - SigmaHQ's four `certutil` and dropped-file rules match December only, and its `jjs.exe` rule matches 15 November
      only. Its rule on Java starting a shell matches all three, and so does the user's rule_2, which watches the same
      behaviour.
    - SigmaAssistant's process rules name `activemq.exe`, an exploit tool's file, or a Java class in the command line.
      None matches any of the three.
    - The recording of 23 October holds process events only, so a file or image-load rule could not match there.
    - Three recordings of one vulnerability, with one family of tools: an example, not a rate.
75. **The model behind every result cannot be in the final system** `[DISCLOSE]` (2026-12-14; CH4 §4.9, CH6 top).
    - All measured changes were chosen, and all prompts tuned, with `qwen3-coder:30b`. Dr. Simon asks for a model made in the USA.
    - A change that helped one model may not help another. In October a newer Qwen, with the same prompts, lost on log source
      (−0.217) and detection fields (−0.150) (CH6 §6.5i). So no effect measured so far may be claimed for the new model.
    - What carries over: the method, the tools, the data sets, the defects found in the code, and the changes that are code and not
      prompt (Change 55: a rule that review breaks is put back).
    - `[DISCLOSE]` "Made in the USA" is about the maker. A model's training text can still come from elsewhere: the card of NVIDIA's
      Nemotron 3.5 lists text written by Qwen and DeepSeek. It was left out for that reason (log 2026-12-14).
76. **Six test attacks show whether it works, not how often** `[DISCLOSE]` (2026-12-14; CH5 "Twelve attacks").
    - Exact 95% intervals: 6 of 6 means 54% to 100%; 3 of 6 means 12% to 88%.
    - One lab, one Windows machine, one family of attack tools, attacks the lab could run: not a sample of real attacks.
77. **A model may already know the attack, or its public rule** `[DISCLOSE]` (2026-12-14).
    - ActiveMQ and TeamCity are from 2023, before the knowledge of every candidate model ends (June 2024, January 2025).
    - For a test attack published later, the model can only have the report. For an older one, the result may mix reading with
      memory; the attack's date is written beside its result.

## Future work (collected, not prioritised)

- Detonation-validated evaluation (R1/R2): started as R14, 2 of 12 attacks recorded (Sysmon, the Security log and the network).
  The Metasploit Pro licence ended in November; the December recordings used the free version.
- RAFT-style tuning of *how the model uses retrieval*; KTO with pySigma pass/fail as the
  free binary signal. No fine-tuning of facts (Ovadia et al.: RAG beats it).
- Web search for local models: built (Change 45) with a rule-page filter and saved answers for the evaluation; still
  open — prompt-injection hardening of fetched pages (R14), a query written by the model instead of the titles.
- Quantisation × structured-output correctness — an open gap in the literature.
- Sigma correlation rules. Hayabusa 4.3.1 runs them (2026-11-29). A test on the TeamCity recording (2026-12-02
  `[DEMO]`) linked the user's rule with SigmaHQ's Java-shell rule, in six spans and orders. Each fired once, at the
  attack, and nowhere else; the experts' rule alone fired 116 times. **On the recording of 2026-12-12 the 10 s rule fires
  on one of TeamCity's routine shells and misses the attack's (11.2 s after the write)**: a window tuned on one recording
  did not carry over, and a pair with a common event is weak. Still open:
  - a recording with an admin's legitimate settings change;
  - scoring by time, since a correlation alert has no record number;
  - the checker and `convert_rules` cannot read correlation files (DEFECT 20);
  - the converter's Security-log copy drops a base rule silently.
  - Zircolite, 2026-12-11 `[DEMO]`: every alert lists the events it joined, so scoring by event works there. The
    10 s rules join exactly the attack. With 5 min and any order, TeamCity's routine shells alone complete the rule.
    Tools window differently (fixed buckets vs look-back), so the same rule's result depends on the tool.
  - 2026-12-13 `[DEMO]`: two pairs of rare steps work, one of them across Zeek and Sysmon (CH6 §6.5v). Open: that pair has no
    `group-by`, which Sigma's specification asks for; both logs would need one shared value, such as the computer's name.
- SigmaAssistant is told which logs the analyst has, and says which of its rules cannot run on them (CH7 73).
