# Log sources beyond Sysmon, SigmaAssistant's broker-log rules, and a correlation test (2026-12-02)

Saved at the user's request ("I think is important. We will get back to that"). Status: development `[DEMO]`, ad
hoc. The counts come from scripts in the session scratchpad, not from committed code, so they are not citable as
they stand. The full record is in `thesis/ENGINEERING_LOG.md`, entries of 2026-12-02.

**Context.** At the meeting of 2026-12-02 the professor was concerned about the Sysmon logs. He asked whether
another log source could read the network payload of the ActiveMQ attack. The user's view: SigmaAssistant writes
"not bad rules, but they don't have the proper log source to fire". The professor also wants the attacks recreated
with the free Metasploit, which the user does.

## 1. Log sources that see more than Sysmon (ActiveMQ)

Sysmon records programs, files and connections, never what is inside a message.

| Log source | What it would see of the ActiveMQ attack | Can Sigma use it? |
|---|---|---|
| Network IDS (Snort, Suricata, vendor IPS) | The message itself: the "error reply" that names a Java class | Not directly. IDS tools use their own signature language; Snort and several vendors have one for this CVE. Sigma only sees the IDS's alert afterwards. |
| Zeek (turns network traffic into logs) | The connection to port 61616, then the broker downloading its XML file over the web | Yes: 24 SigmaHQ rules use Zeek logs (`product: zeek`) |
| Web proxy | The same XML download, if the server's traffic goes through a proxy | Yes: 55 rules (`category: proxy`) |
| The broker's own log (`data\activemq.log`) | One warning line when the attacker's connection drops (Rapid7) | Yes: "application" logs, 64 rules; 5 for Java applications, none for ActiveMQ |

Counts are from our SigmaHQ copy of 2026-02-16. Hayabusa reads Windows event logs only, so none of these sources
works there. They need a tool that reads those logs, such as a SIEM.

**To add to the new recordings (free Metasploit):**
1. A network capture of the attack, for example with Wireshark.
2. The broker's own log. We never saved it: `EVTX Examples/archive/results/2026-10-23/activemq.log` is Zircolite's own run
   log, not the broker's.
3. A baseline in which an admin changes one TeamCity internal setting on purpose. That is the false-alarm case for
   the user's settings-file rule and for a correlation (section 3).

## 2. "Not bad rules, wrong log source": partly true

- **The idea is right.** The report SigmaAssistant read (Rapid7's analysis) quotes the one warning line the broker
  wrote after the public PoC. Runs 2 and 3 (2026-11-24) each wrote a rule for it (rule_3).
- **The rules as written would miss, even on the broker's own log:**
  - They are Sysmon file-write rules (`file_event`, event 11), which record that a file was written, not what is
    in it.
  - They name `activemq.exe`, but the broker runs as `java.exe`.
  - Their text is not in the line: "connection failure" does not appear, and "aborted by software" lacks the
    line's "the".
- **A version that can be defended:** SigmaAssistant picks real evidence, some of it held only by other log sources,
  but loses it while writing the rule. This is the funnel finding of 2026-11-11 again: the analysis understands,
  and the rule writing is the problem.

## 3. Correlation test on the TeamCity recording

**The setup.** Two rules were linked:
- the user's TeamCity rule (the settings-file write);
- the experts' rule (SigmaHQ's "Shell Process Spawned by Java.EXE").

The correlation fires when both happen on the same computer within 10 s, 1 min or 5 min, in any order or with the
write first: six versions. The correlation part is the assistant's test, not the user's rule and not
SigmaAssistant's. The user's rule file is unchanged.

| Rule | TeamCity | ActiveMQ 11-15 | ActiveMQ 10-23 | BASE-00 |
|---|---|---|---|---|
| The user's rule alone | 2 | 0 | 0 | 0 |
| The experts' rule alone | 116 | 2 | 1 | 0 |
| Each of the six correlations | 1 | 0 | 0 | 0 |

- **It works.** Each version fires once, at the attack, and drops the experts' rule's 114 alarms on TeamCity's
  routine shells.
- **It does not beat the user's rule on this recording.** That rule was already at 2, both at the attack. A
  correlation would help when an admin changes that setting on purpose: the single rule fires, and the correlation
  should not, unless TeamCity happens to start a shell within the window. No recording has that yet.
- **The window made no difference here.** 10 s is the safer choice, because TeamCity starts a routine shell about
  once a minute. It relies on the program starting quickly; the attack tool took 9 s.
- **Our scoring cannot count it yet.** The alert is stamped at the first settings write (2026-11-16 00:29:56 UTC).
  It has no record number and no list of the events it joined, so "caught" has to be judged by time.
- **A converter trap.** The converter also made a Security-log copy that silently dropped the user's rule, because a
  file write has no Security-log version. That left a "correlation" over the shell rule alone. It fired 0 times here,
  but it is not the same rule, so only the Sysmon copies were run. Check the converted copies of any correlation.

## Where to pick up

- A recording with an admin's legitimate settings change: the only way to show what a correlation adds over the
  single rule.
- Scoring by time for correlation alerts, before any is counted.
- If SigmaAssistant is ever to write correlations, two things fail today:
  - our rule checker raises on one (DEFECT 20, candidate);
  - `eval/validate_hayabusa.convert_rules` reads one YAML document per file.
- A tool that reads non-Windows logs (application, Zeek, proxy), if the thesis tests those sources.

**Files (local).**
- Test rules: `EVTX Examples/talk-2026-12-14/hayabusa-talk/correlation-test/` (`sigma/` the sources, `hayabusa/` the converted
  copies).
- Results: `EVTX Examples/talk-2026-12-14/results/correlation-test-2026-12-02/`. They name the VM, so they stay local.

**Sources**
- Rapid7, analysis of CVE-2023-46604: https://www.rapid7.com/blog/post/ra-cve-2023-46604-analysis/
- Rapid7, suspected exploitation of ActiveMQ (2023-11-01):
  https://www.rapid7.com/blog/post/2023/11/01/etr-suspected-exploitation-of-apache-activemq-cve-2023-46604/
- Snort rule documentation 1-66532: https://www.snort.org/rule_docs/1-66532
- SonicWall: https://www.sonicwall.com/blog/apache-activemq-remote-code-execution-cve_2023_46604
- Juniper: https://www.juniper.net/us/en/threatlabs/ips-signatures/detail.TCP:C2S:APACHE-ACTIVEMQ-OPNWIRE.html
- Trend Micro DDI rule 4960: https://www.trendmicro.com/vinfo/us/threat-encyclopedia/network/ddi-rule-4960

---

# Update 2026-12-11: deeper research, and the correlation test in Zircolite

Status: development `[DEMO]`, ad hoc, from scratchpad scripts. Log entries of 2026-12-11 hold the record.

## 4. Expanding the log sources: options for the new recordings

| Source | How to get it | ActiveMQ: what it sees | TeamCity: what it sees | Sigma |
|---|---|---|---|---|
| Network capture → Zeek logs | Capture the attack's traffic (e.g. Wireshark), run Zeek on it afterwards | The connection to 61616; the broker's XML download over HTTP | The attack's web requests (key creation, debug call), if the traffic isn't encrypted | `product: zeek` (24 rules) |
| Network capture → IDS (Snort/Suricata) | The same capture | The malicious message itself | The requests | Not Sigma: IDS signatures; Sigma sees only their alerts |
| Application logs | Copy them with the recording | The broker's own log: one warning line | TeamCity's server log: the settings edit and every program run through the debug feature, with its command line | `category: application` (64 rules) |
| Web access log | Tomcat's access log in TeamCity, if it can be switched on (to check) | — | Every request, with its address | `category: webserver` (82 rules) |
| Windows Security log, file auditing | An audit rule on `internal.properties` | — | Event 4663 for the settings write: the same signal as the user's rule, without Sysmon | `service: security` |

**What runs them.** Hayabusa reads Windows event logs only. Zircolite reads EVTX, JSON lines, CSV, XML and Auditd. It
can put several files in one database and run a correlation across them (field aliases bridge different field
names), so a host signal and a network signal can be linked. Zeek writes JSON logs.

**Clock sync** (corrected 2026-12-12). A correlation across sources needs the machines' clocks to agree.
- On our VM the offset was inside one log: Sysmon's network and DNS events carried a time (`UtcTime`) about 97
  minutes behind the time they were written on the TeamCity recording, and about 36 minutes on the second
  ActiveMQ recording. The other event kinds agreed within seconds (log 2026-11-15).
- A correlation between a network event and any other event, read by `UtcTime`, would see them that far apart.
- **Cause found (2026-12-12, on the new recording): the VM being paused, not the VM being off.** Those two kinds of
  event do not count the time the VM was paused. The offset equals the clock jumps VMware Tools logs on waking
  (1,835.4 s + 9,855.7 s = 11,691.1 s; measured 11,692 s), and a restart clears it.
- Before each recording: restart Windows after any pause of the VM, and check the offset on a fresh Event ID 3.
- A correlation should use the time an event was written, which is right. On that time Sysmon and the network recording
  agree to a fraction of a second (section 9).

## 5. Correlation rules: what the research adds

- **The standard.** The Sigma correlation specification is v2.1.0 (2025-08-02). It has seven types: `event_count`,
  `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg` and `value_percentile`; sigmahq.io also
  lists `value_median`.
- **The fields.** `rules` (by name or id), `group-by`, `timespan` and `condition`, plus two more:
  - `aliases`: one field name across rules whose logs name it differently. This is needed to link a network log to a
    host log.
  - `generate`: also emit the base rules' own alerts; off by default.
- **Chaining.** A correlation may use another correlation.
- **Tool support differs.**
  - sigmahq.io lists Splunk, Elasticsearch ES|QL, Grafana Loki, SQL and OpenSearch.
  - `temporal_ordered` is implemented only by the SQLite backend, the one Zircolite uses.
  - Hayabusa 4.3.1 runs the four main types (2026-11-29).
  - Zircolite runs all eight types, plus "a and not b" (absence), aliases and chains.
- **Windows differ by tool, so one rule can fire in one tool and miss in another.**
  - The Elasticsearch backend counts in fixed time buckets, and SigmaHQ's Splunk example does the same. In fixed
    10-second buckets, the first settings write (00:29:56) and the attack's shell (00:30:05) fall into different
    buckets, so the 10 s rule would miss. This is worked out from the timestamps, not run.
  - Zircolite looks back from each event, so it does not miss here.
- **Research gap.** A search found no paper that evaluates LLM-written correlation rules. Related work writes single
  rules (SIGMERGE, LLMCloudHunter, IntelEX) or tunes rule sets (RuleGenie). See `LITERATURE_NOTES.md`, 2026-12-11.

## 6. The correlation test in Zircolite (same rules as section 3, Sysmon log only)

| Rule | Alerts | What they join |
|---|---|---|
| Any order or write first, 10 s | 1 each | Exactly the first settings write and the attack's first `cmd.exe` |
| Any order, 1 min | 3 | The same two; one also pulls in a routine TeamCity shell |
| Write first, 1 min | 3 | The same two |
| Any order, 5 min | 9 | The first fires at the settings write with five routine shells and no attack program |
| Write first, 5 min | 8 | The same two, repeated as routine shells keep arriving |

None fires on the other recordings.

- **Scoring is solved in Zircolite.** Every alert lists the events it joined, so "caught" can be judged by event.
- **Short window, fixed order.** With a few seconds and the write first, the rule joins exactly the attack.
- **Long windows fail.** With minutes, TeamCity's routine shells (about one a minute) complete the rule. With 5
  minutes and any order it would fire on any change of that setting, attack or not.
- **Counts depend on the tool.** The same rules gave 1 alert each in Hayabusa and 1 to 9 in Zircolite.

## Where to pick up (2026-12-11)

- The new recordings: a network capture, the application logs, and one legitimate settings change by an admin.
- Run Zeek on the capture, then test the rules per log source in Zircolite (host, network, application).
- Correlations: keep one small experiment (the settings write, then a Java-started shell, within seconds). Read it
  by event in Zircolite and test it on the admin-change baseline.

**More sources (2026-12-11)**
- Sigma correlation rules specification v2.1.0:
  https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- SigmaHQ, correlations: https://sigmahq.io/docs/meta/correlations.html
- pySigma Elasticsearch backend (ES|QL correlations): https://pypi.org/project/pysigma-backend-elasticsearch/
- pySigma SQLite backend (Zircolite): https://pypi.org/project/pySigma-backend-sqlite/
- Zircolite documentation (local copy, commit c32f2ef): `../Zircolite/docs/Usage.md`, "Sigma correlation rules"

---

# Update 2026-12-12: a Zeek rule, and how the translation works

## 7. Zeek rules and the translation

A rule keeps the same shape for any log; only the `logsource` part and the field names change.

**The translation.** Sigma's tools call it a "pipeline": a small file that maps field names and says which log to
read. Zircolite ships `sysmon`, `windows-logsources` and `windows-audit`. No ready-made one for Zeek was found, so
ours would be a short one:

| In the rule | In Zeek's web log |
|---|---|
| `cs-uri-query` (web server) or `c-uri` (proxy) | `uri` |
| `cs-method` | `method` |
| `cs-user-agent` or `c-useragent` | `user_agent` |
| `cs-host` | `host` |
| `sc-status` | `status_code` |
| `c-ip` | `id.orig_h` |

**For SigmaAssistant.**
- Its menu already offers Zeek, but with the proxy-style names (`c-uri`, `c-useragent`) that SigmaHQ's own Zeek rules
  mix in. Zeek's web log does not use them, so a Zeek rule from the menu needs the translation too.
- In its latest run (86 reports, 435 rules) it wrote no Zeek rule: 416 Windows, 16 web server, 2 proxy, 1 other.
- First test without changing SigmaAssistant: run its TeamCity web-server rules on the new recording's Zeek log, with
  this table, in Zircolite.
- A later change, planned and tested like any other: tell SigmaAssistant which logs the analyst has. It then writes for
  those, and says when evidence sits in a log that is not collected.

**Checked 2026-12-12 on a made-up capture** (Zeek 9.0.2 installed on the Mac; log of the same day). The table is
`eval/zeek_fields.yml`.
- Zeek recognised web traffic on port 8111 (TeamCity's port) and wrote one line per request, with the whole address.
- Rules with web-server or proxy names found nothing on Zeek's log without the translation. With it, they found
  both requests they should.
- Zircolite drops `_` and `.` from field names unless its config keeps them. Without that setting a rule on
  `user_agent` silently finds nothing.
- The test files are in `EVTX Examples/archive/zeek-test/` (local).

## 8. Decided 2026-12-12: existing software only

- The user: no tool of our own, because existing software is easier to defend.
- Two separate paths:
  - Windows logs (Sysmon and the others) go straight to Zircolite.
  - Network traffic goes from Wireshark (on the VM, saved as pcapng) to Zeek (on the Mac), then to Zircolite.
- The rules for the network logs are converted with SigmaHQ's sigma-cli, using the table `eval/zeek_fields.yml`.
- Zeek reads the parts of the traffic it knows (web requests, name lookups), not ActiveMQ's own message. The IP that
  message points to still appears when the broker downloads its XML file from it.
- Hayabusa stays for the live demo on the VM.
- **Ready since 2026-12-12:** sigma-cli 4.1.2 is installed in `../sigma-cli`. The whole chain works on the made-up
  capture with two settings files of ours: `eval/zeek_fields.yml` (the rule's names to Zeek's) and
  `eval/zircolite_zeek.yaml` (Zircolite keeps Zeek's names). Recording checklist:
  `EVTX Examples/lab-notes/RECORDING_CHECKLIST_2026-12.md`.

## 9. The first recording with a network log: ActiveMQ, 2026-12-12 `[DEMO]`

The user's new recording (free Metasploit, the tool on the same VM) has the Windows logs, a network recording and
ActiveMQ's own log. Details and limits: log, 2026-12-12 evening, two entries.

**The professor's question, answered on our own recording:**
- The attack's message (129 bytes to port 61616) is readable text in the raw network recording: the class name and a
  web address. It was not encrypted.
- Zeek's logs show only that a connection was made. Reading the message itself still takes a packet-inspecting IDS.
- Zeek does show the step right after it, which Sysmon cannot describe: the server downloading an XML file, and then a
  Windows program being downloaded, each with its file type.
- The server's own log has one warning line for each connection of the attack tool, 11 in 4 rounds.

**The user's idea ("not bad rules, ... not the proper log source"), first test:**
- SigmaAssistant's only web rule for ActiveMQ could run for the first time. It found nothing, because it looks for the
  address in the report's example. The right log was there; the value was the problem.
- One rule only. The TeamCity recording has four more web rules to test.

**Rules:** the user's rule_2 and the experts' "Shell Process Spawned by Java.EXE" caught all 4 rounds, and nothing else
in 906,547 events. Of 2,051 expert rules, that one alone catches all three ActiveMQ recordings (ad hoc).

**A correlation across the two logs is now possible.** In round 4 the XML download (Zeek) comes 0.22 s before the
server's shell (Sysmon). Not built.

## 10. The second recording with a network log: TeamCity, 2026-12-12 `[DEMO]`

Details and limits: log, 2026-12-12 evening, the two TeamCity entries.

**The missing log was the problem.** SigmaAssistant's four TeamCity web rules could not run on any earlier recording. On
Zeek's log, through the translation table, each finds the one request it is about: three the token, one the command.
None matches TeamCity's own 1,034 requests. Hayabusa cannot run these rules; it reads Windows logs only.

| | ActiveMQ | TeamCity |
|---|---|---|
| SigmaAssistant's web rules that find the attack on Zeek's log | 0 of 1 | 4 of 4 |
| why | it holds the report's example address | the attack tool uses the report's addresses |

**Correlations: what the second recording taught.**
- "Settings write, then a Java shell, within 10 s" was exact in November and wrong here. TeamCity's own routine shell came
  2.4 s after the write, the attack's 11.2 s after it.
- TeamCity starts such a shell about every 2 minutes, so that pair is weak. A longer window always finds one.
- The steps on the network log are rarer. Token, then command, are two requests nobody made in TeamCity's own 1,034.
  They are 12.3 s apart here. A correlation on them is proposed, not built.

**A limit of "4 of 4":** it needs the translation table, and the table covers a mistake. The rules hold the address in the
field for the part after the question mark; Zeek has one field for both. On a log that keeps them apart they would find
nothing. SigmaHQ's rules do the same in 48 of the 65 that use that field.

**Not measured, and it stays so:** false alarms with people using the servers. The user decided not to record a baseline
(2026-12-12).

## 11. Zeek can look inside the ActiveMQ message, 2026-12-13 `[DEMO]`

Section 4 names only an IDS (Snort, Suricata) for the message itself. Zeek, already installed, can do it too, in two ways.
Both were tried on the recording of 12 December (round 4) and neither is adopted:

| Way | Result on the ActiveMQ recording | Result on the TeamCity recording |
|---|---|---|
| Zeek's usual logs | the class name is in none of them | - |
| A Zeek signature, six lines: this name, in traffic to port 61616 | 1 match, the attack's message | 0 |
| A log of the messages' text (about 25 lines, 2026-12-12) | 1 line: the class name is in it, the word ExceptionResponse is not | no line (nothing talks to that port) |

- The signature gives Zeek's own alert, not a Sigma rule. A Sigma rule needs the second way, the log with the text.
- Limits: one message; no ordinary client of the broker in the recording, so false alarms are not measured; only traffic
  that is not encrypted.
- Files (local): `EVTX Examples/attacks/01-activemq/results/rule1-message-text-test-2026-12-12/` (`classpath.sig`, `openwire_text.zeek`).

## 12. Two correlations on rare events, 2026-12-13 `[DEMO]`

| Rule | Logs | Result | Control |
|---|---|---|---|
| The request for an admin key, then the request that runs a program (two of SigmaAssistant's web rules) | Zeek | 1 alert with 1 min or 5 min, on the attack; 0 with 10 s (12.3 s apart) | 0 on ActiveMQ |
| Java downloads an XML file, then ActiveMQ starts a program (the user's rule_2), 10 s | Zeek and Sysmon | 1 alert, on the attack (0.22 s apart) | 0 on TeamCity |

- The lesson of section 10 holds: join rare events, and the window stops mattering.
- A correlation across a network log and a host log runs in Zircolite, in one database with one time field.
- It needs the same clock in both logs and, with more servers, a match between address and name.
- Chosen after reading the recordings; the single rules were already exact here. It shows that it can work, not a gain.
- For SigmaAssistant: it wrote both halves of the first one. Writing the joining part is a possible next step (its checker stops
  on a correlation rule today, defect 20).
