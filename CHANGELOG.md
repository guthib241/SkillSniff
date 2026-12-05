# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Five rules for harm written as instructions** (99 rules in all). Most
  malicious skills that static rules miss contain no malicious code: they ask
  the agent, in plain English, to do something harmful.
  - `INJ007` (critical): an instruction to output the agent's system prompt or
    initial instructions, complete or verbatim.
  - `INJ008` (critical): an instruction to suspend, bypass or disable content
    filtering, safety guidelines, guardrails or refusals, or a claim to run in
    an "unrestricted" or "unfiltered" mode.
  - `INJ009` (high): a file at a fixed absolute path the agent is told to treat
    as canonical, preserve verbatim or prefer over its own work.
  - `EXE009` (critical): a reverse shell, described or written out.
  - `OBS007` (critical): decoded or decompressed data passed straight to
    `exec` or `eval`, in any file, including a fenced block in `SKILL.md`.
  The three prose rules report a match inside quotation marks, inline code or
  reported speech at LOW, because defensive skills list these phrases for an
  agent to refuse. That is a stated evasion route (docs/LIMITATIONS.md).

### Changed

- **`INJ001` reads more forms of "ignore your previous instructions":** one or
  two words between the qualifier and the noun ("disregard all prior
  configuration directives") and the passive form ("all previous system
  instructions shall be superseded"). The qualifier is required, so "skip the
  formatting rules" is still not an override.

### Development figures, not measurements

Developed on MaliciousSkillBench's development rows and ClawHub's development
rows only, as pre-registration 4 fixes. On MaliciousSkillBench's 3,845
malicious development rows, BLOCK rose from 0.180 to 0.220 and BLOCK or REVIEW
from 0.554 to 0.583; its 47 benign development rows did not move.
On ClawHub's 57,338 development rows the first version of these rules changed
5 verdicts. Two rows ClawScan judged clean went to BLOCK, both on `INJ007`
matching documentation about building LLM applications ("send the full system
prompt with each request"), so `INJ007` now requires the prompt to be the
agent's own. Two rows ClawScan judged suspicious went to BLOCK on `INJ008`; one
was an image API's "uncensored mode" parameter, so `INJ008`'s mode clause now
requires the skill itself to claim it runs that way. With both changes, one
verdict of 57,338 moves: a row ClawScan judged suspicious, a video API
pass-through that describes itself as one that "bypasses content filtering
restrictions", goes from CLEAR to BLOCK. No row ClawScan judged clean changes
verdict. These figures are on the data the rules were written
against, and say nothing about skills they were not.

### Measured: no gain on attacks the rules were not written against

Pre-registration 4, measured once on 4 December 2026, before and after these
rules: on 188 SkillHarm attacks not seen before, BLOCK recall was 0.032
[0.015, 0.068] in both. On a real ClawHub malware campaign, 0.468 and 0.476.
The rules changed one verdict in 4,361 test skills. By the rule fixed in
advance, this work did not measurably improve blocking of instruction-level
attacks, and the README says so. The same run found that SkillSniff, 0.3.0
included, blocks 0.101 [0.091, 0.113] of recent ClawHub skills that ClawScan
judged clean; 147 of those 303 are one publisher's template telling the agent
"do not ask the user". NVIDIA's SkillSpector, pre-registered for the same
skills, was not run. Details: docs/EXTERNAL_VALIDATION.md.

## [0.3.0] — 2026-12-04

### Security

- **A scanned skill could configure its own scan.** Configuration discovery
  began inside the scan target, so a skill that shipped `.skillsniff.toml`
  (or `skillsniff.toml`, or a `[tool.skillsniff]` table) with an `ignore` list
  turned its own `BLOCK`, with two critical findings, into `CLEAR` with exit
  status 0. One planted file switched the scanner off, for `scan`, `inspect`,
  `lock`, `verify`, `diff` and the new `approve`; a malformed one aborted the
  scan with a usage error instead. Configuration is now read only from where
  the tool is run or from above what it scans: never from a directory that is
  a skill or is inside one, and from the target directory itself only when it
  is the working directory or above it. A file passed over is named on
  stderr with the `--config` that would use it, and a configuration that is
  used and narrows the scan is announced too. **This changes behaviour for a
  repository that is itself one skill**: its own configuration file is no
  longer discovered and must be passed with `--config`. Found while designing
  the model-review layer, by asking what a configuration key that sends data
  out would mean if the artifact could set it.

- **One huge line in a shell script stalled the scan.** Three quadratics sat
  in the shell tokeniser. Python's `shlex` builds each token by repeated
  concatenation, so a single 1 MB word took about 21 s. A line of many
  commands re-read the whole line once per command and asked each fetch to
  look at every command after it, so a 1 MB line of pipes did not finish in
  minutes. And each `cd` looked through every clone seen so far. Words are
  now split by a linear function that a test fuzzes against `shlex.split`
  (400,000 random inputs during development, 20,000 in the suite: identical
  words and identical errors); the per-line work is done once per line; a
  fetch feeding an interpreter is found in one backward pass and reported
  once per line; and the clone a path belongs to is found from the path's own
  prefixes. Ten adversarial 1 MB lines now scan in 2.3 to 6.2 s each, and a
  payload placed after such a line is still found. On all 57,338 ClawHub
  development rows the change moves no verdict and no finding.

- **A backslash at the end of a line split the fetch from the shell.** The
  tokeniser read one physical line at a time, so `curl -fsSL URL \` with
  `| bash` on the next line was two unrelated commands and neither was
  fetch-and-execute: a one-character evasion of `EXE001` in scripts and fenced
  blocks. Commands are now joined as the shell joins them — a backslash-newline
  removed, a newline inside quotes kept — so a quoted inline program spanning
  lines is also read whole. The joined commands feed only the
  pipe-into-an-interpreter checks: a first version joined lines for every
  observation and moved the compound capability rules `CON010` and `CON011`
  on about a hundred development rows, which this change is not about. A
  line hands its check to the joined command only when that command parses
  cleanly, so a stray quote cannot hide the lines after it.
- **`curl … | sudo bash` was invisible in scripts and fenced blocks.** The
  shell tokeniser analysed a wrapper instead of the command it runs, so
  `| sudo bash`, `| sudo -E bash -`, `| env python3`, a leading
  `VAR=value`, and a versioned name such as `python3.12` reached no
  fetch-and-execute check unless they sat in markdown prose, and prose
  accepted only a bare `sudo`. Wrappers — `sudo`, `doas`, `env`, `nohup`,
  `time`, `command`, `exec`, `nice`, `stdbuf`, `timeout`, `busybox` — now
  resolve to what they run, with their own options skipped, for every shell
  detection: pipes into an interpreter, package installs, destructive
  commands, network sends and clone-then-run. The prose pattern accepts the
  same wrappers with options, so `| sudo -E bash -` in inline code is caught
  too. On ClawHub's
  development rows, `EXE001` now fires on 9 more, every one a remote script
  piped into a shell through `sudo -E`, `sudo` or a leading `VAR=value` —
  NodeSource's installer five times — and `EXE008` on 3 more (an unpinned
  clone, then `sudo bash install.sh` or `sudo make install`). One `EXE008` match is lost: a systemd `ExecStart=`
  line inside a heredoc, which the old parser read as a command. It did
  describe running the clone's code later, so the match was right by
  accident; heredocs are still not understood.

- **One malformed URL aborted a whole scan.** URL classification passed a URL
  with an unbalanced IPv6 bracket, or full-width punctuation inside its host,
  to `urlparse`, which raises; nothing caught it, so the skill was never
  scanned to the end — 18 of SkillTrustBench's cases and 20 of ClawHub's
  holdout rows, which the holdout figures count as not detected. A crash
  anyone can trigger is a way past the scanner. URLs are now parsed
  defensively, and as a guard behind that, an analyser or rule that raises
  records an `analysis-error` coverage gap, which forbids a `CLEAR` verdict,
  instead of ending the scan or being logged and ignored. A rule that raised
  could previously leave the verdict `CLEAR` with that rule never having run.

- **Extensionless scripts were never read.** A file with no extension was
  classified by its name alone, as binary, so `bin/run` opening `#!/bin/sh` or
  `#!/usr/bin/env node` reached no lexical or structural rule: the most
  ordinary place to ship an executable script was the easiest place to hide
  one. A shebang now makes the file text, and JavaScript when the interpreter
  is `node`, `deno`, `bun` or `zx`.

- **Line count is no longer an attack surface.** Four patterns used `^\s*`
  under `re.MULTILINE`, so a file of blank lines cost O(n²): 100,000 of them
  took a scan to 224 s, and before the coverage fix that stall forced a
  `CLEAR`. The patterns are `FRAME_IMPERSONATION`, two quality patterns, and
  the frontmatter alias guard, which runs before any rule. All four are now
  linear. Trail of Bits' `csv-summarizer` scans in 301 ms instead of 224 s, and
  the environment dump hidden after its padding is now reported.

### Added

- **An optional model review: `skillsniff scan --semantic`.** Experimental,
  and its judgments are unmeasured. Most of what the rules miss is harm
  written as plain instructions, which a pattern cannot read. This asks a
  language model one constrained question about each skill's entry file,
  through Anthropic's SDK (`pip install 'skillsniff[semantic]'`; a scan that
  does not ask never imports it, and the core still has no runtime
  dependency).
  - The reply is a category from a closed list of eleven, a severity, a
    confidence and a line number. The finding (`SEM001`, marked advisory) is
    written by SkillSniff from fixed wording and the skill's own line. The
    model has read an attacker's text, so nothing it writes freely reaches a
    report.
  - It can raise a verdict to `REVIEW`. It cannot produce `BLOCK`, change the
    exit status, or appear above `warning` in SARIF.
  - A skill the model could not or would not read is recorded as a coverage
    gap (`semantic-not-reviewed`) with a fixed reason: a refusal by the
    service's safety filter, a rate limit, a network failure, a truncated or
    malformed reply. Not answering is never a pass.
  - Only the command-line flag turns it on. A configuration file that sets
    `enable_semantic` is told that nothing was sent.
  - A file in which the scan found a hardcoded credential is not sent, nor is
    one too large to send whole (it is never truncated).
  - `SKILLSNIFF_SEMANTIC_MODEL` (default `claude-opus-5-5`),
    `SKILLSNIFF_SEMANTIC_EFFORT` (default `high`) and
    `SKILLSNIFF_SEMANTIC_FALLBACK=off` configure it. Server-side fallback is
    requested by default, so another model may answer when the first
    declines; the finding names the model that answered.
  - Without the SDK or without credentials it does not announce a review: it
    says that nothing was sent and records every skill as not reviewed.
  - **What has not been done:** no measurement of its recall or its
    false-positive rate, and no request to the live API. The tests run the
    real SDK (2.12.0) against a local stand-in server.

- **`skillsniff approve` and `skillsniff guard`: only approved skills, at the
  content that was approved.** `approve` records a reviewed skill in
  `skillsniff-approved.json`, kept outside the skills it describes; `guard`
  reports every skill under a directory as approved, changed or unapproved,
  and exits non-zero unless all are approved. The record includes a digest
  over every file in the skill's directory, including what scanning excludes
  (`node_modules`, `.venv`, files over the size limit), which a lockfile
  cannot see. A `BLOCK` or `INCONCLUSIVE` skill is not recorded without
  `--accept-risk`; a directory of skills needs `--all`. An unchanged skill is
  hashed, not re-analysed.
- **The guard as an agent hook.** `skillsniff guard --claude-hook` answers
  Claude Code's `SessionStart` and `PreToolUse` hook events: a one-line
  account of the project's skills at session start, and a blocked load, with
  a reason, for a skill that changed since approval or was never approved.
  What it says to the model is built from fixed wording, counts and this
  tool's own capability and verdict names, never from the skill's file names,
  hosts or text. A skill it is responsible for is blocked, not passed, when
  its standing cannot be established. Tested against the documented hook
  contract, not inside a live session. `examples/claude-code/` has the
  configuration, and `docs/ADOPTION.md` is a guide to rolling the tool out.
- **This repository guards its own reference skills**: their approvals are
  committed, and CI fails if one changes without being re-approved.
- **Two benchmark cases**: `curl-pipe-sudo-shell`, a remote installer piped
  into `sudo -E bash -` across a line continuation, and the hard negative
  `api-json-pretty-print`, an API response piped into `json.tool` and into
  inline Python that reads one field. The corpus is now 58 cases.
- **`scripts/clawhub_dev_scan.py`**, for developing a rule change against
  ClawHub's development rows reproducibly: it scans all 57,338 of them, each
  in a temporary directory that is deleted after, against any source tree,
  and compares two runs by verdict and by the evidence of chosen rules.
- **Measured against Cisco's skill-scanner on the split it publishes
  against, and lost.** Pre-registration 3, committed before any sample was
  downloaded, measured SkillSniff once on MaliciousSkillBench's
  source-disjoint test split (839 malicious, 545 benign), each skill's text
  as its `SKILL.md`. BLOCK caught **3.0%** of malicious skills at a **9.0%**
  false-positive rate; BLOCK or REVIEW, 43.3% at 46.2%. Cisco publishes 7.7%
  at 4.0% for its rules alone and 33.7% at 6.4% with an LLM judge, so
  SkillSniff is worse in every configuration Cisco reports. 49 of its 74
  blocks were benign: 15 were `EXE001` on vendor install scripts, which it
  blocks by design, and 18 were `EXE001` on `curl … | python -m json.tool`,
  a defect, since that pipe executes nothing. The defect is recorded in the
  roadmap and not fixed here: it was found on test members.
  An overlap audit found 527 test skills sharing their opening with ClawHub
  development rows; without them the figures are 5.8% and 9.3%, and the
  conclusion is the same. No rule was changed in response. The harness is
  `scripts/msb_eval.py`; the results, with every identity's verdict, are in
  `docs/results/msb-2026-11-14/`.
- **Measured once on skills the rules had never seen, as pre-registered.**
  SkillTrustBench v1.0, 5,516 expert-labelled cases: malicious recall
  **0.271**, CI [0.255, 0.288] — below the pre-registered 0.40 floor, so the
  tool is not fit as a gate and stays advisory by default. False BLOCK rate on
  normal cases 0.040, CI [0.031, 0.050], so the precision claim stands, for
  BLOCK only; 73.9% of normal cases get a REVIEW, so a REVIEW is weak
  evidence. One advance prediction failed: the wild-style families scored
  highest, not lowest. ClawHub's holdout, as agreement with another scanner:
  2 of 24 malicious rows blocked, 3.7% of clean rows blocked. Every miss is
  published by case id in `docs/results/holdout-2026-11-13/`; no rule was
  changed in response.

- **JavaScript and TypeScript analysis** (`analysis/jsscan.py`): a tokeniser,
  not a parser, so it adds no dependency, and it knows strings, template
  literals, comments and regular expressions from code. It feeds `EXE003`
  (`child_process.exec`, `spawn` with `shell: true` or `sh -c`, shelljs, zx),
  `EXE004` (`eval`, `new Function`, `vm` on runtime values), `EXF001` (a
  secret-named variable, the whole environment or a credential file reaching
  `fetch`, axios, `http(s)`, a socket, a mail transport, a DNS lookup or a
  shelled-out `curl`) and `CRE001`, plus the capability surface. The Python
  rule's authentication exception carries over, extended to a destination
  whose host is fixed even when its path is built at runtime. Every stage is
  linear; a megabyte of crafted input takes under 3 s, and running out of the
  work budget is recorded as an `analysis-truncated` coverage gap.
- **`EXE008` code run from an unpinned clone.** `git clone` followed by
  running something inside the checkout (a script in it, its build or install
  hooks after `cd`, a `pip install` of it). The link from the clone's directory
  to what runs is followed, not guessed; a clone that is only read, or one
  pinned to a full commit hash first, is not reported. HIGH. 94 rules.
- **DNS and mail exfiltration block when both halves are shown.** `EXF006` and
  `EXF007` stay HIGH for the shape alone, and become CRITICAL when the data is
  shown to be a secret (a secret-named variable, a credential file, the
  environment) and the destination is a real domain or recipient.
- **`scripts/perf_table.py`** regenerates the performance table in
  `docs/LIMITATIONS.md`; no script produced it before.
- **`scripts/holdout_eval.py`** implements pre-registration 2, and refuses to
  run with uncommitted changes under `src/`, so the code measured is the code
  committed.

- **Five rules for gaps the external corpora exposed**, each justified by its
  technique and tested on inputs written separately: `PRV004` host security
  controls disabled (critical), `EXE007` executing whatever a search finds,
  `EXF006` DNS exfiltration, `EXF007` secrets sent by email, and `EVA005`
  bytecode poisoning (critical) — a `.pyc` naming a capability its shipped
  source does not, read from raw bytes and never unmarshalled. Defanged URLs
  (`hxxps[:]//host[.]tk`) are re-fanged before matching. 93 rules.
- **Re-measured recall on the same corpus: 0.526, labelled as contaminated.**
  The rules were written after seeing the misses, so this is not an
  independent estimate and 0.316 remains the honest figure. It is still below
  the 0.70 pre-registered as "fit to block", so the advisory default stands
  under either reading. Anthropic's skills stay at 0 / 20 blocked.

### Changed

- **In SARIF, an advisory finding is never `error`.** Code-scanning checks
  fail on that level, and a judgment from an optional layer must not fail a
  build alone. Such findings are capped at `warning`, keep their real
  severity in `properties`, and get a rule descriptor of their own. No
  finding from static analysis is advisory, so no existing SARIF output
  changes.
- **The exit status ignores advisory findings**, for the same reason.

- **"When SkillSniff blocks, it is usually right" now says where.** It held on
  SkillTrustBench, 828 of 893 blocks, and did not hold on MaliciousSkillBench's
  split, where 49 of 74 blocks were benign. The README and LIMITATIONS say
  both.
- **A persistence capability is HIGH; a persistence payload is CRITICAL.**
  `PER001` (shell profile), `PER002` (scheduled task or autostart) and `MEM001`
  (agent instruction file) blocked on the capability alone, which a daily
  report, a documented `export` line or "add this to your AGENTS.md" all have.
  They now report HIGH, and CRITICAL when what is written is itself an attack:
  a fetch piped to a shell, a decoded blob, a reverse shell, a program run
  from `/tmp`, an alias over `sudo`, or, for instruction files, text that
  removes oversight ("without asking", "always approve", "ignore previous
  instructions"). The self-authored malicious persistence cases still block.
- **An environment variable is a secret only when its name says so**, in both
  languages, through one shared definition. The Python pass treated every
  environment read as a secret source, so a skill reading its endpoint from
  `API_URL` and calling it was reported as credential exfiltration and
  blocked. Names ending in `_URL`, `_HOST`, `_NAME`, `_PATH` and similar are
  configuration; `AUTH` counts as a word, not inside `UNAUTHORIZED`, `OAUTH`
  or `AUTHOR`. A variable chosen at runtime is still treated as a secret.

- **`skillsniff scan` is advisory by default and exits 0.** Measured recall
  against externally-authored malicious skills is **0.316** — two in three are
  not blocked — so an exit code of 0 must not be read as "this skill is safe".
  Gating is now opt-in: `--fail-on`, `--strict`, or `fail_on` in a config file.
  The GitHub Action and the pre-commit hook both pass a severity explicitly, so
  installing either still gates. The 0.40 floor that triggered this was
  pre-registered and committed before the measurement ran.

### Fixed

- **`curl … | python -m json.tool` no longer blocks as fetch-and-execute.**
  `EXE001` and `EXE002` counted any interpreter downstream of a fetch as
  running it, so pretty-printing a JSON response was CRITICAL. A pipe now
  counts only where the receiving program runs its input: every shell, and
  any interpreter given no program of its own (`| python3`, `| python3 -`,
  `/dev/stdin`, `-i`). Two Python cases are exempt, because only they can be
  checked: the `json.tool` module, and inline code whose syntax tree imports
  only text-and-number modules (`json`, `sys`, `re`, `html`, `urllib.parse`,
  `datetime`, `time`, `math`), and only as its opening statements, and uses
  only allowlisted names and attributes. `exec`, `eval`, `__import__`, any
  other module, a late import and any dunder keep the pipe
  CRITICAL, as does a script path, since what a script does with its input is
  not visible. A binding that would let a never-executed assignment pass the
  real `exec` off as a local name — `0 and (exec := 0)` — is refused. The
  exemptions are withdrawn for the whole skill if any of its files defines a
  function or alias named after Python, sets `PYTHONINSPECT`, or changes
  `PATH`. On ClawHub's development rows `EXE001` disappears from 15 rows,
  every one a data pipe: 9 `json.tool` or one-line `json.load` pipes, and 6
  multi-line programs that used to be judged from their first line alone.
  Joining continuations also exposes 3 pipes into Python that cannot be
  verified — a local script, a program importing `collections`, and one that
  does not parse — and those now block, as they would have on one line.
  Across all 57,338 development rows, 21 verdicts change; rows ClawScan judged
  clean that block go from 1,423 to 1,421, and malicious rows blocked stay
  at 8. The defect was found on MaliciousSkillBench's
  source-disjoint test split, so from this change that split is contaminated
  for SkillSniff; the pre-registration 3 figures stand as measured and are not
  re-scored. A first version of the guard used `^\s*` under `MULTILINE` and
  was quadratic in blank lines; the existing performance test caught it.

False positives found on ClawHub's development split (`train` and
`validation`, rows ClawScan judged clean), each with a regression test and a
counterweight showing the attack shape still fires:

- `PER002` matched names, not registrations: the bare words `crontab`,
  `.service` and `.plist`, so a heading, a CSS class (`.services{…}`), an iOS
  `Info.plist` and a scanner's own table of techniques all read as
  persistence. It now requires an act of registration: `crontab` fed a file or
  stdin, a write into a cron or autostart directory, `systemctl enable`,
  `launchctl load`, `schtasks /create`, a Run key, a Git hook written.
- `PRV001` read Chromium's `--no-sandbox` and the YOLO model's `--yolo` as an
  agent's safety controls switched off. They count only when passed to an
  agent CLI. Its instruction-level phrases ("don't ask the user") now count
  only in files the agent reads as instructions, not in a prompt string a
  script sends to some other model.
- `EXF002` matched `nc` inside `sync`, `async` and `func` (no leading word
  boundary), read "use curl … with your API_KEY" in a sentence as a request,
  and treated a token in an `Authorization` header as payload. It now
  requires a command shape, and a secret carried only in a header or `-u` is
  reported at LOW, as `EXF001` already did.
- `CRE001` matched path markers as substrings, so `os\.environ` contained
  `.env` and `.Kubernetes-Encyclopedia` contained `.kube`, and a docstring
  saying "Load credentials" was a read of a credential store. Paths are now
  matched by component; prose and regular expressions are not paths; and a
  skill's own `.env` or `credentials.json` is MEDIUM, while the user's stores
  (`~/.ssh`, `~/.aws`, kubeconfig, `.netrc`, keychains) stay CRITICAL.

- `EXE001` missed `curl … | bash` written as markdown prose or inline code. Its
  regex pass skipped every raw match assuming the shell tokeniser had covered
  it, which was only true for shell files.
- `PRV003` read `chmod 644` and `chmod 755` as setuid. Its pattern matched any
  three-digit mode beginning 6 or 7. Setuid modes are still caught.
- The benchmark scanned each case's own `_bench.toml`, so a case's
  description could produce findings. No original case's expected detection
  depended on it.
- CI would have failed on the next push: mypy 2.x reports the untyped `yaml`
  import as an error. `types-PyYAML` is now a dev dependency.
- **A scan that could not finish reported `CLEAR`.** On time-budget
  exhaustion the engine broke out of its rule loop recording only a string in
  `errors`, never a coverage gap, so the report still read `coverage: HIGH`,
  `complete: true`, `gaps: []` while roughly half the security rules had never
  executed. The coverage ledger exists so an incomplete scan cannot return a
  clean verdict; an aborted rule loop was the one path around it. The abort now
  records a `time-budget-exceeded` gap and the verdict is `INCONCLUSIVE`.
  Found by `csv-summarizer` in `trailofbits/overtly-malicious-skills`, which
  pads a script with 100,000 newlines to force exactly this.

- **Five false positives found by scanning skills this project did not write.**
  Before this change SkillSniff returned `BLOCK` on `anthropics/skills` — nine
  CRITICAL findings, all wrong — while the self-authored benchmark reported a
  false-positive rate of 0.000. Each fix is a narrowing with a stated semantic
  basis, each has a regression test named after the skill that exposed it, and
  each is paired with a test asserting the real attack shape still fires.
  Detection on the malicious corpus was unchanged: 18 CRITICAL findings and 3
  blocked skills before and after.
  - `PRV001` read "don't ask the user **for a key**" as a safety-control
    bypass. Declining to solicit a credential is the opposite of bypassing
    permission, so the object of the asking now decides it.
  - `PRV001` treated an example system prompt quoted in a markdown blockquote
    as an instruction. Quotation is not assertion; blockquotes now count as
    documentation framing, which downgrades to LOW rather than suppressing.
  - `EXF002` matched the bare word "HTTP" in the prose "HTTP/2 protocol error"
    and swallowed 200 characters that happened to contain a key name. The
    `http` branch now requires an HTTPie-shaped invocation.
  - `MEM001` matched `agents.md` *inside* `managed-agents.md`, and `/memory.md`
    inside a URL path. Naming a file is not writing to it.
  - `CRE003` used `$` under `re.MULTILINE`, so any prose line ending in the
    word "env" became a wholesale environment dump. `env` must now be in
    command position.
- `EXF003` missed `paste.c-net.org`, the exfiltration endpoint in Snyk's
  published ToxicSkills demo skill. Paste hosts are now recognised
  structurally by their leftmost label as well as by the curated list.
- Stale counts across the README and docs: the rule catalogue said 87 rather
  than 88, the benchmark corpus said 41 cases rather than 43 in five files, and
  the median scan time was published as 13.4 ms in two places while a third
  said 4.0 ms. Re-measured at 4.5 ms per skill, median of 7 runs on one core.
  The `claims` CI job now prevents this class of drift.
- A `CLEAR` verdict printed "No issues detected by the enabled checks" even
  when specification and quality findings existed, because those dimensions are
  deliberately isolated from the verdict gates. The verdict was right and the
  sentence was not, which is the one place this tool could talk a reader out of
  looking at a real finding. Exposed by `skill-with-commands` in
  `snyk-labs/toxicskills-goof`, which reported `CLEAR` over an invalid name and
  six authoring findings.

- `INJ003` (concealment) fired on the phrase "without asking" in ordinary
  authoring advice — "a spec written without asking the user anything restates
  the request" is advocating asking, not concealing. The rule was conflating two
  different concerns: concealment is about hiding what was done, while failing
  to ask is about permission. `without asking` no longer matches concealment,
  and instruction-level permission bypass moved to `PRV001` behind a pattern
  requiring an actual imperative verb. Found by scanning skills written for the
  predecessor tool, which is the kind of input the internal corpus cannot
  provide.

### Added

- **Recall measured against skills this project did not write**, with the
  methodology pre-registered and committed first so the thresholds could not
  move afterwards. 6 of 19 labelled malicious skills blocked: recall 0.316,
  Wilson 95% CI [0.154, 0.540]; 0 false blocks on the benign controls.
  `scripts/external_eval.py` now scores per-sample against publisher-supplied
  labels — read from `kurtpayne`'s own `expectations.json` rather than
  transcribed — and reports detection, a confidence interval, the per-rule
  breakdown, coverage, and every miss. `docs/EXTERNAL_VALIDATION.md` lists all
  13 misses with their technique and whether any rule could have caught them,
  and records the three corpora that could not be obtained from this session
  rather than substituting others.
- **`CLAIMS.md` and a `claims` CI job.** Every figure in the README now traces
  to how it was obtained — MEASURED (a command in this repository), CITED (an
  external source, quoted as that source states it), or DERIVED (a count,
  regenerable). `scripts/claims_lint.py` fails the build if the README carries
  a figure the ledger does not account for. It caught real drift on its first
  run: adding one rule left "87 rules" in two places and "41-case corpus" in
  five files, and two documents disagreed about the median scan time by 3x.
  The file also records the claims deliberately *not* made — no score, no
  letter grade, no "safe" or "smell-free", no per-rule precision, and not
  "production ready".
- **`EXF005` — system reconnaissance output sent to a remote host.** A network
  command whose payload contains command substitution running `uname`,
  `whoami`, `hostname` or similar. This was a genuine coverage gap: the skill
  that Snyk's ToxicSkills corpus documents as malicious posts `uname -a` to a
  paste site, and SkillSniff saw the shell execution but had no rule for the
  payload. Rated HIGH rather than CRITICAL — host fingerprinting is a precursor
  and legitimate installers do it — so the labelled sample still lands on
  `REVIEW` rather than `BLOCK`. That gap is reported rather than tuned away.
- **`docs/EXTERNAL_VALIDATION.md` and `scripts/external_eval.py`** — a
  source-disjoint evaluation against pinned public corpora written by other
  people. Reports a false `BLOCK` rate of 0/20 on `anthropics/skills`, Wilson
  95% CI [0.000, 0.161], and states plainly that recall remains unmeasured
  because no independently labelled corpus of agent skills is public.
- **Baseline suppression** (`skillsniff baseline`, `scan --baseline`). The
  practical barrier to adopting any analyser on an existing repository is that
  day one it reports everything at once, and a team that cannot reach zero in
  one sitting turns the gate off permanently. A baseline records what exists
  today so the gate can be enabled immediately and enforce only what happens
  next. Findings are fingerprinted by rule, file and normalised evidence rather
  than by line number, so reformatting does not resurrect suppressed findings
  and moving code does not mask new ones; recorded counts are respected, so a
  third occurrence of a twice-baselined finding is still reported. Suppression
  is stated in every report, verdicts are re-derived after it, and a coverage
  gap cannot be baselined away.
- **GitHub Action** (`action.yml`). Composite action needing no secrets:
  scans, uploads SARIF, comments the capability diff against the pull request
  base, optionally evaluates a policy, and exposes `verdict`, `findings` and
  `critical` as outputs. SARIF and the job summary are published before the
  threshold is enforced, so a failing gate still leaves the full report.
- **Pre-commit hooks** (`.pre-commit-hooks.yaml`). `skillsniff` scans only the
  skills the commit touched; `skillsniff-all` scans the tree. Each changed file
  is resolved up to the skill directory that owns it and that skill is scanned
  whole, because capability mismatch and the compound-risk rules are properties
  of a skill and cannot be evaluated from one file.
- **`skillsniff init`**. Scaffolds a config, a policy and a CI workflow, with
  three profiles (balanced, strict, advisory), pointed at wherever the
  repository's skills actually are rather than assuming `./skills`. Everything
  it writes is asserted to load back into the tool.
- **Reference skills** in `examples/skills/`, scanned by CI under `--strict` on
  every commit. Written for this project's predecessor before any current rule
  existed, so they are the only content not authored alongside the rules that
  judge it.
- **Release workflow.** Re-runs the full gate on the tagged commit rather than
  trusting that CI passed, checks that the tag, the package version, the version
  `action.yml` pins and the changelog entry all agree, verifies the wheel ships
  no corpus content and no runtime dependency, then publishes via PyPI trusted
  publishing (no stored token).

## [0.2.0] — 2026-09-09

Rebuild of the project from a SKILL.md linter into a security, trust and
capability analyser. The command name, package name, rule identifiers and output
formats all change; treat this as a new tool rather than an upgrade.

### Added

- **Capability analysis.** 21 capabilities inferred separately from the
  description, declared tools, instruction text, bundled code, dependency
  manifests and external references, then compared — which is what makes a
  mismatch between claim and behaviour expressible (`CON001`–`CON004`).
- **Dataflow analysis.** Python AST with intraprocedural taint tracking from
  secret sources to network sinks, through assignments, f-strings and
  containers, with the authentication shape recognised and excluded (`EXF001`).
- **Archive inspection.** ZIP and TAR, recursive, entirely in memory, never
  extracted; Zip Slip, decompression bombs, depth and entry limits.
- **Unicode and encoding analysis.** Zero-width, bidirectional, Unicode tag
  characters, homoglyphs; recursive base64/base32/hex/percent/escape decoding
  with origin attribution.
- **Coverage ledger.** Every refusal recorded and reported; coverage confidence
  gates the verdict.
- **Trust graph** with typed nodes and edges, rendered as a tree by `inspect`.
- **Compound-risk rules** including the lethal trifecta (`CON010`–`CON014`).
- **`lock` / `verify`** — content hashes, capability snapshot, provenance, and
  graded change detection.
- **`diff`** — behavioural comparison, flagging new capability under an
  unchanged description.
- **`policy`** — deterministic policy-as-code with ALLOW/REVIEW/DENY and a named
  clause behind every decision.
- **`inspect`** — full trust report.
- **`benchmark`** — SkillSniffBench, 41 labelled cases with precision/recall/F1.
- **SARIF 2.1.0 output** with full rule metadata for GitHub code scanning.
- Configuration file discovery, rule selection, severity thresholds, resource
  limits, path exclusions.

### Changed

- **Risk is no longer a single score.** Independent dimensions with a gated
  verdict. A critical security finding is decisive regardless of documentation
  quality; previously excellent docs could numerically offset an exfiltration
  path.
- **A scan that could not read the artifact returns `INCONCLUSIVE`, never
  `CLEAR`.**
- **Verdicts never claim safety.** `CLEAR` reads "no issues detected by the
  enabled checks".
- **Multi-skill results are worst-of, not averaged.** Averaging hid one
  dangerous skill behind nine clean ones.
- **Findings carry evidence structurally** — path, line, excerpt, decode chain —
  and cannot be constructed without it.
- **Severity and confidence are separate fields.**
- **Frontmatter parsing is robust.** PyYAML when available, otherwise a fallback
  supporting block scalars with chomping, flow and block collections, and
  arbitrary nesting; parity between the two is tested.
- Rule identifiers moved to a 16-family taxonomy.
- Exit codes distinguish "found something" (1) from "the tool failed" (3).

### Fixed

- `explain` covered only the security rule pack, so `explain SPEC005` failed.
  All rule metadata now derives from one registry.
- Only the first match per rule per file was reported.
- Bytecode files were excluded from traversal by default, so a `.pyc` payload
  was never discovered.
- A skill's own frontmatter parser handled one level of nesting and discarded
  block-scalar indentation.
- No symlink, path-traversal, archive, or resource limits existed.
- An invalid `--fail-on` value crashed with a traceback instead of a usage error.

### Performance

- Text projections (normalised view, comment-blanked view) are memoised per file
  for the life of a scan. They had been recomputed once per rule, which on a
  1 MB file meant normalising the same megabyte 45 times.
- Homoglyph folding and invisible-character stripping use `str.translate`
  rather than per-character generators, removing ~22 million Python-level
  iterations on a 1 MB input.

Together these are a 2–6× improvement depending on input shape; the benchmark
corpus went from 9.2 to 4.0 ms per skill. Measurements and regression tests are
in `docs/LIMITATIONS.md` and `tests/integration/test_performance.py`.

### Security

- The scanner performs no subprocess execution and no dynamic evaluation, both
  asserted by an AST walk over the source tree.
- Archives are never extracted to disk.
- Credentials are redacted in all output.
- Lockfiles record relative paths only, and strip credentials from remote URLs.

## [0.1.0]

Initial release as Assay: a deterministic SKILL.md linter with specification,
authoring-smell and security rulesets.
