# Adopting SkillSniff in an organisation

This is for the person deciding whether to put SkillSniff between their agents
and the skills those agents load, and for the person who then has to do it.

## What you are getting, and what you are not

**You are not getting a malware detector you can rely on by itself.**
Measured once on skills its rules had never seen, SkillSniff blocked 0.271 of
malicious skills; on the benchmark split Cisco's skill-scanner publishes
against, it did worse than that scanner's rules alone
([EXTERNAL_VALIDATION.md](EXTERNAL_VALIDATION.md)). A skill that passes a scan
has not been shown to be safe, and nothing in this guide should be read as
saying so.

What it does well is narrower, and it is the part a review process is short of:

| Question | Command | What it is good for |
| --- | --- | --- |
| What can this skill do, and does it admit it? | `scan`, `inspect` | A capability inventory from five independent sources, and the mismatch between what a skill says and what it does |
| Has anything changed since a person approved it? | `approve`, `guard` | Change control: every file in the skill's directory, including the parts no scanner reads |
| What changed, in terms of behaviour? | `diff`, `verify` | A new privileged capability is not the same event as a fixed typo |
| How much of it did the tool actually read? | every command | A coverage ledger; a scan that could not read the artifact never says it is clear |

It runs offline: the scanner makes no network requests, has no telemetry and
no runtime dependencies, and never executes what it reads. The one exception
is the optional review-by-model layer, which is off unless you turn it on and
is described [below](#the-optional-model-review).

## Three places to put it

A skill reaches an agent through an author, a repository, and a runtime. Each
is a place to check, and they catch different things.

### 1. The author's machine

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/guthib241/SkillSniff
    rev: v0.2.0                 # not tagged yet: use a commit SHA until it is
    hooks:
      - id: skillsniff
```

Catches mistakes before they are pushed: a credential pasted into a script, a
capability the description does not mention. It scans the whole skill that a
changed file belongs to, because the rules that matter are properties of a
skill, not of a file.

### 2. The repository

Two different gates, answering two different questions.

```console
$ skillsniff scan ./skills --fail-on high          # is anything here alarming?
$ skillsniff guard ./skills                        # is everything here approved, as it is now?
```

The first is a judgement and will sometimes be wrong in both directions. The
second is a fact: either the bytes are the ones somebody approved or they are
not. A pull request that changes a skill without changing its approval fails
the second gate even if the scan finds nothing, which is the point: the change
gets a reviewer's eyes because it happened, not because a rule fired.

`skillsniff init` scaffolds a workflow for the first gate, with SARIF upload
to code scanning. If the repository already has findings, record them once
with `skillsniff baseline` so the gate enforces only what is new.

### 3. The agent's runtime

The check that matters most is the one made at the moment a skill is about to
enter a model's context, on the machine where that happens, because that is
the only place that sees what is actually on disk. For Claude Code:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "skillsniff guard --claude-hook", "timeout": 60 } ] }
    ],
    "PreToolUse": [
      { "matcher": "Skill",
        "hooks": [ { "type": "command", "command": "skillsniff guard --claude-hook", "timeout": 60 } ] }
    ]
  }
}
```

At session start the model is told, in one line, that the project's skills
are approved and unchanged, or which ones are not. Before a skill loads, a
skill that changed since approval, or was never approved, is blocked, and the
model is told why in this tool's words:

```text
SkillSniff guard: skill 'release-notes' is not approved at its current content.
- release-notes: CHANGED since it was approved on 2026-11-20. Current verdict: BLOCK.
  What changed: gained network.fetch, process.shell; verdict CLEAR to BLOCK; 2 file(s) added.
A person must review it ('skillsniff guard' in a terminal shows the details) and run
'skillsniff approve <path>' before it is loaded.
It was not loaded.
```

That message deliberately contains no file name, host or text taken from the
skill. A changed skill chooses its own file names, and a file named like an
instruction would otherwise be handed to the model by the tool meant to keep
it out. A person sees the specifics by running `skillsniff guard` in a
terminal.

## The approval workflow

```console
$ skillsniff scan .claude/skills                 # read what it reports
$ skillsniff inspect .claude/skills/release-notes
$ skillsniff approve .claude/skills/release-notes --by "A. Reviewer" --note "SEC-412"
$ git add skillsniff-approved.json
```

- **What is recorded.** The skill's analysed view (files, capabilities,
  external hosts, verdict) so that a later change can be described, and a
  digest over every file in its directory so that a later change cannot be
  missed. Scanning skips `node_modules`, `.venv` and files over the size
  limit; the digest does not. Only `.git` is left out.
- **What `approved` means afterwards.** Byte-for-byte the directory that was
  approved. Any difference, anywhere in it, is `changed`.
- **What is refused.** A skill whose verdict is `BLOCK`, or which could not be
  read well enough to judge (`INCONCLUSIVE`), is not recorded unless you pass
  `--accept-risk`, and then the record says the risk was accepted.
- **A directory of skills needs `--all`.** Approving many skills in one
  command is sometimes right and never something to do by accident.
- **Where the record lives.** In `skillsniff-approved.json`, outside the
  skills it describes, keyed by each skill's path relative to that file. Whoever
  can replace a skill should not thereby be able to replace its approval, so
  put the file under review:

  ```text
  # CODEOWNERS
  /skillsniff-approved.json   @your-org/security-reviewers
  ```

An approval is a record that a person decided. It is not signed, and it is
only as strong as the review process around the file that holds it.

## Rolling it out without stopping work

1. **Look first.** Run `skillsniff scan` over what you have, advisory, with
   SARIF into code scanning. Expect findings; most `REVIEW` verdicts on real
   skills are not attacks.
2. **Gate what is new.** `skillsniff baseline`, then `--fail-on high` in CI.
3. **Record what you have.** Review and `approve` the skills in use. Add
   `skillsniff guard` to CI.
4. **Warn at runtime.** Install the hook with `--warn-only` on the
   `PreToolUse` command. Nothing is blocked; the model is told when it is
   about to load something unapproved, and you learn how often that happens.
5. **Enforce.** Remove `--warn-only`.

## What the guard does not do

- **It sees skills on disk under the directories it is given** (by default the
  project's `.claude/skills`). A skill supplied by a plugin, or built into the
  runtime, is not resolved; the guard passes it and says nothing about it.
  Pass more directories to cover more: `skillsniff guard --claude-hook
  .claude/skills /path/to/shared/skills`.
- **It checks at session start and before a load, not continuously.** A skill
  rewritten between the check and the read is not caught.
- **It depends on the runtime honouring the hook.** Claude Code's
  documentation says a `PreToolUse` hook that exits with status 2 blocks the
  call, and that one which times out does not unless its `onFailure` is
  `block`. This project has tested the guard's answers to that documented
  contract, not the guard inside a live session.
- **It does not judge.** An approved skill can be malicious if the person who
  approved it was wrong. The guard holds the line a person drew.

## The optional model review

Static rules read code and patterns; most of what they miss is harm written as
instructions. `skillsniff scan --semantic` asks a language model about each
skill. It is off by default and experimental, and a team should decide on it
knowing exactly this:

- **It sends skill content to a third party.** Each skill's `SKILL.md`, its
  directory name, the capability names the scan found and the static verdict
  go to the Anthropic API under the credentials in the environment. If your
  skills are confidential, that is a data-handling decision, not a tooling
  one. A file in which the scan found a hardcoded credential is withheld.
- **Nobody has measured it.** Not its recall, not how often it flags a benign
  skill. Use what it flags to direct a reviewer's attention. Do not use its
  silence for anything.
- **It cannot fail a build, and it cannot clear a skill.** It adds advisory
  findings, which can move a verdict to `REVIEW` and never change the exit
  status. A skill it could not review is listed as not reviewed.
- **Only a person at a command line turns it on.** A configuration file in a
  repository cannot.

A reasonable place for it is step 3 of the rollout above: run it once over
the skills you are about to approve, as a second reader, before a person
signs. It is not part of the runtime hook, which checks hashes and uses no
network.

Full detail: [LIMITATIONS.md](LIMITATIONS.md#the-optional-model-review) and
*Model review* in [ROADMAP.md](ROADMAP.md).

## For the security review of SkillSniff itself

- [THREAT_MODEL.md](THREAT_MODEL.md): what it defends against and what it does not.
- [LIMITATIONS.md](LIMITATIONS.md): every known blind spot, including cost on
  hostile input.
- [EXTERNAL_VALIDATION.md](EXTERNAL_VALIDATION.md): how it was measured,
  against whose skills, and every result, including the bad ones.
- [`SECURITY.md`](../SECURITY.md): reporting a vulnerability in the scanner.

Exit codes are stable: `0` nothing to act on, `1` findings (or, for `guard`,
something not approved), `2` usage error, `3` internal error. `--format json`
is available on `scan`, `inspect`, `verify`, `guard` and `policy check`.
