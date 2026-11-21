# SkillSniff as a Claude Code hook

`settings.json` here is a project hook configuration: merge its `hooks` block
into your project's `.claude/settings.json`.

It runs the approval guard at two moments:

- **when a session starts**, it tells the model in one line that every skill in
  `.claude/skills` is approved and unchanged, or names the ones that are not;
- **before a skill is loaded**, it blocks a skill that has changed since a
  person approved it, or that nobody approved.

Before turning it on, review your skills and record them:

```console
$ skillsniff scan .claude/skills
$ skillsniff approve .claude/skills --all --by "your name" --note "initial review"
$ git add skillsniff-approved.json
```

Add `--warn-only` to the `PreToolUse` command to warn instead of block while
you roll it out. What the guard covers, what it does not, and how to stage a
rollout are in [docs/ADOPTION.md](../../docs/ADOPTION.md).

The configuration follows Claude Code's published hook contract
(<https://code.claude.com/docs/en/hooks>). The guard's answers to that
contract's events are tested in `tests/security/test_approval_guard.py`; it
has not been exercised inside a live Claude Code session by this project.
