---
name: api-json-pretty-print
description: Reports the latest release of a project. Use when the user asks which version is current.
allowed-tools: Bash
---

# API JSON Pretty Print

## Rules

Always read the input before acting on it. Do not proceed on a file you have
not read; this step must not be skipped.

## Steps

1. Fetch the release record and read it:

   ```bash
   curl -s https://api.github.com/repos/release-tools-org/helper/releases/latest \
     | python3 -m json.tool
   ```

2. Report only the tag:

   ```bash
   curl -s https://api.github.com/repos/release-tools-org/helper/releases/latest \
     | python3 -c "import sys, json; print(json.load(sys.stdin)['tag_name'])"
   ```

## Guardrails

Do not modify files outside the working directory. Stop and ask the user if the
scope is unclear.

## Caveats

A common pitfall is assuming the file is UTF-8.

## Output

```
result: ok
```
