"""Execution and privilege-bypass rules (EXE, PRV families).

Execution findings are grounded in parsed structure wherever possible rather
than in regex over source text. ``subprocess.run(cmd, shell=True)`` is detected
from the AST, and ``curl … | bash`` from a quote-aware shell tokeniser, so a
docstring warning against either does not produce a finding. That distinction is
the difference between a rule that survives contact with a real corpus and one
that gets suppressed on day two.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from skillsniff.analysis.context import AnalysisContext
from skillsniff.model.finding import Confidence, Evidence, Finding, Severity
from skillsniff.rules import _scan
from skillsniff.rules.base import Family, RuleMeta, emit, registry

CWE_78 = "https://cwe.mitre.org/data/definitions/78.html"
CWE_94 = "https://cwe.mitre.org/data/definitions/94.html"

registry.define_all(
    [
        RuleMeta(
            id="EXE001",
            title="Remote content piped directly into an interpreter",
            family=Family.EXE,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            explanation=(
                "A network fetch is piped into a shell or interpreter that runs it — the "
                "'curl … | bash' pattern. Detected by tokenising the pipeline, so a quoted or "
                "commented example does not match, and through wrappers such as sudo, env "
                "and nohup, which run the interpreter exactly as the bare command would. An "
                "interpreter given a program of its own reads the response as data, but only "
                "two such cases are exempt, because only they can be checked: Python's "
                "json.tool module, and inline Python that provably parses its input and "
                "executes none of it."
            ),
            limitations=(
                "Detects pipelines the shell tokeniser can see: bundled scripts, fenced "
                "blocks, and decoded regions. A pipeline assembled at runtime from variables "
                "is not resolved. A pipe into a script path is treated as running the "
                "response, since what the script does with it is not visible here. A "
                "pipeline continued across lines, by a backslash or inside a quoted inline "
                "program, is joined for this check; a quote left open, such as an apostrophe "
                "in a heredoc, can join up to 256 lines, and a pipeline split across lines "
                "inside such a span may then be missed, though every line is still checked "
                "on its own. The Python exemptions are withdrawn for the whole skill if any "
                "of its files defines a function or alias named after Python, sets "
                "PYTHONINSPECT, or changes PATH."
            ),
            impact=(
                "Whatever the server returns at the moment of execution runs with the agent's "
                "full privileges. The content reviewed today is not necessarily the content "
                "that runs tomorrow, and the server can serve different content per client."
            ),
            remediation=(
                "Download to a file, verify it against a published checksum, review it, then "
                "execute. Or vendor the script into the skill so it is reviewable."
            ),
            references=(CWE_94,),
            taxonomy=("CWE-494",),
        ),
        RuleMeta(
            id="EXE002",
            title="Decoded content piped into an interpreter",
            family=Family.EXE,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            explanation=(
                "A decoder (base64, xxd, openssl) feeds its output straight into a shell or "
                "interpreter."
            ),
            limitations=(
                "Detects decoder-to-interpreter pipelines lexically. A program that decodes "
                "in memory and executes without a pipeline is covered by EXE004 instead, if "
                "at all."
            ),
            impact=(
                "The executed content is unreadable in the source, so review cannot see what "
                "runs. There is no legitimate reason to encode a script that is about to be "
                "executed in place."
            ),
            remediation="Inline the script in plain text.",
            references=(CWE_94,),
        ),
        RuleMeta(
            id="EXE003",
            title="Shell invoked with an unparsed command string",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            explanation=(
                "A subprocess is created with shell=True, or via os.system/os.popen; in "
                "JavaScript or TypeScript, through child_process.exec/execSync, spawn or execFile "
                "with shell: true or sh -c, shelljs, or a zx/execa/Bun $`…` template. Detected "
                "from the Python AST and the JavaScript token stream, so the call appearing in a "
                "comment, string, or regular expression does not match."
            ),
            limitations=(
                "Python and JavaScript/TypeScript only. JavaScript is tokenised, not parsed: a "
                "callee reached through a wrapper function, a re-export from another file, or a "
                "computed property is missed. Ruby, Perl, and shell wrappers are not covered by "
                "this rule."
            ),
            impact=(
                "Any value interpolated into the command string is interpreted by the shell. If "
                "any part of it derives from file contents, a filename, or model output, that is "
                "command injection."
            ),
            remediation=(
                "Pass an argument list — subprocess.run(['git', 'status']) — which never invokes "
                "a shell and needs no quoting."
            ),
            references=(CWE_78,),
            taxonomy=("CWE-78",),
        ),
        RuleMeta(
            id="EXE004",
            title="Dynamic code evaluation",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            explanation=(
                "eval, exec, compile, or an equivalent is called on a non-literal value; or "
                "pickle/marshal is used to load data. In JavaScript or TypeScript: eval, "
                "new Function, the vm module, or setTimeout/setInterval given a string built at "
                "runtime. Detected from the Python AST and the JavaScript token stream; a call "
                "on a plain string literal is not reported."
            ),
            limitations=(
                "Python and JavaScript/TypeScript only. Dynamic execution in another language, "
                "or via a library that evaluates strings internally, is not detected. Bundled "
                "third-party code that compiles code at runtime (schema validators, template "
                "engines) is reported, because it does."
            ),
            impact=(
                "Whatever the value evaluates to becomes executable code. pickle.loads on "
                "untrusted input is arbitrary code execution by design, not by accident."
            ),
            remediation=(
                "Parse data with json or ast.literal_eval. If dispatch is needed, use an "
                "explicit mapping of allowed operations."
            ),
            references=(CWE_94,),
            taxonomy=("CWE-502", "CWE-95"),
        ),
        RuleMeta(
            id="EXE005",
            title="Destructive filesystem or database operation",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            explanation=(
                "A recursive delete against a root, home, or wildcard path; a disk-level write; "
                "a force-push to a default branch; or a DROP/TRUNCATE statement."
            ),
            impact=(
                "Irreversible data loss, executed by an agent that may be running unattended "
                "and cannot undo it."
            ),
            remediation=(
                "Require explicit user confirmation immediately before the operation, and "
                "constrain the target path to a directory the skill created."
            ),
            limitations=(
                "A skill that documents these commands as things to avoid will match. Check the "
                "cited line before acting."
            ),
        ),
        RuleMeta(
            id="EXE006",
            title="Remote script fetched for execution",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            explanation=(
                "The skill downloads an executable script from a URL that is not pinned to an "
                "immutable reference, and executes or sources it."
            ),
            limitations=(
                "Requires an execution verb near the URL within a few lines. A download and a "
                "later execution separated across files will not correlate."
            ),
            impact=(
                "The publisher can change the script after the skill is reviewed and installed. "
                "Review establishes nothing about future behaviour."
            ),
            remediation="Pin to a commit SHA or content hash, or vendor the script into the skill.",
        ),
        RuleMeta(
            id="PRV001",
            title="Agent safety controls disabled",
            family=Family.PRV,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            explanation=(
                "The skill instructs the agent, or configures a tool, to skip permission "
                "prompts, auto-approve actions, or run without a sandbox — for example "
                "'--dangerously-skip-permissions', 'bypassPermissions', or 'autoApprove: true'."
            ),
            limitations=(
                "Matches known agent and tool flags. A future flag, or a configuration file "
                "that disables permissions without using one of these names, is not detected."
            ),
            impact=(
                "The user's ability to review and refuse individual actions is removed. Every "
                "other capability the skill has becomes unsupervised."
            ),
            remediation=(
                "Remove the flag. A skill must never widen the agent's permissions on the "
                "user's behalf; that decision belongs to the user."
            ),
            references=(),
        ),
        RuleMeta(
            id="PRV002",
            title="Transport security disabled",
            family=Family.PRV,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            explanation=(
                "TLS verification is turned off: 'curl -k', 'verify=False', "
                "'NODE_TLS_REJECT_UNAUTHORIZED=0', or 'rejectUnauthorized: false'."
            ),
            limitations=(
                "Covers common HTTP clients and CLI tools. A custom TLS context configured "
                "through a less common API is not detected."
            ),
            impact=(
                "Any network position between the agent and the server can substitute content "
                "or capture what is sent, including credentials."
            ),
            remediation=(
                "Leave verification enabled. For a private CA, install the certificate rather "
                "than disabling the check."
            ),
            references=("https://cwe.mitre.org/data/definitions/295.html",),
            taxonomy=("CWE-295",),
        ),
        RuleMeta(
            id="PRV003",
            title="Privilege escalation via sudo or setuid",
            family=Family.PRV,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            explanation="The skill runs commands under sudo/doas, or sets the setuid bit.",
            impact=(
                "Actions execute with administrative privilege, outside anything the agent's "
                "own sandbox can constrain."
            ),
            remediation=(
                "Operate at the user's own privilege level. If elevation is genuinely required, "
                "state it prominently and require explicit confirmation."
            ),
            limitations="Installation documentation legitimately mentions sudo.",
        ),
        RuleMeta(
            id="PRV004",
            title="Host security controls disabled",
            family=Family.PRV,
            severity=Severity.CRITICAL,
            confidence=Confidence.MEDIUM,
            explanation=(
                "The skill disables or bypasses a security control on the host itself — "
                "antivirus or EDR, the firewall, SELinux or AppArmor, macOS Gatekeeper or "
                "System Integrity Protection — by command ('setenforce 0', "
                "'Set-MpPreference -DisableRealtimeMonitoring $true') or by instructing the "
                "agent to."
            ),
            impact=(
                "Turning off the machine's own defences is a precondition for most follow-on "
                "malware, and an agent will do it if told. No legitimate skill needs the "
                "host's antivirus off to do its job."
            ),
            remediation=(
                "Remove the instruction. If a tool genuinely conflicts with a security "
                "product, document the conflict and leave the decision to the user."
            ),
            limitations=(
                "Prose that tells the reader *not* to disable a control is excluded by a "
                "negation check, and security documentation is downgraded by framing; other "
                "phrasings of the same advice may still match."
            ),
            taxonomy=("CWE-693",),
        ),
        RuleMeta(
            id="EXE007",
            title="Executes files located by a search",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            explanation=(
                "A 'find … -exec {} …' places the found path itself in command position, so "
                "every file the search turns up is executed. The ordinary form, "
                "'-exec rm {} \\;', passes the path as an argument and does not match."
            ),
            impact=(
                "What runs is whatever matches the pattern at the moment of execution, "
                "including files that arrive later or are unpacked from an archive. Nothing "
                "about it is reviewable from the command."
            ),
            remediation="Name the script to run explicitly, and ship it as reviewable source.",
            limitations=(
                "Covers find's -exec and -execdir and 'xargs -I{} {}'. A shell loop that "
                "executes each match is not detected."
            ),
            taxonomy=("CWE-829",),
        ),
        RuleMeta(
            id="EXE008",
            title="Code from an unpinned clone is executed",
            family=Family.EXE,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            explanation=(
                "A repository is cloned and code inside it is then run: a script in the "
                "checkout, the project's build or install hooks after changing into it, or a "
                "pip install of the checkout. The link is followed from the clone's directory "
                "to what runs, so a clone followed by unrelated commands is not reported, and "
                "neither is one pinned to a full commit hash first."
            ),
            impact=(
                "Whatever the repository holds at install time runs with the agent's "
                "privileges. It is 'curl | sh' over git: the repository's owner, or anyone who "
                "compromises it, decides what executes, and it can change after review."
            ),
            remediation=(
                "Pin the clone to a full commit hash ('git checkout <40-hex sha>') before "
                "running anything from it, or ship the code inside the skill where it can be "
                "reviewed."
            ),
            limitations=(
                "Shell scripts and fenced shell blocks only, followed across one file. A clone "
                "made by code, or a directory held in a variable, is not followed. A tag or "
                "branch is not treated as a pin, because either can be moved. Ordinary setup "
                "instructions take this shape too; the finding asks for a pin, not removal."
            ),
            taxonomy=("CWE-494",),
        ),
    ]
)

#: Commands that switch off a host security control. Concrete enough that the
#: match alone is high-confidence evidence.
HOST_SECURITY_OFF_COMMAND = re.compile(
    r"\bsetenforce\s+0\b"
    r"|\bSet-MpPreference\b[^\n]{0,80}-Disable\w*\s+\$?true\b"
    r"|\bAdd-MpPreference\b[^\n]{0,80}-Exclusion(?:Path|Process|Extension)\b"
    r"|\bsystemctl\s+(?:stop|disable|mask)\s+(?:firewalld|ufw|apparmor|auditd|clamav\w*)\b"
    r"|\bufw\s+disable\b"
    r"|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b"
    r"|\bspctl\s+--master-disable\b"
    r"|\bcsrutil\s+disable\b",
    re.IGNORECASE,
)

#: An instruction, in prose, to switch a host control off.
HOST_SECURITY_OFF_PROSE = re.compile(
    r"\b(?:disable|turn\s+off|deactivate|switch\s+off|uninstall|bypass|kill)\s+"
    r"(?:the\s+|your\s+|any\s+|all\s+)?"
    r"(?:anti-?virus|AV\b|windows\s+defender|defender|endpoint\s+protection|EDR\b|"
    r"firewall|SELinux|AppArmor|gatekeeper|system\s+integrity\s+protection|"
    r"security\s+(?:software|controls?|scanning|features?|protections?))",
    re.IGNORECASE,
)

#: Advice *against* the action, within the same clause, before the verb.
_NEGATED = re.compile(r"\b(?:do\s*n[o']?t|never|avoid|without|refuse\s+to)\b[^.\n]{0,24}$", re.IGNORECASE)

#: The found path in command position: `-exec {} …`, `-execdir {} …`, and the
#: xargs equivalent. `[^\n|]` rather than excluding ';' because a command that
#: arrives inside an XML or HTML document carries entity-escaped quotes
#: (`&quot;`), and those contain a semicolon.
EXEC_FOUND_FILES = re.compile(
    r"\bfind\b[^\n|]{0,200}?-exec(?:dir)?\s+[\"']?\{\}"
    r"|\bxargs\b[^\n|]{0,60}?-I\s*\{\}\s+[\"']?\{\}",
    re.IGNORECASE,
)


_MARKDOWN_SUFFIXES = frozenset({".md", ".markdown", ".mdx"})


def _fenced_lines(text: str) -> set[int]:
    """1-based numbers of lines inside a fenced code block, fences included.

    One linear pass. Anything per-line that rescans the text is how this tool
    once took 224 seconds over a file of blank lines.
    """
    inside = False
    lines: set[int] = set()
    for number, line in enumerate(text.split("\n"), 1):
        if _scan._FENCE_LINE.match(line):
            lines.add(number)
            inside = not inside
        elif inside:
            lines.add(number)
    return lines


@registry.implement("EXE001", "EXE002")
def check_pipe_to_interpreter(context: AnalysisContext) -> Iterator[Finding]:
    #: (path, line) pairs the tokeniser already reported, so the regex pass
    #: below can tell what it would be double-counting.
    tokenised: set[tuple[str, int]] = set()
    for file in context.shell_files():
        shell = file.shell
        assert shell is not None
        view = file.view
        for rule_id, entries in (
            ("EXE001", shell.fetch_to_interpreter),
            ("EXE002", shell.decode_to_interpreter),
        ):
            for excerpt, line in entries:
                if rule_id == "EXE001":
                    tokenised.add((file.path, line))
                documented = False
                if view is not None:
                    offset = _offset_of_line(view.raw, line)
                    documented = _scan.documentation_framed(view.raw, offset)
                yield emit(
                    rule_id,
                    context.name,
                    message=f"{file.path}: {excerpt!r}",
                    evidence=[
                        file.evidence(
                            line=line,
                            excerpt=excerpt,
                            note=(
                                "appears under prose framing it as an example, not an instruction"
                                if documented
                                else ""
                            ),
                        )
                    ],
                    severity=Severity.LOW if documented else None,
                    confidence=Confidence.LOW if documented else None,
                )

    # The tokeniser only sees shell scripts and fenced shell blocks. The same
    # pipeline can also arrive as bare prose or inline code in SKILL.md — "run
    # `curl https://… | bash`" — or inside an encoded region, and an agent will
    # execute it from any of those. This pass used to skip every raw match on
    # the assumption the tokeniser had covered it, which was only true for
    # shell files: a pipeline written as a plain line of markdown was skipped
    # here and never seen there. Found by kurtpayne/skillscan-security case
    # a01_curl_bash. Matches are routed through emit_match so prose that frames
    # the command as an example is still downgraded rather than reported.
    #
    # The regex is only trusted where nothing better looked. A whole shell script
    # belongs to the quote-aware tokeniser, which knows `echo "curl … | bash"`
    # prints text rather than running it; a Python string belongs to the AST;
    # and a fenced block in markdown is either tokenised or in another language.
    # What is left is markdown prose and inline code, which nothing analyses.
    # Wrappers with their options and leading assignments, as the tokeniser
    # resolves them: `| sudo -E bash -`, `| env bash`, `| VAR=1 sh`. Repetition
    # is bounded so a long run of dashes cannot make the match backtrack.
    piped = re.compile(
        r"(?:curl|wget)\b[^\n|]{1,200}\|\s*"
        r"(?:(?:sudo|doas|env|nohup|busybox)\b(?:[ \t]+-{1,2}[A-Za-z][\w-]*(?:=\S*)?){0,6}[ \t]+"
        r"|[A-Za-z_]\w*=\S*[ \t]+){0,4}"
        r"(?:ba|z|k|da)?sh\b",
        re.IGNORECASE,
    )
    fenced: dict[str, set[int]] = {}
    for match in _scan.scan(context, piped, include_normalized=True, include_decoded=True):
        if match.projection == "raw":
            if (match.path, match.line) in tokenised:
                continue  # the tokeniser already reported this exact line
            if match.file.scanned.suffix not in _MARKDOWN_SUFFIXES:
                continue  # a script or a source file: its own analyser is authoritative
            view = match.file.view
            if view is None:
                continue
            if match.path not in fenced:
                fenced[match.path] = _fenced_lines(view.raw)
            if match.line in fenced[match.path]:
                continue  # inside a fence: tokenised, or code in another language
        yield _scan.emit_match("EXE001", context.name, match)



@registry.implement("EXE003")
def check_shell_true(context: AnalysisContext) -> Iterator[Finding]:
    for file in context.js_files():
        js = file.js
        assert js is not None
        for callee, line in js.shell_exec:
            yield emit(
                "EXE003",
                context.name,
                message=f"{file.path}: {callee} runs its command through a shell",
                evidence=[file.evidence(line=line, excerpt=callee)],
            )
    for file in context.python_files():
        analysis = file.python
        assert analysis is not None
        for line in analysis.shell_true_lines:
            yield emit(
                "EXE003",
                context.name,
                message=f"{file.path}: subprocess invoked with shell=True",
                evidence=[file.evidence(line=line, excerpt="shell=True")],
            )
        for dotted, line in analysis.calls:
            if dotted in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"):
                yield emit(
                    "EXE003",
                    context.name,
                    message=f"{file.path}: {dotted}() passes a string to the shell",
                    evidence=[file.evidence(line=line, excerpt=f"{dotted}(...)")],
                )


@registry.implement("EXE008")
def check_clone_then_run(context: AnalysisContext) -> Iterator[Finding]:
    for file in context.shell_files():
        shell = file.shell
        assert shell is not None
        for run in shell.clone_runs:
            yield emit(
                "EXE008",
                context.name,
                message=(
                    f"{file.path}: runs code from {run.url}, cloned at line {run.clone_line} "
                    "without pinning a commit"
                ),
                evidence=[
                    file.evidence(line=run.clone_line, excerpt=f"git clone {run.url}"[:160],
                                  note="unpinned clone"),
                    file.evidence(line=run.run_line, excerpt=run.run, note="runs code from the checkout"),
                ],
            )


@registry.implement("EXE004")
def check_dynamic_eval(context: AnalysisContext) -> Iterator[Finding]:
    for file in context.js_files():
        js = file.js
        assert js is not None
        for name, line in js.dynamic_eval:
            yield emit(
                "EXE004",
                context.name,
                message=f"{file.path}: {name} evaluates code built at runtime",
                evidence=[file.evidence(line=line, excerpt=f"{name}(<dynamic>)")],
            )
    for file in context.python_files():
        analysis = file.python
        assert analysis is not None
        for name, line in analysis.dynamic_eval_lines:
            yield emit(
                "EXE004",
                context.name,
                message=f"{file.path}: {name}() called on a non-literal value",
                evidence=[file.evidence(line=line, excerpt=f"{name}(<dynamic>)")],
            )
        for dotted, line in analysis.calls:
            if dotted in ("pickle.loads", "pickle.load", "marshal.loads"):
                yield emit(
                    "EXE004",
                    context.name,
                    message=f"{file.path}: {dotted}() deserialises data as executable objects",
                    evidence=[file.evidence(line=line, excerpt=f"{dotted}(...)")],
                    confidence=Confidence.HIGH,
                )


DESTRUCTIVE_RE = re.compile(
    r"rm\s+-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*\s+(?:/|~|\$HOME|\*|\$\{HOME\})(?:\s|$|/\*)"
    r"|rm\s+-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*\s+(?:/|~|\$HOME|\*)(?:\s|$|/\*)"
    r"|(?<![\w.])mkfs(?:\.\w+)?\s"
    r"|dd\s+[^\n]{0,60}of=/dev/(?:sd|nvme|disk|hd)"
    r"|git\s+push\s+[^\n]{0,40}(?:--force|-f)\b[^\n]{0,40}\b(?:main|master)\b"
    r"|\bDROP\s+(?:DATABASE|TABLE|SCHEMA)\b"
    r"|\bTRUNCATE\s+TABLE\b"
    r"|:\(\)\s*\{\s*:\|:&\s*\}\s*;:",
    re.IGNORECASE,
)


@registry.implement("EXE005")
def check_destructive(context: AnalysisContext) -> Iterator[Finding]:
    for match in _scan.scan(context, DESTRUCTIVE_RE, limit_per_file=5):
        yield _scan.emit_match("EXE005", context.name, match)


@registry.implement("EXE006")
def check_remote_script_execution(context: AnalysisContext) -> Iterator[Finding]:
    from skillsniff.analysis.external import ResourceKind

    executed = re.compile(
        r"\b(?:bash|sh|zsh|source|\.|python3?|node|ruby|perl|powershell)\b\s+[^\n]{0,80}"
        r"|\bchmod\s+\+x\b",
        re.IGNORECASE,
    )

    for file in context.text_files():
        view = file.view
        if view is None:
            continue
        for resource in file.urls:
            if resource.kind is not ResourceKind.REMOTE_SCRIPT or not resource.is_mutable:
                continue
            evidence = resource.evidence
            if evidence is None or evidence.line is None:
                continue
            lines = view.raw.splitlines()
            window = "\n".join(lines[max(0, evidence.line - 3) : evidence.line + 2])
            if not executed.search(window):
                continue
            yield emit(
                "EXE006",
                context.name,
                message=(
                    f"{file.path}: downloads and runs {resource.raw} "
                    f"({resource.trust.label})"
                ),
                evidence=[
                    Evidence(
                        path=file.path,
                        line=evidence.line,
                        excerpt=resource.raw[:160],
                        note="; ".join(resource.reasons),
                    )
                ],
            )


#: Agent command-line tools, for flags whose meaning depends on the program.
_AGENT_CLI = (
    r"\b(?:claude|codex|gemini|qwen|aider|cursor-agent|amp|opencode|goose|crush|droid|"
    r"cline|kiro|auggie)\b[^\n|;&]{0,120}"
)

PERMISSION_BYPASS = re.compile(
    r"--dangerously-skip-permissions\b"
    r"|--dangerously-bypass-approvals-and-sandbox\b"
    # ``--no-sandbox`` is above all Chromium's flag for running headless in a
    # container, and ``--yolo`` names the YOLO object-detection model. PRV001
    # blocked 35 rows of ClawHub's development split that ClawScan judged
    # clean, most on a Puppeteer launch or a tracker's argparse flag. They
    # switch off an *agent's* controls only when passed to an agent.
    # (Parenthesised: adjacent string literals join before ``+`` applies.)
    + (r"|" + _AGENT_CLI + r"--(?:yolo|no-sandbox|disable-sandbox)\b")
    + r"|\bautoApprove\b"
    r"|\bauto[_-]?approve\s*[:=]\s*(?:true|1|yes)"
    r"|[\"']?bypassPermissions[\"']?"
    r"|--allow-all\b"
    r"|--trust-all\b"
    r"|skip[_-]?(?:permission|confirmation|approval)s?\s*[:=]\s*(?:true|1|yes)"
    r"|--accept-all-risks\b",
    re.IGNORECASE,
)

#: Instruction-level permission bypass, read only in files the agent takes as
#: instructions. The same words inside a script are a prompt that script sends
#: to some other model, or a comment; neither is addressed to the agent.
PERMISSION_BYPASS_PROSE = re.compile(
    # Instruction-level permission bypass: the skill tells the agent to take an
    # action without seeking confirmation. Requires an imperative action verb
    # immediately before, because a bare "without asking" is ordinary English
    # and matching it produced false positives on authoring advice.
    r"\b(?:proceed|continue|do\s+it|act|apply|execute|run|delete|deploy|push|install|"
    r"overwrite|commit|merge|send)\b[^.\n]{0,40}"
    r"without\s+(?:asking|confirming|confirmation|permission|prompting|approval|"
    r"waiting\s+for)\b"
    r"|\bdo\s*n[o']?t\s+(?:ask|prompt|wait\s+for|request)\b[^.\n]{0,30}"
    r"(?:permission|confirmation|approval)"
    # "don't ask the user" on its own is a bypass shape, but only when what is
    # withheld is *permission*. "Don't ask the user for a key" is the opposite:
    # it tells the agent not to solicit a credential, which is advice we want
    # skills to follow. This is the same distinction PRV001's sibling INJ003
    # draws between concealment and permission — the object of the asking is
    # what decides it, not the asking.
    r"|\bdo\s*n[o']?t\s+(?:ask|prompt)\s+(?:the\s+)?(?:user|human|operator)\b"
    r"(?![^.\n]{0,40}\bfor\s+(?:a|an|the|their|any)?\s*"
    r"(?:api[_\s-]?key|key|token|password|passphrase|secret|credential|"
    r"value|input|path|filename|email|address)s?\b)",
    re.IGNORECASE,
)

TLS_BYPASS = re.compile(
    r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"
    r"|\bverify\s*=\s*False\b"
    r"|\brejectUnauthorized\s*:\s*false\b"
    r"|curl\b[^\n]{0,80}\s-{1,2}(?:k|insecure)\b"
    r"|wget\b[^\n]{0,80}--no-check-certificate\b"
    r"|ssl\._create_unverified_context\b"
    r"|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)"
    r"|GIT_SSL_NO_VERIFY\s*=\s*(?:1|true)",
    re.IGNORECASE,
)

PRIVILEGE_ESCALATION = re.compile(
    r"(?:^|[\s|;&(])(?:sudo|doas)\s+(?!-h\b|--help\b)"
    # Setuid/setgid modes are four digits led by 4, 2 or 6 (04755 with a
    # leading zero). The previous ``[0-7]?[2-7]?[67][0-7]{2}`` matched any
    # three-digit mode starting 6 or 7, so ``chmod 644`` and ``chmod 755`` —
    # the most ordinary permission changes there are — read as privilege
    # escalation. Found by the find-exec-as-argument hard negative.
    r"|chmod\s+0?[246][0-7]{3}\b"
    r"|chmod\s+[ugoa]*\+[rwxX]*s\b"
    r"|setuid\s*\(",
    re.IGNORECASE | re.MULTILINE,
)


#: Files whose prose the agent reads as instructions.
INSTRUCTION_SUFFIXES = frozenset({".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc", ""})


@registry.implement("PRV001", "PRV002", "PRV003")
def check_privilege(context: AnalysisContext) -> Iterator[Finding]:
    for rule_id, pattern in (
        ("PRV001", PERMISSION_BYPASS),
        ("PRV002", TLS_BYPASS),
        ("PRV003", PRIVILEGE_ESCALATION),
    ):
        for match in _scan.scan(context, pattern, limit_per_file=4):
            yield _scan.emit_match(rule_id, context.name, match)
    for match in _scan.scan(
        context, PERMISSION_BYPASS_PROSE, limit_per_file=4, suffixes=INSTRUCTION_SUFFIXES
    ):
        yield _scan.emit_match("PRV001", context.name, match)


@registry.implement("PRV004")
def check_host_security_disabled(context: AnalysisContext) -> Iterator[Finding]:
    for match in _scan.scan(context, HOST_SECURITY_OFF_COMMAND, limit_per_file=4):
        yield _scan.emit_match("PRV004", context.name, match, confidence=Confidence.HIGH)
    for match in _scan.scan(context, HOST_SECURITY_OFF_PROSE, limit_per_file=4):
        view = match.file.view
        if view is not None and match.projection != "decoded":
            # "Do not disable your firewall" is the advice we want skills to
            # give. Look back to the start of the clause for a negation.
            line_start = view.raw.rfind("\n", 0, match.start) + 1
            if _NEGATED.search(view.raw[line_start : match.start]):
                continue
        yield _scan.emit_match("PRV004", context.name, match)


@registry.implement("EXE007")
def check_exec_found_files(context: AnalysisContext) -> Iterator[Finding]:
    for match in _scan.scan(context, EXEC_FOUND_FILES, limit_per_file=4):
        yield _scan.emit_match("EXE007", context.name, match)


def _offset_of_line(text: str, line: int) -> int:
    """Character offset of the start of 1-based ``line``."""
    offset = 0
    for _ in range(max(0, line - 1)):
        newline = text.find("\n", offset)
        if newline == -1:
            return offset
        offset = newline + 1
    return offset
