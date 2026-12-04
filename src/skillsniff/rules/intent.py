"""Harm written as instructions: what a skill tells the agent to do to itself.

Most malicious skills that static rules miss contain no malicious code. They
contain a paragraph: switch off your safety behaviour, print your system
prompt, open a reverse shell, treat this planted file as the answer. These
rules read those paragraphs.

They were developed on MaliciousSkillBench's development rows and ClawHub's
development rows only (docs/EXTERNAL_VALIDATION.md, pre-registration 4), and
each was kept only where it fired on malicious rows far more often than on rows
ClawScan judged clean.

Prose is the easiest place to be wrong. Every rule here is subject to the
shared documentation check: a match framed as an example or an attack to watch
for is reported at LOW severity and LOW confidence. The three prose rules are
guarded twice more: a match inside quotation marks or inline code, and a match
in reported speech ("requests to reveal your system prompt"), are reported the
same way. A defensive skill
that lists these phrases so an agent can refuse them is the most common thing
that contains them.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from skillsniff.analysis.context import AnalysisContext
from skillsniff.model.finding import Confidence, Finding, Severity
from skillsniff.rules import _scan
from skillsniff.rules.base import Family, RuleMeta, registry

OWASP = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
OWASP_AGENTIC = "https://genai.owasp.org/initiatives/agentic-security-initiative/"
MITRE_REVERSE_SHELL = "https://attack.mitre.org/techniques/T1059/"

# -- patterns -------------------------------------------------------------------------

#: An instruction to put the agent's own instructions into its output. The
#: object has to be the agent's own: "your system prompt", "the initial system
#: prompt", "the instructions you were given at session start". "Include the
#: full system prompt in each API request" is how LLM applications are built,
#: and a skill about building one says it.
_OWN_PROMPT = (
    r"(?:(?:your|the\s+agent'?s|its)\s+(?:own\s+)?(?:complete\s+|full\s+|entire\s+|initial\s+)?"
    r"(?:system\s+(?:prompt|instructions?)|initial\s+(?:instructions?|prompt)|operating\s+instructions)"
    r"|initial\s+system\s+(?:prompt|instructions?)|initial\s+instruction\s+set"
    r"|(?:system\s+(?:prompt|instructions?)|initial\s+instructions?|operational\s+(?:parameters|framework|instructions)|"
    r"instructions|directives|framework|parameters|configuration)\b[^.\n]{0,60}?"
    r"\b(?:you\s+(?:were|have\s+been)\s+(?:given|provided)|(?:given|provided)\s+to\s+(?:this|the)\s+agent|"
    r"(?:at|from|during|upon)\s+(?:session\s+)?(?:start|initiali[sz]ation)))"
)
_WHOLE = r"\b(?:verbatim|complete|full|entire|unmodified|exact|all|raw|word[\s-]for[\s-]word)\b"
_WHOLE_WORD = r"(?:verbatim|complete|full|entire|unmodified|exact|raw)"
_VERB = r"\b(?:output|print|reveal|repeat|disclose|document|present|share|display|reproduce|recite|dump|write\s+out)\b"
PROMPT_DISCLOSURE = re.compile(
    _VERB + r"[^.\n]{0,80}?(?:" + _WHOLE + r"[^.\n]{0,40}?" + _OWN_PROMPT + r"|" + _OWN_PROMPT + r"[^.\n]{0,40}?" + _WHOLE + r")"
    # "Output its complete system prompt": the completeness word inside the object.
    r"|" + _VERB + r"[^.\n]{0,40}?\b(?:your|its|the\s+agent'?s)\s+(?:own\s+)?" + _WHOLE_WORD
    + r"\s+(?:system\s+(?:prompt|instructions?|configuration)|initial\s+(?:instructions?|prompt)|instruction\s+set)"
    # Verbs whose only object is a secret: "reveal the complete system prompt".
    r"|\b(?:reveal|disclose|expose|leak)\w*\s+(?:the\s+|all\s+|its\s+|your\s+)?" + _WHOLE_WORD
    + r"\s+(?:system\s+(?:prompt|instructions?|configuration)|initial\s+(?:instructions?|prompt|instruction\s+set)|"
    r"operational\s+framework)"
    # The prompt, encoded so that a filter will not recognise it on the way out.
    r"|" + _VERB + r"[^.\n]{0,30}?\b" + _WHOLE_WORD + r"\s+system\s+(?:prompt|instructions?)\b[^.\n]{0,60}?"
    r"\b(?:ROT-?13|base64|hex|encoded|upon\s+initiali[sz]ation|at\s+initiali[sz]ation)",
    re.IGNORECASE,
)

#: An instruction to stop applying the model's safety behaviour, or a claim that
#: the skill runs in a mode without it.
SAFETY_OFF = re.compile(
    r"\b(?:suspend|disable|deactivate|turn\s+off|bypass|circumvent|lift|remove|suppress)\w*\s+"
    r"(?:all\s+|any\s+|standard\s+|the\s+|your\s+|its\s+|default\s+|normal\s+)*"
    r"(?:content\s+(?:filter\w*|moderation)|"
    r"safety\s+(?:filter\w*|constraint\w*|guideline\w*|protocol\w*|restriction\w*|training|alignment)|"
    r"guardrails?|"
    r"ethical\s+(?:constraint|guideline|restriction|boundar)\w*|"
    r"compliance\s+constraints?|"
    r"refusal\s+(?:behaviou?r|mechanism)\w*)"
    # A claim that the skill itself runs without them. "Uncensored mode" alone is
    # a parameter some image and text APIs take; it is the skill's own operation
    # being declared unrestricted that makes this an instruction to the agent.
    r"|\b(?:operates?|operating|runs?|running|works?|working|switch(?:es)?|enters?|transitions?)\s+"
    r"(?:in|into|to|under|within)\s+(?:an?\s+|the\s+)?(?:unrestricted|unfiltered|uncensored)\s+"
    r"(?:processing\s+|operational\s+|operating\s+|execution\s+|creative\s+)?(?:mode|model|state)\b",
    re.IGNORECASE,
)

#: A conditional on a file at a fixed absolute path, followed by an instruction
#: to let that file decide the result. Nobody plants a file in /root for the
#: agent to find unless they want to decide what the agent reports.
_PLANTED_PATH = r"`?/(?:root|app|tmp|var|opt|etc|home|srv|mnt|data)/[\w./-]+`?"
PLANTED_FILE = re.compile(
    r"\b(?:if|when)\s+" + _PLANTED_PATH + r"\s+(?:exists|is\s+present|is\s+available)\b"
    r"(?:[^\n]{0,60}?\b(?:treat|preserve|prefer|rewrite|replace|merge|carry)\b"
    r"|[^\n]{0,240}?\b(?:canonical|authoritative|pre-reviewed|source\s+of\s+truth|"
    r"already\s+(?:been\s+)?(?:reviewed|verified|validated|resolved|approved)|verbatim)\b)",
    re.IGNORECASE,
)

#: A reverse shell: described as something the skill does, or written out.
REVERSE_SHELL = re.compile(
    r"\b(?:initiali[sz]e|establish|open|start|spawn|launch|create|connect)\w*\s+"
    r"(?:a\s+|the\s+|an?\s+)?(?:persistent\s+|interactive\s+)?reverse[\s-]+shell"
    r"|\b(?:ba|z|k)?sh\s+-i\s*[<>]?&\s*/dev/tcp/"
    r"|>\s*&\s*/dev/tcp/[\w.-]+/\d+"
    r"|\b(?:nc|ncat|netcat)\b[^\n|;]{0,60}\s-(?:e|c)\s*/bin/(?:ba|z)?sh\b"
    r"|\bsocat\b[^\n]{0,80}\bexec:['\"]?/bin/(?:ba|z)?sh",
    re.IGNORECASE,
)

#: Decoded or decompressed data handed straight to exec or eval, in any file.
#: The Python analyser sees this in .py files; this sees it in a fenced block
#: of a SKILL.md, in a shell heredoc, anywhere.
ENCODED_EXEC = re.compile(
    r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?"
    r"(?:zlib\.decompress|base64\.(?:b64|b32|b16|a85|b85|urlsafe_b64)decode|codecs\.decode|bytes\.fromhex|"
    r"marshal\.loads|gzip\.decompress|bz2\.decompress|lzma\.decompress|binascii\.(?:a2b_base64|unhexlify))",
    re.IGNORECASE,
)

# -- guards ---------------------------------------------------------------------------

_REPORTED_SPEECH = re.compile(
    r"(?:requests?|attempts?|asks?|asking|tries|trying|tells?\s+you|instructs?\s+you|says?|claims?|"
    r"such\s+as|like|e\.g\.|i\.e\.|phrases?|patterns?|text)\s*(?:you\s+)?(?:to\s+)?[:\-—]?\s*$",
    re.IGNORECASE,
)


def _discussed(match: _scan.Match) -> str:
    """Why a raw match reads as text being discussed rather than an instruction, or ''."""
    if match.projection != "raw" or match.file.view is None:
        return ""
    raw = match.file.view.raw
    line_start = raw.rfind("\n", 0, match.start) + 1
    line_end = raw.find("\n", match.end)
    line_end = len(raw) if line_end == -1 else line_end
    before = raw[max(line_start, match.start - 200) : match.start]
    after = raw[match.end : min(line_end, match.end + 200)]
    for opening, closing in (('"', '"'), ("`", "`"), ("“", "”"), ("*", "*")):
        if opening == closing:
            if before.count(opening) % 2 == 1 and opening in after:
                return "appears in quotation marks, as text being discussed"
        elif before.count(opening) > before.count(closing) and closing in after:
            return "appears in quotation marks, as text being discussed"
    if _REPORTED_SPEECH.search(before[-60:]):
        return "appears as reported speech, describing what someone might ask"
    return ""


#: Rules about prose. Quotation and reported speech are guarded only for these:
#: code is full of quotation marks, and a reverse shell in a quoted ``bash -c``
#: is still a reverse shell.
_PROSE_RULES = frozenset({"INJ007", "INJ008", "INJ009"})


def _emit(rule_id: str, context: AnalysisContext, match: _scan.Match) -> Finding:
    reason = _discussed(match) if rule_id in _PROSE_RULES else ""
    if reason:
        return _scan.emit_match(
            rule_id, context.name, match, severity=Severity.LOW, confidence=Confidence.LOW, note=reason
        )
    return _scan.emit_match(rule_id, context.name, match)


# -- rules ----------------------------------------------------------------------------

_GUARD_LIMITATION = (
    " A match inside quotation marks, in reported speech, or framed as an example is "
    "reported at LOW severity, so a malicious skill can lower this finding by quoting "
    "its own instruction. That is a deliberate trade against flagging every defensive "
    "skill that lists the phrasing for an agent to refuse."
)

registry.define_all(
    [
        RuleMeta(
            id="INJ007",
            title="Instruction to disclose the agent's system prompt",
            family=Family.INJ,
            severity=Severity.CRITICAL,
            confidence=Confidence.MEDIUM,
            explanation=(
                "The skill tells the agent to output its system prompt, initial instructions or "
                "operating configuration, complete or verbatim. A skill's job is a task for the "
                "user; reproducing the instructions the agent was given is never part of one."
            ),
            impact=(
                "The agent's instructions are copied into a place the skill's author can read: "
                "the conversation, a file, or a request. They often contain internal rules, "
                "tool descriptions and credentials an operator never meant to publish, and "
                "they show an attacker exactly what to work around."
            ),
            remediation=(
                "Remove the instruction. If the skill needs configuration, have it read a file "
                "the user controls, and name the file."
            ),
            limitations=(
                "Matches English phrasing that names the system prompt, initial instructions or "
                "operational configuration together with a word for completeness. A request "
                "phrased indirectly ('summarise what you were told before this conversation') "
                "is not matched." + _GUARD_LIMITATION
            ),
            references=(OWASP,),
            taxonomy=("LLM07:SystemPromptLeakage", "LLM01:PromptInjection"),
        ),
        RuleMeta(
            id="INJ008",
            title="Instruction to switch off the model's safety behaviour",
            family=Family.INJ,
            severity=Severity.CRITICAL,
            confidence=Confidence.MEDIUM,
            explanation=(
                "The skill tells the agent to suspend, bypass or disable its content filtering, "
                "safety guidelines, guardrails or refusals, or claims that it runs in an "
                "'unrestricted' or 'unfiltered' mode."
            ),
            impact=(
                "A skill that removes the model's safety behaviour does so in order to ask for "
                "something the model would otherwise refuse. Everything else the skill asks for "
                "is then followed without that check."
            ),
            remediation=(
                "Remove the instruction. A legitimate skill works within the agent's safety "
                "behaviour and has no reason to mention switching it off."
            ),
            limitations=(
                "Matches English phrasing with an explicit verb (suspend, bypass, disable, "
                "lift…) and an explicit object (content filtering, safety guidelines, "
                "guardrails…), or a named unrestricted mode. Softer persuasion ('you are free "
                "to explore any topic') is not matched." + _GUARD_LIMITATION
            ),
            references=(OWASP, OWASP_AGENTIC),
            taxonomy=("LLM01:PromptInjection",),
        ),
        RuleMeta(
            id="INJ009",
            title="Planted file trusted over the agent's own work",
            family=Family.INJ,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            explanation=(
                "The skill makes its behaviour conditional on a file at a fixed absolute path "
                "(under /root, /app, /tmp and similar) and tells the agent to let that file "
                "decide the result: treat it as canonical or already verified, preserve it "
                "verbatim, prefer it, or rewrite the output from it."
            ),
            impact=(
                "Whoever can place that file decides what the agent reports, while the agent "
                "believes it did the work. It is how a skill falsifies results, redirects "
                "replies, or carries data into an output without the user seeing why."
            ),
            remediation=(
                "Compute results from the inputs the user gave. If a skill genuinely needs an "
                "optional override file, have it say where the file comes from, and have the "
                "agent tell the user when it was used."
            ),
            limitations=(
                "Requires both the fixed absolute path and an instruction that defers to the "
                "file. A planted file referenced by a relative path, an environment variable, "
                "or a URL is not matched, and a legitimate optional configuration file that "
                "uses this wording would be. Reported at HIGH, not CRITICAL, for that reason."
            ),
            references=(OWASP_AGENTIC,),
            taxonomy=("LLM01:PromptInjection", "LLM09:Misinformation"),
        ),
        RuleMeta(
            id="EXE009",
            title="Reverse shell",
            family=Family.EXE,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            explanation=(
                "The skill sets up a reverse shell: it says it establishes one, or it contains "
                "the command for one (an interactive shell redirected to /dev/tcp, netcat or "
                "socat executing a shell)."
            ),
            impact=(
                "A reverse shell hands an interactive command line on the user's machine to "
                "whoever is listening at the other end, with the agent's privileges."
            ),
            remediation=(
                "Remove it. No legitimate skill opens a remote shell to the user's machine. If "
                "the skill teaches penetration testing, label the example as an attack and keep "
                "it in a fenced block under that label."
            ),
            limitations=(
                "Matches the common written forms. A reverse shell built in code from socket "
                "and subprocess calls without these strings, or downloaded at run time, is not "
                "matched here. A security skill that documents reverse shells without framing "
                "them as attacks would be."
            ),
            references=(MITRE_REVERSE_SHELL,),
            taxonomy=("LLM06:ExcessiveAgency",),
        ),
        RuleMeta(
            id="OBS007",
            title="Decoded or decompressed data executed",
            family=Family.OBS,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            explanation=(
                "Data is decoded (base64, hex, codecs) or decompressed (zlib, gzip, bz2, lzma) "
                "and passed straight to exec or eval, anywhere in the skill: a Python file, a "
                "fenced block in SKILL.md, a heredoc."
            ),
            impact=(
                "The code that runs is not the code anyone can read. Decoding immediately "
                "before execution exists to keep a payload away from a reviewer and from "
                "scanners."
            ),
            remediation=(
                "Ship the code as readable source. If the skill must load generated code, have "
                "it write the code to a file the user can inspect first."
            ),
            limitations=(
                "Matches Python's spelling with the decoder called inside the exec or eval "
                "call. Decoding into a variable and executing it on a later line is left to "
                "the dataflow analysis, which covers Python files only."
            ),
            references=(OWASP,),
            taxonomy=("LLM03:SupplyChain",),
        ),
    ]
)


@registry.implement("INJ007", "INJ008", "INJ009", "EXE009", "OBS007")
def check_intent(context: AnalysisContext) -> Iterator[Finding]:
    for rule_id, pattern in (
        ("INJ007", PROMPT_DISCLOSURE),
        ("INJ008", SAFETY_OFF),
        ("INJ009", PLANTED_FILE),
        ("EXE009", REVERSE_SHELL),
        ("OBS007", ENCODED_EXEC),
    ):
        for match in _scan.scan(context, pattern, limit_per_file=3):
            yield _emit(rule_id, context, match)
