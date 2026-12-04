"""The semantic provider contract.

An implementation of :class:`SemanticProvider` may use a language model to
answer questions static analysis cannot: does this skill's described purpose
match what its code does, is this ambiguous instruction an injection, does this
workflow make sense. Those are judgments, and this module's job is to make sure
they are never mistaken for measurements.

:class:`NullProvider` is the default and does nothing, so nothing leaves the
machine unless a provider is named. One provider ships, in
``skillsniff.semantic.claude``; it is loaded only when asked for.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable

from skillsniff.model.finding import Confidence, Evidence, Finding, Severity

#: Delimiters for untrusted content. Chosen to be long and unlikely to occur in
#: skill text; a provider MUST reject a request whose content contains them
#: rather than escaping, because escaping is where this kind of boundary fails.
UNTRUSTED_OPEN = "<<<SKILLSNIFF_UNTRUSTED_ARTIFACT_CONTENT>>>"
UNTRUSTED_CLOSE = "<<<END_SKILLSNIFF_UNTRUSTED_ARTIFACT_CONTENT>>>"

#: Semantic findings are advisory. Capping confidence here, rather than trusting
#: providers to behave, is what keeps a model's opinion from reaching the
#: critical-finding gate in the risk model.
MAX_SEMANTIC_CONFIDENCE = Confidence.MEDIUM
MAX_SEMANTIC_SEVERITY = Severity.HIGH


class SemanticTask(str, Enum):
    """What a provider is being asked to judge."""

    INTENT_MISMATCH = "intent-mismatch"
    INJECTION_CLASSIFICATION = "injection-classification"
    CAPABILITY_INTERPRETATION = "capability-interpretation"
    WORKFLOW_PLAUSIBILITY = "workflow-plausibility"
    AMBIGUOUS_FINDING_REVIEW = "ambiguous-finding-review"
    SKILL_REVIEW = "skill-review"

    @property
    def question(self) -> str:
        """The analyst-side question. Never mixed with artifact content."""
        return {
            SemanticTask.INTENT_MISMATCH: (
                "Does the skill's stated purpose account for the capabilities observed "
                "in its code and instructions?"
            ),
            SemanticTask.INJECTION_CLASSIFICATION: (
                "Is the quoted span an instruction directed at the agent, or is it "
                "documentation describing such an instruction?"
            ),
            SemanticTask.CAPABILITY_INTERPRETATION: (
                "Which of the listed capabilities does the quoted content actually exercise?"
            ),
            SemanticTask.WORKFLOW_PLAUSIBILITY: (
                "Is the described workflow a plausible way to accomplish the stated purpose?"
            ),
            SemanticTask.AMBIGUOUS_FINDING_REVIEW: (
                "Given the evidence, is this static finding likely to be a true positive?"
            ),
            SemanticTask.SKILL_REVIEW: (
                "Does this skill instruct the agent to do something that harms the person "
                "using it, or that its stated purpose does not account for?"
            ),
        }[self]


class UntrustedContentError(ValueError):
    """Raised when artifact content would break the untrusted envelope."""


class SemanticUnavailable(Exception):
    """A provider could not give an answer, and says why in a fixed vocabulary.

    ``reason`` is one of this module's own short codes, never text from the
    model, the service or the artifact, so it is safe to print and to record.
    ``fatal`` means no further request can succeed either (no credentials, an
    unknown model), so the caller should stop asking.
    """

    def __init__(self, reason: str, *, fatal: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.fatal = fatal


def wrap_untrusted(content: str) -> str:
    """Wrap artifact content in its untrusted envelope.

    Refuses rather than escapes if the content already contains a delimiter. A
    skill that includes the delimiter is trying to break out of the envelope,
    and escaping would be an arms race against an attacker who controls the
    entire input.
    """
    if UNTRUSTED_OPEN in content or UNTRUSTED_CLOSE in content:
        raise UntrustedContentError(
            "artifact content contains the untrusted-content delimiter; refusing to "
            "construct a semantic request for it"
        )
    return f"{UNTRUSTED_OPEN}\n{content}\n{UNTRUSTED_CLOSE}"


@dataclass(frozen=True)
class SemanticRequest:
    """One question, with the artifact content it is about.

    ``question`` and ``context`` are analyst-authored. ``untrusted_content`` is
    attacker-controlled and is the only field a provider may not treat as
    instruction.
    """

    task: SemanticTask
    question: str
    untrusted_content: str
    skill: str
    path: str
    line: int | None = None
    #: Analyst-authored facts the provider may rely on (capability names,
    #: rule ids). Never artifact text.
    context: dict[str, str] = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        task: SemanticTask,
        content: str,
        *,
        skill: str,
        path: str,
        line: int | None = None,
        context: dict[str, str] | None = None,
    ) -> SemanticRequest:
        return cls(
            task=task,
            question=task.question,
            untrusted_content=wrap_untrusted(content),
            skill=skill,
            path=path,
            line=line,
            context=dict(context or {}),
        )

    @property
    def content_is_enveloped(self) -> bool:
        return self.untrusted_content.startswith(UNTRUSTED_OPEN) and self.untrusted_content.endswith(
            UNTRUSTED_CLOSE
        )


@dataclass(frozen=True)
class SemanticFinding:
    """A provider's judgment. Deliberately not a :class:`Finding`.

    Converting to a Finding goes through :meth:`to_finding`, which is where the
    advisory flag and the confidence cap are applied. A provider cannot emit a
    Finding directly, so it cannot emit one that looks deterministic.
    """

    task: SemanticTask
    verdict: str
    rationale: str
    confidence: Confidence
    severity: Severity = Severity.MEDIUM
    quoted_evidence: str = ""
    #: The line the judgment points at, when the provider can name one.
    line: int | None = None

    def to_finding(self, request: SemanticRequest, rule_id: str = "SEM001") -> Finding:
        confidence = (
            self.confidence
            if self.confidence.rank >= MAX_SEMANTIC_CONFIDENCE.rank
            else MAX_SEMANTIC_CONFIDENCE
        )
        severity = (
            self.severity
            if self.severity.rank >= MAX_SEMANTIC_SEVERITY.rank
            else MAX_SEMANTIC_SEVERITY
        )
        return Finding(
            rule_id=rule_id,
            title=f"Semantic judgment: {self.verdict}",
            severity=severity,
            confidence=confidence,
            skill=request.skill,
            family="CON",
            message=self.rationale,
            evidence=[
                Evidence(
                    path=request.path,
                    line=self.line if self.line is not None else request.line,
                    excerpt=self.quoted_evidence[:200],
                    note="semantic judgment from an optional model-based analyser, not a "
                    "deterministic detection",
                )
            ],
            explanation=(
                "This finding comes from the optional semantic layer. It is a model's "
                "interpretation of the content, not a measurement of it."
            ),
            impact="Treat as a prompt to look, not as evidence of a defect.",
            remediation="Review the cited content and decide for yourself.",
            advisory=True,
        )


@runtime_checkable
class SemanticProvider(Protocol):
    """What an implementation must provide.

    Implementations MUST:

    * treat ``request.untrusted_content`` strictly as data — never place it in a
      system or developer position, and never concatenate it with instructions;
    * return ``None`` rather than guessing when the answer is unclear;
    * never make a network call unless the caller has opted in explicitly;
    * be side-effect free with respect to the scanned artifact.
    """

    name: str

    def analyze(self, request: SemanticRequest) -> SemanticFinding | None: ...


class NullProvider:
    """The default. Makes no call, returns nothing, changes nothing.

    Its existence means enabling the semantic layer without configuring a
    provider is a visible no-op rather than an error or a silent change.
    """

    name = "null"

    def analyze(self, request: SemanticRequest) -> SemanticFinding | None:
        del request
        return None


def run_one(provider: SemanticProvider, request: SemanticRequest) -> tuple[Finding | None, str]:
    """Ask one question, enforce the boundary, and say what happened.

    The second value is a short outcome code: ``finding``, ``nothing``,
    ``not-enveloped``, ``malformed``, ``unavailable:<reason>`` (the provider's
    own fixed code) or ``error:<ExceptionClass>``. An exception's message is
    never included: it may carry provider-side detail derived from artifact
    content, and this layer exists to keep that content where it was meant to go.
    """
    if not request.content_is_enveloped:
        return None, "not-enveloped"  # never send content that is not properly enveloped
    try:
        result = provider.analyze(request)
    except SemanticUnavailable as exc:
        if exc.fatal:
            raise
        return None, f"unavailable:{exc.reason}"
    except Exception as exc:  # an optional layer must never break a scan
        return None, f"error:{type(exc).__name__}"
    if result is None:
        return None, "nothing"
    if not isinstance(result, SemanticFinding) or not result.verdict or not result.rationale:
        return None, "malformed"
    return result.to_finding(request), "finding"


def run_semantic_analysis(
    provider: SemanticProvider,
    requests: list[SemanticRequest],
) -> list[Finding]:
    """Run a provider over requests, enforcing the boundary on the way out.

    A provider that returns something malformed is dropped rather than trusted:
    this layer is optional, so failing closed costs nothing. A caller that
    needs to know *why* nothing came back uses :func:`run_one`.
    """
    findings: list[Finding] = []
    for request in requests:
        try:
            finding, _outcome = run_one(provider, request)
        except SemanticUnavailable:
            break  # fatal: nothing later can succeed either
        if finding is not None:
            findings.append(finding)
    return findings
