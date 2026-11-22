"""Run the optional model review over a finished scan.

Static analysis has already produced its result by the time this runs, and
nothing here can take a finding away: the review can add an advisory finding
to a skill, or record that the skill was *not* reviewed and why. A skill the
model could not or would not read is never left looking as though it passed.

Only the skill's entry file is reviewed, one request per skill. That is a
deliberate limit: it bounds what is sent and what it costs, and the entry file
is the text an agent reads as instruction.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from skillsniff.model.finding import sort_findings
from skillsniff.model.result import ScanResult, SkillResult, assess
from skillsniff.model.skill import find_entry
from skillsniff.semantic.claude import number_lines
from skillsniff.semantic.provider import (
    SemanticProvider,
    SemanticRequest,
    SemanticTask,
    SemanticUnavailable,
    UntrustedContentError,
    run_one,
)

#: What each outcome means, in words fit for a report. Keys are this layer's
#: own codes; nothing here is text from a model or from a skill.
REASONS = {
    "sdk-not-installed": "the Anthropic SDK is not installed (pip install 'skillsniff[semantic]')",
    "no-credentials": "no API credentials were found (set ANTHROPIC_API_KEY)",
    "sdk-incompatible": "the installed Anthropic SDK does not accept this request (upgrade it)",
    "not-authorised": "the API did not accept the credentials",
    "unknown-model": "the API does not know the configured model",
    "bad-effort-setting": "the effort setting is not one the API accepts",
    "too-large": "the file is too large to send, and is never truncated",
    "declined-by-safety-filter": "the model's safety filter declined to read it",
    "reply-truncated": "the model's reply was cut off",
    "reply-malformed": "the model's reply was not in the required form",
    "rate-limited": "the API's rate limit was reached",
    "service-error": "the API reported a server error",
    "request-rejected": "the API rejected the request",
    "network": "the API could not be reached",
    "contains-the-delimiter": "the file contains this tool's own content delimiter",
    "contains-a-credential": "the scan found what looks like a credential in the file, so it was not sent",
    "unreadable": "the entry file could not be read",
    "not-attempted": "the review stopped before reaching it",
    "provider-failed": "the provider failed",
}
GAP_REASON = "semantic-not-reviewed"
#: Rules whose finding in a file means that file is not sent anywhere.
CREDENTIAL_RULES = frozenset({"CRE002"})


class _Withheld(Exception):
    """The file is deliberately not sent."""


@dataclass
class ReviewNote:
    """What the review did for one skill."""

    skill: str
    #: ``finding``, ``nothing`` or ``not-reviewed``.
    outcome: str
    reason: str = ""

    @property
    def explanation(self) -> str:
        return REASONS.get(self.reason, REASONS["provider-failed"]) if self.reason else ""


def _context(skill: SkillResult) -> dict[str, str]:
    """Analyst-authored facts only: names from this tool's own vocabularies.

    The capabilities sent are the evidenced ones, not the ones the skill's own
    description claims: a claim is the author's word, and this is labelled as
    what analysis observed.
    """
    observed = sorted(capability.value for capability in skill.capabilities.actual)
    return {
        "capabilities observed by static analysis": ", ".join(observed) or "none",
        "static verdict": skill.risk.verdict.value,
    }


def _holds_a_credential(skill: SkillResult, relative: str) -> bool:
    """Whether static analysis found a credential in the file about to be sent.

    This is only as good as the rule behind it: a secret that rule does not
    recognise is sent with the rest of the file.
    """
    return any(
        finding.rule_id in CREDENTIAL_RULES and any(evidence.path == relative for evidence in finding.evidence)
        for finding in skill.findings
    )


def _record_gap(skill: SkillResult, path: str, reason: str) -> None:
    # A reason this layer does not know is reported as a failure, never echoed.
    detail = REASONS.get(reason, REASONS["provider-failed"])
    skill.coverage.gaps.append({"path": path, "reason": GAP_REASON, "detail": detail})


def mark_unreviewed(result: ScanResult, reason: str) -> list[ReviewNote]:
    """Record that no skill in ``result`` was reviewed, and why.

    For a review that was asked for and could not start. It was still asked
    for, so its absence is recorded against every skill, not just printed.
    """
    notes: list[ReviewNote] = []
    for skill in result.skills:
        entry = find_entry(Path(skill.path))
        _record_gap(skill, entry.name if entry is not None else "SKILL.md", reason)
        notes.append(ReviewNote(skill.name, "not-reviewed", reason))
    return notes


def review_scan(result: ScanResult, provider: SemanticProvider) -> list[ReviewNote]:
    """Review every skill in ``result`` in place, and say what happened to each."""
    notes: list[ReviewNote] = []
    stopped = ""
    for skill in result.skills:
        entry = find_entry(Path(skill.path))
        relative = entry.name if entry is not None else "SKILL.md"
        if stopped:
            _record_gap(skill, relative, "not-attempted")
            notes.append(ReviewNote(skill.name, "not-reviewed", "not-attempted"))
            continue
        reason = ""
        finding = None
        try:
            if entry is None:
                raise OSError("no entry file")
            if _holds_a_credential(skill, relative):
                raise _Withheld
            text = entry.read_text(encoding="utf-8", errors="replace")
            request = SemanticRequest.build(
                SemanticTask.SKILL_REVIEW, number_lines(text),
                skill=Path(skill.path).name, path=relative, context=_context(skill),
            )
        except OSError:
            reason = "unreadable"
        except _Withheld:
            reason = "contains-a-credential"
        except UntrustedContentError:
            reason = "contains-the-delimiter"
        else:
            try:
                finding, outcome = run_one(provider, request)
            except SemanticUnavailable as exc:  # fatal: no later request can succeed
                reason = stopped = exc.reason
            else:
                if outcome.startswith("unavailable:"):
                    reason = outcome.split(":", 1)[1]
                elif outcome not in ("finding", "nothing"):
                    reason = "provider-failed"
        if reason:
            _record_gap(skill, relative, reason)
            notes.append(ReviewNote(skill.name, "not-reviewed", reason))
        elif finding is not None:
            skill.findings = sort_findings([*skill.findings, finding])
            skill.risk = assess(skill.findings, skill.coverage)
            notes.append(ReviewNote(skill.name, "finding"))
        else:
            notes.append(ReviewNote(skill.name, "nothing"))
    return notes
