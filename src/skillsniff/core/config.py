"""Configuration loading.

Precedence, highest first: command-line flags, then the config file, then
built-in defaults. A config file is discovered by walking up from the scan
target to the filesystem root, so a repository-level ``.skillsniff.toml``
applies to every skill inside it without being passed on every invocation.

Unknown keys are an error rather than a warning. A silently-ignored
``severity_threshold`` typo in a CI config is a gate that has quietly stopped
gating, which is the worst possible failure for this kind of tool.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from skillsniff.core.errors import ConfigError
from skillsniff.core.fs import DEFAULT_EXCLUDES
from skillsniff.core.limits import Limits
from skillsniff.model.finding import Severity

CONFIG_FILENAMES = (".skillsniff.toml", "skillsniff.toml")
PYPROJECT = "pyproject.toml"


@dataclass
class Config:
    """Resolved settings for one run."""

    #: Rule ids or family prefixes to run. Empty means "everything enabled".
    select: tuple[str, ...] = ()
    #: Rule ids or family prefixes to suppress.
    ignore: tuple[str, ...] = ()
    #: The severity at which a run fails, *when gating is requested at all*.
    fail_on: Severity = Severity.HIGH
    #: Whether findings fail the run. **Default off, deliberately.**
    #:
    #: Measured recall against externally-authored malicious skills is 0.32
    #: (docs/EXTERNAL_VALIDATION.md): roughly two in three known-malicious
    #: samples are not blocked. A tool that exits non-zero by default invites
    #: the reading "it passed, so the skill is safe", and that reading is not
    #: supported by the evidence. Gating is therefore opt-in — pass --fail-on,
    #: set fail_on in a config file, or use --strict — and a bare run reports
    #: without judging. False positives are rare (0/20 on anthropics/skills),
    #: so a finding is worth acting on; the absence of one means little.
    gate: bool = False
    #: Findings below this are hidden from human output entirely.
    min_severity: Severity = Severity.INFO
    exclude: tuple[str, ...] = DEFAULT_EXCLUDES
    limits: Limits = field(default_factory=Limits)
    #: Opt-in layers. Both default off: static analysis must stand alone.
    enable_semantic: bool = False
    enable_network: bool = False
    expand_archives: bool = True
    #: Treat every finding at or above ``fail_on`` as fatal, and warnings too.
    strict: bool = False
    baseline: Path | None = None
    policy: Path | None = None
    source: Path | None = None

    def is_enabled(self, rule_id: str) -> bool:
        """Whether ``rule_id`` should run, honouring select/ignore prefixes."""
        rule_id = rule_id.upper()
        if self.ignore and _matches(rule_id, self.ignore):
            return False
        if self.select:
            return _matches(rule_id, self.select)
        return True


def _matches(rule_id: str, patterns: tuple[str, ...]) -> bool:
    return any(rule_id == p.upper() or rule_id.startswith(p.upper()) for p in patterns)


_SEVERITY_KEYS = {"fail_on", "min_severity"}
_PATH_KEYS = {"baseline", "policy"}
_TUPLE_KEYS = {"select", "ignore", "exclude"}
_LIMIT_FIELDS = {f.name for f in fields(Limits)}


def _coerce(key: str, value: Any) -> Any:
    if key in _SEVERITY_KEYS:
        if not isinstance(value, str):
            raise ConfigError(f"{key} must be a severity name, got {type(value).__name__}")
        try:
            return Severity.parse(value)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    if key in _TUPLE_KEYS:
        if isinstance(value, str):
            return (value,)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{key} must be a list of strings")
        return tuple(value)
    if key in _PATH_KEYS:
        return Path(str(value))
    return value


def from_mapping(data: dict[str, Any], source: Path | None = None) -> Config:
    """Build a :class:`Config` from a parsed mapping, rejecting unknown keys."""
    known = {f.name for f in fields(Config)} - {"limits", "source"}
    kwargs: dict[str, Any] = {}
    limit_kwargs: dict[str, Any] = {}

    for key, value in data.items():
        normalised = key.replace("-", "_")
        if normalised == "limits":
            if not isinstance(value, dict):
                raise ConfigError("[limits] must be a table")
            for limit_key, limit_value in value.items():
                limit_name = limit_key.replace("-", "_")
                if limit_name not in _LIMIT_FIELDS:
                    valid = ", ".join(sorted(_LIMIT_FIELDS))
                    raise ConfigError(f"unknown limit {limit_key!r}; valid limits: {valid}")
                limit_kwargs[limit_name] = limit_value
            continue
        if normalised not in known:
            valid = ", ".join(sorted(known))
            raise ConfigError(f"unknown configuration key {key!r}; valid keys: {valid}")
        kwargs[normalised] = _coerce(normalised, value)

    # Naming fail_on in a config file is a request to gate on it.
    if "fail_on" in kwargs or "strict" in kwargs:
        kwargs.setdefault("gate", True)
    config = Config(**kwargs, source=source)
    if limit_kwargs:
        config.limits = Limits(**{**_limits_as_dict(config.limits), **limit_kwargs})
    return config


def _limits_as_dict(limits: Limits) -> dict[str, Any]:
    return {f.name: getattr(limits, f.name) for f in fields(Limits)}


def load_file(path: Path) -> Config:
    """Load a config file. Supports both a standalone file and pyproject.toml."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc

    if path.name == PYPROJECT:
        section = parsed.get("tool", {}).get("skillsniff")
        if not isinstance(section, dict):
            return Config(source=None)
        return from_mapping(section, path)

    section = parsed.get("skillsniff", parsed)
    if not isinstance(section, dict):
        raise ConfigError(f"{path}: expected a [skillsniff] table")
    return from_mapping(section, path)


#: The names a skill's entry file may take; a directory holding one is a skill.
_SKILL_ENTRY_NAMES = ("SKILL.md", "skill.md", "Skill.md")


def _is_skill(directory: Path) -> bool:
    return any((directory / name).is_file() for name in _SKILL_ENTRY_NAMES)


def _config_in(directory: Path) -> Path | None:
    for name in CONFIG_FILENAMES:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    pyproject = directory / PYPROJECT
    if pyproject.is_file():
        try:
            if load_file(pyproject).source is not None:
                return pyproject
        except ConfigError:
            return pyproject  # it tries to configure this tool; let the caller see it fail or be ignored
    return None


def discover(start: Path, *, cwd: Path | None = None, ignored: list[Path] | None = None) -> Config:
    """Find the configuration that applies to a scan of ``start``; defaults if none.

    **What is being scanned never configures its own scan.** A skill that
    ships ``.skillsniff.toml`` with ``ignore = ["EXE", "EXF", ...]`` used to
    turn its own BLOCK into CLEAR, because discovery began inside the scan
    target. Configuration is now read only from where the person running the
    tool stands, or from above what they pointed it at:

    * never from a directory that is a skill, or is inside one;
    * from the target directory itself only when that is the working directory
      or above it — pointing the tool at a directory is not trusting it;
    * otherwise from the target's ancestors, nearest first, as before.

    A configuration file passed over for either reason is appended to
    ``ignored`` so the caller can say so; ``--config`` names one explicitly.
    """
    current = start if start.is_dir() else start.parent
    current = current.resolve(strict=False)
    here = (cwd or Path.cwd()).resolve(strict=False)
    walk = (current, *current.parents)

    # Everything from the target up to the highest directory that is a skill
    # is part of an artifact.
    in_artifact = -1
    for index, directory in enumerate(walk):
        if _is_skill(directory):
            in_artifact = index

    for index, directory in enumerate(walk):
        candidate = _config_in(directory)
        if candidate is None:
            continue
        standing_in_it = directory == here or directory in here.parents
        trusted = index > in_artifact and (index > 0 or standing_in_it)
        if not trusted:
            if ignored is not None:
                ignored.append(candidate)
            continue
        return load_file(candidate)
    return Config()
