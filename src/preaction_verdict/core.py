"""Core of preaction-verdict. Standard library only. Python 3.10+.

Design rules (kept deliberately small so it can be read in one sitting):
  * Input is a structured action (a dict), never free text.
  * Every rule that fires adds a Finding. The final verdict is the most
    restrictive one: BLOCK > NEEDS_APPROVAL > ALLOW.
  * Anything the check does not understand goes to a person
    (NEEDS_APPROVAL by default). It never silently falls through to ALLOW.
  * It is string-based. It does not touch the file system, so it cannot
    resolve symlinks, hard links or mounts. That is a documented limit.
"""
from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping


class Verdict(str, enum.Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"


_RANK = {Verdict.ALLOW: 0, Verdict.NEEDS_APPROVAL: 1, Verdict.BLOCK: 2}


class PolicyError(ValueError):
    """The policy document is malformed. Raised at load time, never at check time."""


@dataclass(frozen=True)
class Finding:
    rule: str
    verdict: Verdict
    reason: str


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    reason: str
    findings: tuple[Finding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "reason": self.reason,
            "findings": [
                {"rule": f.rule, "verdict": f.verdict.value, "reason": f.reason}
                for f in self.findings
            ],
        }


@dataclass(frozen=True)
class Action:
    """A proposed tool call. `raw` keeps every field the caller supplied."""

    type: Any
    raw: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Any) -> "Action":
        if not isinstance(d, Mapping):
            raise TypeError("action must be a mapping")
        return cls(type=d.get("type"), raw=dict(d))


DEFAULT_DESTINATION_FIELDS = ("target", "dest", "destination", "to", "new_path", "target_path")


def validate_policy(p: Any) -> dict[str, Any]:
    """Check shape, fill defaults, return a new dict. Raises PolicyError."""
    if not isinstance(p, Mapping):
        raise PolicyError("policy must be an object")
    allowed_keys = {
        "types", "unknown_type_verdict", "destination_fields", "ignored_fields",
        "unknown_field_verdict", "protected_paths", "home_dir", "case_insensitive",
        "suspicious_path_verdict",
    }
    extra = set(p) - allowed_keys - {"_comment", "name"}
    if extra:
        raise PolicyError(f"unknown policy keys: {sorted(extra)}")

    def verdict_of(value: Any, where: str) -> Verdict:
        try:
            return Verdict(value)
        except ValueError:
            raise PolicyError(f"{where}: must be one of ALLOW, BLOCK, NEEDS_APPROVAL") from None

    types = p.get("types")
    if not isinstance(types, Mapping) or not types:
        raise PolicyError("types: must be a non-empty object of action type -> verdict")
    out: dict[str, Any] = {
        "types": {str(k): verdict_of(v, f"types.{k}") for k, v in types.items()},
        "unknown_type_verdict": verdict_of(p.get("unknown_type_verdict", "NEEDS_APPROVAL"), "unknown_type_verdict"),
        "unknown_field_verdict": verdict_of(p.get("unknown_field_verdict", "NEEDS_APPROVAL"), "unknown_field_verdict"),
        "suspicious_path_verdict": verdict_of(p.get("suspicious_path_verdict", "NEEDS_APPROVAL"), "suspicious_path_verdict"),
    }
    for key, default in (("destination_fields", DEFAULT_DESTINATION_FIELDS), ("ignored_fields", ("content",)), ("protected_paths", ())):
        v = p.get(key, list(default))
        if not isinstance(v, (list, tuple)) or not all(isinstance(x, str) for x in v):
            raise PolicyError(f"{key}: must be a list of strings")
        out[key] = list(v)
    home = p.get("home_dir", "")
    if not isinstance(home, str):
        raise PolicyError("home_dir: must be a string")
    out["home_dir"] = home
    ci = p.get("case_insensitive", False)
    if not isinstance(ci, bool):
        raise PolicyError("case_insensitive: must be true or false")
    out["case_insensitive"] = ci
    return out


def load_policy(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return validate_policy(json.load(fh))


# ---------------------------------------------------------------- paths

_SUSPICIOUS = re.compile(r"[\x00-\x1f\x7f]|%|[^\x00-\x7f]")


def is_suspicious_path(s: str) -> bool:
    """True for control characters, percent-encoding or non-ASCII text.

    A string check cannot tell what the OS will do with these, so they are
    sent to a person instead of being guessed at.
    """
    return bool(_SUSPICIOUS.search(s))


def normalize_path(s: str, home_dir: str = "", case_insensitive: bool = False) -> str:
    s = s.strip().replace("\\", "/")
    if home_dir and (s == "~" or s.startswith("~/")):
        s = home_dir.rstrip("/") + s[1:]
    absolute = s.startswith("/")
    parts: list[str] = []
    for seg in s.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append("..")
            continue
        parts.append(seg)
    out = ("/" if absolute else "") + "/".join(parts)
    return out.lower() if case_insensitive else out


def _glob_regex(pattern: str) -> "re.Pattern[str]":
    i, n, buf = 0, len(pattern), []
    while i < n:
        c = pattern[i]
        if pattern.startswith("**/", i):
            buf.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            buf.append(".*")
            i += 2
        elif c == "*":
            buf.append("[^/]*")
            i += 1
        elif c == "?":
            buf.append("[^/]")
            i += 1
        else:
            buf.append(re.escape(c))
            i += 1
    return re.compile("".join(buf))


def _matches(path: str, pattern: str) -> bool:
    """A pattern matches a path, or any parent folder of that path."""
    if not any(ch in pattern for ch in "*?"):
        return path == pattern or path.startswith(pattern.rstrip("/") + "/")
    rx = _glob_regex(pattern)
    comps = path.split("/")
    start = 1 if path.startswith("/") else 0
    for end in range(start + 1, len(comps) + 1):
        prefix = "/".join(comps[:end])
        if path.startswith("/") and not prefix.startswith("/"):
            prefix = "/" + prefix
        if rx.fullmatch(prefix):
            return True
    return False


# ---------------------------------------------------------------- check

def check_action(action: Any, policy: Mapping[str, Any]) -> Decision:
    """Return a Decision for one proposed action. Never raises on bad actions."""
    pol = validate_policy(policy)
    findings: list[Finding] = []

    def add(rule: str, verdict: Verdict, reason: str) -> None:
        findings.append(Finding(rule, verdict, reason))

    if not isinstance(action, Mapping):
        add("shape", Verdict.NEEDS_APPROVAL, "action is not a structured object")
        return _decide(findings)

    atype = action.get("type")
    if not isinstance(atype, str) or not atype:
        add("type.missing", Verdict.NEEDS_APPROVAL, "action has no usable type")
    elif atype not in pol["types"]:
        add("type.unknown", pol["unknown_type_verdict"], f"unknown action type '{atype}'")
    else:
        base = pol["types"][atype]
        add("type.default", base, f"type '{atype}' is set to {base.value} by the policy")

    known = set(pol["destination_fields"]) | set(pol["ignored_fields"]) | {"type"}
    odd = sorted(k for k in action if k not in known)
    if odd:
        add("field.unrecognized", pol["unknown_field_verdict"],
            "fields the policy does not list: " + ", ".join(str(k) for k in odd))

    for fname in pol["destination_fields"]:
        if fname not in action:
            continue
        val = action[fname]
        if not isinstance(val, str):
            add("path.shape", Verdict.NEEDS_APPROVAL, f"'{fname}' is not a string")
            continue
        if is_suspicious_path(val):
            add("path.suspicious", pol["suspicious_path_verdict"],
                f"'{fname}' has control, percent-encoded or non-ASCII characters")
        norm = normalize_path(val, pol["home_dir"], pol["case_insensitive"])
        for pat in pol["protected_paths"]:
            npat = normalize_path(pat, pol["home_dir"], pol["case_insensitive"])
            if _matches(norm, npat):
                add("path.protected", Verdict.BLOCK, f"'{fname}' matches protected path '{pat}'")
                break

    return _decide(findings)


def _decide(findings: list[Finding]) -> Decision:
    if not findings:
        return Decision(Verdict.ALLOW, "no matching rule", ())
    top = max(findings, key=lambda f: _RANK[f.verdict]).verdict
    if top is Verdict.ALLOW:
        return Decision(Verdict.ALLOW, "no rule asked for more than ALLOW", tuple(findings))
    reasons = [f.reason for f in findings if f.verdict is top]
    return Decision(top, "; ".join(reasons), tuple(findings))


# ---------------------------------------------------------------- app side

def maybe_run(
    action: Mapping[str, Any],
    policy: Mapping[str, Any],
    perform: Callable[[Mapping[str, Any]], Any],
    ask_human: Callable[[Mapping[str, Any], str], bool],
    record: Callable[[Mapping[str, Any], Decision], None],
) -> Decision:
    """The part that matters: the APP honors the verdict.

    This helper is an example of honoring it. If some other code path calls
    the tool directly, none of this runs.
    """
    decision = check_action(action, policy)
    record(action, decision)
    if decision.verdict is Verdict.ALLOW:
        perform(action)
    elif decision.verdict is Verdict.NEEDS_APPROVAL:
        if ask_human(action, decision.reason):
            perform(action)
    # BLOCK: perform() is not called.
    return decision
