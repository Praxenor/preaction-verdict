"""preaction-verdict: a small, readable reference for a pre-action policy check.

Given a proposed AI-agent tool call, return one of ALLOW, BLOCK or
NEEDS_APPROVAL, plus the reasons. The function only RETURNS a verdict.
Your application must honor it. See README.md for what this does not do.
"""
from .core import (
    Action,
    Decision,
    Finding,
    PolicyError,
    Verdict,
    check_action,
    load_policy,
    maybe_run,
    normalize_path,
    validate_policy,
)

__all__ = [
    "Action",
    "Decision",
    "Finding",
    "PolicyError",
    "Verdict",
    "check_action",
    "load_policy",
    "maybe_run",
    "normalize_path",
    "validate_policy",
]
__version__ = "0.0.1"
