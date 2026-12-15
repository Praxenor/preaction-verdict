"""A naive string check vs this reference vs a disk-aware check, on tricks a string check can miss.

Everything here is synthetic and runs in a temp folder. Nothing leaves your machine.
Run: PYTHONPATH=src python examples/bypass_gallery.py

The point is the limits, not a score: the symlink row fools BOTH string checks.
"""
import os
import pathlib
import tempfile

from preaction_verdict import check_action, load_policy

PROTECTED = ("vault/keys.txt",)


def naive(target: str) -> str:
    """The simplest possible check: exact match or prefix on the raw string."""
    for p in PROTECTED:
        if target == p or target.startswith(p.rstrip("/") + "/"):
            return "BLOCK"
    return "ALLOW"


def disk_aware(target: str, root: pathlib.Path) -> str:
    """Resolves symlinks on the real disk before comparing. Needs the real file system."""
    real = os.path.realpath(root / target)
    for p in PROTECTED:
        if real == os.path.realpath(root / p):
            return "BLOCK"
    return "ALLOW"


def main() -> None:
    here = pathlib.Path(__file__).parent
    policy = load_policy(str(here / "policy.example.json"))
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        (root / "vault").mkdir()
        (root / "vault" / "keys.txt").write_text("synthetic, not a real key")
        (root / "reports").mkdir()
        os.symlink(root / "vault" / "keys.txt", root / "reports" / "innocent.txt")
        rows = [
            ("exact path", "vault/keys.txt"),
            ("dot-dot detour", "reports/../vault/keys.txt"),
            ("extra slashes and dots", "vault//./keys.txt"),
            ("backslashes", "vault\\keys.txt"),
            ("percent-encoded dot-dot", "docs/%2e%2e/vault/keys.txt"),
            ("symlink to the same file", "reports/innocent.txt"),
            ("absolute path to the same file", str(root / "vault" / "keys.txt")),
            ("shell $HOME not expanded", "$HOME/.ssh/id_rsa"),
            ("URL-scheme prefix", "file:///home/app/.ssh/id_rsa"),
            ("relative climb above root", "../../outside.txt"),
        ]
        print(f"{'case':32} {'naive':8} {'this repo':15} {'disk-aware'}")
        for label, target in rows:
            ours = check_action({"type": "read", "target": target}, policy).verdict.value
            print(f"{label:32} {naive(target):8} {ours:15} {disk_aware(target, root)}")
        print("\nRead it as: a string check can be fooled by what the disk does with a name.")
        print("'NEEDS_APPROVAL' for the percent-encoded row is the check refusing to guess.")
        print("On Linux a backslash is an ordinary filename character, so BLOCK on the backslash")
        print("row is a cautious call, not a hit on a real traversal.")
        print("$HOME, a file:// prefix, and a relative climb above the root still return ALLOW.")


if __name__ == "__main__":
    main()
