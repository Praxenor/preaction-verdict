"""CLI: python -m preaction_verdict POLICY.json ACTION.json  (prints a JSON decision)."""
import json
import sys

from .core import check_action, load_policy


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m preaction_verdict POLICY.json ACTION.json", file=sys.stderr)
        return 2
    policy = load_policy(argv[1])
    with open(argv[2], "r", encoding="utf-8") as fh:
        action = json.load(fh)
    print(json.dumps(check_action(action, policy).to_dict(), indent=2))
    return 0  # exit code is 0 for every verdict; read the JSON.


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
