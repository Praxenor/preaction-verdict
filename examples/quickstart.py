"""Run: PYTHONPATH=src python examples/quickstart.py"""
import json
import pathlib

from preaction_verdict import check_action, load_policy

here = pathlib.Path(__file__).parent
policy = load_policy(str(here / "policy.example.json"))
for item in json.loads((here / "sample_actions.json").read_text()):
    d = check_action(item["action"], policy)
    print(f"{d.verdict.value:15} {item['label']}\n{'':15} -> {d.reason}")
