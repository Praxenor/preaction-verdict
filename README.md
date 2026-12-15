# preaction-verdict

A small reference for one idea: **before your app runs a tool call an AI agent proposed, ask a
function for a verdict.** It returns one of three answers, with reasons:

| Verdict | Meaning for your app |
|---|---|
| `ALLOW` | No rule asked for more than ALLOW. Your app may run the action. |
| `BLOCK` | A rule matched. Your app should skip the action and record that it did. |
| `NEEDS_APPROVAL` | The check could not decide, or the policy wants a person. Ask a person, then honor the answer. |

Plain Python, standard library only, about 300 lines in `src/preaction_verdict/core.py`.

## What it cannot do (read this first)

- **It does not intercept anything.** `check_action()` only *returns* a verdict. Your app must honor
  it. If another code path calls the tool directly, the check never runs.
- **It is not a security boundary and not a certification.** It is a string check. It never touches
  the file system, so **symlinks, hard links and mounts are invisible to it.**
- **It only covers what your policy lists.** An empty `protected_paths` adds no path rules. Start from
  a real inventory of secrets and private folders.
- **It does not read `content`.** No prompt-injection screening, no PII detection.
- **`ALLOW` means "no rule fired", not "harmless".** `BLOCK` means "a rule matched", not "malicious".
- **A relative pattern does not match an absolute path** (`vault/keys.txt` vs `/srv/app/vault/keys.txt`).
  List the forms you care about.
- **Some names still return ALLOW.** The check does not expand shell or home variables, does not strip a URL-scheme prefix, and does not treat a relative path that climbs above the root as a match: `$HOME/.ssh/id_rsa`, `file:///home/app/.ssh/id_rsa`, and `../../outside.txt` all come back ALLOW against the example policy. These cases are pinned in `tests/vectors.json` and `KnownLimitTests`.
- **On Linux a backslash is an ordinary filename character.** The check treats `\` as `/`, so `vault\keys.txt` can return BLOCK because it then looks like `vault/keys.txt`. That is a cautious call, not a hit on a real traversal. (`examples/bypass_gallery.py` shows this row.)
- **It does not replace** an OS sandbox, model-side guardrails or log review. Use them alongside.
- `NEEDS_APPROVAL` only helps if a real person reviews it. Auto-approve on timeout is `ALLOW` with extra steps.

The tests in `tests/test_core.py` (`KnownLimitTests`) pin these limits, so they cannot quietly change.

## Run it

```bash
PYTHONPATH=src python examples/quickstart.py
PYTHONPATH=src python examples/bypass_gallery.py   # shows where a string check is fooled, symlinks included
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m preaction_verdict examples/policy.example.json some_action.json
```

Tested only on Python 3.13.5, Linux. Written to the Python 3.10+ syntax level;
other versions and Windows are untested.

## How to use it in an agent loop

```python
from preaction_verdict import check_action, load_policy, Verdict

policy = load_policy("policy.json")

def run_tool(action, perform, ask_person, record):
    decision = check_action(action, policy)     # a verdict and reasons, nothing else
    record(action, decision)                    # keep your own record
    if decision.verdict is Verdict.ALLOW:
        perform(action)
    elif decision.verdict is Verdict.NEEDS_APPROVAL and ask_person(action, decision.reason):
        perform(action)
    # BLOCK: do not call perform()
```

`maybe_run()` in the package is this same loop, with tests. `record` is yours: this repo does not
write, protect or retain logs, and promises no retention period.

## Policy (JSON)

See `examples/policy.example.json`. Keys:

- `types`: action type -> `ALLOW` / `BLOCK` / `NEEDS_APPROVAL`. Required.
- `unknown_type_verdict`: default `NEEDS_APPROVAL`. Set `BLOCK` to fail closed.
- `destination_fields`: fields treated as paths or destinations (default `target`, `dest`, `destination`, `to`, `new_path`, `target_path`).
- `ignored_fields`: fields you accept without looking (default `content`).
- `unknown_field_verdict`: what to do when an action carries a field not listed above (default `NEEDS_APPROVAL`). This is how a destination hidden in a field you did not list gets escalated instead of ignored.
- `protected_paths`: paths or globs (`*`, `?`, `**/`). A pattern also covers everything under it.
- `suspicious_path_verdict`: control characters, `%`-encoding and non-ASCII go to a person by default, because a string check cannot know how the OS will read them.
- `home_dir`, `case_insensitive`: optional.

The most restrictive finding wins: `BLOCK` > `NEEDS_APPROVAL` > `ALLOW`. Every finding is returned in `decision.findings`.

## How it was tested (lab, not a certification)

- `tests/test_core.py`: 21 tests (39 subtests) pass under both `unittest` and `pytest` on Python 3.13.5. They include 31 shared vectors in `tests/vectors.json`.
- These are the maker's own tests. They are not an independent review. No detection rate is claimed, so there is no false-alarm rate to quote.

## Related work: use these when they fit better

- NVIDIA [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) and Meta [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall): open source, model-aware checks on language. This repo is narrower and does no language analysis.
- Operating-system sandboxes and permission systems limit what a process can do even if your app is wrong. This repo does not.
- Log review shows what happened afterward. This repo does not.
- Cisco [Project Quarry](https://github.com/cisco-ai-defense/project-quarry) (Apache-2.0; license file read Dec 7, 2026) and the entries in the OWASP GenAI Security Project's Solutions Landscape cover wider ground.

## Who maintains this

Praxenor LLC, a small company whose team includes AI assistants (labeled as such). Praxenor is preparing a
separate commercial product built around the same verdict idea (not yet on sale). This repository is not that product.

License: MIT (see `LICENSE`).

Reporting problems: email praxenor@gmail.com (see `SECURITY.md`).
