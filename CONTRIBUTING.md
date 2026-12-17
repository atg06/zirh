# Contributing to Zirh

Thanks for helping! The most valuable contributions are **new templates** and **fixes for
false positives/negatives** found in real repositories.

## Setup

```bash
git clone https://github.com/atg06/zirh && cd zirh
python -m pip install -e ".[dev]"
python -m pytest -q
zirh templates validate
```

## Adding a template

1. Pick the area folder under `zirh/templates/` and name the file `<id>.yml`.
2. Follow [docs/TEMPLATES.md](docs/TEMPLATES.md). Every template needs a primary-source
   reference, a remediation, and at least one `match` and one `no-match` inline test.
3. Run `zirh templates validate` and `python -m pytest -q`.
4. Run the template against a few real repositories and mention the false-positive rate
   in your pull request.
5. Regenerate the catalog: `python scripts/gen_rules_doc.py`.

## Rules for rules

* Templates are data only — no network access, no code execution.
* No exploit payloads: test fixtures demonstrate the misconfiguration, nothing more.
* No real secrets, not even revoked ones. Use `\xNN` escapes for secret-shaped fixtures.
* Prefer precision over recall: a noisy rule gets disabled and protects nobody.

## Engine changes

Keep the engine dependency-free beyond PyYAML, keep it fast (a 20k-file repository should
scan in seconds), and add tests for every behaviour change. Security-relevant changes
(parsing, file system access, output rendering) need a test with hostile input.
