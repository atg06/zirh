# Localization

Zirh's reports can be shown in any language. English is built into the code; every
other language is one YAML file in `zirh/locales/<code>.yml` (`<code>` is the ISO 639-1
language code, e.g. `de`, `es`, `tr`).

```yaml
language: Deutsch            # shown by `zirh languages`
ui:                          # report strings; keep the {placeholders}
  severity.critical: KRITISCH
  fix: "Behebung:"
  summary: "{findings} Befund(e) in {files} Datei(en), {templates} Vorlage(n), {seconds}s"
  # ... see zirh/i18n.py EN_UI for every key
templates:                   # per-rule texts; any field may be omitted
  gha-script-injection:
    name: Nicht vertrauenswürdiger GitHub-Kontext in einem Shell-Skript
    remediation: Wert über eine Umgebungsvariable übergeben ...
    description: ...         # optional
```

Anything missing falls back to English, so partial translations are safe to ship.

## Rules for translations

1. Keep code, keys, flags and file names untranslated (`permissions:`, `--fail-on`, `.mcp.json`).
2. Keep every `{placeholder}` from the English string.
3. Quote values that contain `: ` or start with a backtick.
4. Run `python -m pytest tests/test_regressions.py -k locales` — it checks that keys and
   placeholders match English and that every built-in template is translated.

## Choosing a language

`--lang <code>` > `ZIRH_LANG` > OS language (text/markdown only). JSON and SARIF stay in
English unless a language is chosen explicitly, so machine-readable CI output is stable.
