# Contributing

Thanks for helping improve Secret Age Auditor.

## Local setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m unittest discover -s tests
```

## Project rules

- Keep runtime dependencies at zero unless there is a strong security or maintenance reason.
- Do not add real secret values to tests, examples, screenshots, or fixtures.
- Prefer metadata fields such as `id`, `kind`, `owner`, `system`, `created_on`, and `expires_on`.
- Add tests for parser, rules, report rendering, and CLI behavior when changing public behavior.
- Keep generated reports out of commits unless they are intentional examples.

## Security notes

This tool is designed to process secret metadata only. Reports should never include passwords, tokens, private keys, certificate private material, or API key values.
