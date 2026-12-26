# Engineering instructions

## Architecture

- Keep the layered separation: domain without infrastructure, adapters for external
  integrations and services for orchestration.
- Dependencies must point towards the domain; the domain does not import SQLite,
  subprocess, HTTP or LLM providers.
- The only entry point is `python -m hawksift.cli`; do not reintroduce compatibility
  facades outside the `hawksift` package.

## Security

- Validate every IP with `ipaddress` or Pydantic before running actions.
- Run system commands with argument lists and `shell=False`; never interpolate commands
  into a shell.
- Do not log secrets, API keys or sensitive data.
- Automatic blocking must stay opt-in and infrastructure failures must be explicit and
  logged.

## Quality and style

- Use Python 3.10+ with type hints and Pydantic for external contracts.
- Keep Ruff and Mypy free of new errors and add tests for every new behavior.
- Prefer small functions, descriptive English names and surgical changes.
- Run `python scripts/check.py` before delivering changes.
