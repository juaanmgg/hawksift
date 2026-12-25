---
name: prepare-release
description: Prepare a new HawkSift version (version number, CHANGELOG, README and checks) up to a PR ready for review; it does not tag or publish.
---

# Prepare a release

Use it when Juan asks to "prepare 0.X.Y" or to close a roadmap version. It ends in a PR
ready for review. It does **not** create the tag or the GitHub release, nor publish
anything: Juan does that after the merge.

## Steps

1. **Pick the number** with semantic versioning while we are on 0.x:
   - Breaking change (removed flag, default that changes behavior, DB format) → bump the
     minor (0.2.x → 0.3.0).
   - Only compatible features → minor; only fixes → patch.
   - If in doubt, ask before going on: the number is Juan's call.
2. **Version in a single place:** `version = "…"` in `pyproject.toml`, then `uv lock` (CI
   fails if `uv.lock` does not match). Search with
   `grep -rn '0\.[0-9]\.[0-9]' tests/ src/ README.md Dockerfile` for any other reference
   (for example `tests/test_packaging.py` checks the version) and update it.
3. **CHANGELOG.md** (Keep a Changelog, in English):
   - Move what has piled up to `## [0.X.Y]`, with the sections in this order and only
     those with entries: "⚠️ Breaking changes", "Security", "Added", "Changed", "Fixed",
     "Removed".
   - Every breaking change carries migration instructions with a "Before / Now" block.
   - Go through `git log --oneline <last version>..HEAD` and check that everything visible
     to the user has an entry.
4. **README:** usage examples, flags and requirements consistent with
   `python -m hawksift.cli --help`. If there are benchmark figures, they must be this
   version's.
5. **Checks** (the same as CI):
   ```bash
   ruff check . && ruff format --check .
   pytest
   mypy src/hawksift
   pip-audit --skip-editable
   docker build -t hawksift:release . && docker run --rm hawksift:release --help
   ```
   If it touched the firewall, CLI or packaging, ask Juan for the VM E2E (skill
   `e2e-vm-test`).
6. **PR** `chore: prepare 0.X.Y` with the template, and in the description the steps left
   for Juan after the merge:
   ```bash
   git tag -a v0.X.Y -m "v0.X.Y" && git push origin v0.X.Y
   ```
   The tag starts `.github/workflows/release.yml`: it checks that the tag matches
   `pyproject.toml` and that the CHANGELOG has the section, then publishes on PyPI
   (Trusted Publishing, environment `pypi`), pushes `ghcr.io/juaanmgg/hawksift:0.X.Y` and
   `:latest` and creates the GitHub release with the CHANGELOG section. A PyPI version
   cannot be re-uploaded: if something is wrong after publishing, release 0.X.Y+1.

## Mistakes already made

- Forgetting to update the version test in `tests/test_packaging.py`.
- Changing a default (`--min-severity`) without marking it as breaking.
