# Changelog

## 0.2.0 - 2026-12-28
- GitHub Action: use PR Guard in CI with `uses: jenam977-dot/pr-guard@v0.2.0`
  (inputs: `path`, `fail-on`, `format`, `version`). Inputs are passed via
  environment variables, never interpolated into shell commands.
- README install name corrected to the real PyPI name, `actions-pr-guard`.

## 0.1.0 - 2026-12-27
- First release on PyPI as `actions-pr-guard`.
