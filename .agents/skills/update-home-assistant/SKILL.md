---
name: update-home-assistant
description: Move the integration to a newer Home Assistant version. Use when asked to update or bump Home Assistant, or to check compatibility with a new release.
argument-hint: <Home Assistant version, e.g. 2026.8.0>
---

Target version: `$ARGUMENTS` (if empty, find the latest stable release on PyPI).

1. Read the release notes and the developer blog (https://developers.home-assistant.io/blog) between the current and the target version. Look for changes affecting climate, binary_sensor, config flows and `DataUpdateCoordinator`.
2. Check the Python version the target requires. If it changes, also update `.ruff.toml`, `.devcontainer/devcontainer.json`, `.github/workflows/` and `CONTRIBUTING.md`.
3. Set the version in both `requirements.txt` (`homeassistant==`) and `hacs.json` (`homeassistant`).
4. Install with `uv pip install -r requirements.txt`, then run `pytest tests/` and `ruff check .`. Report new deprecation warnings.
5. Start `scripts/develop` in the background, check the log for errors from `sabiana_hvac`, then stop it.

Do not change the version in `manifest.json`: that belongs to the release (`/release`), which is needed for users to get this update.
