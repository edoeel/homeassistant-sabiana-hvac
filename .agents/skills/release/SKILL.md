---
name: release
description: Publish a new version of the integration (version bump, checks, GitHub release)
argument-hint: <version, e.g. 0.3.0>
disable-model-invocation: true
---

Release version `$ARGUMENTS`. If no version was given, propose one from the commits since the last release and ask.

Every change reaches users only through a release, which ships the whole bundle. The order is fixed: version bump, merge to `main`, green CI, GitHub release.

1. Run `git fetch --tags` and check that `$ARGUMENTS` is newer than `gh release view --json tagName`.
2. Set `version` in `custom_components/sabiana_hvac/manifest.json`. It can go in the same pull request as the change being released.
3. Run `ruff check .`, `ruff format . --check` and `pytest tests/`. Stop on any failure.
4. Commit the bump as `release v$ARGUMENTS`. Ask before pushing. It reaches `main` through a pull request, which the user merges.
5. After the merge, check that all CI workflows passed on the merge commit of `main`. If they failed or are still running, do not release.
6. Show the commits since the previous tag and ask for confirmation.
7. Publish: `gh release create v$ARGUMENTS --target main --title v$ARGUMENTS --generate-notes`. This also creates the tag: never create or push it by hand, and never write the notes by hand.
