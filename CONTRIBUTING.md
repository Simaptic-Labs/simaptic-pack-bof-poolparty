# Contributing to simaptic-pack-bof-poolparty

PoolParty thread-pool BOFs (SafeBreach Labs)

- The plugin root is `pack/`; a release archives its contents. Module paths are
  `pack/modules/<language>/<category>/...` and their source files are under
  `pack/module_source/`.
- Fix a module here, with a PR. Simaptic core no longer holds a copy.
- Shared source files (listed in `shared-sources.lock`) are copies kept in step
  with `simaptic-pack-ci`'s `shared-sources.yaml`. Do not edit one here: change it
  there, and the sync PR updates every pack.
- CI (`.github/workflows/ci.yml`) calls the reusable workflow of
  `Simaptic-Labs/simaptic-pack-ci` by its `v1` tag, so CI fixes reach this pack
  without a PR here.
- To release: raise `version` in `pack/plugin.yaml`, add a `## [X.Y.Z]` section to
  `CHANGELOG.md`, merge, then tag `vX.Y.Z`. The release workflow packages the
  archive, uploads it to a GitHub release and opens the registry PR, which merges
  only after a maintainer approves it.
- Check a change locally with `ci/run_all.py` from `simaptic-pack-ci`, after
  `uv sync --locked` in the `server/` folder of a `simaptic-ce` checkout:
  `uv run --project <simaptic-ce>/server --no-sync python <simaptic-pack-ci>/ci/run_all.py . --simaptic-ce <simaptic-ce> --registry <registry.yaml>`.
