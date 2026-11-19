# Contributing to empire-pack-bof-poolparty

PoolParty thread-pool BOFs (SafeBreach Labs)

- The plugin root is `pack/`; a release archives its contents. Module paths are
  `pack/modules/<language>/<category>/...` and their source files are under
  `pack/module_source/`, at the same paths they have in Empire core.
- Shared source files (listed in `shared-sources.lock`) are copies kept in step
  with `empire-pack-ci`'s `shared-sources.yaml`. Do not edit one here: change it
  there, and the sync PR updates every pack.
- CI (`.github/workflows/ci.yml`) calls the reusable workflow of
  `BC-SECURITY/empire-pack-ci`, pinned by full commit SHA (`e5d088e947ce4c37712e5463015991bbce67b5dc`
  when this repo was created). Dependabot and the sync PRs bump the pin.
- To release: raise `version` in `pack/plugin.yaml`, add a `## [X.Y.Z]` section to
  `CHANGELOG.md`, merge, then tag `vX.Y.Z`. The release workflow packages the
  archive, uploads it to a private release and opens the registry PR; nothing is
  merged automatically.
- Check a change locally with `ci/run_all.py` from `empire-pack-ci`:
  `poetry -C <empire> run python <empire-pack-ci>/ci/run_all.py . --empire <empire> --registry <registry.yaml>`.
