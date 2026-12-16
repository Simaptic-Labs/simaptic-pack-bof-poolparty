# Security

## Authorized use

The modules in this pack are post-exploitation and adversary-emulation tooling
(for example Mimikatz, Rubeus, PowerView and nanodump, depending on the pack).
They are for authorized security testing, red-team engagements and research only.

## Provenance

- The modules are generated from Empire core. A fix is made in core and brought
  over with `tools/port-from-core` or regeneration; it is not made by hand here.
- Shared source files (listed in `shared-sources.lock`) are copies kept in step
  with `simaptic-pack-ci`'s `shared-sources.yaml` through sync PRs. Do not edit one
  in this repository.
- CI is the reusable workflow of `Simaptic-Labs/simaptic-pack-ci`, pinned by full
  commit SHA in `.github/workflows/`.

## Reporting

Report security issues through the Empire project's security process (core
Empire), not as an issue or PR in this repository.
