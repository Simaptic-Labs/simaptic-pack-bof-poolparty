# Security

## Authorized use

The modules in this pack are post-exploitation and adversary-emulation tooling
(for example Mimikatz, Rubeus, PowerView and nanodump, depending on the pack).
They are for authorized security testing, red-team engagements and research only.

## Provenance

- The modules are maintained in this repository, and a fix is a PR here.
- Shared source files (listed in `shared-sources.lock`) are copies kept in step
  with `simaptic-pack-ci`'s `shared-sources.yaml` through sync PRs. Do not edit one
  in this repository.
- CI is the reusable workflow of `Simaptic-Labs/simaptic-pack-ci`, called by its
  `v1` tag in `.github/workflows/`. Only that repository's admins can move the tag.

## Reporting

Report security issues privately through [GitHub's form](https://github.com/Simaptic-Labs/simaptic-pack-ci/security/advisories/new),
not as an issue or PR in this repository. One form covers every pack.
