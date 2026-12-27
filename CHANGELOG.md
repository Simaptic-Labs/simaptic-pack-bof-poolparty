# Changelog

All notable changes to `simaptic-pack-bof-poolparty` are documented here, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions follow
[semver](https://semver.org): patch for a module fix, minor for a new module or
option, major for a removed or renamed module or a removed option.

## [Unreleased]

## [1.0.2]

### Fixed

- Every module loads on Simaptic CE. In 1.0.0, all 8 modules were skipped at
  install, because they import the old `empire` package.

## [1.0.0]

### Added

- Initial release: eight PoolParty thread-pool BOF variants
  (`bof_management_poolparty_v1` .. `_v8`) adapted from
  SafeBreach-Labs/PoolParty via simaptic-ce PR 1530.
