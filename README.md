# simaptic-pack-bof-poolparty

PoolParty thread-pool BOFs (SafeBreach Labs)

This Empire module pack is maintained by hand: its modules were never part of
Empire core. See [CONTRIBUTING.md](CONTRIBUTING.md).

- The module list is in [`pack/README.md`](pack/README.md).
- The pack is installed through Empire's module marketplace and the plugin
  registry, not by cloning this repository. See [docs/INSTALLING.md](docs/INSTALLING.md).
- The modules are for authorized security testing, red-team engagements and
  research only. See [docs/SECURITY.md](docs/SECURITY.md).

Documentation: [docs/INSTALLING.md](docs/INSTALLING.md),
[docs/SECURITY.md](docs/SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md).

## Sources and licenses

Every vendored source under `src/<tool>/` is pinned to an upstream commit in
[`UPSTREAM.yaml`](UPSTREAM.yaml). CI rebuilds each module from that pinned source.

<!-- sources:start -->
| Source | Upstream | Commit | License |
|---|---|---|---|
| `src/poolparty` | [SafeBreach-Labs/PoolParty](https://github.com/SafeBreach-Labs/PoolParty) | [`77e968b`](https://github.com/SafeBreach-Labs/PoolParty/tree/77e968b35f4bad74add33ea8a2b0b5ed9543276c) | BSD-3-Clause |
<!-- sources:end -->
