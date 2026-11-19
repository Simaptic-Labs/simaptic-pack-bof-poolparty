# Installing this pack

Operators do not clone this repository. Empire installs the pack from a private
release asset (a tarball) that the plugin registry lists.

- **Marketplace.** Install the pack from Empire's module marketplace. Empire
  resolves it through the `8.x` registry (`BC-SECURITY/Empire-Plugin-Registry-Sponsors`)
  and downloads the release asset with a scoped token.
- **Default set.** If the pack is part of the `empire-default` metapackage, it is
  installed with the default modules at setup or first boot. `empire-default`
  pins exact pack versions (`==X.Y.Z`); `default-set.yaml` in
  `empire-default` lists the packs it pins.
- **Offline.** The default packs are also available from the offline module
  bundle (a snapshot of the default packs and the registry), which Empire installs
  without reaching each pack's release.

The module list is in [`pack/README.md`](../pack/README.md). Pack versions
follow `pack/plugin.yaml`; a release is a `vX.Y.Z` tag (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

BOF packs are not part of `empire-default` until BOF ships as packs.
