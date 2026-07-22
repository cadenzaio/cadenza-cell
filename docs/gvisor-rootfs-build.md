# gVisor Rootfs Assembly

`scripts/build-gvisor-rootfs.sh` is the repository-owned assembly boundary for
the V0 Chamber rootfs. It does not download, select, trust, or install runtime
inputs. Release engineering supplies exact measured files for:

1. the native `cadenza-chamber` executable.
2. the supported architecture-specific Node executable.
3. the built TypeScript core `index.mjs`.
4. the closed TypeScript adapter artifact directory.
5. the adapter dependency lock.

The script discovers the shared libraries required by the two executables from
the target Linux substrate, rejects unresolved libraries and symlinks, writes
the fixed non-root identity files, normalizes ownership and modes, restores only
the Chamber, Node, and declared TypeScript tool entrypoints as executable, and
proves Node can execute under `chroot`. It must run as root because the launcher later
requires a root-owned immutable tree.

```bash
sudo ./scripts/build-gvisor-rootfs.sh \
  /tmp/cadenza-rootfs \
  ../cadenza-chamber/target/release/cadenza-chamber \
  /opt/cadenza-release/node/bin/node \
  ../cadenza/dist/index.mjs \
  ../cadenza-chamber/adapters/typescript/artifact \
  ../cadenza-chamber/adapters/typescript/package-lock.json
```

The script prints component hashes. Rootfs authority is still measured by
`LauncherPolicy::digest_rootfs`; a shell-generated digest is not trusted. Move
the assembled tree into `/var/lib/cadenza/rootfs/sha256-<digest>` only after the
Cell measurement code reports the canonical `cadenza.rootfs-tree-v0` digest.

Two rootfs trees are reproducible only when every explicit file and the target
Linux shared-library substrate are identical. The release manifest therefore
records the operating-system image, architecture, component digests, and final
canonical rootfs digest.
