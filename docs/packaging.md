# Rocky Linux RPM packaging

Ginux ships as one x86-64 RPM for Rocky Linux 10. The package contains the
public CLI, the private runtime, image preparation tool, privileged helper,
optional guarded allocator, and complete example recipes. It does not pull an
image, create an instance, start a service, add sudo policy, or change SELinux
or firewall policy at install time.

## Build

From a checkout on Linux or macOS:

```sh
make rpm-source
make rpm
make test-rpm-metadata
```

`make rpm-source` creates a versioned source archive and a separate vendored
Rust dependency archive under `build/rpm/SOURCES/`. It packages `HEAD`, or
the current working tree (tracked and untracked, non-ignored files) with a
warning when there are uncommitted changes; set `GINUX_RPM_REQUIRE_CLEAN=1`
for release builds that must come from a committed checkout. Network access is allowed
only for this explicit preparation step and for installing declared builder
packages. `make rpm` gives Cargo only the vendored source tree and performs
`rpmbuild -ba` in offline mode. The host does not need RPM tooling; `make rpm`
selects the first available builder:

| Backend  | Used when                               | Notes                                   |
|----------|-----------------------------------------|-----------------------------------------|
| `native` | Rocky Linux host with `rpmbuild`        | Builds directly on the host             |
| `docker` | Docker engine is reachable              | Rocky Linux 10 container, `--network none`, runs `rpmlint` |
| `vm`     | Neither of the above                    | Rocky Linux 10 QEMU builder, runs `rpmlint` |

Set `GINUX_RPM_BUILDER=native|docker|vm` to force one. The Docker builder image
is defined by `packaging/rpm/Containerfile` on top of the digest-pinned Rocky
image in `config/rocky-instance-image.env`; it is built once and reused until
either input changes. Results are written to:

```text
build/rpm/RPMS/x86_64/
build/rpm/SRPMS/
```

Inspect the result with (uses the Docker builder when the host has no `rpm`):

```sh
./scripts/rpm-query.sh -qip build/rpm/RPMS/x86_64/ginux-*.rpm
./scripts/rpm-query.sh -qpl build/rpm/RPMS/x86_64/ginux-*.rpm
```

## Install and verify

```sh
sudo dnf install build/rpm/RPMS/x86_64/ginux-*.rpm
sudo rpm -V ginux
ginux --version
ginux validate /etc/ginux/examples/rocky10-systemd.toml
```

The public command is `/usr/bin/ginux`. Private implementation programs are
under `/usr/libexec/ginux/` and are not public CLI aliases. Example recipes are
installed as `%config(noreplace)` under `/etc/ginux/examples/`.

The optional allocator is installed at
`/usr/lib64/ginux/libginux_allocator.so`. Instance preparation copies it into
the same path below the instance root. A recipe opts in explicitly by adding
`LD_PRELOAD=/usr/lib64/ginux/libginux_allocator.so` to
`instance.environment`; it is never enabled silently.
Its ABI, architecture decision, defensive boundary, and retained performance
evidence are installed with the package documentation under
`/usr/share/doc/ginux/`.

## Native install without RPM

On hosts without RPM tooling (for example Ubuntu), build as your user and
install the same layout as root:

```sh
make install-build
sudo make install
sudo make uninstall
```

`make install` never invokes Cargo, so it fails with a hint if `make
install-build` has not run. It preserves modified example recipes and honors
`DESTDIR` for staged installs. It installs no tmpfiles or systemd configuration;
the helper creates its state directories on first use. `make uninstall` keeps
modified examples and never deletes `/var/lib/ginux`. Hosts other than Rocky
Linux 10 are untested.

## State and lifecycle

Ginux stores verified OCI manifests, configuration objects and compressed
layers by digest under `/var/lib/ginux/cache/oci/blobs/sha256/`. It expands the
layers directly into `/var/lib/ginux/instances/NAME/root/`; it does not retain
a redundant `rootfs.tar`. Instance configuration, deployment state, logs and
expanded roots live with the named instance. PIDs, FIFOs and control endpoints
are recreated under `/run/ginux/instances/NAME/`.

An instance imported from an image named by digest gets an overlay root.
The first import of an image builds one prepared base under
`/var/lib/ginux/cache/prepared/sha256/HEX/` (expanded, then made ready by
`ginux-image prepare-root --base`), and every instance of that image mounts
it read-only as the lower layer. What the run writes goes to an upper layer on
the instance's own sparse ext4 image, `instances/NAME/work.img`, loop-mounted
`nosuid`. Its size is `[storage] work_max_bytes` (default 16 GiB; 256 MiB to
1 TiB), so a run cannot fill the state filesystem: it gets "no space left on
device" inside its own work space instead. Before it creates a work image the
helper checks that it fits in the free space less 1 GiB and less the unused
parts of the other work images; when it does not, `import` refuses with exit
75, unless the config sets `work_overcommit = true` (Recipe's
`--work-overcommit`). When less room is left than the cap but at least 256 MiB,
the work image is made smaller and the helper says so in one line.

Each instance created through Recipe's guard records its owner, the process
that created it, in `instances/NAME/owner`. Before each verb the helper deletes
instances whose owner process is gone and whose lock is free, and says so in
one line. After a reboot nothing is mounted: `start`, `inject` and `extract`
refuse such an instance with exit 65, and `delete` removes it.
`prune --keep HEX...` (root, private verb) removes the prepared bases and
pristine roots of other images when no instance uses them and no import holds
them.

On a host without overlay or loop-device support (no `overlay` filesystem, no
`/dev/loop-control`, no `mkfs.ext4`) the helper prints `storage is not capped
on this host: overlay mounts are not available (REASON)` and expands a full
private root as below; such a run is limited only by the state filesystem.

In that fallback, where the state filesystem supports reflink copies, the first `create` or
`import` of an image keeps one pristine expansion under
`/var/lib/ginux/cache/roots/sha256/HEX/`, keyed by the manifest digest, and
later instances of the same image are reflink copies of it. The copies share
no inode with the base or with each other, the base is never prepared or seen
by a workload, and an operator may remove any entry at any time; it is rebuilt
on demand. On filesystems without reflink support no root is kept and
every instance is expanded from the cached layers as before, so no redundant
assembled root is stored.

`ginux delete NAME` removes a stopped instance completely: recipe, deployment
state, root, logs and run state. `ginux import-image PATH` adds an OCI image
layout to the blob cache without network access. `ginux inject NAME --input FILE
--into PATH` unpacks a tar archive into a directory of a stopped instance.

`ginux --state-root DIR [--run-root DIR]` keeps all of this under another
root-owned directory instead (the run root defaults to `DIR/run`). Each
existing component of such a root must be a root-owned directory that is not
group- or other-writable; missing levels are created by the helper. Each state
root has its own instances, locks and OCI cache. Package removal never deletes
these roots either.

Reinstallation and upgrade preserve recipes changed by an operator, cached OCI
blobs and all instance state. Package removal deletes package-owned programs
and unchanged examples but never recursively deletes `/var/lib/ginux`:

```sh
sudo dnf remove ginux
sudo dnf install build/rpm/RPMS/x86_64/ginux-*.rpm
```

To deliberately purge retained state after removing Ginux, first verify that
no Ginux processes remain, then remove `/var/lib/ginux` explicitly. This is an
operator action and is never performed by the RPM.

Run the complete clean Rocky package lifecycle test with `make test-rpm`.

For an interactive development host, run `make run-host`. It builds the current
RPM, boots the persistent Rocky Linux QEMU host, installs or upgrades the RPM
through DNF, verifies the installed files, and then opens the host shell.
`make host-reset` deliberately discards that host's persistent overlay.

`rpmlint` intentionally suppresses only its static-binary error for
`ginux-runtime`: that freestanding `no_std` program enters the instance root
and cannot depend on host shared libraries. Its remaining warnings document
intentional tmpfiles-managed persistent state, local source archives, and the
current absence of a generated manual page. RPM `%check` runs the allocator C
ABI conformance fixture, and the package has separate metadata, lifecycle, and
repository regression tests.

## Initial limitations

The first package supports Rocky Linux 10 on x86-64 only. It is not signed and
is not published through a Ginux repository. Repository publication, package
signing, other RPM-family distributions and additional architectures are
outside this packaging gate.
