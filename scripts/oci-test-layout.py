#!/usr/bin/env python3
"""Write a one-layer OCI image layout, and the same layout as a tar, for root tests.

usage: oci-test-layout.py DIRECTORY MEMBER...

Each MEMBER is one entry of the layer, in order:

  dir:PATH:MODE              a directory (MODE in octal)
  file:PATH:MODE:SOURCE      a regular file with the bytes of the host file SOURCE
  text:PATH:MODE:TEXT        a regular file holding TEXT
  link:PATH:TARGET           a symbolic link (TARGET may be absolute)
  char:PATH:MAJOR:MINOR      a character device node (mode 0600)

DIRECTORY/layout is the OCI layout, DIRECTORY/layout.tar the tar `import-image`
reads, and the manifest digest (hex) is printed on standard output. Times and
owners are fixed, so the same members always give the same digest.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, separators=(",", ":")).encode()


def layer(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for member in members:
            kind, rest = member.split(":", 1)
            if kind in ("file", "text"):
                path, mode, payload = rest.split(":", 2)
                data = Path(payload).read_bytes() if kind == "file" else payload.encode()
            elif kind == "dir":
                path, mode = rest.split(":", 1)
            elif kind == "link":
                path, target = rest.split(":", 1)
            elif kind == "char":
                path, major, minor = rest.split(":", 2)
            else:
                sys.exit(f"unknown member kind {kind!r}")
            info = tarfile.TarInfo(path)
            info.mtime = 1700000000
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if kind in ("file", "text"):
                info.type = tarfile.REGTYPE
                info.mode = int(mode, 8)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
                continue
            if kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, int(mode, 8)
            elif kind == "link":
                info.type, info.mode, info.linkname = tarfile.SYMTYPE, 0o777, target
            else:
                info.type, info.mode = tarfile.CHRTYPE, 0o600
                info.devmajor, info.devminor = int(major), int(minor)
            archive.addfile(info)
    return buffer.getvalue()


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    directory = Path(sys.argv[1])
    blob = layer(sys.argv[2:])
    config = canonical({"architecture": "amd64", "os": "linux",
                        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + digest(blob)]},
                        "config": {}})
    manifest = canonical({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": "sha256:" + digest(config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": "sha256:" + digest(blob), "size": len(blob)}]})
    index = canonical({"schemaVersion": 2, "manifests": [{
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": "sha256:" + digest(manifest), "size": len(manifest),
        "platform": {"architecture": "amd64", "os": "linux"}}]})
    layout = directory / "layout"
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    (layout / "oci-layout").write_bytes(canonical({"imageLayoutVersion": "1.0.0"}))
    (layout / "index.json").write_bytes(index)
    for data in (blob, config, manifest):
        (blobs / digest(data)).write_bytes(data)
    with tarfile.open(directory / "layout.tar", "w", format=tarfile.GNU_FORMAT) as archive:
        for member in ("oci-layout", "index.json", "blobs", "blobs/sha256",
                       *(f"blobs/sha256/{name}" for name in sorted(os.listdir(blobs)))):
            archive.add(layout / member, arcname=member, recursive=False)
    print(digest(manifest))


if __name__ == "__main__":
    main()
