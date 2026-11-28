#!/usr/bin/env python3
"""
Terminal demo of manifest-backed (integrity-checked) SFTP reads/downloads.

Runs entirely in-process: it boots the same stub SFTP server the test suite
uses over a loopback socket, seeds a fake "evidence" file, then shows:

1. random-access reads that verify only the blocks they touch,
2. a tampered block failing a read, with the failure staying sticky,
3. a manifest-protected ``get`` publishing atomically, and
4. a manifest-protected ``get`` failing without damaging the existing local
   file.

Run with:  python3 demo_sftp_manifest.py
"""

import hashlib
import os
import shutil
import sys
import tempfile
import threading

# Import the library from its checkout (this script lives outside it).
WORKSPACE = "/workspace"
sys.path.insert(0, WORKSPACE)
sys.path.insert(0, os.path.join(WORKSPACE, "tests"))

from paramiko import (  # noqa: E402
    RSAKey,
    SFTP,
    SFTPServer,
    Transport,
)
from paramiko.sftp_manifest import (  # noqa: E402
    DigestManifest,
    SFTPIntegrityError,
)
from tests._loop import LoopSocket  # noqa: E402
from tests._stub_sftp import StubServer, StubSFTPServer  # noqa: E402
from tests._util import _support  # noqa: E402

BLOCK = 4096


def info(msg):
    print("\n=== {} ===".format(msg))


def serve():
    """Start the in-process stub SFTP server; return (client, rootdir)."""
    root = tempfile.mkdtemp(prefix="sftp-manifest-demo-")
    StubSFTPServer.ROOT = root
    socks, sockc = LoopSocket(), LoopSocket()
    sockc.link(socks)
    tc, ts = Transport(sockc), Transport(socks)
    ts.add_server_key(RSAKey.from_private_key_file(_support("rsa.key")))
    event = threading.Event()
    ts.set_subsystem_handler("sftp", SFTPServer, StubSFTPServer)
    ts.start_server(event, StubServer())
    event.wait(1.0)
    tc.connect(username="demo", password="demo")
    return SFTP.from_transport(tc), root


def main():
    sftp, root = serve()
    localdir = tempfile.mkdtemp(prefix="sftp-manifest-local-")
    try:
        remote = "evidence.img"
        data = bytes(range(256)) * 160
        with open(os.path.join(root, remote), "wb") as f:
            f.write(data)
        manifest = DigestManifest.from_bytes(data, BLOCK)
        print(
            "remote file: {} bytes, {} blocks of {} bytes".format(
                len(data), manifest.block_count, manifest.block_size
            )
        )
        print("first digest:", manifest.digest_for(0)[:16], "...")

        info("1. range read: only touched blocks are verified")
        with sftp.open(remote, "rb", manifest=manifest) as f:
            f.seek(2 * BLOCK + 10)
            chunk = f.read(20)
        print("read 20 bytes at {}:".format(2 * BLOCK + 10), chunk)
        print("matches:", chunk == data[2 * BLOCK + 10 : 2 * BLOCK + 30])

        info("2. digest mismatch is detected and sticky")
        # Claim block 3 is something else.
        bad_digests = list(manifest.digests)
        bad_digests[3] = hashlib.sha256(b"tampered!").hexdigest()
        tampered = DigestManifest(len(data), BLOCK, bad_digests)
        with sftp.open(remote, "rb", manifest=tampered) as f:
            print("block 0 reads fine:", f.read(4))
            f.seek(3 * BLOCK)
            try:
                f.read(1)
            except SFTPIntegrityError as e:
                print("block 3 rejected:", e)
            f.seek(0)
            try:
                f.read(1)
            except SFTPIntegrityError as e:
                print("handle now poisoned:", e)

        info("3. get(): verified download published atomically")
        dest = os.path.join(localdir, "evidence.img")
        sftp.get(remote, dest, manifest=manifest)
        with open(dest, "rb") as f:
            same = f.read() == data
        print(
            "downloaded {} bytes, matches manifest: {}".format(
                os.path.getsize(dest), same
            )
        )

        info("4. get(): failed verification preserves the old file")
        with open(dest, "wb") as f:
            f.write(b"previous copy")
        try:
            sftp.get(remote, dest, manifest=tampered)
        except SFTPIntegrityError as e:
            print("download rejected:", e)
        with open(dest, "rb") as f:
            print("local file still:", f.read())
        print("staging files left:", os.listdir(localdir))
    finally:
        sftp.close()
        shutil.rmtree(localdir, ignore_errors=True)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
