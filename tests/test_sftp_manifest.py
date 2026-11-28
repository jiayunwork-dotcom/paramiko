"""
Tests for manifest-backed (integrity-checked) SFTP reads and downloads.
"""

import hashlib
import os

import pytest

from paramiko.sftp import SFTPError
from paramiko.sftp_manifest import (
    DigestManifest,
    IntegrityError,
    InvalidManifestError,
    ManifestError,
    SFTPIntegrityError,
    SFTPManifest,
    SHA256Manifest,
    manifest_for_data,
)


BLOCK = 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest_for(data, block_size=BLOCK):
    return DigestManifest.from_bytes(data, block_size)


def write_remote(sftp, name, data):
    path = "{}/{}".format(sftp.FOLDER, name)
    with sftp.open(path, "wb") as f:
        f.write(data)
    return path


def local_path(tmp_path, name="out.bin"):
    return str(tmp_path / name)


class TestManifestValidation:
    def test_valid_manifest_roundtrip(self):
        data = bytes(range(256)) * 9  # 2304 bytes -> 3 blocks (1024,1024,256)
        manifest = manifest_for(data)
        assert manifest.size == 2304
        assert manifest.block_size == 1024
        assert manifest.block_count == 3
        assert manifest.digests == tuple(
            sha(data[i : i + 1024]) for i in (0, 1024, 2048)
        )
        assert manifest.block_range(2) == (2048, 256)

    def test_empty_file_has_no_blocks(self):
        manifest = manifest_for(b"")
        assert manifest.size == 0
        assert manifest.block_count == 0
        assert manifest.digests == ()

    def test_negative_size_rejected(self):
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=-1, block_size=1, digests=[])

    def test_zero_and_negative_block_size_rejected(self):
        for bad in (0, -1):
            with pytest.raises(InvalidManifestError):
                DigestManifest(size=0, block_size=bad, digests=[])

    def test_non_integer_size_and_block_size_rejected(self):
        with pytest.raises(InvalidManifestError):
            DigestManifest(size="10", block_size=4, digests=[])
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=10, block_size=4.0, digests=[])
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=True, block_size=4, digests=[])

    def test_digest_count_must_match_exactly(self):
        data = b"x" * 2048
        good = [sha(data[:1024]), sha(data[1024:])]
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=2048, block_size=1024, digests=good[:1])
        with pytest.raises(InvalidManifestError):
            DigestManifest(
                size=2048, block_size=1024, digests=good + [good[0]]
            )
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=1024, block_size=1024, digests=good)

    def test_bad_digest_text_rejected(self):
        for bad in (
            "",
            "z" * 64,
            "a" * 63,
            "a" * 65,
            None,
            123,
            b"a" * 64,
        ):
            with pytest.raises(InvalidManifestError):
                DigestManifest(size=1, block_size=1, digests=[bad])

    def test_digests_must_be_sequence_not_string(self):
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=0, block_size=1, digests="")

    def test_unknown_field_rejected(self):
        with pytest.raises(InvalidManifestError):
            DigestManifest(size=0, block_size=1, digests=[], nonsense=1)

    def test_from_object_accepts_mapping_and_sequence(self):
        data = b"abc" * 500
        expected = manifest_for(data)
        digests = list(expected.digests)
        as_dict = {
            "total_size": len(data),
            "block_size": BLOCK,
            "digests": digests,
        }
        built = DigestManifest.from_object(as_dict)
        assert built == expected
        assert (
            DigestManifest.from_object((len(data), BLOCK, digests)) == expected
        )
        # The manifest copies its inputs: mutating the caller's list after
        # construction cannot change an already-built manifest.
        digests[0] = sha(b"tampered")
        assert built == expected
        assert isinstance(built.digests, tuple)
        with pytest.raises(TypeError):
            built.digests[0] = sha(b"tampered")

    def test_from_object_rejects_junk(self):
        with pytest.raises(InvalidManifestError):
            DigestManifest.from_object(None)
        with pytest.raises(InvalidManifestError):
            DigestManifest.from_object("not a manifest")

    def test_aliases_and_error_classes(self):
        assert SHA256Manifest is DigestManifest
        assert SFTPManifest is DigestManifest
        assert ManifestError is InvalidManifestError
        assert IntegrityError is SFTPIntegrityError
        err = SFTPIntegrityError("x")
        assert isinstance(err, SFTPError)
        assert isinstance(err, OSError)
        assert isinstance(InvalidManifestError("x"), ValueError)
        assert isinstance(InvalidManifestError("x"), SFTPError)

    def test_manifest_for_data_helper(self):
        data = b"hello"
        assert manifest_for_data(data, 2) == DigestManifest.from_bytes(data, 2)


class TestManifestReads:
    def test_open_with_manifest_requires_binary_read_only(self, sftp):
        path = write_remote(sftp, "modes", b"data")
        manifest = manifest_for(b"data")
        for mode in ("r", "rb+", "r+b", "w", "wb", "a", "ab", "rbU"):
            with pytest.raises(ValueError):
                sftp.open(path, mode, manifest=manifest)
        # The remote handle must not have been opened for rejected modes; a
        # subsequent good open proves the session is still healthy.
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read() == b"data"
        sftp.remove(path)

    def test_manifest_validated_before_remote_open(self, sftp):
        # Missing remote file + invalid manifest: manifest error wins, and no
        # handle is leaked (the session keeps working).
        with pytest.raises(InvalidManifestError):
            sftp.open(
                "{}/does-not-exist".format(sftp.FOLDER),
                "rb",
                manifest={"size": -5, "block_size": 1, "digests": []},
            )
        assert sftp.listdir(sftp.FOLDER) == []

    def test_read_verifies_whole_block_not_just_returned_bytes(self, sftp):
        data = b"A" * BLOCK + b"B" * BLOCK
        path = write_remote(sftp, "blockwise", data)
        # Corrupt only the second block's digest.
        bad = DigestManifest(
            size=len(data),
            block_size=BLOCK,
            digests=[sha(data[:BLOCK]), sha(b"not the second block")],
        )
        with sftp.open(path, "rb", manifest=bad) as f:
            # First block is fine.
            assert f.read(8) == b"A" * 8
            assert f.read(8) == b"A" * 8
            # The rest of block 0 is verified even though only 8 bytes were
            # asked for; no error yet.
            assert f.read(BLOCK - 16) == data[16:BLOCK]
            # Crossing into block 1 must fail, even for a 1-byte read.
            with pytest.raises(SFTPIntegrityError):
                f.read(1)
        sftp.remove(path)

    def test_readline_verified(self, sftp):
        lines = b"first line\nsecond line\nthird line\n"
        path = write_remote(sftp, "lines", lines)
        manifest = manifest_for(lines)
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.readline() == b"first line\n"
            assert f.readline() == b"second line\n"
            assert f.readline() == b"third line\n"
            assert f.readline() == b""
        sftp.remove(path)

    def test_mismatch_in_later_block_fails_once_crossed(self, sftp):
        data = os.urandom(4 * BLOCK)
        path = write_remote(sftp, "later", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[2] = sha(b"wrong")
        manifest = DigestManifest(len(data), BLOCK, digests)
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read(2 * BLOCK) == data[: 2 * BLOCK]
            with pytest.raises(SFTPIntegrityError):
                f.read(BLOCK)
        sftp.remove(path)

    def test_failure_is_sticky(self, sftp):
        data = os.urandom(3 * BLOCK)
        path = write_remote(sftp, "sticky", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[1] = sha(b"nope")
        manifest = DigestManifest(len(data), BLOCK, digests)
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read(BLOCK) == data[:BLOCK]
            with pytest.raises(SFTPIntegrityError):
                f.read(BLOCK)
            # Even seeking back to already-verified data must raise now.
            f.seek(0)
            with pytest.raises(SFTPIntegrityError):
                f.read(1)
            with pytest.raises(SFTPIntegrityError):
                f.read()
            with pytest.raises(SFTPIntegrityError):
                f.readline()
        sftp.remove(path)

    def test_sticky_failure_beats_buffered_bytes(self, sftp):
        # readline() buffers ahead internally; once a failure is recorded, a
        # later read must still raise rather than hand back bytes that are
        # already sitting in the buffer.
        data = b"line\n" * BLOCK
        path = write_remote(sftp, "buffered", data)
        manifest = DigestManifest(
            size=len(data),
            block_size=BLOCK,
            digests=[sha(b"bad")] * (len(data) // BLOCK),
        )
        with sftp.open(path, "rb", manifest=manifest) as f:
            with pytest.raises(SFTPIntegrityError):
                f.readline()
            for _ in range(5):
                with pytest.raises(SFTPIntegrityError):
                    f.readline()
                with pytest.raises(SFTPIntegrityError):
                    f.read(1)
        sftp.remove(path)

    def test_range_read_does_not_download_whole_file(self, sftp):
        # Corrupt the *last* block only; a range from the start must succeed.
        data = os.urandom(8 * BLOCK)
        path = write_remote(sftp, "range", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[-1] = sha(b"broken")
        manifest = DigestManifest(len(data), BLOCK, digests)
        with sftp.open(path, "rb", manifest=manifest) as f:
            f.seek(BLOCK)
            assert f.read(BLOCK) == data[BLOCK : 2 * BLOCK]
            assert list(f.readv([(3 * BLOCK, BLOCK)])) == [
                data[3 * BLOCK : 4 * BLOCK]
            ]
        sftp.remove(path)

    def test_seek_beyond_manifest_end_is_eof(self, sftp):
        data = b"x" * 100
        path = write_remote(sftp, "end", data)
        manifest = manifest_for(data)
        with sftp.open(path, "rb", manifest=manifest) as f:
            f.seek(1000)
            assert f.read(10) == b""
            f.seek(-10, os.SEEK_END)
            assert f.read() == data[-10:]
            f.seek(0)
            assert f.read() == data
            # A manifest longer than the remote file makes reads run past the
            # actual end and fail rather than silently returning short data.
        sftp.remove(path)

    def test_truncated_remote_file_is_integrity_error(self, sftp):
        data = b"y" * BLOCK
        path = write_remote(sftp, "short", data)
        # Manifest claims two blocks; the server only has one.
        manifest = DigestManifest(
            size=2 * BLOCK,
            block_size=BLOCK,
            digests=[sha(data), sha(b"never there")],
        )
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read(BLOCK) == data
            with pytest.raises(SFTPIntegrityError):
                f.read(1)
        sftp.remove(path)

    def test_empty_file_manifest(self, sftp):
        path = write_remote(sftp, "empty", b"")
        with sftp.open(path, "rb", manifest=manifest_for(b"")) as f:
            assert f.read() == b""
            assert f.read(10) == b""
            assert f.readline() == b""
        sftp.remove(path)

    def test_readv_verifies_each_item(self, sftp):
        data = os.urandom(6 * BLOCK)
        path = write_remote(sftp, "readv", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[4] = sha(b"bad")
        manifest = DigestManifest(len(data), BLOCK, digests)
        with sftp.open(path, "rb", manifest=manifest) as f:
            result = list(f.readv([(0, 10), (2 * BLOCK, 20), (5 * BLOCK, 5)]))
            assert result == [
                data[:10],
                data[2 * BLOCK : 2 * BLOCK + 20],
                data[5 * BLOCK : 5 * BLOCK + 5],
            ]
            with pytest.raises(SFTPIntegrityError):
                list(f.readv([(4 * BLOCK, 1)]))
        sftp.remove(path)

    def test_readv_truncates_at_manifest_end(self, sftp):
        data = b"z" * 40
        path = write_remote(sftp, "readv-eof", data)
        with sftp.open(path, "rb", manifest=manifest_for(data)) as f:
            assert list(f.readv([(30, 100)])) == [data[30:]]
        sftp.remove(path)

    def test_prefetch_with_manifest(self, sftp):
        data = os.urandom(10 * BLOCK)
        path = write_remote(sftp, "prefetch", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[6] = sha(b"bad")
        manifest = DigestManifest(len(data), BLOCK, digests)
        with sftp.open(path, "rb", manifest=manifest) as f:
            f.prefetch(max_concurrent_requests=3)
            chunks = []
            with pytest.raises(SFTPIntegrityError):
                while True:
                    chunk = f.read(512)
                    if not chunk:
                        break
                    chunks.append(chunk)
            assert b"".join(chunks) == data[: 6 * BLOCK]
        sftp.remove(path)

    def test_prefetch_shares_verification_with_plain_reads(self, sftp):
        data = os.urandom(20 * BLOCK)
        path = write_remote(sftp, "prefetch-good", data)
        manifest = manifest_for(data)
        with sftp.open(path, "rb", manifest=manifest) as f:
            f.prefetch(max_concurrent_requests=4)
            # Non-sequential access, including reads served by in-flight
            # prefetches, must all still be verified.
            f.seek(15 * BLOCK)
            assert f.read(BLOCK) == data[15 * BLOCK : 16 * BLOCK]
            f.seek(0)
            assert f.read(BLOCK) == data[:BLOCK]
            assert f.read() == data[BLOCK:]
        sftp.remove(path)

    def test_seek_back_reverifies(self, sftp):
        # A range was verified once, then evicted on sequential progress; a
        # later seek must fetch and verify again (not trust stale state).
        data = os.urandom(4 * BLOCK)
        path = write_remote(sftp, "reseek", data)
        manifest = manifest_for(data)
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read(3 * BLOCK) == data[: 3 * BLOCK]
            f.seek(0)
            assert f.read(BLOCK) == data[:BLOCK]
        sftp.remove(path)

    def test_seek_discards_prior_verification(self, sftp):
        # After a seek, earlier verification conclusions are dropped and the
        # bytes are fetched from the remote again (never reused as-is).
        data = os.urandom(2 * BLOCK)
        path = write_remote(sftp, "reseek-remote", data)
        manifest = manifest_for(data)
        with sftp.open(path, "rb", manifest=manifest) as f:
            assert f.read(1) == data[:1]
            with f._prefetch_lock:
                assert 0 in f._verified_blocks
            fetched = []
            original = f._manifest_request_block

            def counted(index, *args, **kwargs):
                fetched.append(index)
                return original(index, *args, **kwargs)

            f._manifest_request_block = counted
            f.seek(0)
            with f._prefetch_lock:
                assert f._verified_blocks == {}
                assert f._block_parts == {}
            assert f.read(1) == data[:1]
            assert fetched == [0]
        sftp.remove(path)

    def test_prefetch_concurrency_limit_respected(self, sftp):
        # 40 blocks is enough to saturate the limit; the limit must hold
        # throughout, exactly as it does for non-manifest prefetches.
        data = os.urandom(40 * BLOCK)
        path = write_remote(sftp, "concurrency", data)
        manifest = manifest_for(data)

        def extents(f):
            with f._prefetch_lock:
                return len(f._prefetch_extents)

        from tests._util import wait_until

        with sftp.open(path, "rb", manifest=manifest) as f:
            f.prefetch(max_concurrent_requests=4)
            wait_until(lambda: extents(f) == 4)
            for _ in range(40):
                f.read(BLOCK)
                assert extents(f) <= 4
        sftp.remove(path)

    def test_prefetch_responses_out_of_order(self, sftp):
        # Read blocks in reverse order while a prefetch is running; results
        # must be correct regardless of the order responses land.
        data = os.urandom(30 * BLOCK)
        path = write_remote(sftp, "ooo", data)
        manifest = manifest_for(data)
        with sftp.open(path, "rb", manifest=manifest) as f:
            f.prefetch(max_concurrent_requests=10)
            for index in reversed(range(30)):
                f.seek(index * BLOCK)
                assert (
                    f.read(BLOCK) == data[index * BLOCK : (index + 1) * BLOCK]
                )
        sftp.remove(path)


class TestManifestGet:
    def test_getfo_success(self, sftp, tmp_path):
        data = os.urandom(5 * BLOCK + 17)
        path = write_remote(sftp, "getfo-ok", data)
        out = local_path(tmp_path)
        with open(out, "wb") as fl:
            size = sftp.getfo(path, fl, manifest=manifest_for(data))
        assert size == len(data)
        assert open(out, "rb").read() == data
        sftp.remove(path)

    def test_get_success(self, sftp, tmp_path):
        data = os.urandom(3 * BLOCK)
        path = write_remote(sftp, "get-ok", data)
        out = local_path(tmp_path)
        sftp.get(path, out, manifest=manifest_for(data))
        assert open(out, "rb").read() == data
        # No staging litter left behind.
        assert os.listdir(tmp_path) == ["out.bin"]
        sftp.remove(path)

    def test_getfo_failure_leaves_verified_prefix(self, sftp):
        data = os.urandom(5 * BLOCK)
        path = write_remote(sftp, "getfo-prefix", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[3] = sha(b"bad")
        manifest = DigestManifest(len(data), BLOCK, digests)
        import io

        fl = io.BytesIO()
        with pytest.raises(SFTPIntegrityError):
            sftp.getfo(path, fl, manifest=manifest)
        written = fl.getvalue()
        assert written == data[: 3 * BLOCK]
        sftp.remove(path)

    def test_get_failure_preserves_original_and_cleans_temp(
        self, sftp, tmp_path
    ):
        data = os.urandom(4 * BLOCK)
        path = write_remote(sftp, "get-fail", data)
        digests = [
            sha(data[i : i + BLOCK]) for i in range(0, len(data), BLOCK)
        ]
        digests[2] = sha(b"bad")
        manifest = DigestManifest(len(data), BLOCK, digests)
        out = local_path(tmp_path)
        with open(out, "wb") as f:
            f.write(b"original contents")
        with pytest.raises(SFTPIntegrityError):
            sftp.get(path, out, manifest=manifest)
        assert open(out, "rb").read() == b"original contents"
        assert os.listdir(tmp_path) == ["out.bin"]
        sftp.remove(path)

    def test_get_publishes_only_when_complete(self, sftp, tmp_path):
        data = os.urandom(2 * BLOCK)
        path = write_remote(sftp, "get-new", data)
        out = local_path(tmp_path)
        # Not present before the call.
        assert not os.path.exists(out)
        sftp.get(path, out, manifest=manifest_for(data))
        assert open(out, "rb").read() == data
        sftp.remove(path)

    def test_get_rejects_remote_larger_than_manifest(self, sftp, tmp_path):
        data = b"q" * (3 * BLOCK)
        path = write_remote(sftp, "get-extra", data)
        # Manifest describes only the first two blocks.
        shorter = DigestManifest(
            size=2 * BLOCK,
            block_size=BLOCK,
            digests=[sha(data[:BLOCK]), sha(data[BLOCK : 2 * BLOCK])],
        )
        out = local_path(tmp_path)
        with open(out, "wb") as f:
            f.write(b"keep me")
        with pytest.raises(SFTPIntegrityError):
            sftp.get(path, out, manifest=shorter)
        assert open(out, "rb").read() == b"keep me"
        assert os.listdir(tmp_path) == ["out.bin"]
        with open(out + "2", "wb") as fl:
            with pytest.raises(SFTPIntegrityError):
                sftp.getfo(path, fl, manifest=shorter)
        sftp.remove(path)

    def test_get_rejects_remote_smaller_than_manifest(self, sftp, tmp_path):
        data = b"r" * BLOCK
        path = write_remote(sftp, "get-short", data)
        longer = DigestManifest(
            size=2 * BLOCK,
            block_size=BLOCK,
            digests=[sha(data), sha(b"missing")],
        )
        out = local_path(tmp_path)
        with pytest.raises(SFTPIntegrityError):
            sftp.get(path, out, manifest=longer)
        assert not os.path.exists(out)
        assert os.listdir(tmp_path) == []
        sftp.remove(path)

    def test_get_without_manifest_unchanged(self, sftp, tmp_path):
        data = b"plain" * 1000
        path = write_remote(sftp, "get-plain", data)
        out = local_path(tmp_path)
        sftp.get(path, out)
        assert open(out, "rb").read() == data
        sftp.remove(path)

    def test_get_with_invalid_manifest_does_not_touch_local(
        self, sftp, tmp_path
    ):
        data = b"m" * 10
        path = write_remote(sftp, "get-badmanifest", data)
        out = local_path(tmp_path)
        with open(out, "wb") as f:
            f.write(b"original")
        with pytest.raises(InvalidManifestError):
            sftp.get(
                path,
                out,
                manifest={"size": 10, "block_size": 0, "digests": []},
            )
        assert open(out, "rb").read() == b"original"
        sftp.remove(path)

    def test_getfo_prefetch_and_callback(self, sftp):
        data = os.urandom(6 * BLOCK)
        path = write_remote(sftp, "getfo-cb", data)
        import io

        progress = []
        fl = io.BytesIO()
        size = sftp.getfo(
            path,
            fl,
            callback=lambda done, total: progress.append((done, total)),
            prefetch=True,
            max_concurrent_prefetch_requests=2,
            manifest=manifest_for(data),
        )
        assert size == len(data)
        assert fl.getvalue() == data
        assert progress[-1] == (len(data), len(data))
        sftp.remove(path)
