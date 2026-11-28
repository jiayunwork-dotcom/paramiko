# Copyright (C) 2003-2007  Robey Pointer <robeypointer@gmail.com>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.

"""
SFTP file object
"""


from binascii import hexlify
from collections import deque
import socket
import threading
import time
from paramiko.common import DEBUG, io_sleep

from paramiko.file import BufferedFile
from paramiko.util import u
from paramiko.sftp import (
    CMD_CLOSE,
    CMD_READ,
    CMD_DATA,
    SFTPError,
    CMD_WRITE,
    CMD_STATUS,
    CMD_FSTAT,
    CMD_ATTRS,
    CMD_FSETSTAT,
    CMD_EXTENDED,
    int64,
)
from paramiko.sftp_attr import SFTPAttributes
from paramiko.sftp_manifest import (
    DigestManifest,
    SFTPIntegrityError,
    require_binary_read_only_mode,
)


class SFTPFile(BufferedFile):
    """
    Proxy object for a file on the remote server, in client mode SFTP.

    Instances of this class may be used as context managers in the same way
    that built-in Python file objects are.

    .. versionchanged:: 5.2
        Added the ``manifest`` argument.  When given, every byte handed back
        to the caller has been checked against a SHA-256 block digest first;
        see `.DigestManifest`.
    """

    # Some sftp servers will choke if you send read/write requests larger than
    # this size.
    MAX_REQUEST_SIZE = 32768

    def __init__(self, sftp, handle, mode="r", bufsize=-1, manifest=None):
        BufferedFile.__init__(self)
        self.sftp = sftp
        self.handle = handle
        BufferedFile._set_mode(self, mode, bufsize)
        self.pipelined = False
        self._prefetching = False
        self._prefetch_done = False
        self._prefetch_data = {}
        self._prefetch_extents = {}
        self._prefetch_lock = threading.Lock()
        self._saved_exception = None
        self._reqs = deque()
        # Integrity-check state; only used when a manifest was supplied.
        self._manifest = None
        if manifest is not None:
            require_binary_read_only_mode(mode)
            self._manifest = DigestManifest.from_object(manifest)
            # block index -> verified bytes
            self._verified_blocks = {}
            # block index -> {offset within block: bytes}, for blocks fetched
            # in several requests (large blocks, or short server reads)
            self._block_parts = {}
            # block index -> number of outstanding requests
            self._pending_blocks = {}
            # request number -> (block index, offset within block, length)
            self._manifest_requests = {}
            # requests sent but whose number has not been registered yet
            self._manifest_unregistered = 0
            # responses that arrived before their request number was known
            self._manifest_orphans = {}
            # block index -> exception describing why it can't be verified
            self._block_failures = {}
            # sticky failure: once set, every read on this handle raises
            self._integrity_error = None

    def __del__(self):
        self._close(async_=True)

    def close(self):
        """
        Close the file.
        """
        self._close(async_=False)

    def _close(self, async_=False):
        # We allow double-close without signaling an error, because real
        # Python file objects do.  However, we must protect against actually
        # sending multiple CMD_CLOSE packets, because after we close our
        # handle, the same handle may be re-allocated by the server, and we
        # may end up mysteriously closing some random other file.  (This is
        # especially important because we unconditionally call close() from
        # __del__.)
        if self._closed:
            return
        self.sftp._log(DEBUG, "close({})".format(u(hexlify(self.handle))))
        if self.pipelined:
            self.sftp._finish_responses(self)
        BufferedFile.close(self)
        try:
            if async_:
                # GC'd file handle could be called from an arbitrary thread
                # -- don't wait for a response
                self.sftp._async_request(type(None), CMD_CLOSE, self.handle)
            else:
                self.sftp._request(CMD_CLOSE, self.handle)
        except EOFError:
            # may have outlived the Transport connection
            pass
        except (IOError, socket.error):
            # may have outlived the Transport connection
            pass

    def _data_in_prefetch_requests(self, offset, size):
        k = [
            x for x in list(self._prefetch_extents.values()) if x[0] <= offset
        ]
        if len(k) == 0:
            return False
        k.sort(key=lambda x: x[0])
        buf_offset, buf_size = k[-1]
        if buf_offset + buf_size <= offset:
            # prefetch request ends before this one begins
            return False
        if buf_offset + buf_size >= offset + size:
            # inclusive
            return True
        # well, we have part of the request.  see if another chunk has
        # the rest.
        return self._data_in_prefetch_requests(
            buf_offset + buf_size, offset + size - buf_offset - buf_size
        )

    def _data_in_prefetch_buffers(self, offset):
        """
        if a block of data is present in the prefetch buffers, at the given
        offset, return the offset of the relevant prefetch buffer.  otherwise,
        return None.  this guarantees nothing about the number of bytes
        collected in the prefetch buffer so far.
        """
        k = [i for i in self._prefetch_data.keys() if i <= offset]
        if len(k) == 0:
            return None
        index = max(k)
        buf_offset = offset - index
        if buf_offset >= len(self._prefetch_data[index]):
            # it's not here
            return None
        return index

    def _read_prefetch(self, size):
        """
        read data out of the prefetch buffer, if possible.  if the data isn't
        in the buffer, return None.  otherwise, behaves like a normal read.
        """
        # while not closed, and haven't fetched past the current position,
        # and haven't reached EOF...
        while True:
            offset = self._data_in_prefetch_buffers(self._realpos)
            if offset is not None:
                break
            if self._prefetch_done or self._closed:
                break
            self.sftp._read_response()
            self._check_exception()
        if offset is None:
            self._prefetching = False
            return None
        prefetch = self._prefetch_data[offset]
        del self._prefetch_data[offset]

        buf_offset = self._realpos - offset
        if buf_offset > 0:
            self._prefetch_data[offset] = prefetch[:buf_offset]
            prefetch = prefetch[buf_offset:]
        if size < len(prefetch):
            self._prefetch_data[self._realpos + size] = prefetch[size:]
            prefetch = prefetch[:size]
        return prefetch

    def _read(self, size):
        size = min(size, self.MAX_REQUEST_SIZE)
        if self._manifest is not None:
            return self._manifest_read(size)
        if self._prefetching:
            data = self._read_prefetch(size)
            if data is not None:
                return data
        t, msg = self.sftp._request(
            CMD_READ, self.handle, int64(self._realpos), int(size)
        )
        if t != CMD_DATA:
            raise SFTPError("Expected data")
        return msg.get_string()

    def _write(self, data):
        # may write less than requested if it would exceed max packet size
        chunk = min(len(data), self.MAX_REQUEST_SIZE)
        sftp_async_request = self.sftp._async_request(
            type(None),
            CMD_WRITE,
            self.handle,
            int64(self._realpos),
            data[:chunk],
        )
        self._reqs.append(sftp_async_request)
        if not self.pipelined or (
            len(self._reqs) > 100 and self.sftp.sock.recv_ready()
        ):
            while len(self._reqs):
                req = self._reqs.popleft()
                t, msg = self.sftp._read_response(req)
                if t != CMD_STATUS:
                    raise SFTPError("Expected status")
                # convert_status already called
        return chunk

    def settimeout(self, timeout):
        """
        Set a timeout on read/write operations on the underlying socket or
        ssh `.Channel`.

        :param float timeout:
            seconds to wait for a pending read/write operation before raising
            ``socket.timeout``, or ``None`` for no timeout

        .. seealso:: `.Channel.settimeout`
        """
        self.sftp.sock.settimeout(timeout)

    def gettimeout(self):
        """
        Returns the timeout in seconds (as a `float`) associated with the
        socket or ssh `.Channel` used for this file.

        .. seealso:: `.Channel.gettimeout`
        """
        return self.sftp.sock.gettimeout()

    def setblocking(self, blocking):
        """
        Set blocking or non-blocking mode on the underiying socket or ssh
        `.Channel`.

        :param int blocking:
            0 to set non-blocking mode; non-0 to set blocking mode.

        .. seealso:: `.Channel.setblocking`
        """
        self.sftp.sock.setblocking(blocking)

    def seekable(self):
        """
        Check if the file supports random access.

        :return:
            `True` if the file supports random access. If `False`,
            :meth:`seek` will raise an exception
        """
        return True

    def seek(self, offset, whence=0):
        """
        Set the file's current position.

        See `file.seek` for details.

        .. versionchanged:: 5.2
            When the file was opened with a manifest, ``SEEK_END`` is relative
            to the manifest's declared size and positions past the end are
            clamped to it, so no read can be satisfied outside the manifest.
        """
        self.flush()
        if whence == self.SEEK_SET:
            self._realpos = self._pos = offset
        elif whence == self.SEEK_CUR:
            self._pos += offset
            self._realpos = self._pos
        else:
            if self._manifest is not None:
                size = self._manifest.size
            else:
                size = self._get_size()
            self._realpos = self._pos = size + offset
        if self._manifest is not None and self._pos < 0:
            # Negative offsets are meaningless against a manifest; the bytes
            # before offset zero do not exist, so treat them as EOF.
            self._realpos = self._pos = 0
        if self._manifest is not None:
            # A seek may point at data this handle has not fetched yet, or may
            # point at data fetched before the remote file could have changed.
            # Drop verification conclusions (and partial block buffers) so any
            # bytes fetched after the seek are checked afresh instead of
            # reusing stale ones.  In-flight requests are left alone: their
            # responses are freshly fetched and will be verified on arrival.
            with self._prefetch_lock:
                self._verified_blocks.clear()
                self._block_parts.clear()
        self._rbuffer = bytes()

    def read(self, size=None):
        """
        Read at most ``size`` bytes from the file.

        See `.BufferedFile.read` for details.

        .. versionchanged:: 5.2
            When the file was opened with a manifest, a sticky integrity
            failure raises here even if the requested bytes are already in the
            line buffer.
        """
        if self._manifest is not None:
            self._manifest_check_sticky()
        return super().read(size)

    def readline(self, size=None):
        """
        Read one entire line from the file.

        See `.BufferedFile.readline` for details.

        .. versionchanged:: 5.2
            When the file was opened with a manifest, a sticky integrity
            failure raises here even if the line is already in the buffer.
        """
        if self._manifest is not None:
            self._manifest_check_sticky()
        return super().readline(size)

    def stat(self):
        """
        Retrieve information about this file from the remote system.  This is
        exactly like `.SFTPClient.stat`, except that it operates on an
        already-open file.

        :returns:
            an `.SFTPAttributes` object containing attributes about this file.
        """
        t, msg = self.sftp._request(CMD_FSTAT, self.handle)
        if t != CMD_ATTRS:
            raise SFTPError("Expected attributes")
        return SFTPAttributes._from_msg(msg)

    def chmod(self, mode):
        """
        Change the mode (permissions) of this file.  The permissions are
        unix-style and identical to those used by Python's `os.chmod`
        function.

        :param int mode: new permissions
        """
        self.sftp._log(
            DEBUG, "chmod({}, {!r})".format(hexlify(self.handle), mode)
        )
        attr = SFTPAttributes()
        attr.st_mode = mode
        self.sftp._request(CMD_FSETSTAT, self.handle, attr)

    def chown(self, uid, gid):
        """
        Change the owner (``uid``) and group (``gid``) of this file.  As with
        Python's `os.chown` function, you must pass both arguments, so if you
        only want to change one, use `stat` first to retrieve the current
        owner and group.

        :param int uid: new owner's uid
        :param int gid: new group id
        """
        self.sftp._log(
            DEBUG,
            "chown({}, {!r}, {!r})".format(hexlify(self.handle), uid, gid),
        )
        attr = SFTPAttributes()
        attr.st_uid, attr.st_gid = uid, gid
        self.sftp._request(CMD_FSETSTAT, self.handle, attr)

    def utime(self, times):
        """
        Set the access and modified times of this file.  If
        ``times`` is ``None``, then the file's access and modified times are
        set to the current time.  Otherwise, ``times`` must be a 2-tuple of
        numbers, of the form ``(atime, mtime)``, which is used to set the
        access and modified times, respectively.  This bizarre API is mimicked
        from Python for the sake of consistency -- I apologize.

        :param tuple times:
            ``None`` or a tuple of (access time, modified time) in standard
            internet epoch time (seconds since 01 January 1970 GMT)
        """
        if times is None:
            times = (time.time(), time.time())
        self.sftp._log(
            DEBUG, "utime({}, {!r})".format(hexlify(self.handle), times)
        )
        attr = SFTPAttributes()
        attr.st_atime, attr.st_mtime = times
        self.sftp._request(CMD_FSETSTAT, self.handle, attr)

    def truncate(self, size):
        """
        Change the size of this file.  This usually extends
        or shrinks the size of the file, just like the ``truncate()`` method on
        Python file objects.

        :param size: the new size of the file
        """
        self.sftp._log(
            DEBUG, "truncate({}, {!r})".format(hexlify(self.handle), size)
        )
        attr = SFTPAttributes()
        attr.st_size = size
        self.sftp._request(CMD_FSETSTAT, self.handle, attr)

    def check(self, hash_algorithm, offset=0, length=0, block_size=0):
        """
        Ask the server for a hash of a section of this file.  This can be used
        to verify a successful upload or download, or for various rsync-like
        operations.

        The file is hashed from ``offset``, for ``length`` bytes.
        If ``length`` is 0, the remainder of the file is hashed.  Thus, if both
        ``offset`` and ``length`` are zero, the entire file is hashed.

        Normally, ``block_size`` will be 0 (the default), and this method will
        return a byte string representing the requested hash (for example, a
        string of length 16 for MD5, or 20 for SHA-1).  If a non-zero
        ``block_size`` is given, each chunk of the file (from ``offset`` to
        ``offset + length``) of ``block_size`` bytes is computed as a separate
        hash.  The hash results are all concatenated and returned as a single
        string.

        For example, ``check('sha1', 0, 1024, 512)`` will return a string of
        length 40.  The first 20 bytes will be the SHA-1 of the first 512 bytes
        of the file, and the last 20 bytes will be the SHA-1 of the next 512
        bytes.

        :param str hash_algorithm:
            the name of the hash algorithm to use (normally ``"sha1"`` or
            ``"md5"``)
        :param offset:
            offset into the file to begin hashing (0 means to start from the
            beginning)
        :param length:
            number of bytes to hash (0 means continue to the end of the file)
        :param int block_size:
            number of bytes to hash per result (must not be less than 256; 0
            means to compute only one hash of the entire segment)
        :return:
            `str` of bytes representing the hash of each block, concatenated
            together

        :raises:
            ``IOError`` -- if the server doesn't support the "check-file"
            extension, or possibly doesn't support the hash algorithm requested

        .. note:: Many (most?) servers don't support this extension yet.

        .. versionadded:: 1.4
        """
        t, msg = self.sftp._request(
            CMD_EXTENDED,
            "check-file",
            self.handle,
            hash_algorithm,
            int64(offset),
            int64(length),
            block_size,
        )
        msg.get_text()  # ext
        msg.get_text()  # alg
        data = msg.get_remainder()
        return data

    def set_pipelined(self, pipelined=True):
        """
        Turn on/off the pipelining of write operations to this file.  When
        pipelining is on, paramiko won't wait for the server response after
        each write operation.  Instead, they're collected as they come in. At
        the first non-write operation (including `.close`), all remaining
        server responses are collected.  This means that if there was an error
        with one of your later writes, an exception might be thrown from within
        `.close` instead of `.write`.

        By default, files are not pipelined.

        :param bool pipelined:
            ``True`` if pipelining should be turned on for this file; ``False``
            otherwise

        .. versionadded:: 1.5
        """
        self.pipelined = pipelined

    def prefetch(self, file_size=None, max_concurrent_requests=None):
        """
        Pre-fetch the remaining contents of this file in anticipation of future
        `.read` calls.  If reading the entire file, pre-fetching can
        dramatically improve the download speed by avoiding roundtrip latency.
        The file's contents are incrementally buffered in a background thread.

        The prefetched data is stored in a buffer until read via the `.read`
        method.  Once data has been read, it's removed from the buffer.  The
        data may be read in a random order (using `.seek`); chunks of the
        buffer that haven't been read will continue to be buffered.

        :param int file_size:
            When this is ``None`` (the default), this method calls `stat` to
            determine the remote file size. In some situations, doing so can
            cause exceptions or hangs (see `#562
            <https://github.com/paramiko/paramiko/pull/562>`_); as a
            workaround, one may call `stat` explicitly and pass its value in
            via this parameter.
        :param int max_concurrent_requests:
            The maximum number of concurrent read requests to prefetch. See
            `.SFTPClient.get` (its ``max_concurrent_prefetch_requests`` param)
            for details.

        .. versionadded:: 1.5.1
        .. versionchanged:: 1.16.0
            The ``file_size`` parameter was added (with no default value).
        .. versionchanged:: 1.16.1
            The ``file_size`` parameter was made optional for backwards
            compatibility.
        .. versionchanged:: 3.3
            Added ``max_concurrent_requests``.
        .. versionchanged:: 5.2
            When the file was opened with a manifest, the prefetch region is
            taken from the manifest rather than from ``file_size`` (which is
            ignored), and every block is verified as it arrives.  Responses
            may complete out of order.
        """
        if self._manifest is not None:
            self._manifest_prefetch(file_size, max_concurrent_requests)
            return
        if file_size is None:
            file_size = self.stat().st_size

        # queue up async reads for the rest of the file
        chunks = []
        n = self._realpos
        while n < file_size:
            chunk = min(self.MAX_REQUEST_SIZE, file_size - n)
            chunks.append((n, chunk))
            n += chunk
        if len(chunks) > 0:
            self._start_prefetch(chunks, max_concurrent_requests)

    def readv(self, chunks, max_concurrent_prefetch_requests=None):
        """
        Read a set of blocks from the file by (offset, length).  This is more
        efficient than doing a series of `.seek` and `.read` calls, since the
        prefetch machinery is used to retrieve all the requested blocks at
        once.

        :param chunks:
            a list of ``(offset, length)`` tuples indicating which sections of
            the file to read
        :param int max_concurrent_prefetch_requests:
            The maximum number of concurrent read requests to prefetch. See
            `.SFTPClient.get` (its ``max_concurrent_prefetch_requests`` param)
            for details.
        :return: a list of blocks read, in the same order as in ``chunks``

        .. versionadded:: 1.5.4
        .. versionchanged:: 3.3
            Added ``max_concurrent_prefetch_requests``.
        .. versionchanged:: 5.2
            When the file was opened with a manifest, ranges past the
            manifest's size are trimmed to it, each block is verified before
            any of its bytes are yielded, and the requested blocks are
            prefetched in parallel (responses may arrive out of order).
        """
        self.sftp._log(
            DEBUG, "readv({}, {!r})".format(hexlify(self.handle), chunks)
        )

        if self._manifest is not None:
            yield from self._manifest_readv(
                chunks, max_concurrent_prefetch_requests
            )
            return

        read_chunks = []
        for offset, size in chunks:
            # don't fetch data that's already in the prefetch buffer
            if self._data_in_prefetch_buffers(
                offset
            ) or self._data_in_prefetch_requests(offset, size):
                continue

            # break up anything larger than the max read size
            while size > 0:
                chunk_size = min(size, self.MAX_REQUEST_SIZE)
                read_chunks.append((offset, chunk_size))
                offset += chunk_size
                size -= chunk_size

        self._start_prefetch(read_chunks, max_concurrent_prefetch_requests)
        # now we can just devolve to a bunch of read()s :)
        for x in chunks:
            self.seek(x[0])
            yield self.read(x[1])

    # ...internals...

    def _get_size(self):
        try:
            return self.stat().st_size
        except:
            return 0

    def _start_prefetch(self, chunks, max_concurrent_requests=None):
        self._prefetching = True
        self._prefetch_done = False

        t = threading.Thread(
            target=self._prefetch_thread,
            args=(chunks, max_concurrent_requests),
        )
        t.daemon = True
        t.start()

    def _prefetch_thread(self, chunks, max_concurrent_requests):
        # do these read requests in a temporary thread because there may be
        # a lot of them, so it may block.
        for offset, length in chunks:
            # Limit the number of concurrent requests in a busy-loop
            if max_concurrent_requests is not None:
                while True:
                    with self._prefetch_lock:
                        pf_len = len(self._prefetch_extents)
                        if pf_len < max_concurrent_requests:
                            break
                    time.sleep(io_sleep)

            num = self.sftp._async_request(
                self, CMD_READ, self.handle, int64(offset), int(length)
            )
            with self._prefetch_lock:
                self._prefetch_extents[num] = (offset, length)

    def _async_response(self, t, msg, num):
        if self._manifest is not None:
            self._manifest_handle_response(t, msg, num)
            return
        if t == CMD_STATUS:
            # save exception and re-raise it on next file operation
            try:
                self.sftp._convert_status(msg)
            except Exception as e:
                self._saved_exception = e
            return
        if t != CMD_DATA:
            raise SFTPError("Expected data")
        data = msg.get_string()
        while True:
            with self._prefetch_lock:
                # spin if in race with _prefetch_thread
                if num in self._prefetch_extents:
                    offset, length = self._prefetch_extents[num]
                    self._prefetch_data[offset] = data
                    del self._prefetch_extents[num]
                    if len(self._prefetch_extents) == 0:
                        self._prefetch_done = True
                    break

    def _check_exception(self):
        """if there's a saved exception, raise & clear it"""
        if self._saved_exception is not None:
            x = self._saved_exception
            self._saved_exception = None
            raise x

    # ...manifest-backed reads...

    def _manifest_fail(self, error):
        # Integrity failures are sticky once a *read* has hit one: it and all
        # later reads on this handle raise.  Merely discovering a bad block
        # during prefetch records it per-block (see _manifest_block_failure)
        # without poisoning reads of other, good blocks.
        if self._integrity_error is None:
            self._integrity_error = error
            # Drop any bytes read-ahead into the line buffer: they must not be
            # returned by a later read()/readline() that would otherwise skip
            # touching the stream (and thus skip the sticky check).
            self._rbuffer = bytes()
        return error

    def _manifest_block_failure(self, index, error):
        """Record that block ``index`` can never be verified."""
        if self._integrity_error is None and index not in self._block_failures:
            self._block_failures[index] = error
        return error

    def _manifest_check_sticky(self):
        if self._integrity_error is not None:
            raise self._integrity_error

    def _manifest_block_missing(self, index):
        """
        Return the ranges of block ``index`` not yet received.

        Called with ``_prefetch_lock`` held.  Ranges are returned in offset
        order and never overlap bytes already buffered.
        """
        total = self._manifest.block_length(index)
        parts = sorted(self._block_parts.get(index, {}).items())
        missing = []
        pos = 0
        for offset, data in parts:
            if offset > pos:
                missing.append((pos, offset - pos))
            pos = max(pos, offset + len(data))
            if pos >= total:
                break
        if pos < total:
            missing.append((pos, total - pos))
        return missing

    def _manifest_issue(
        self, index, offset, length, max_concurrent=None, drain=False
    ):
        """
        Send one async read for part of block ``index``.

        The caller must already have counted this request in
        ``_pending_blocks``.  Blocks the calling thread only while the
        concurrency limit is saturated, so prefetches stay parallel while
        respecting the caller's limit.

        ``drain`` must only be set by the thread that owns response reading
        (the foreground reader); it lets that thread service responses while
        waiting for a slot that an outstanding prefetch request is holding,
        instead of spinning forever.  Prefetch threads never drain, keeping
        response reading single-threaded.

        The packet is sent without holding the state lock (holding it across a
        socket write risks stalling the reader that would free the send
        window).  A response may consequently be serviced by another thread
        before its number is registered here; `_manifest_handle_response`
        parks such early responses and they are replayed once the number is
        known.
        """
        absolute = self._manifest.block_offset(index) + offset
        while True:
            with self._prefetch_lock:
                if (
                    max_concurrent is None
                    or len(self._manifest_requests) < max_concurrent
                ):
                    break
                outstanding = bool(
                    self._manifest_requests or self._manifest_unregistered
                )
            if drain and outstanding:
                self.sftp._read_response()
                self._check_exception()
            else:
                time.sleep(io_sleep)
        with self._prefetch_lock:
            self._manifest_unregistered += 1
        try:
            num = self.sftp._async_request(
                self, CMD_READ, self.handle, int64(absolute), int(length)
            )
        except Exception:
            with self._prefetch_lock:
                self._manifest_unregistered -= 1
            raise
        with self._prefetch_lock:
            self._manifest_unregistered -= 1
            self._manifest_requests[num] = (index, offset, length)
            # Mirror into the prefetch-extents map so concurrency is
            # observable exactly as in non-manifest prefetching.
            self._prefetch_extents[num] = (absolute, length)
            early = self._manifest_orphans.pop(num, None)
        if early is not None:
            self._manifest_handle_response(*early)
        return num

    def _manifest_release(self, index, count=1):
        """Drop ``count`` outstanding-request reservations for ``index``."""
        with self._prefetch_lock:
            pending = self._pending_blocks.get(index, 0) - count
            if pending > 0:
                self._pending_blocks[index] = pending
            else:
                self._pending_blocks.pop(index, None)

    def _manifest_request_block(self, index, max_concurrent=None, drain=False):
        """
        Request whatever part of block ``index`` has not arrived yet.

        Atomically claims the block so two threads cannot both schedule it.
        Blocks larger than the maximum request size are fetched in several
        pieces, which always happens in parallel.

        ``drain`` is passed through to `_manifest_issue`; it must only be set
        by the thread that owns response reading.
        """
        with self._prefetch_lock:
            if (
                index in self._verified_blocks
                or index in self._block_failures
                or self._pending_blocks.get(index, 0)
            ):
                return []
            missing = self._manifest_block_missing(index)
            chunks = []
            for offset, length in missing:
                while length > 0:
                    chunk = min(length, self.MAX_REQUEST_SIZE)
                    chunks.append((offset, chunk))
                    offset += chunk
                    length -= chunk
            if not chunks:
                return []
            # Reserve the block before releasing the lock so concurrent
            # callers (foreground read and prefetch thread) don't duplicate
            # the same requests.
            self._pending_blocks[index] = len(chunks)
        issued = 0
        try:
            for offset, length in chunks:
                self._manifest_issue(
                    index, offset, length, max_concurrent, drain=drain
                )
                issued += 1
        except Exception:
            # Release the reservation for chunks we never managed to send.
            remaining = len(chunks) - issued
            if remaining:
                self._manifest_release(index, remaining)
            raise
        return chunks

    def _manifest_verify_block(self, index):
        """Verify a received block, moving it into the verified cache."""
        with self._prefetch_lock:
            if index in self._verified_blocks:
                return
            parts = self._block_parts.get(index)
            if parts is None:
                return
            total = self._manifest.block_length(index)
            data = bytearray()
            for offset, chunk in sorted(parts.items()):
                if offset != len(data):
                    # A hole means the block is not complete yet.
                    return
                data.extend(chunk)
            if len(data) != total:
                return
            data = bytes(data)
            if not self._manifest.verify_block(index, data):
                self._manifest_block_failure(
                    index,
                    SFTPIntegrityError(
                        "SHA-256 mismatch in block {} of {} (bytes {}..{}) "
                        "for {}".format(
                            index,
                            self._manifest.block_count,
                            self._manifest.block_offset(index),
                            self._manifest.block_offset(index) + total,
                            u(hexlify(self.handle)),
                        )
                    ),
                )
            else:
                self._verified_blocks[index] = data
            del self._block_parts[index]

    def _manifest_handle_response(self, t, msg, num):
        """Process an async response for a manifest-driven request."""
        error = None
        data = None
        with self._prefetch_lock:
            key = self._manifest_requests.pop(num, None)
            if key is None:
                # The request was just sent by _manifest_issue() but its
                # number has not been registered here yet (another thread is
                # servicing the socket).  Park the response; _manifest_issue
                # replays it once it knows the number.
                self._manifest_orphans[num] = (t, msg, num)
                return
            index, offset, length = key
            pending = self._pending_blocks.get(index, 0) - 1
            if pending > 0:
                self._pending_blocks[index] = pending
            else:
                self._pending_blocks.pop(index, None)
            self._prefetch_extents.pop(num, None)
            if not self._manifest_requests and not self._prefetch_extents:
                self._prefetch_done = True
            already_verified = index in self._verified_blocks
        if already_verified:
            return
        if t == CMD_STATUS:
            try:
                self.sftp._convert_status(msg)
            except EOFError:
                error = SFTPIntegrityError(
                    "unexpected end of file while reading block {} "
                    "(bytes {}..{}) of {}".format(
                        index,
                        self._manifest.block_offset(index),
                        self._manifest.block_offset(index)
                        + self._manifest.block_length(index),
                        u(hexlify(self.handle)),
                    )
                )
            except Exception as e:
                error = e
            else:
                # A success status is not a valid reply to CMD_READ.
                error = SFTPError("Expected data")
        elif t != CMD_DATA:
            error = SFTPError("Expected data")
        else:
            data = msg.get_string()

        with self._prefetch_lock:
            if error is not None:
                self._manifest_block_failure(index, error)
                self._block_parts.pop(index, None)
                return
            if len(data) == 0:
                self._manifest_block_failure(
                    index,
                    SFTPIntegrityError(
                        "unexpected end of file while reading block {} "
                        "of {}".format(index, u(hexlify(self.handle)))
                    ),
                )
                return
            total = self._manifest.block_length(index)
            if offset + len(data) > total:
                self._manifest_block_failure(
                    index,
                    SFTPIntegrityError(
                        "server returned more data than expected for block "
                        "{} of {}".format(index, u(hexlify(self.handle)))
                    ),
                )
                return
            self._block_parts.setdefault(index, {})[offset] = data
        self._manifest_verify_block(index)

    def _manifest_ensure_block(self, index):
        """
        Block until block ``index`` is verified, or raise.

        This is the single gate through which manifest-backed reads pass; it
        is shared by ordinary reads, `readv` and prefetching.
        """
        self._manifest_check_sticky()
        while True:
            with self._prefetch_lock:
                if index in self._verified_blocks:
                    return
                failure = self._block_failures.get(index)
                pending = self._pending_blocks.get(index, 0)
                # A response may still be on its way for a request that was
                # sent but not yet registered (see _manifest_issue), so count
                # those too rather than declaring the block idle.
                outstanding = bool(
                    self._manifest_requests or self._manifest_unregistered
                )
            if failure is not None:
                raise self._manifest_fail(failure)
            if pending == 0:
                # Nobody has outstanding requests for this block; claim it.
                # _manifest_request_block() is a no-op if a prefetch thread
                # has just claimed it, so this cannot duplicate requests.
                # We are the response-reading thread, so draining is safe
                # here even if the prefetch thread holds every slot.
                self._manifest_request_block(index, drain=True)
                with self._prefetch_lock:
                    if index in self._verified_blocks:
                        return
                    failure = self._block_failures.get(index)
                    pending = self._pending_blocks.get(index, 0)
                    outstanding = bool(
                        self._manifest_requests or self._manifest_unregistered
                    )
                if failure is not None:
                    raise self._manifest_fail(failure)
            if outstanding:
                # Wait for a response (ours or the prefetch thread's);
                # prefetch responses may complete blocks in any order.  This
                # also frees concurrency slots the prefetch thread may be
                # waiting on.
                self.sftp._read_response()
                self._check_exception()
            elif pending:
                # Our own requests are queued but another thread is servicing
                # the socket; yield and re-check rather than blocking on a
                # read that thread is already performing.
                time.sleep(io_sleep)
            else:
                # A prefetch thread claimed this block but hasn't sent its
                # requests yet.  Yield and re-check rather than block on a
                # socket that has nothing to deliver.
                time.sleep(io_sleep)

    def _manifest_read(self, size):
        size = min(size, self.MAX_REQUEST_SIZE)
        # Sharing one handle between threads that seek independently is not a
        # supported usage, but another thread may still evict a block between
        # verification and extraction; retry a bounded number of times rather
        # than crashing, instead of recursing without limit.
        for _ in range(3):
            data = self._manifest_read_once(size)
            if data is not None:
                return data
        return self._manifest_read_once(size, strict=True)

    def _manifest_read_once(self, size, strict=False):
        self._manifest_check_sticky()
        if size <= 0:
            return bytes()
        manifest = self._manifest
        start = self._realpos
        if start >= manifest.size:
            return bytes()
        end = min(start + size, manifest.size)
        if end <= start:
            return bytes()
        block_size = manifest.block_size
        first = start // block_size
        last = (end - 1) // block_size
        for index in range(first, last + 1):
            self._manifest_ensure_block(index)
        with self._prefetch_lock:
            blocks = [
                self._verified_blocks.get(i) for i in range(first, last + 1)
            ]
            # Verified blocks before the current read will not be needed by a
            # sequential reader again; drop them so long downloads don't
            # retain the whole file in memory.  Seeks drop the cache too, so
            # nothing is ever served from a pre-seek verification conclusion.
            for index in range(first, last):
                self._verified_blocks.pop(index, None)
        if any(block is None for block in blocks):
            if strict:
                raise SFTPIntegrityError(
                    "verified block was discarded before it could be read "
                    "(concurrent seeks on one file handle are unsupported)"
                )
            return None
        out = bytearray()
        for index, block in zip(range(first, last + 1), blocks):
            base = index * block_size
            lo = max(start, base) - base
            hi = min(end, base + len(block)) - base
            out.extend(block[lo:hi])
        return bytes(out)

    def _manifest_prefetch_blocks_from(self, offset):
        manifest = self._manifest
        if offset >= manifest.size:
            return []
        first = offset // manifest.block_size
        last = (manifest.size - 1) // manifest.block_size
        return list(range(first, last + 1))

    def _manifest_start_prefetch(self, indexes, max_concurrent_requests=None):
        if not indexes:
            return
        t = threading.Thread(
            target=self._manifest_prefetch_thread,
            args=(indexes, max_concurrent_requests),
        )
        t.daemon = True
        t.start()

    def _manifest_prefetch_thread(self, indexes, max_concurrent_requests):
        for index in indexes:
            with self._prefetch_lock:
                if (
                    index in self._verified_blocks
                    or index in self._block_failures
                    or self._pending_blocks.get(index, 0)
                ):
                    continue
            self._manifest_request_block(index, max_concurrent_requests)

    def _manifest_prefetch(self, file_size=None, max_concurrent_requests=None):
        # The manifest is authoritative: the file size passed by callers (or
        # obtained from stat()) is deliberately ignored here.
        indexes = self._manifest_prefetch_blocks_from(self._realpos)
        self._manifest_start_prefetch(indexes, max_concurrent_requests)

    def _manifest_readv(self, chunks, max_concurrent_prefetch_requests=None):
        manifest = self._manifest
        indexes = set()
        for offset, size in chunks:
            if size <= 0 or offset >= manifest.size:
                continue
            end = min(offset + size, manifest.size)
            if end <= offset:
                continue
            block_size = manifest.block_size
            indexes.update(
                range(offset // block_size, (end - 1) // block_size + 1)
            )
        self._manifest_start_prefetch(
            sorted(indexes), max_concurrent_prefetch_requests
        )
        for offset, size in chunks:
            # Move internally rather than via seek(): readv's own position
            # changes must not discard verification state or the blocks the
            # prefetch thread is fetching for the other chunks.  Like the
            # ordinary readv path, the file is left positioned after the last
            # chunk read.
            self._pos = self._realpos = offset
            self._rbuffer = bytes()
            yield self.read(size)
