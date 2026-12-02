"""Read-only file transport abstractions (local filesystem and SSH/SFTP)."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import stat as stat_mod
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

import asyncssh

from soar.common.crypto import sha256_hex

_FINGERPRINT_BYTES = 512
_TAIL_CHECK_BYTES = 64


def _require_bytes(data: object) -> bytes:
    """asyncssh types file reads as str; files are opened "rb", so check instead of converting."""
    if not isinstance(data, bytes):
        raise TypeError(f"SFTP read returned {type(data).__name__}, expected bytes")
    return data


@dataclass(frozen=True)
class FileInfo:
    """Metadata for a remote or local log file."""

    path: str
    inode: int | None
    size: int


@runtime_checkable
class Transport(Protocol):
    """Read-only async transport interface for reading log files."""

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        """List regular files matching *glob* inside *directory*."""
        ...

    async def stat(self, path: str) -> FileInfo | None:
        """Return FileInfo for *path*, or None if it does not exist."""
        ...

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        """Read up to *max_bytes* from *path* starting at byte *offset*."""
        ...

    async def read_all(self, path: str) -> bytes:
        """Read the entire contents of *path*."""
        ...

    async def realpath(self, path: str) -> str:
        """Resolve symlinks and return the canonical path for *path*."""
        ...

    async def close(self) -> None:
        """Release underlying transport resources."""
        ...


async def file_id(transport: Transport, info: FileInfo) -> str:
    """Compute a stable file identifier from inode (when available) or length-tagged prefix hash."""
    if info.inode is not None:
        return f"ino:{info.inode}"
    if info.size <= 0:
        return "fp:empty"
    head = await transport.read(info.path, 0, _FINGERPRINT_BYTES)
    if not head:
        return "fp:empty"
    return f"fp:{len(head)}:{sha256_hex(head)}"


def parse_fingerprint(fid: str) -> tuple[int, str] | None:
    """Parse ``fp:<len>:<sha256>`` into ``(prefix_len, sha256)``, or None if not length-tagged."""
    if not fid.startswith("fp:"):
        return None
    parts = fid.split(":", 2)
    if len(parts) != 3:
        return None
    try:
        prefix_len = int(parts[1])
    except ValueError:
        return None
    if prefix_len <= 0 or not parts[2]:
        return None
    return (prefix_len, parts[2])


async def tail_hash(
    transport: Transport,
    path: str,
    offset: int,
    tail_bytes: int = _TAIL_CHECK_BYTES,
) -> str | None:
    """Compute SHA-256 of up to *tail_bytes* immediately preceding *offset*."""
    if offset <= 0:
        return None
    start = max(0, offset - tail_bytes)
    length = offset - start
    chunk = await transport.read(path, start, length)
    if len(chunk) != length:
        return None
    return sha256_hex(chunk)


class LocalFileTransport:
    """Local filesystem transport used in development and test fixtures."""

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        """List regular files matching *glob* in *directory*, sorted by path."""
        base = Path(directory)
        if not base.exists() or not base.is_dir():
            return []
        items: list[FileInfo] = []
        for entry in base.glob(glob):
            if entry.is_file():
                st = entry.stat()
                items.append(FileInfo(path=str(entry), inode=st.st_ino, size=st.st_size))
        items.sort(key=lambda item: item.path)
        return items

    async def stat(self, path: str) -> FileInfo | None:
        """Stat a local regular file, returning None if absent."""
        target = Path(path)
        if not target.exists() or not target.is_file():
            return None
        st = target.stat()
        return FileInfo(path=str(target), inode=st.st_ino, size=st.st_size)

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        """Read up to *max_bytes* starting at *offset* from a local file."""
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if max_bytes <= 0:
            return b""
        with Path(path).open("rb") as fh:
            fh.seek(offset)
            return fh.read(max_bytes)

    async def read_all(self, path: str) -> bytes:
        """Read the entire local file as bytes."""
        return Path(path).read_bytes()

    async def realpath(self, path: str) -> str:
        """Resolve symlinks on the local filesystem via os.path.realpath."""
        return os.path.realpath(path)

    async def close(self) -> None:
        """No-op close for local filesystem transport."""
        return None


class SshSftpTransport:
    """Read-only SSH/SFTP transport (SFTP v3; host-key verification mandatory, key-based auth)."""

    def __init__(
        self,
        host: str,
        username: str = "soar-reader",
        client_keys: str | Path | Sequence[str | Path] = (),
        known_hosts: str | Path = "/etc/soar/known_hosts",
        port: int = 22,
        connect_timeout: float = 10.0,
    ) -> None:
        known_hosts_str = str(known_hosts).strip() if known_hosts is not None else ""
        if not known_hosts_str:
            raise ValueError("known_hosts path is required and host-key verification cannot be disabled")
        if isinstance(client_keys, str | Path):
            keys = [str(client_keys)] if str(client_keys).strip() else []
        else:
            keys = [str(k) for k in client_keys if str(k).strip()]
        if not keys:
            raise ValueError("At least one SSH client key path is required for key-based auth")

        self._host = host
        self._username = username
        self._client_keys = keys
        self._known_hosts = known_hosts_str
        self._port = port
        self._connect_timeout = connect_timeout
        self._conn: asyncssh.SSHClientConnection | None = None
        self._sftp: asyncssh.SFTPClient | None = None

    async def _ensure_sftp(self) -> asyncssh.SFTPClient:
        if self._conn is None or self._conn.is_closed() or self._sftp is None:
            self._conn = await asyncssh.connect(
                host=self._host,
                port=self._port,
                username=self._username,
                client_keys=self._client_keys,
                known_hosts=self._known_hosts,
                password=None,
                kbdint_auth=False,
                connect_timeout=self._connect_timeout,
            )
            self._sftp = await self._conn.start_sftp_client()
        return self._sftp

    async def _reset_connection(self) -> None:
        if self._sftp is not None:
            self._sftp.exit()
            self._sftp = None
        if self._conn is not None:
            self._conn.close()
            await self._conn.wait_closed()
            self._conn = None

    async def list_files(self, directory: str, glob: str) -> list[FileInfo]:
        """List regular files matching *glob* via SFTP (inode is always None in SFTP v3)."""
        try:
            sftp = await self._ensure_sftp()
            try:
                entries = await sftp.readdir(directory)
            except asyncssh.SFTPNoSuchFile:
                return []
            items: list[FileInfo] = []
            for entry in entries:
                name = str(entry.filename)
                if name in (".", "..") or not fnmatch.fnmatch(name, glob):
                    continue
                attrs = entry.attrs
                perms = getattr(attrs, "permissions", None)
                if perms is not None and not stat_mod.S_ISREG(int(perms)):
                    continue
                if perms is None and getattr(attrs, "type", None) == asyncssh.FILEXFER_TYPE_DIRECTORY:
                    continue
                full_path = posixpath.join(directory, name)
                size = int(getattr(attrs, "size", 0) or 0)
                items.append(FileInfo(path=full_path, inode=None, size=size))
            items.sort(key=lambda item: item.path)
            return items
        except (OSError, asyncssh.Error):
            await self._reset_connection()
            raise

    async def stat(self, path: str) -> FileInfo | None:
        """Stat a remote file via SFTP, returning None if absent (inode is always None)."""
        try:
            sftp = await self._ensure_sftp()
            try:
                attrs = await sftp.stat(path)
            except asyncssh.SFTPNoSuchFile:
                return None
            perms = getattr(attrs, "permissions", None)
            if perms is not None and not stat_mod.S_ISREG(int(perms)):
                return None
            size = int(getattr(attrs, "size", 0) or 0)
            return FileInfo(path=path, inode=None, size=size)
        except (OSError, asyncssh.Error):
            await self._reset_connection()
            raise

    async def read(self, path: str, offset: int, max_bytes: int) -> bytes:
        """Read up to *max_bytes* starting at *offset* from a remote file via SFTP."""
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if max_bytes <= 0:
            return b""
        try:
            sftp = await self._ensure_sftp()
            async with sftp.open(path, "rb") as fh:
                await fh.seek(offset)
                data: object = await fh.read(max_bytes)
                return _require_bytes(data)
        except (OSError, asyncssh.Error):
            await self._reset_connection()
            raise

    async def read_all(self, path: str) -> bytes:
        """Read an entire remote file via SFTP."""
        try:
            sftp = await self._ensure_sftp()
            async with sftp.open(path, "rb") as fh:
                data: object = await fh.read()
                return _require_bytes(data)
        except (OSError, asyncssh.Error):
            await self._reset_connection()
            raise

    async def realpath(self, path: str) -> str:
        """Resolve symlinks on the remote filesystem via SFTP realpath."""
        try:
            sftp = await self._ensure_sftp()
            try:
                resolved = await sftp.realpath(path)
                return str(resolved)
            except asyncssh.SFTPNoSuchFile:
                return path
        except (OSError, asyncssh.Error):
            await self._reset_connection()
            raise

    async def close(self) -> None:
        """Close SFTP and SSH connections."""
        await self._reset_connection()
