#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115FuseOperations"]

import errno

from asyncio import to_thread, run as async_run, Lock
from collections import defaultdict
from collections.abc import Callable
from functools import update_wrapper
from io import BytesIO
from os import fsdecode, fsencode, makedirs, PathLike
from os.path import abspath, exists
from pathlib import Path
from stat import S_IFDIR, S_IFREG, S_IFLNK
from subprocess import run as sprun
from typing import Any
from uuid import uuid4

from httpfile import AsyncHTTPFileReader
from p115client import P115Client
from path_predicate import MappingPath
from pyfuse3 import ( # type: ignore
    readdir_reply, init as pyfuse3_init, EntryAttributes, FileHandleT, 
    FileInfo, FUSEError, InodeT, Operations, ReaddirToken, RequestContext, 
)
from richlog_fs import access_log, get_logger

from pyfuse3 import asyncio as pyfuse3_asyncio # type: ignore
pyfuse3_asyncio.enable()

if __name__ == "__main__":
    from base import DavFS # type: ignore
else:
    from .base import DavFS

logger = get_logger("p115fuse3")
log = access_log(logger=logger, level=None)


def attr_to_entry(attr: dict, /) -> EntryAttributes:
    if attr["is_dir"]:
        mode = S_IFDIR | 0o555
    else:
        mode = S_IFREG | 0o444
    if attr.get("is_link"):
        mode |= S_IFLNK
    entry = EntryAttributes()
    entry.st_ino = attr.get("id", 0)
    entry.st_mode = mode
    entry.st_nlink = 1
    entry.st_uid = 0
    entry.st_gid = 0
    entry.st_size = attr.get("size", 0)
    entry.st_atime_ns = attr.get("atime", 0) * (10 ** 9)
    entry.st_mtime_ns = attr.get("mtime", 0) * (10 ** 9)
    entry.st_ctime_ns = attr.get("ctime", 0) * (10 ** 9)
    return entry


def redirect_error(func, /):
    async def wrapper(*args, **kwds):
        try:
            return await func(*args, **kwds)
        except FUSEError:
            raise
        except OSError as e:
            raise FUSEError(e.errno or errno.EIO) from e
        except Exception as e:
            raise FUSEError(errno.EIO) from e
    return update_wrapper(wrapper, func)


class P115FuseOperations(Operations):

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
        dbfile: str | PathLike = "", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
    ) -> None:
        self.fs = DavFS(
            client=client, 
            dbfile=dbfile, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
            strm_origin=strm_origin, 
        )
        self._id_file_map: dict[int, Any] = dict()
        self._read_lock: defaultdict[int, Lock] = defaultdict(Lock)

    @redirect_error
    @log
    async def lookup(
        self, 
        parent_inode: InodeT, 
        name: bytes, 
        ctx: RequestContext, 
    ) -> EntryAttributes:
        pattr = self.fs.attr(parent_inode)
        path = pattr["path"].rstrip("/") + "/" + fsdecode(name)
        return attr_to_entry(self.fs.attr(path))

    @redirect_error
    @log
    async def getattr(
        self, 
        inode: InodeT, 
        ctx: RequestContext | None = None, 
    ) -> EntryAttributes:
        return attr_to_entry(self.fs.attr(inode))

    @redirect_error
    @log
    async def opendir(self, inode: InodeT, ctx: RequestContext) -> FileHandleT:
        return FileHandleT(inode)

    @redirect_error
    @log
    async def readdir(self, fh: FileHandleT, start_id: int, token: ReaddirToken) -> None:
        children = await to_thread(self.fs.listdir, InodeT(fh))
        children.sort(key=lambda a: a["id"])
        for attr in children:
            ino = InodeT(attr["id"])
            if ino <= start_id:
                continue
            if not readdir_reply(token, fsencode(attr["name"]), attr_to_entry(attr), ino):
                break

    @redirect_error
    @log
    async def open(self, inode: InodeT, flags: int, ctx: RequestContext) -> FileInfo:
        attr = self.fs.attr(inode)
        if strm := attr.get("strm"):
            file: Any = BytesIO(strm.encode("utf-8"))
        else:
            url = await to_thread(self.fs.geturl, attr)
            file = await AsyncHTTPFileReader.new(url, headers=url.headers)
        fid = id(file)
        self._id_file_map[fid] = file
        return FileInfo(fh=fid)

    @log
    async def read(self, fh: FileHandleT, off: int, size: int) -> bytes:
        file = self._id_file_map[fh]
        if type(file) is BytesIO:
            file.seek(off)
            return file.read(size)
        else:
            async with self._read_lock[fh]:
                await file.seek(off)
                return await file.read(size)

    @redirect_error
    @log
    async def release(self, fh: FileHandleT) -> None:
        file = self._id_file_map.pop(fh, None)
        if type(file) is BytesIO:
            file.close()
        elif file:
            self._read_lock.pop(fh, None)
            await file.aclose()

    def run_forever(self, /, mountpoint: None | str = None, *options):
        if not mountpoint:
            mountpoint = str(uuid4())
        will_remove_mountpoint = not exists(mountpoint)
        if will_remove_mountpoint:
            try:
                makedirs(mountpoint)
            except FileExistsError:
                pass
        sprun(["umount", mountpoint], check=False)
        import pyfuse3 # type: ignore
        try:
            fuse_options = set(pyfuse3.default_options)
            fuse_options.add('fsname=p115fuse3')
            pyfuse3_init(self, mountpoint, fuse_options)
            print(f"\x1b[1;5;36mFUSE3\x1b[0m mountpoint at \x1b[4;34m{abspath(mountpoint)!r}\x1b[0m\n\t|_ 🔨 with options: {options}")
            async_run(pyfuse3.main())
        finally:
            pyfuse3.close(unmount=True)
            sprun(["umount", mountpoint], check=False)
            if will_remove_mountpoint:
                from shutil import rmtree
                try:
                    rmtree(mountpoint)
                except OSError:
                    pass


if __name__ == "__main__":
    P115FuseOperations().run_forever()

