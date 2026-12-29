#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115FuseOperations"]

from collections.abc import Callable, Mapping
from itertools import count
from os import PathLike
from os.path import abspath, exists
from stat import S_IFDIR, S_IFREG
from typing import Any
from uuid import uuid4

from mfusepy import FUSE, Operations # type: ignore
from orjson import dumps
from path_predicate import MappingPath
from richlog_fs import access_log, get_logger

from .base import DavFS


logger = get_logger("p115dav:fuse")
log = access_log(logger=logger, level=None)


def attr_to_stat(attr: Mapping, /) -> dict:
    return {
        "st_mode": (S_IFDIR if attr["is_dir"] else S_IFREG) | 0o777, 
        "st_ino": attr["id"], 
        "st_dev": 0, 
        "st_nlink": 1, 
        "st_uid": 0, 
        "st_gid": 0, 
        "st_size": attr.get("size", 0), 
        "st_atime": attr.get("atime") or attr.get("mtime", 0), 
        "st_mtime": attr.get("mtime", 0), 
        "st_ctime": attr.get("ctime", 0), 
        "xattr": attr, 
    }


class P115FuseOperations(Operations):

    def __init__(
        self, 
        /, 
        dbfile: str | PathLike, 
        base_url: str = "http://localhost:8000", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
    ):
        self.fs = DavFS(
            dbfile=dbfile, 
            base_url=base_url, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
            strm_origin=strm_origin, 
        )
        self._opened: dict[int, Any] = {}
        self._get_id: Callable[[], int] = count(1).__next__

    @log
    def getattr(self, /, path: str, fh: int = 0) -> dict[str, Any]:
        return attr_to_stat(self.fs.attr(path))

    @log
    def getxattr(self, /, path: str, name: str, position: int = 0) -> bytes:
        attr = self.getattr(path)["xattr"]
        if name in attr:
            return dumps(attr[name])
        return b""

    @log
    def listxattr(self, /, path: str) -> list[str]:
        attr = self.getattr(path)["xattr"]
        return list(attr)

    @log
    def open(self, /, path: str, flags: int) -> int:
        file = self.fs.open(path)
        fh = self._get_id()
        self._opened[fh] = file
        return fh

    @log
    def opendir(self, /, path: str) -> int:
        return 0

    @log
    def read(self, /, path: str, size: int, offset: int, fh: int) -> bytes:
        file = self._opened[fh]
        file.seek(offset)
        return file.read(size)

    @log
    def readdir(self, /, path: str, fh: int = 0) -> list[str]:
        children = self.fs.listdir(path)
        return [".", "..", *(a["name"] for a in children)]

    @log
    def release(self, /, path: str, fh: int) -> int:
        if file := self._opened.pop(fh, None):
            file.close()
        return 0

    @log
    def releasedir(self, /, path: str, fh: int) -> int:
        return 0

    def run_forever(self, /, mountpoint: None | str = None, **options):
        if not mountpoint:
            mountpoint = str(uuid4())
        will_remove_mountpoint = not exists(mountpoint)
        try:
            print(f"\x1b[1;5;36mFUSE\x1b[0m mountpoint at \x1b[4;34m{abspath(mountpoint)!r}\x1b[0m\n\t|_ 🔨 with options: {options}")
            FUSE(self, mountpoint, **options)
        finally:
            if will_remove_mountpoint:
                from shutil import rmtree
                try:
                    rmtree(mountpoint)
                except OSError:
                    pass

