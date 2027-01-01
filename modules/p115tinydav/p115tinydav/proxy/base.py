#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["DavFS"]

import errno
from contextlib import closing
from os import fsdecode, stat_result, PathLike
from stat import S_IFDIR, S_IFREG, S_IFLNK
from typing import cast, Any
from urllib.parse import quote

from apsw import Connection, SQLITE_OPEN_READONLY
from httpfile import HTTPFileReader
from p115client import P115QueryDB
from urllib3_future_request import request


def raise_for_status(status: int, /):
    if status >= 400:
        if status == 400:
            raise OSError(errno.EINVAL, "")
        elif status == 404:
            raise FileNotFoundError(errno.ENOENT, "")
        else:
            raise OSError(errno.EIO, "")


class DavFS:

    def __init__(
        self, 
        /, 
        dbfile: str | PathLike, 
        base_url: str = "http://localhost:8000", 
    ):
        self.base_url = base_url.rstrip("/") + "/"
        self.dbfile = fsdecode(dbfile)

    def make_url(self, /, path: str) -> str:
        return self.base_url + quote(path.lstrip("/"))

    def attr(self, /, path: str) -> dict:
        with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
            querydb = P115QueryDB(con)
            id = querydb.get_id(path=path)
            return querydb.get_attr(id)

    def listdir(self, /, path: str) -> list[dict]:
        with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
            querydb = P115QueryDB(con)
            id = querydb.get_id(path=path)
            return list(querydb.iter_children(id))

    def mkdir(self, /, path: str):
        resp: Any = request(
            self.make_url(path), 
            "MKCOL", 
            raise_for_status=False, 
            parse=..., 
        )
        raise_for_status(resp.status)

    def copy(self, /, src: str, dst: str):
        resp: Any = request(
            self.make_url(src), 
            "COPY", 
            headers={"Destination": self.make_url(dst), "Overwrite": "F"}, # type: ignore
            raise_for_status=False, 
            parse=..., 
        )
        raise_for_status(resp.status)

    def rename(self, /, src: str, dst: str):
        resp: Any = request(
            self.make_url(src), 
            "MOVE", 
            headers={"Destination": self.make_url(dst), "Overwrite": "F"}, # type: ignore
            raise_for_status=False, 
            parse=..., 
        )
        raise_for_status(resp.status)

    def remove(self, /, path: str):
        resp: Any = request(
            self.make_url(path), 
            "DELETE", 
            raise_for_status=False, 
            parse=..., 
        )
        raise_for_status(resp.status)

    def open(self, /, path: str, mode: str = "rb"):
        return HTTPFileReader.open(
            self.get_url(path), 
            mode, 
            request=request, 
            headers={"user-agent": ""}, # type: ignore
        )

    def get_url(self, /, path: str) -> str:
        attr = self.attr(path)
        resp: Any = request(
            self.make_url(path), 
            params={"file": 1, "id": attr["id"]}, 
            headers={"user-agent": ""}, # type: ignore
            raise_for_status=False, 
            parse=..., 
            follow_redirects=False, 
        )
        raise_for_status(resp.status)
        return resp.headers["location"]

    def exists(self, /, path: str) -> bool:
        try:
            self.attr(path)
            return True
        except FileNotFoundError:
            return False

    def isfile(self, /, path: str) -> bool:
        try:
            return not self.attr(path)["is_dir"]
        except FileNotFoundError:
            return False

    def isdir(self, /, path: str) -> bool:
        try:
            return self.attr(path)["is_dir"]
        except FileNotFoundError:
            return False

    def islink(self, /, path: str) -> bool:
        try:
            return self.attr(path).get("is_link", False)
        except FileNotFoundError:
            return False

    def stat(self, /, path: str) -> stat_result:
        return self.attr_to_stat(self.attr(path))

    @staticmethod
    def attr_to_stat(attr: dict, /) -> stat_result:
        is_dir = attr["is_dir"]
        mode = (S_IFDIR if is_dir else S_IFREG) | 0o444
        if attr.get("is_link"):
            mode |= S_IFLNK
        return stat_result((
            mode, # mode
            cast(int, attr.get("id", 0)), # ino
            cast(int, attr.get("parent_id", 0)), # dev
            1, # nlink
            0, # uid
            0, # gid
            0 if is_dir else attr["size"], # size
            cast(float, attr.get("atime", 0)), # atime
            cast(float, attr.get("mtime", 0)), # mtime
            cast(float, attr.get("ctime", 0)), # ctime
        ))

