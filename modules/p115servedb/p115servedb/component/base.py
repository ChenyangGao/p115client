#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["DavFS"]

import errno
from collections.abc import Callable
from contextlib import closing
from io import BytesIO, StringIO
from os import fsdecode, stat_result, PathLike
from posixpath import split as splitpath
from posixpatht import escape
from stat import S_IFDIR, S_IFREG, S_IFLNK
from typing import cast
from unicodedata import normalize
from urllib.parse import quote

from cachedict import LRUDict
from apsw import Connection, SQLITE_OPEN_READONLY
from httpfile import HTTPFileReader
from p115client.tool import P115QueryDB
from path_predicate import MappingPath
from urllib3_request import request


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
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
    ):
        self.base_url = base_url.rstrip("/") + "/"
        self.dbfile = fsdecode(dbfile)
        self.predicate = predicate
        self.strm_predicate = strm_predicate
        self.strm_origin = strm_origin
        self.cache: LRUDict = LRUDict(maxsize=1024)
        self.normpath_map: dict[str, str] = {}

    def make_url(self, /, path: str) -> str:
        return self.base_url + quote(path.lstrip("/"))

    def attr(self, /, path: str) -> dict:
        if not path.startswith("/"):
            path = "/" + path
        if path == "/":
            with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                querydb = P115QueryDB(con)
                id = querydb.get_id(path=path)
                attr = querydb.get_attr(id)
                attr["path"] = "/"
                return attr
        dir_, name = splitpath(normalize("NFC", path))
        try:
            dird = self.cache[dir_]
        except KeyError:
            try:
                self.listdir(dir_)
                dird = self.cache[dir_]
            except BaseException as e:
                raise OSError(errno.EIO, path) from e
        try:
            return dird[name]
        except KeyError as e:
            raise FileNotFoundError(errno.ENOENT, path) from e

    def listdir(self, /, path: str) -> list[dict]:
        if not path.startswith("/"):
            path = "/" + path
        predicate = self.predicate
        strm_predicate = self.strm_predicate
        strm_origin = self.strm_origin
        path = normalize("NFC", path)
        children: dict[str, dict] = {}
        self.cache[path] = children
        realpath = self.normpath_map.get(path, path)
        try:
            dir_ = path
            if not dir_.endswith("/"):
                dir_ += "/"
            realdir = realpath
            if not realdir.endswith("/"):
                realdir += "/"
            with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                querydb = P115QueryDB(con)
                id = querydb.get_id(path=realpath+"/")
                for attr in querydb.iter_children(id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir")):
                    name = attr["name"]
                    normname = normalize("NFC", name.replace("/", "|"))
                    isdir = attr["is_dir"]
                    if not isdir and strm_predicate and strm_predicate(MappingPath(attr)):
                        strm = f"{strm_origin}?id={attr['id']}"
                        attr["size"] = len(strm.encode("utf-8"))
                        attr["name"] = normname = normname + ".strm"
                        attr["strm"] = strm
                    elif predicate and not predicate(MappingPath(attr)):
                        continue
                    children[normname] = attr
                    normpath = dir_ + normname
                    if isdir:
                        realpath = realdir + escape(name)
                        if normpath != realpath:
                            self.normpath_map[normpath] = realpath
                    attr["path"] = normpath
                return list(children.values())
        except BaseException as e:
            raise OSError(errno.EIO, path) from e

    def open(self, /, path: str, mode: str = "rb"):
        attr = self.attr(path)
        if strm := attr.get("strm"):
            if "b" in mode:
                return BytesIO(strm.encode("utf-8"))
            else:
                return StringIO(strm)
        else:
            return HTTPFileReader.open(
                self.get_url(path), 
                mode, 
                request=request, 
                headers={"user-agent": ""}, # type: ignore
            )

    def get_url(self, /, path: str) -> str:
        attr = self.attr(path)
        resp = request(
            self.base_url, 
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

