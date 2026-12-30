#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["DavFS"]

import errno
from collections.abc import Callable
from contextlib import closing
from io import BytesIO, StringIO
from os import fsdecode, stat_result, PathLike
from pathlib import Path
from posixpath import split as splitpath
from posixpatht import escape
from stat import S_IFDIR, S_IFREG, S_IFLNK
from typing import cast, Any
from unicodedata import normalize
from urllib.parse import parse_qsl, urlsplit
from weakref import WeakValueDictionary

from dictattr import AttrDict
from cachedict import LRUDict, TLRUDict
from apsw import Connection, SQLITE_OPEN_READONLY
from httpfile import HTTPFileReader
from p115client import P115Client, P115URL
from p115client.tool import P115QueryDB
from path_predicate import MappingPath


class DavFS:

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
        dbfile: str | PathLike = "", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
    ):
        if not isinstance(client, P115Client):
            client = P115Client(client)
        self.client = client
        dbfile = fsdecode(dbfile)
        if not dbfile:
            dbfile = f"p115tinydav-{client.user_id}.db"
        self.dbfile = fsdecode(dbfile)
        self.predicate = predicate
        self.strm_predicate = strm_predicate
        self.strm_origin = strm_origin
        self.cache: LRUDict = LRUDict(maxsize=1024)
        self.cache_attr: WeakValueDictionary = WeakValueDictionary()
        self.cache_url: TLRUDict[Any, tuple[float, P115URL]] = TLRUDict(maxsize=1024)
        self.normpath_map: dict[str, str] = {}

    def attr(self, /, path: str | int) -> dict:
        if path in (0, 1, "/", ""):
            return {"is_dir": True, "id": 0, "parent_id": 0, "name": "", "path": "/"}
        if isinstance(path, int):
            fid = path
            try:
                return self.cache_attr[fid]
            except KeyError:
                self.listdir(fid)
                return self.cache_attr[fid]
        else:
            path = "/" + path.strip("/")
            if path == "/":
                return {"is_dir": True, "id": 0, "parent_id": 0, "name": "", "path": "/"}
            dir_, name = splitpath(normalize("NFC", path))
            try:
                dird = self.cache[dir_]
            except KeyError:
                try:
                    self.listdir(dir_)
                    dird = self.cache[dir_]
                except KeyError as e:
                    raise FileNotFoundError(errno.ENOENT, path) from e
                except OSError:
                    raise
                except BaseException as e:
                    raise OSError(errno.EIO, path) from e
            try:
                return dird[name]
            except KeyError as e:
                raise FileNotFoundError(errno.ENOENT, path) from e

    def listdir(self, /, path: str | int) -> list[dict]:
        predicate = self.predicate
        strm_predicate = self.strm_predicate
        strm_origin = self.strm_origin
        if isinstance(path, int):
            fid = path
            if fid == 1:
                fid = 0
            with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                realpath = P115QueryDB(con).get_path(fid)
                path = normalize("NFC", realpath)
        else:
            path = "/" + path.strip("/")
            path = normalize("NFC", path)
            realpath = self.normpath_map.get(path, path)
        children: dict[str, dict] = {}
        self.cache[path] = children
        cache_attr = self.cache_attr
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
                for attr in map(AttrDict, querydb.iter_children(id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "is_collect"))):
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
                    cache_attr[attr["id"]] = attr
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
            url = self.get_url(attr)
            return HTTPFileReader.open(
                url, 
                mode, 
                headers=url["headers"], # type: ignore
            )

    def get_url(self, /, path: str | dict) -> str:
        if isinstance(path, dict):
            attr = path
        else:
            attr = self.attr(path)
        if attr["is_dir"]:
            raise IsADirectoryError(errno.EISDIR, attr)
        if r := self.cache_url.get(attr["id"]):
            return r[1]
        is_video = not attr["is_collect"] and attr["name"].lower().endswith((
            ".3gp", ".asf", ".avi", ".dat", ".divx", ".f4v", ".flv", ".iso", ".m2ts", 
            ".m3u8", ".m4v", ".mkv", ".mov", ".mp4", ".mpe", ".mpeg", ".mpg", ".mts", 
            ".ram", ".rm", ".rmvb", ".ts", ".vob", ".webm", ".wmv", 
        ))
        if is_video:
            url = self.client.download_url_video(attr["id"])
        elif attr["is_collect"]:
            url = self.client.download_url(
                attr["id"], 
                method=("GET", "POST")[attr["size"] > 1024 * 1024 * 200], 
                app="web", 
            )
        else:
            url = self.client.download_url(attr["id"])
        if "&f=" not in url:
            return url
        else:
            expire_ts = int(next(v for k, v in parse_qsl(urlsplit(url).query) if k in ("t", "time"))) - 60 * 5
            self.cache_url[attr["id"]] = (expire_ts, url)
        return url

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
        if attr["is_dir"]:
            mode = S_IFDIR | 0o555
        else:
            mode = S_IFREG | 0o444
        if attr.get("is_link"):
            mode |= S_IFLNK
        return stat_result((
            mode, # mode
            cast(int, attr.get("id", 0)), # ino
            cast(int, attr.get("parent_id", 0)), # dev
            1, # nlink
            0, # uid
            0, # gid
            attr.get("size", 0), # size
            cast(float, attr.get("atime", 0)), # atime
            cast(float, attr.get("mtime", 0)), # mtime
            cast(float, attr.get("ctime", 0)), # ctime
        ))

