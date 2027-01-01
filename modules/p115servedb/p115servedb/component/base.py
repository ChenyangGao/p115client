#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["DavFS"]

import errno
from collections.abc import Callable
from concurrent.futures import Future
from contextlib import closing
from io import BytesIO, StringIO
from os import fsdecode, stat_result, PathLike
from pathlib import Path
from posixpath import split as splitpath
from posixpatht import escape
from stat import S_IFDIR, S_IFREG, S_IFLNK
from threading import Lock
from time import time
from typing import cast, Any
from unicodedata import normalize
from urllib.parse import parse_qsl, urlsplit
from weakref import WeakValueDictionary

from apsw import Connection, SQLITE_OPEN_READONLY
from cachedict import LRUDict, TLRUDict, TTLDict
from concurrenttools import run_in_thread
from dictattr import AttrDict
from httpfile import HTTPFileReader
from orjson import dumps, loads
from p115client import P115Client, P115URL
from p115client.tool import get_url, share_iter_files, P115QueryDB
from path_predicate import MappingPath
from sqlitetools import find, execute


CACHE_SHARE: TTLDict[str, tuple[dict[str, dict], dict[str, list[dict]]]] = TTLDict(3600)
SHARE_ROOT_NODE = {"is_dir": False, "id": 0, "parent_id": 0, "name": "加载中，请稍后再访问", "relpath": "加载中，请稍后再访问"}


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
        self.share_read_lock = Lock()
        self.share_list_last_called_t: float = 0
        self.share_list: None | list[dict] = None
        self.cache_share_task_running: dict[str, Future] = dict()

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

    def listdir(self, /, path: str | int, with_share: bool = True) -> list[dict]:
        predicate = self.predicate
        strm_predicate = self.strm_predicate
        strm_origin = self.strm_origin
        is_share = False
        if isinstance(path, int):
            fid = path
            if fid == 1:
                fid = 0
            with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                realpath = P115QueryDB(con).get_path(fid)
                path = normalize("NFC", realpath)
        elif path.lstrip("/").startswith("<share"):
            is_share = True
            name, _, relpath = path.lstrip("/")[7:].partition("/")
            if name:
                share_code = name.partition(" ")[0]
                files: list[dict] = self.list_share_files(share_code, relpath)
            else:
                files = self.list_share()
            realpath = self.normpath_map.get(path, path)
        else:
            path = "/" + path.strip("/")
            path = normalize("NFC", path)
            realpath = self.normpath_map.get(path, path)
        if not is_share:
            with closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                querydb = P115QueryDB(con)
                id = querydb.get_id(path=realpath+"/")
                try:
                    files = list(querydb.iter_children(id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "is_collect")))
                except Exception as e:
                    raise OSError(errno.EIO, path) from e
            if path == "/" and with_share:
                files.insert(0, {"is_dir": True, "id": 0, "parent_id": 0, "name": "<share", "relpath": "<share", "path": "/<share"})
        children: dict[str, dict] = {}
        self.cache[path] = children
        cache_attr = self.cache_attr
        dir_ = path
        if not dir_.endswith("/"):
            dir_ += "/"
        realdir = realpath
        if not realdir.endswith("/"):
            realdir += "/"
        attr: AttrDict[str, Any]
        for info in files:
            attr = AttrDict(info)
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
            if not is_share and "id" in attr:
                cache_attr[attr["id"]] = attr
        return list(children.values())

    def list_share(self, /) -> list[dict]:
        force_refresh = time() - self.share_list_last_called_t < 0.5
        share_list = self.share_list
        if share_list is None or force_refresh:
            last_t = self.share_list_last_called_t
            with self.share_read_lock, closing(Connection(self.dbfile)) as con:
                if self.share_list_last_called_t == last_t:
                    if force_refresh:
                        data = b"null"
                    else:
                        data = find(con, "SELECT data FROM cache_share WHERE share_code=''", default=b"null")
                    if data == b"null":
                        share_list_raw = self.client.share.list()
                        execute(
                            con, 
                            "INSERT OR REPLACE INTO cache_share(share_code, data) VALUES ('', ?)", 
                            dumps(share_list_raw), 
                            commit=True, 
                        )
                    else:
                        share_list_raw = loads(data)
                    share_list = [{
                        "is_dir": True, 
                        "name": (name := a["share_code"] + " " + a["share_title"][:200].replace("/", ":")), 
                        "relpath": name, 
                        "path": "/<share/" + name, 
                        "share_code": a["share_code"], 
                    } for a in share_list_raw]
            share_list = cast(list[dict], share_list)
            self.share_list = cast(list[dict], share_list)
        else:
            self.share_list_last_called_t = time()
        return share_list

    def cache_share(self, /, share_code: str) -> tuple[None, None] | tuple[dict[str, dict], dict[str, list[dict]]]:
        try:
            return CACHE_SHARE[share_code]
        except KeyError:
            def cache_share_fetch(share_code: str, /):
                file_list = list(share_iter_files(self.client, share_code))
                with closing(Connection(self.dbfile)) as con:
                    execute(
                        con, 
                        "INSERT OR REPLACE INTO cache_share(share_code, data) VALUES (?, ?)", 
                        (share_code, dumps(file_list)), 
                        commit=True, 
                    )
            with self.share_read_lock, closing(Connection(self.dbfile, flags=SQLITE_OPEN_READONLY)) as con:
                if share_code in CACHE_SHARE:
                    return CACHE_SHARE[share_code]
                data = find(con, "SELECT data FROM cache_share WHERE share_code=?", share_code, default=b"null")
                if data == b"null":
                    cache_share_task_running = self.cache_share_task_running
                    if share_code not in cache_share_task_running:
                        task = cache_share_task_running["share_code"] = run_in_thread(cache_share_fetch, share_code)
                        task.add_done_callback(lambda *_: cache_share_task_running.pop(share_code, None))
                    return None, None
                else:
                    file_list = loads(data)
                path_to_attr: dict[str, dict] = {}
                dirname_to_listdir: dict[str, list[dict]] = {}
                seen: set[str] = set()
                for attr in file_list:
                    attr["share_code"] = share_code
                    path = attr["relpath"]
                    cast(dict, path_to_attr)[path] = attr
                    dir_ = path[:-len(attr["name"])-1]
                    try:
                        dirname_to_listdir[dir_].append(attr)
                    except KeyError:
                        dirname_to_listdir[dir_] = [attr]
                    while dir_ and dir_ not in seen:
                        path = dir_
                        dir_, name = splitpath(path)
                        attr = {"is_dir": True, "name": name, "relpath": path}
                        path_to_attr[path] = attr
                        try:
                            dirname_to_listdir[dir_].append(attr)
                        except KeyError:
                            dirname_to_listdir[dir_] = [attr]
                        seen.add(path)
                t = CACHE_SHARE[share_code] = (path_to_attr, dirname_to_listdir)
                return t

    def list_share_files(self, /, share_code, relpath: str) -> list[dict]:
        _, dirname_to_listdir = self.cache_share(share_code)
        if dirname_to_listdir is None:
            return [SHARE_ROOT_NODE]
        return dirname_to_listdir[relpath]

    def open(self, /, path: str, mode: str = "rb"):
        attr = self.attr(path)
        if strm := attr.get("strm"):
            if "b" in mode:
                return BytesIO(strm.encode("utf-8"))
            else:
                return StringIO(strm)
        else:
            url = self.geturl(attr)
            return HTTPFileReader.open(
                url, 
                mode, 
                headers=url["headers"], # type: ignore
            )

    def geturl(self, /, path: str | dict) -> str:
        if isinstance(path, dict):
            attr = path
        else:
            attr = self.attr(path)
        if attr["is_dir"]:
            raise IsADirectoryError(errno.EISDIR, attr)
        if r := self.cache_url.get(attr["id"]):
            return r[1]
        if attr["path"].startswith("/<share"):
            url = self.client.download_url(attr["id"], share_code=attr["share_code"])
        else:
            url = get_url(self.client, attr)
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

