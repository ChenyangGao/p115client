#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["make_application"]

from asyncio import create_task, sleep, to_thread, Lock, Task, Queue
from collections import defaultdict, deque
from collections.abc import Iterable, MutableMapping
from contextlib import suppress
from email.utils import formatdate
from gc import collect
from html import escape
from io import BytesIO
from mimetypes import guess_type
from os import fsdecode, PathLike
from posixpath import basename, dirname, join as joinpath
from pathlib import Path
from time import time, perf_counter
from typing import cast, Any
from urllib.parse import quote, unquote, urlsplit

from apsw import Connection, SQLITE_OPEN_READONLY
from blacksheep import Application, Request, Response, Router
from blacksheep.contents import Content, StreamedContent
from blacksheep.server.compression import use_gzip_compression
from blacksheep.server.remotes.forwarding import ForwardedHeadersMiddleware
from blacksheep.server.responses import json
from blacksheep_rich_log import middleware_access_log
from cachedict import TTLDict
from orjson import dumps, loads
from psutil import virtual_memory
from p115client import check_response, P115Client
from p115client.tool import (
    get_id, get_file_count, get_pic_url, share_iter_files, updatedb_initdb, 
    tinydb_update, tinydb_update_event, makedir, update_name, P115QueryDB, 
)
from p115client.util import load_final_image
from sqlitetools import execute, find, upsert_items
from undefined import undefined
from yarl import URL

__import__("mimetype_more").load()

with suppress(ImportError, AttributeError):
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    soft_new = min(max(soft, 65536), hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft_new, hard))


theme = (Path(__file__).parent / "themes" / "crazy-universe.html").open("rb").read()


def guess_mimetype(name: str, /) -> bytes:
    mimetype = guess_type(name)[0] 
    if not mimetype:
        return b"application/octet-stream"
    return bytes(mimetype, "ascii")


def ensure_str_id(attr, /):
    attr["id"] = str(attr["id"])
    attr["parent_id"] = str(attr["parent_id"])
    if "ancestors" in attr:
        for subattr in attr["ancestors"]:
            ensure_str_id(subattr)
    if "children" in attr:
        for subattr in attr["children"].values():
            ensure_str_id(subattr)


class CachedXML(MutableMapping[int, tuple[int, bytes]]):

    def __init__(self, maxsize: int = 0, /):
        self._maxsize = maxsize
        self.total = 0
        self.data: dict[int, tuple[int, bytes]] = {}

    def __delitem__(self, key, /):
        self.pop(key)

    def __getitem__(self, key, /):
        return self.data.get(key)

    def __setitem__(self, key, value, /):
        self.pop(key, None)
        self.clean(value)
        self.data[key] = value
        self.total += len(value[1])

    def __iter__(self, /):
        return iter(self.data)

    def __len__(self, /):
        return len(self.data)

    @property
    def maxsize(self, /) -> int:
        m = self._maxsize
        if m <= 0:
            return virtual_memory().available
        return m

    def pop(self, key, /, default=undefined):
        value = self.data.pop(key, default)
        if value is undefined:
            raise KeyError(key)
        elif value is not None:
            self.total -= len(value[1])
        return value

    def clean(self, value, /):
        _, data = value
        upbound = self.maxsize - len(data)
        if self and self.total > upbound:
            pop = self.pop
            while self and self.total > upbound:
                pop(next(iter(self)))
            collect()


def make_application(
    client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
    dbfile: str | PathLike = "", 
    debug: bool = False, 
    cache_url: bool = True, 
    use_gzip: bool = True, 
    proxy_file: bool = False, 
) -> Application:
    CACHE_IMAGE_URL: TTLDict[str, str] = TTLDict(3600-60, maxsize=4096)
    CACHE_URL: TTLDict[tuple[int, str], str] = TTLDict(3600, maxsize=1024)
    CACHE_SHARE: TTLDict[str, tuple[dict[str, dict], defaultdict[str, list[dict]]]] = TTLDict(3600)
    FILES_PENDING_TO_DELETE: list[int] = []
    FILES_PENDING_TO_MOVE: defaultdict[int, list[int]] = defaultdict(list)
    REFRESH_COOLDOWN = 0.5
    if not isinstance(client, P115Client):
        client = P115Client(client)
    dbfile = fsdecode(dbfile)
    if not dbfile:
        dbfile = f"p115tinydav-{client.user_id}.db"
    task_queue: Queue = Queue()
    put_task = task_queue.put_nowait
    app = Application(router=Router(), show_error_details=debug)
    if use_gzip:
        use_gzip_compression(app)
    app.services.register(P115Client, instance=client)
    middleware_access_log(app)
    logger = getattr(app, "logger")
    if debug:
        logger.level = 10 # logging.DEBUG
    write_lock = Lock()
    share_read_lock = Lock()

    @app.on_middlewares_configuration
    def configure_forwarded_headers(app: Application):
        app.middlewares.insert(0, ForwardedHeadersMiddleware(accept_only_proxied_requests=False))

    @app.lifespan
    async def initdb(app: Application):
        con = Connection(dbfile)
        app.services.register(Connection, instance=con)
        app.services.register(P115QueryDB, instance=P115QueryDB(con))
        updatedb_initdb(con)
        con.execute("""\
CREATE TABLE IF NOT EXISTS cache_share(
    share_code STRING NOT NULL PRIMARY KEY, 
    data JSON default ''
)""")
        yield

    async def hour_life_update():
        while True:
            await sleep(3600)
            put_task("life")

    async def run_background_tasks(app: Application, con: Connection):
        data = dict(con.execute("SELECT key, val FROM keystore"))
        last_life_id = data.get("last_life_id", 0)
        last_update_life_ts = data.get("last_update_life_ts", 0)
        first_task = "top"
        if last_life_id or last_update_life_ts:
            resp = await client.life_behavior_detail_app({"limit": 1, "offset": 999}, async_=True)
            check_response(resp)
            ls = resp["data"]["list"]
            if ls:
                event = ls[0]
                if last_life_id and last_life_id > int(event["id"]) or last_update_life_ts and last_update_life_ts > int(event["update_time"]):
                    first_task = "life"
        put_task(first_task)
        hour_task = create_task(hour_life_update())
        get_task = task_queue.get
        last_life_ts: float = 0
        last_update_tree: dict[int, None] = TTLDict(5)
        last_update_dir: dict[int, None] = TTLDict(1)
        try:
            i = 0
            while True:
                i += 1
                task = await get_task()
                try:
                    logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;5;35mstarting\x1b[0m")
                    start_t = perf_counter()
                    match task:
                        case "life":
                            if perf_counter() - last_life_ts > 5:
                                await tinydb_update_event(
                                    client, 
                                    con, 
                                    lock=write_lock, 
                                    async_=True, 
                                )
                                last_life_ts = perf_counter()
                            else:
                                logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;33mskipped\x1b[0m")
                                continue
                        case "top":
                            await tinydb_update(client, con, lock=write_lock, async_=True)
                        case ("tree", id):
                            if id in last_update_tree:
                                logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;33mskipped\x1b[0m")
                                continue
                            else:
                                try:
                                    resp = P115QueryDB(con).get_count_tree(id)
                                    count_file0 = resp["file_count"]
                                except FileNotFoundError:
                                    count_file0 = -1
                                else:
                                    try:
                                        count_file = await get_file_count(client, id, async_=True)
                                    except FileNotFoundError:
                                        async with write_lock:
                                            execute(con, "UPDATE data SET mtime=?, is_alive=FALSE WHERE id=?", (int(time()), id), commit=True)
                                            execute(con, "UPDATE data SET mtime=? WHERE id IN (SELECT parent_id FROM data WHERE id=?)", (int(time()), id), commit=True)
                                        continue
                                if count_file == count_file0:
                                    logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;33mskipped\x1b[0m")
                                    continue
                                else:
                                    await tinydb_update(client, con, id, lock=write_lock, async_=True)
                                last_update_tree[id] = None
                        case ("dir", id):
                            if id in last_update_dir:
                                logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;33mskipped\x1b[0m")
                                continue
                            else:
                                await tinydb_update(client, con, id, recursive=False, lock=write_lock, async_=True)
                                last_update_dir[id] = None
                        case "delete_files":
                            if FILES_PENDING_TO_DELETE:
                                ids = list(FILES_PENDING_TO_DELETE)
                                FILES_PENDING_TO_DELETE.clear()
                                resp = await client.fs_delete(ids, async_=True)
                                if resp.get("errno") == 990009:
                                    FILES_PENDING_TO_DELETE.extend(ids)
                                    put_task(task)
                        case ("delete", id):
                            resp = await client.fs_delete(id, async_=True)
                            if resp.get("errno") == 990009:
                                put_task(task)
                        case "move_files":
                            while FILES_PENDING_TO_MOVE:
                                pid, ids = FILES_PENDING_TO_MOVE.popitem()
                                resp = await client.fs_move_app(ids, pid, async_=True)
                                if resp.get("errno") == 990019:
                                    FILES_PENDING_TO_MOVE[pid].extend(ids)
                                    put_task(task)
                                    break
                        case ("move", id, pid):
                            resp = await client.fs_move_app(id, pid, async_=True)
                            if resp.get("errno") == 990019:
                                put_task(task)
                        case _:
                            logger.debug(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;33mskipped\x1b[0m")
                            continue
                    logger.info(f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;32msucceeded\x1b[0m(took \x1b[32m{perf_counter()-start_t:.3f}\x1b[0m s)")
                except Exception as e:
                    e_type = type(e)
                    module = e_type.__module__
                    name   = e_type.__qualname__
                    if module not in ("builtins", "__main__"):
                        name = module + "." + name
                    msg = f"task[\x1b[1;36m{i}\x1b[0m]=\x1b[1m{task!r}\x1b[0m \x1b[1;31mfailed\x1b[0m(took \x1b[32m{perf_counter()-start_t:.3f}\x1b[0m s) with \x1b[1;31m{name}\x1b[0m: {e}"
                    if debug:
                        logger.exception(msg)
                    else:
                        logger.error(msg)
                    if task == "top":
                        put_task(task)
        finally:
            hour_task.cancel()

    @app.on_start
    async def start_background_tasks(app: Application):
        background_tasks = create_task(run_background_tasks(app, app.services.resolve(Connection)))
        app.services.register(Task, isinstance=background_tasks)

    @app.on_stop
    async def stop_background_tasks(app: Application):
        background_tasks = app.services.resolve(Task)
        background_tasks.cancel()

    def write_attr_content(write, attr: dict, /, dir_: str = ""):
        name = attr["name"]
        if "path" in attr:
            path = attr["path"]
        else:
            path = dir_ + "/" + attr["relpath"]
        write(b"<d:response><d:href>")
        write(escape(quote(path)).encode("utf-8"))
        write(b"</d:href><d:propstat><d:prop>")
        write(b"<d:displayname>")
        write(escape(quote(name)).encode("utf-8"))
        write(b"</d:displayname>")
        write(b"<d:getlastmodified>")
        write(formatdate(attr.get("mtime", 0), usegmt=True).encode("ascii"))
        write(b"</d:getlastmodified>")
        if attr["is_dir"]:
            write(b"<d:resourcetype><d:collection/></d:resourcetype>")
        else:
            write(b"<d:getetag>&quot;")
            write(attr.get("sha1", "").encode("ascii"))
            write(b"&quot;</d:getetag>")
            write(b"<d:getcontentlength>")
            write(str(attr.get("size", 0)).encode("ascii"))
            write(b"</d:getcontentlength>")
            write(b"<d:getcontenttype>")
            write(guess_mimetype(name))
            write(b"</d:getcontenttype>")
            write(b"<d:resourcetype></d:resourcetype>")
        write(b"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>")

    cache_share_task_running: dict[str, Task] = dict()

    async def cache_share_fetch(share_code: str, /, con: Connection):
        file_list = [a async for a in share_iter_files(client, share_code, async_=True)]
        await to_thread(
            execute, 
            con, 
            "INSERT OR REPLACE INTO cache_share(share_code, data) VALUES (?, ?)", 
            (share_code, dumps(file_list)), 
            commit=True, 
        )

    async def cache_share(share_code: str, /, con: Connection) -> tuple[None, None] | tuple[dict[str, dict], defaultdict[str, list[dict]]]:
        from posixpath import split as splitpath
        try:
            return CACHE_SHARE[share_code]
        except KeyError:
            async with share_read_lock:
                if share_code in CACHE_SHARE:
                    return CACHE_SHARE[share_code]
                data = find(con, "SELECT data FROM cache_share WHERE share_code=?", share_code, default=b"null")
                if data == b"null":
                    if share_code not in cache_share_task_running:
                        task = cache_share_task_running["share_code"] = create_task(cache_share_fetch(share_code, con=con))
                        task.add_done_callback(lambda *_: cache_share_task_running.pop(share_code, None))
                    return None, None
                else:
                    file_list = loads(data)
                path_to_attr: dict[str, dict] = {}
                dirname_to_listdir: defaultdict[str, list[dict]] = defaultdict(list)
                seen: set[str] = set()
                for attr in file_list:
                    path = attr["relpath"]
                    cast(dict, path_to_attr)[path] = attr
                    dir_ = path[:-len(attr["name"])-1]
                    cast(dict, dirname_to_listdir)[dir_].append(attr)
                    while dir_ and dir_ not in seen:
                        path = dir_
                        dir_, name = splitpath(path)
                        attr = {"is_dir": True, "name": name, "relpath": path}
                        cast(dict, path_to_attr)[path] = attr
                        cast(dict, dirname_to_listdir)[dir_].append(attr)
                        seen.add(path)
                t = CACHE_SHARE[share_code] = (path_to_attr, dirname_to_listdir)
                return t

    share_list_last_called_t: float = 0
    share_list: None | list[dict] = None

    async def propfind_share_list(
        request: Request, 
        con: Connection, 
        format: str = "xml", 
    ):
        nonlocal share_list_last_called_t, share_list
        force_refresh = time() - share_list_last_called_t < REFRESH_COOLDOWN
        if share_list is None or force_refresh:
            last_t = share_list_last_called_t
            async with share_read_lock:
                if share_list_last_called_t == last_t:
                    if force_refresh:
                        data = b"null"
                    else:
                        data = find(con, "SELECT data FROM cache_share WHERE share_code=''", default=b"null")
                    if data == b"null":
                        share_list_raw = await client.share.list(async_=True)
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
        else:
            share_list_last_called_t = time()

        async def iter_descendants(share_code: str, /):
            _, dirname_to_listdir = await cache_share(share_code, con=con)
            if dirname_to_listdir is None:
                yield {"is_dir": False, "id": -1, "parent_id": 0, "name": "加载中，请稍后再访问", "relpath": "加载中，请稍后再访问"}
                return
            dq = deque(("",))
            push, pop = dq.append, dq.popleft
            while dq:
                for attr in cast(dict, dirname_to_listdir)[pop()]:
                    yield attr
                    if attr["is_dir"]:
                        push(attr["relpath"])

        attr: dict = {"is_dir": True, "name": "<share", "path": "/<share"}
        depth = request.headers.get_first(b"depth")
        if format == "json":
            file_list = [attr]
            if depth == b"0":
                return json(file_list)
            file_list.extend(share_list)
            if depth != b"1":
                for attr in share_list:
                    dir_ = attr["path"] + "/"
                    async for subattr in iter_descendants(attr["share_code"]):
                        subattr["path"] = dir_ + subattr["relpath"]
                        file_list.append(subattr)
            return json(file_list)
        file = BytesIO()
        write = file.write
        write(b'<?xml version="1.0" ?>\n<d:multistatus xmlns:d="DAV:">')
        write_attr_content(write, attr)
        if depth != b"0":
            for attr in share_list:
                write_attr_content(write, attr)
            if depth != b"1":
                for attr in share_list:
                    dir_ = attr["path"]
                    async for subattr in iter_descendants(attr["share_code"]):
                        write_attr_content(write, subattr, dir_)
        write(b"</d:multistatus>")
        return Response(207, content=Content(b"application/xml", file.getvalue()))

    async def propfind_share_file_list(
        request: Request, 
        path: str, 
        con: Connection, 
        format: str = "xml", 
    ):
        name, _, relpath = path[7:].partition("/")
        share_code = name.partition(" ")[0]
        path_to_attr, dirname_to_listdir = await cache_share(share_code, con=con)
        if relpath:
            if path_to_attr is None:
                return Response(503)
            try:
                attr: dict = cast(dict, path_to_attr)[relpath]
            except KeyError:
                raise FileNotFoundError(2, "/" + path) from None
        else:
            attr = {
                "is_dir": True, 
                "name": name, 
                "relpath": name, 
                "path": "/" + path, 
                "share_code": share_code, 
            }

        def iter_descendants(relpath: str, /):
            dq = deque((relpath,))
            push, pop = dq.append, dq.popleft
            while dq:
                for attr in cast(dict, dirname_to_listdir)[pop()]:
                    yield attr
                    if attr["is_dir"]:
                        push(attr["relpath"])

        depth = request.headers.get_first(b"depth")
        dir_ = "/<share/" + name
        if format == "json":
            file_list = [attr]
            if depth == b"0" or not attr["is_dir"]:
                return json(file_list)
            if path_to_attr is None:
                it: Iterable[dict] = ({"is_dir": False, "id": -1, "parent_id": 0, "name": "加载中，请稍后再访问", "relpath": "加载中，请稍后再访问"},)
            elif depth == b"1":
                it = cast(dict, dirname_to_listdir)[relpath]
            else:
                it = iter_descendants(relpath)
            for attr in it:
                attr["path"] = dir_ + "/" + attr["relpath"]
                file_list.append(attr)
            return json(file_list)
        file = BytesIO()
        write = file.write
        write(b'<?xml version="1.0" ?>\n<d:multistatus xmlns:d="DAV:">')
        write_attr_content(write, attr, dir_)
        if depth != b"0" and attr["is_dir"]:
            if path_to_attr is None:
                it = ({"is_dir": False, "id": -1, "parent_id": 0, "name": "加载中，请稍后再访问", "relpath": "加载中，请稍后再访问"},)
            elif depth == b"1":
                it = cast(dict, dirname_to_listdir)[relpath]
            else:
                it = iter_descendants(relpath)
            for attr in it:
                write_attr_content(write, attr, dir_)
        write(b"</d:multistatus>")
        return Response(207, content=Content(b"application/xml", file.getvalue()))

    d_las_called_t: defaultdict[Any, float] = defaultdict(int)

    @app.router.route("/<path:path>", methods=["PROPFIND"])
    async def propfind(
        request: Request, 
        con: Connection, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
        format: str = "xml", 
    ):
        path = path.strip("/")
        if path == "<share":
            return await propfind_share_list(request, con=con, format=format)
        elif path.startswith("<share/"):
            return await propfind_share_file_list(request, path, con=con, format=format)
        put_task("life")
        querydb = P115QueryDB(Connection(dbfile, flags=SQLITE_OPEN_READONLY))
        top_path = ""
        if id < 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                id = querydb.get_id(path=path)
                top_path = "/" + path
        attr = querydb.get_attr(id)
        if attr["is_dir"]:
            if time() - d_las_called_t[id] < REFRESH_COOLDOWN:
                d_las_called_t[id] = time()
                if not id:
                    put_task(("dir", 0))
                else:
                    put_task(("tree", id))
        depth = request.headers.get_first(b"depth")
        if not top_path:
            top_path = querydb.get_path(id)
        attr["path"] = top_path
        if format == "json":
            file_list = [attr]
            if depth == b"0":
                return json(file_list)
            if not id:
                file_list.append({"is_dir": True, "name": "<share", "path": "/<share"})
            if depth == b"1":
                relpath_key = "name"
                file_list.extend(querydb.iter_children(id))
            else:
                relpath_key = "relpath"
                file_list.extend(querydb.iter_descendants(id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "relpath")))
            for sub_attr in file_list:
                if "path" not in sub_attr:
                    sub_attr["path"] = joinpath(top_path, sub_attr[relpath_key])
            return json(file_list)
        def make_content():
            file = BytesIO()
            write = file.write
            write(b'<?xml version="1.0" ?>\n<d:multistatus xmlns:d="DAV:">')
            write_attr_content(write, attr)
            if depth != b"0" and attr["is_dir"]:
                if depth == b"1":
                    relpath_key = "name"
                    it = querydb.iter_children(id)
                else:
                    relpath_key = "relpath"
                    it = querydb.iter_descendants(id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "relpath"))
                if not id:
                    sub_attr: dict = {"is_dir": True, "name": "<share", "path": "/<share"}
                    write_attr_content(write, sub_attr)
                for sub_attr in it:
                    sub_attr["path"] = joinpath(top_path, sub_attr[relpath_key])
                    write_attr_content(write, sub_attr)
            write(b"</d:multistatus>")
            return file.getvalue()
        xml = await to_thread(make_content)
        return Response(207, content=Content(b"application/xml", xml))

    async def get_file(
        request: Request, 
        id: int, 
        share_code: str = "", 
        is_video: bool = False, 
    ) -> Response:
        user_agent = "😊😆😂🤣"
        url = await get_url(
            id, 
            share_code=share_code, 
            user_agent=user_agent, 
            is_video=is_video, 
        )
        bytes_range = (request.get_first_header(b"range") or b"").decode("latin-1")
        try:
            resp = await client.open(url, bytes_range, async_=True)
        except Exception:
            if share_code:
                key = id, share_code
            else:
                key = id, user_agent
            CACHE_URL.pop(key, None)
            raise
        response_headers: list[tuple[bytes, bytes]] = []
        for hdr in ("accept-ranges", "content-disposition", "content-length", "content-range", "etag"):
            if val := resp.headers.get(hdr):
                response_headers.append((hdr.encode("latin-1"), val.encode("latin-1")))
        content_type = resp.headers.get("content-type", "application/octet-stream").encode("latin-1")
        async def file():
            try:
                f_read = resp.read
                while not (await request.is_disconnected()) and (data := await f_read(1024 * 64)):
                    yield data
            finally:
                await resp.close()
        return Response(resp.status, response_headers, content=StreamedContent(content_type, file))

    async def get_image_url(sha1: str, /) -> str:
        if cache_url and (url := CACHE_IMAGE_URL.get(sha1)):
            return url
        url = await get_pic_url(client, sha1, async_=True)
        value = await load_final_image(url, async_=True)
        if not isinstance(value, str):
            raise FileNotFoundError(2, sha1)
        url = value
        if cache_url:
            CACHE_IMAGE_URL[sha1] = url
        return url

    async def get_url(
        id: int, 
        /, 
        share_code: str = "", 
        user_agent: str = "", 
        is_video: bool = False, 
    ) -> str:
        if share_code:
            key = id, share_code
        else:
            key = id, user_agent
        if cache_url and (url := CACHE_URL.get(key)):
            query = URL(url).query
            if int(query.get("t") or query["time"]) - time() > 60 * 5:
                return url
        url = await client.download_url(
            id, 
            share_code=share_code, 
            user_agent=user_agent, 
            type=("file", "video")[is_video], 
            async_=True, 
        )
        if cache_url:
            CACHE_URL[key] = url
        return url

    @app.router.route("/<path:path>", methods=["HEAD"])
    async def head(
        request: Request, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
    ):
        path = path.strip("/")
        if path == "<share" or path.startswith("<share/"):
            return Response(200, [(b"accept-ranges", b"bytes")])
        put_task("life")
        querydb = P115QueryDB(Connection(dbfile, flags=SQLITE_OPEN_READONLY))
        if id <= 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                id = querydb.get_id(path=path)
        attr = querydb.get_attr(id)
        if attr["is_dir"]:
            return Response(204)
        name = attr["name"]
        return Response(204, [
            (b"accept-ranges", b"bytes"), 
            (b"content-disposition", b'''attachment; filename*=UTF-8''%s''' % quote(name).encode("ascii")), 
            (b"etag", b'"%s"'%attr["sha1"].encode("ascii")), 
            (b"content_type", guess_mimetype(name)), 
            (b"content-length", str(attr["size"]).encode())
        ])

    @app.router.route("/<path:path>", methods=["GET"])
    async def get(
        request: Request, 
        con: Connection, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
        format: str = "", 
        image: bool = True, 
        tree: bool = False, 
        file: bool = False, 
    ):
        path = path.strip("/")
        if path == "<share":
            raise NotImplementedError
        elif path.startswith("<share/"):
            name, _, relpath = path[7:].partition("/")
            share_code = name.partition(" ")[0]
            path_to_attr, _ = await cache_share(share_code, con=con)
            if path_to_attr is None:
                return Response(503)
            if relpath in path_to_attr:
                attr = cast(dict, path_to_attr)[relpath]
                url = await get_url(attr["id"], share_code=share_code)
                name = attr["name"]
                return Response(302, [
                    (b"accept-ranges", b"bytes"), 
                    (b"cache-control", b"max-age=300, must-revalidate"), 
                    (b"content-disposition", b'''attachment; filename*=UTF-8''%s''' % quote(name).encode("ascii")), 
                    (b"content-type", guess_mimetype(name)), 
                    (b"etag", (b'"%s"' % attr["sha1"].encode("ascii")) if "sha1" in attr else b""), 
                    (b"location", url.encode("utf-8")), 
                ])
            raise NotImplementedError
        put_task("life")
        querydb = P115QueryDB(Connection(dbfile, flags=SQLITE_OPEN_READONLY))
        if id <= 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                id = querydb.get_id(path=path)
        attr = querydb.get_attr(id)
        if attr["is_dir"]:
            if file:
                return Response(400)
            last_called_t = d_las_called_t[id]
            if time() - last_called_t < REFRESH_COOLDOWN:
                d_las_called_t[id] = time()
                if not id:
                    put_task(("dir", 0))
                else:
                    put_task(("tree", id))
            attr["path"] = querydb.get_path(id)
            match format:
                case "json":
                    attr["ancestors"] = list(querydb.get_ancestors(id))
                    if tree:
                        attr["children"] = {
                            str(a["id"]): a for a in querydb.iter_descendants(
                                id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "path"))}
                    else:
                        attr["children"] = {str(a["id"]): a for a in querydb.iter_children(id)}
                        for subattr in attr["children"].values():
                            subattr["path"] = joinpath(attr["path"], subattr["name"])
                    ensure_str_id(attr)
                    return json(attr)
                case "iter":
                    async def iter_records():
                        if tree:
                            it = querydb.iter_descendants(
                                id, fields=("id", "parent_id", "name", "sha1", "size", "mtime", "is_dir", "path"))
                        else:
                            it = querydb.iter_children(id)
                        for record in map(dumps, it):
                            if await request.is_disconnected():
                                break
                            yield record + b"\n"
                    return Response(200, content=StreamedContent(b"text/plain", iter_records))
                case _:
                    return Response(200, content=Content(b"text/html", theme))
        if image and attr["size"] <= 1024 * 1024 * 50:
            url = await get_image_url(attr["sha1"])
        elif proxy_file:
            return await get_file(request, id)
        else:
            user_agent = (request.get_first_header(b"user-agent") or b"").decode("latin-1")
            url = await get_url(
                id, 
                user_agent=user_agent, 
                is_video=attr["name"].lower().endswith((
                    "3gp", "asf", "avi", "dat", "divx", "f4v", "flv", "iso", "m2ts", 
                    "m3u8", "m4v", "mkv", "mov", "mp4", "mpe", "mpeg", "mpg", "mts", 
                    "ram", "rm", "rmvb", "ts", "vob", "webm", "wmv", 
                )), 
            )
        name = attr["name"]
        return Response(302, [
            (b"accept-ranges", b"bytes"), 
            (b"cache-control", b"max-age=300, must-revalidate"), 
            (b"content-disposition", b'''attachment; filename*=UTF-8''%s''' % quote(name).encode("ascii")), 
            (b"content-type", guess_mimetype(name)), 
            (b"etag", b'"%s"'%attr["sha1"].encode("ascii")), 
            (b"location", url.encode("utf-8")), 
        ])

    @app.router.route("/<path:path>", methods=["POST"])
    async def post_task(
        request: Request, 
        con: Connection, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
        tree: bool = False, 
    ):
        if id <= 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                try:
                    id = P115QueryDB(con).get_id(path=path)
                except FileNotFoundError:
                    try:
                        id = await get_id(client, path=path, async_=True)
                    except FileNotFoundError:
                        async with write_lock:
                            execute(con, "UPDATE data SET mtime=?, is_alive=FALSE WHERE id=? AND is_alive", (int(time()), id), commit=True)
                            execute(con, "UPDATE data SET mtime=? WHERE id IN (SELECT parent_id FROM data WHERE id=?)", (int(time()), id), commit=True)
                        raise
        put_task((("dir", "tree")[tree], id))
        return Response(204)

    # TODO: 实际上是创建 link，可以被 move、rename、delete 和 copy 等
    # TODO: 如果是文件就复制，复制完成前也是软链接，如果是目录则创建软链接，此条记录的 id 自动分配
    # TODO: 复制会后台执行，执行完成前是软链接，完成后就替换为实际的值
    @app.router.route("/<path:path>", methods=["COPY"])
    async def copy(
        request: Request, 
        path: str = "/", 
    ):
        path = path.strip("/")
        if not path:
            return Response(400)
        elif path.startswith("<"):
            return Response(403)
        dest = unquote(urlsplit(request.get_first_header(b"destination") or b"").path).strip("/")
        if not dest:
            return Response(400)
        elif dest.startswith("<"):
            return Response(403)
        overwrite = request.get_first_header(b"overwrite") != b"F"
        raise NotImplementedError

    @app.router.route("/<path:path>", methods=["DELETE"])
    async def delete(
        request: Request, 
        con: Connection, 
        querydb: P115QueryDB, 
        path: str = "/", 
        id: int = 0, 
    ):
        "删除文件或目录"
        if id <= 0:
            path = path.strip("/")
            if not path:
                return Response(400)
            elif path.startswith("<"):
                return Response(403)
            id = querydb.get_id(path=path)
        if not id:
            return
        attr = querydb.get_attr(id)
        if attr["is_alive"]:
            async with write_lock:
                execute(con, "UPDATE data SET mtime=?, is_alive=FALSE WHERE id=?", (int(time()), id))
                execute(con, "UPDATE data SET mtime=? WHERE id=?", (int(time()), attr["parent_id"]), commit=True)
            if attr["is_dir"]:
                put_task(("delete", id))
            else:
                FILES_PENDING_TO_DELETE.append(id)
                put_task("delete_files")
        return Response(204)

    @app.router.route("/<path:path>", methods=["MKCOL"])
    async def mkcol(
        request: Request, 
        con: Connection, 
        querydb: P115QueryDB, 
        path: str = "/", 
    ):
        "创建空目录"
        path = path.strip("/")
        if not path:
            return Response(400)
        elif path.startswith("<"):
            return Response(403)
        if path:
            try:
                querydb.get_id(path=path)
                return Response(409)
            except FileNotFoundError:
                pid = querydb.get_id(path=dirname(path))
                name = basename(path)
                cid = await makedir(client, name, pid=pid, contain_dir=True, async_=True)
                async with write_lock:
                    upsert_items(
                        con, 
                        [{"id": cid, "parent_id": pid, "name": name, "is_alive": True}], 
                        commit=True, 
                    )
                    execute(con, "UPDATE data SET mtime=? WHERE id=?", (int(time()), pid), commit=True)
        return Response(201)

    @app.router.route("/<path:path>", methods=["MOVE"])
    async def move(
        request: Request, 
        con: Connection, 
        querydb: P115QueryDB, 
        path: str = "/", 
    ):
        "移动或改名 文件或目录"
        path = path.strip("/")
        if not path:
            return Response(400)
        elif path.startswith("<"):
            return Response(403)
        dest = unquote(urlsplit(request.get_first_header(b"destination") or b"").path).strip("/")
        if not dest:
            return Response(400)
        elif dest.startswith("<"):
            return Response(403)
        overwrite = request.get_first_header(b"overwrite") != b"F"
        id = querydb.get_id(path=path)
        attr = querydb.get_attr(id)
        try:
            to_cid = querydb.get_id(path=dirname(dest))
        except FileNotFoundError:
            return Response(409)
        try:
            repl_id = querydb.get_id(path=dest)
            if not overwrite:
                return Response(412)
            await delete(request, con=con, querydb=querydb, path=dest, id=repl_id)
            status = 204
        except FileNotFoundError:
            status = 201
        cid = attr["parent_id"]
        name = basename(dest)
        if attr["name"] != name:
            if name.endswith('""'):
                if querydb.get_attr(id)["is_dir"]:
                    put_task(("tree", id))
            elif name.endswith('"'):
                if querydb.get_attr(id)["is_dir"]:
                    put_task(("dir", id))
            else:
                mapping = await update_name(client, (id, name), async_=True)
                if name := mapping.get(id, ""):
                    async with write_lock:
                        execute(con, "UPDATE data SET name=?, mtime=?, is_alive=TRUE WHERE id=?", (name, int(time()), id), commit=True)
                        execute(con, "UPDATE data SET mtime=? WHERE id=?", (int(time()), cid), commit=True)
        if cid != to_cid:
            async with write_lock:
                execute(con, "UPDATE data SET parent_id=?, mtime=?, is_alive=TRUE WHERE id=?", (to_cid, int(time()), id))
                execute(con, "UPDATE data SET mtime=? WHERE id in (?, ?)", (int(time()), cid, to_cid), commit=True)
            if attr["is_dir"]:
                put_task(("move", id, to_cid))
            else:
                FILES_PENDING_TO_MOVE[to_cid].append(to_cid)
                put_task("move_files")
        return Response(status)

    @app.router.route("/<path:path>", methods=["SEARCH"])
    async def search(
        request: Request, 
        path: str = "/", 
    ):
        raise NotImplementedError

    @app.router.route("/<path:path>", methods=["OPTIONS"])
    async def options():
        return Response(200, [
            (b"DAV", b"1,2"), 
            (b"Allow", b"COPY, DELETE, GET, HEAD, OPTIONS, PROPFIND, MKCOL, MOVE, SEARCH"), 
        ])

    return app


if __name__ == "__main__":
    from uvicorn import run

    run(
        make_application(debug=__debug__), 
        host="0.0.0.0", 
        port=8115, 
        proxy_headers=True, 
        server_header=False, 
        forwarded_allow_ips="*", 
        timeout_graceful_shutdown=1, 
        access_log=False, 
    )

# TODO: 搜索支持使用正则表达式，需要以 / 开头
# TODO: 支持获取 m3u8 的视频播放链接
# TODO: 如果改名会修改扩展名，则执行上传
# TODO: 现在能利用上 is_collect 字段了
