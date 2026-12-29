#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["make_application"]

from asyncio import to_thread
from collections.abc import Callable, Iterable
from contextlib import suppress
from email.utils import formatdate
from html import escape
from io import BytesIO
from mimetypes import guess_type
from os import fsdecode, PathLike
from pathlib import Path
from time import time
from unicodedata import normalize
from urllib.parse import quote

from apsw import Connection, SQLITE_OPEN_READONLY
from blacksheep import Application, Request, Response, Router
from blacksheep.contents import Content, StreamedContent
from blacksheep.server.compression import use_gzip_compression
from blacksheep.server.remotes.forwarding import ForwardedHeadersMiddleware
from blacksheep.server.responses import json
from blacksheep_rich_log import middleware_access_log
from cachedict import TTLDict
from iterdir import iterdir_generic
from orjson import dumps
from p115client import P115Client
from p115client.tool import get_pic_url, P115QueryDB
from p115client.util import load_final_image
from path_predicate import MappingPath
from yarl import URL

from .base import DavFS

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


def make_application(
    client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
    dbfile: str | PathLike = "", 
    predicate: None | Callable[[MappingPath], bool] = None, 
    strm_predicate: None | Callable[[MappingPath], bool] = None, 
    strm_origin: str = "http://localhost:8000", 
    debug: bool = False, 
    cache_url: bool = True, 
    use_gzip: bool = True, 
    proxy_file: bool = False, 
) -> Application:
    CACHE_IMAGE_URL: TTLDict[str, str] = TTLDict(3600-60, maxsize=4096)
    CACHE_URL: TTLDict[tuple[int, str], str] = TTLDict(3600, maxsize=1024)
    if not isinstance(client, P115Client):
        client = P115Client(client)
    dbfile = fsdecode(dbfile)
    if not dbfile:
        dbfile = f"p115tinydav-{client.user_id}.db"
    davfs = DavFS(
        dbfile=dbfile, 
        predicate=predicate, 
        strm_predicate=strm_predicate, 
        strm_origin=strm_origin, 
    )
    app = Application(router=Router(), show_error_details=debug)
    if use_gzip:
        use_gzip_compression(app)
    app.services.register(P115Client, instance=client)
    middleware_access_log(app)
    logger = getattr(app, "logger")
    if debug:
        logger.level = 10 # logging.DEBUG

    @app.on_middlewares_configuration
    def configure_forwarded_headers(app: Application):
        app.middlewares.insert(0, ForwardedHeadersMiddleware(accept_only_proxied_requests=False))

    @app.lifespan
    async def initdb(app: Application):
        con = Connection(dbfile, flags=SQLITE_OPEN_READONLY)
        app.services.register(Connection, instance=con)
        app.services.register(P115QueryDB, instance=P115QueryDB(con))
        yield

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

    @app.router.route("/<path:path>", methods=["PROPFIND"])
    async def propfind(
        request: Request, 
        path: str = "/", 
        format: str = "xml", 
    ):
        attr = davfs.attr(path)
        depth = request.headers.get_first(b"depth")
        if format == "json":
            file_list = [attr]
            if depth == b"0":
                return json(file_list)
            if depth == b"1":
                file_list.extend(davfs.listdir(attr["path"]))
            else:
                file_list.extend(iterdir_generic(
                    attr, 
                    iterdir=lambda a: davfs.listdir(a["path"]), 
                    isdir=lambda a: a["is_dir"], 
                ))
            return json(file_list)
        def make_content():
            file = BytesIO()
            write = file.write
            write(b'<?xml version="1.0" ?>\n<d:multistatus xmlns:d="DAV:">')
            write_attr_content(write, attr)
            if depth != b"0" and attr["is_dir"]:
                if depth == b"1":
                    it: Iterable[dict] = davfs.listdir(attr["path"])
                else:
                    it = iterdir_generic(
                        attr, 
                        iterdir=lambda a: davfs.listdir(a["path"]), 
                        isdir=lambda a: a["is_dir"], 
                    )
                for sub_attr in it:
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
        querydb: P115QueryDB, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
    ):
        attr: None | dict = None
        if id <= 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                attr = davfs.attr(path)
                id = attr["id"]
        if not attr:
            attr = querydb.get_attr(id)
        if attr["is_dir"]:
            return Response(204)
        name = attr["name"]
        if attr.get("strm"):
            mime = b"application/vnd.apple.mpegurl"
        else:
            mime = guess_mimetype(name)
        return Response(204, [
            (b"accept-ranges", b"bytes"), 
            (b"content-disposition", b'''attachment; filename*=UTF-8''%s''' % quote(name).encode("ascii")), 
            (b"etag", b'"%s"'%attr["sha1"].encode("ascii")), 
            (b"content_type", mime), 
            (b"content-length", str(attr["size"]).encode())
        ])

    @app.router.route("/<path:path>", methods=["GET"])
    async def get(
        request: Request, 
        querydb: P115QueryDB, 
        id: int = -1, 
        pickcode: str = "", 
        path: str = "/", 
        format: str = "", 
        image: bool = True, 
        tree: bool = False, 
        file: bool = False, 
    ):
        attr: None | dict = None
        if id <= 0:
            if pickcode:
                id = client.to_id(pickcode)
            else:
                attr = davfs.attr(path)
                id = attr["id"]
        if not attr:
            attr = querydb.get_attr(id)
            attr["path"] = normalize("NFC", querydb.get_path(attr["id"]))
        if attr["is_dir"]:
            if file:
                return Response(400)
            match format:
                case "json":
                    attr["ancestors"] = list(querydb.get_ancestors(id))
                    if tree:
                        attr["children"] = {
                            str(a["id"]): a for a in iterdir_generic(
                                attr, 
                                iterdir=lambda a: davfs.listdir(a["path"]), 
                                isdir=lambda a: a["is_dir"], 
                            )
                        }
                    else:
                        attr["children"] = {str(a["id"]): a for a in davfs.listdir(attr["path"])}
                    ensure_str_id(attr)
                    return json(attr)
                case "iter":
                    async def iter_records():
                        if tree:
                            it: Iterable[dict] = iterdir_generic(
                                attr, 
                                iterdir=lambda a: davfs.listdir(a["path"]), 
                                isdir=lambda a: a["is_dir"], 
                            )
                        else:
                            it = davfs.listdir(attr["path"])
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
            (b"Allow", b"GET, HEAD, OPTIONS, PROPFIND, SEARCH"), 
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

