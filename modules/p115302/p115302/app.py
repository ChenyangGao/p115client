#!/usr/bin/env python3
# encoding: utf-8

__author__ = "ChenyangGao <https://chenyanggao.github.io>"
__all__ = ["make_application"]

from hashlib import sha1 as calc_sha1
from re import compile as re_compile
from time import time as get_timestamp
from typing import Any, Final
from urllib.parse import parse_qsl, urlsplit

from blacksheep import json, redirect, Application, Request, Response, Router
from blacksheep.server.remotes.forwarding import ForwardedHeadersMiddleware
from blacksheep_rich_log import middleware_access_log
from cachedict import LRUDict, TLRUDict, TTLDict
from dicttools import get_first
from posixpatht import normpath, joins
from p115client import P115Client, P115URL
from p115client.util import share_extract_payload
from p115pickcode import to_id


CRE_name_search: Final = re_compile("[^&=]+(?=&|$)").match
CRE_def_sub: Final = re_compile(r"(?<=definition=)\d+").sub


def make_application(
    client: P115Client, 
    debug: bool = False, 
    token: str = "", 
    cache_url: bool = False, 
) -> Application:
    """创建 blacksheep 后台服务对象

    :param client: 115 客户端对象
    :param debug: 是否开启调试信息
    :param token: 如果不为空，则支持链接签名
    :param cache_url: 是否缓存下载链接

    :return: blacksheep 服务对象
    """
    #: sha1 或 (sha1, size) 对应 id
    SHA1_TO_ID: LRUDict[str | tuple[str, int], int] = LRUDict(maxsize=65536)
    #: path 对应 id
    PATH_TO_ID: TTLDict[str | tuple[str, str], int] = TTLDict(maxsize=65536, ttl=3600)
    #: 缓存下载链接
    DOWNLOAD_URL_CACHE: TLRUDict[Any, tuple[float, P115URL]] = TLRUDict(maxsize=65536)

    app = Application(router=Router(), show_error_details=debug)
    if debug:
        logger = getattr(app, "logger")
        logger.level = 10 # logging.DEBUG

    @app.on_middlewares_configuration
    def configure_forwarded_headers(app: Application):
        app.middlewares.insert(0, ForwardedHeadersMiddleware(accept_only_proxied_requests=False))

    middleware_access_log(app)

    async def sha1_to_id(sha1: str, /) -> int:
        sha1 = sha1.upper()
        if id := SHA1_TO_ID.get(sha1):
            return id
        from p115client.tool import get_id_to_sha1
        SHA1_TO_ID[sha1] = id = int(await get_id_to_sha1(client, sha1, async_=True))
        return id

    async def path_to_id(
        path: str, 
        /, 
        share_code: str = "", 
        refresh: bool = False, 
    ) -> int:
        if ">" in path:
            path2 = path[2:]
            if path.startswith("> ") and path2.count(">") == path2.count(" > "):
                patht = path2.split(" > ")
            else:
                patht = path.split(">")
            path = joins(patht)
        else:
            path = normpath(path)
        if not path.startswith("/"):
            path = "/" + path
        if share_code:
            from p115client.tool import share_get_id_to_path
            payload = share_extract_payload(share_code)
            key = (payload["share_code"], path)
            if id := PATH_TO_ID.get(key):
                return id
            id = await share_get_id_to_path(
                client, 
                **payload, 
                path=path, 
                ensure_file=True, 
                async_=True, 
            )
        else:
            from p115client.tool import get_id_to_path
            if not refresh and (id := PATH_TO_ID.get(path)):
                return id
            id = await get_id_to_path(
                client, 
                path=path, 
                ensure_file=True, 
                id_to_dirnode=..., 
                async_=True, 
            )
        PATH_TO_ID[path] = int(id)
        return id

    async def get_url(
        value: int | str, 
        /, 
        share_code: str = "", 
        share_id: int = 0, 
        type: str = "", 
        user_agent: str = "", 
        refresh: bool = False, 
    ) -> P115URL:
        from p115client.tool import get_url
        id = to_id(value)
        if share_code:
            payload = share_extract_payload(share_code)
            key: Any = (payload["share_code"], id)
            if cache_url and not refresh and (
                r := DOWNLOAD_URL_CACHE.get(key)
            ):
                return r[1]
            url = await get_url(client, id, **payload, async_=True)
        else:
            if cache_url and not refresh and (
                (r := get_first(DOWNLOAD_URL_CACHE, (id, user_agent), id))
            ):
                return r[1]
            url = await get_url(
                client, 
                value, 
                share_id=share_id, 
                type=type, 
                user_agent=user_agent, 
                ensure_without_cookie_header=True, 
                async_=True, 
            )
            key = id
        if "&f=" not in url:
            return url
        elif not("&f=&" in url or "&f=0&" in url):
            key = (key, user_agent)
        expire_ts = int(next(v for k, v in parse_qsl(urlsplit(url).query) if k in ("t", "time"))) - 60 * 5
        DOWNLOAD_URL_CACHE[key] = (expire_ts, url)
        return url

    @app.router.route("/", methods=["GET", "HEAD", "POST"])
    @app.router.route("/<path:path>", methods=["GET", "HEAD", "POST"])
    async def index(
        request: Request, 
        id: str = "", 
        pickcode: str = "", 
        sha1: str = "", 
        path: str = "", 
        share_code: str = "", 
        share_id: int = 0, 
        type: str = "file", 
        refresh: bool = False, 
        sign: str = "", 
        t: int = 0, 
    ):
        if request.method == "HEAD":
            return Response(200)
        def check_sign(val, /):
            if not token:
                return None
            if sign != calc_sha1(bytes(f"302@115-{token}-{t}-{val}", "utf-8")).hexdigest():
                return json({"state": False, "message": "invalid sign"}, 403)
            elif t > 0 and t <= get_timestamp():
                return json({"state": False, "message": "url was expired"}, 401)
        id = id or pickcode
        if id:
            if resp := check_sign(id):
                return resp
        elif pickcode:
            id = pickcode
        elif sha1:
            if resp := check_sign(sha1):
                return resp
            id = str(await sha1_to_id(sha1))
        elif path:
            if resp := check_sign(path):
                return resp
            id = str(await path_to_id(path, share_code, refresh=refresh))
        if id in ("", "0"):
            return Response(404)
        user_agent = (request.get_first_header(b"user-agent") or b"").decode("latin-1")
        url = await get_url(id, share_code, share_id=share_id, type=type, user_agent=user_agent, refresh=refresh)
        return redirect(url)

    return app


if __name__ == "__main__":
    from uvicorn import run

    client = P115Client.from_path("115-cookies.txt")
    run(
        make_application(client, debug=True), 
        host="0.0.0.0", 
        port=8000, 
        proxy_headers=True, 
        server_header=False, 
        forwarded_allow_ips="*", 
        timeout_graceful_shutdown=1, 
        access_log=False, 
    )

# TODO: 支持更新 cookies，支持多用户，只需指定 user_id

