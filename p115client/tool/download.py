#!/usr/bin/env python3
# encoding: utf-8

__all__ = [
    "get_url", "get_pic_url", "get_m3u8_urls", "get_sub_url", "get_sub_urls", 
    "iter_urls", "iter_urls_for_subtitles", "download_file", "get_remaining_open_count", 
]
__doc__ = "这个模块提供了一些和下载有关的函数"

from asyncio import to_thread
from base64 import b32decode
from collections.abc import (
    AsyncIterable, AsyncIterator, Buffer, Callable, Coroutine, 
    Iterable, Iterator, Mapping, MutableMapping, Sequence, 
)
from functools import partial
from inspect import isawaitable
from itertools import cycle
from operator import methodcaller
from os import makedirs, PathLike
from os.path import dirname, getsize
from re import compile as re_compile
from string import ascii_uppercase, hexdigits
from types import EllipsisType
from typing import cast, overload, Any, Final, Literal
from urllib.request import urlopen, Request
from uuid import uuid4

from argtools import argcount
from concurrenttools import conmap
from dicttools import get_first
from errno2 import errno
from filewrap import (
    bio_chunk_iter, bio_chunk_async_iter, 
    bytes_to_chunk_iter, bytes_to_chunk_async_iter, 
)
from integer_tool import try_parse_int
from iterutils import (
    chunked, map as do_map, chain_from_iterable, run_gen_step, 
    run_gen_step_iter, wrap_iter, wrap_aiter, with_iter_next, 
    YieldFrom, 
)
from p115pickcode import is_valid_pickcode

from ..client import check_response, P115Client, P115OpenClient
from ..const import RESOLUTION_MAP
from ..exception import throw, P115AccessError, P115FileTooBig, P115InvalidArgumentError
from ..type import P115ID, P115URL, TaskResultTuple
from ..util import share_extract_payload, is_valid_sha1
from .attr import (
    normalize_attr_simple, get_attr, get_info, get_id, share_get_id, 
    type_of_attr, _get_id, _get_pickcode, 
)
from .iterdir import iter_files
from .iter_nodes import iter_download_nodes


_get_pic_url_next_select: Final = cycle(("life_v1", "life_v2", "note_v1", "note_v2")).__next__


@overload
def get_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    value: int | str | Sequence[str] | Mapping, 
    /, 
    size: int = -1, 
    share_code: str = "", 
    receive_code: str = "", 
    cid: int = 0, 
    share_id: int = 0, 
    type: int | str = "", 
    user_agent: str = "", 
    ensure_without_cookie_header: bool = False, 
    refresh: bool = False, 
    id_to_dirnode: EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] | None = None, 
    app: str = "", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> P115URL:
    ...
@overload
def get_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    value: int | str | Sequence[str] | Mapping, 
    /, 
    size: int = -1, 
    share_code: str = "", 
    receive_code: str = "", 
    cid: int = 0, 
    share_id: int = 0, 
    type: int | str = "", 
    user_agent: str = "", 
    ensure_without_cookie_header: bool = False, 
    refresh: bool = False, 
    id_to_dirnode: EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] | None = None, 
    app: str = "", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, P115URL]:
    ...
def get_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    value: int | str | Sequence[str] | Mapping, 
    /, 
    size: int = -1, 
    share_code: str = "", 
    receive_code: str = "", 
    cid: int = 0, 
    share_id: int = 0, 
    type: int | str = "", 
    user_agent: str = "", 
    ensure_without_cookie_header: bool = False, 
    refresh: bool = False, 
    id_to_dirnode: EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] | None = None, 
    app: str = "", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> P115URL | Coroutine[Any, Any, P115URL]:
    """获取文件的下载链接

    .. tip::
        对于你网盘中的文件，当 ``app=""``，则会自动尝试多个接口，获取下载链接

        - 文件 <= 50 MB，只要有 ``sha1``，就能下载，无论是否在自己网盘，此时可视同图片
        - 文件 <= 200 MB，无论文件是否永久删除，还是封禁，都能获取下载链接
        - 文件 > 200 MB，要么没有被删除（``app="web"``），要么未被封禁（``app="os_windows"``），才能被获取下载链接

    .. tip::
        获取的下载链接在使用时，请求头中的 "user-agent" 往往还要求与获取它时的 "user-agent" 一致，下面是一个 HTTP 服务，可以在命令行中打印来自请求的 "user-agent"

        .. code:: python

            from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
            from socket import socket, AF_INET, SOCK_DGRAM

            def get_local_ip():
                try:
                    with socket(AF_INET, SOCK_DGRAM) as sock:
                        sock.connect(("8.8.8.8", 80))
                        return sock.getsockname()[0]
                except Exception:
                    return "localhost"

            class UAHandler(BaseHTTPRequestHandler):
                def do_GET(self):
                    ip, port = self.client_address[:2]
                    forwarded = self.headers.get("x-forwarded-for", "").split(",")[0].strip()
                    source = f"{forwarded} (proxy {ip}:{port})" if forwarded else f"{ip}:{port}"
                    ua = self.headers.get("user-agent", "")
                    print(f"[{source}] {ua!r}", flush=True)
                    self.send_response(204) 
                    self.end_headers()

                def log_message(self, format, *args):
                    pass

            if __name__ == "__main__":
                server = ThreadingHTTPServer(("0.0.0.0", 0), UAHandler)
                port = server.server_address[1]
                print(f"User-Agent detecting server: http://{get_local_ip()}:{port}", flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    print("\\nserver has been stopped")
                finally:
                    server.server_close()

    .. note::
        获取的直链中，路径中最后的那部分是文件名，而一部分查询参数的解释如下：

        - ``c``: 单个文件允许同时打开的次数（只是参考值，具体看情况），如果为 0 或者空，则不限次数
        - ``f``: 大概是请求时要求携带的请求头

            - 如果为 0 或空，则无要求
            - 如果为 1，则需要 "user-agent"（必须和获取直链时的 "user-agent" 一致）
            - 如果为 3，则需要 "user-agent"（必须和获取直链时的 "user-agent" 一致）和 "cookie"（就是获取直链时的 "set-cookie" 响应头）

        - ``uc``: 所有文件允许同时打开的次数（只是参考值，具体看情况），如果为 0 或者空，则不限次数
        - ``t``: 过期时间戳
        - ``s``: 大概是分片大小
        - ``us``: 大概是上传时的分片大小
        - ``u``: 用户 id
        - ``k``: 签名，防止伪造
        - ``d``: 一组信息的拼合，例如 "vip-374753069-a7una9pmg47iahfyr-1-0"，前三个，大概分别是 账号类型（是不是vip）、某个时间戳、pickcode

        +----------+---------------------------------------+---------------------------------------+----------+
        | 请求     | 方法                                  | 打开时的约束                          | 大小上限 |
        +==========+=======================================+=======================================+==========+
        | GET      | ``P115Client.fs_image``               | "c=2&f=1" or "c=0&f=1"                |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.client.fs_document``     | "c=0&f=0&uc=0"                        | 110MB    |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.client.fs_document_app`` | "c=0&f=1"                             | 200MB    |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.fs_music``               | "c=4&f=0" or "c=0&f=0"                |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.fs_music_app``           | "c=4&f=0" or "c=0&f=0"                |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.fs_video``               | "c=0&f=1"                             |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | POST     | ``P115Client.fs_video_app``           | "c=0&f=1"                             |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | POST     | ``P115Client.download_url_app``       | "c=2&f=1"                             |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET      | ``P115Client.download_url_web``       | "c=2&f=1"                             | 200MB    |
        +----------+---------------------------------------+---------------------------------------+----------+
        | POST     | ``P115Client.download_url_web``       | "c=2&f=3"                             |          |
        +----------+---------------------------------------+---------------------------------------+----------+
        | GET,POST | ``P115Client.download_url_web2``      | "c=2&f=3"                             | 200MB    |
        +----------+---------------------------------------+---------------------------------------+----------+
        | POST     | ``P115Client.*_get_pic_url[2]``       |                                       | 50MB     |
        +----------+---------------------------------------+---------------------------------------+----------+

    :param client: 115 客户端或 cookies
    :param value: 文件的 id, pickcode, sha1, path, name 其一
    :param size: 文件的大小，用于辅助判断
    :param share_code: 分享码或链接
    :param receive_code: 接收码
    :param cid: 文件所在目录，用于辅助判断
    :param share_id: 共享 id
    :param type: 文件类型，以决定用什么接口

        - 文档: `1`, `"doc"`, `"document"`
        - 图片: `2`, `"img"`, `"image"`
        - 音频: `3`, `"mus"`, `"music"`, `"aud"`, `"audio"`
        - 视频: `4`, `"avi"`, `"vid"`, `"video"`, `"mov"`, `"movie"`
        - 字幕: `16`, `"sub"`, `"subtitle"`
        - 缩略图: `20`, `"pic"`, `"picture"`, `"thumb"`
        - M3U8: `40`, `"m3u"`, `"m3u8"`
        - 文件: `99`, `"file"`
        - <自动确定>: `0`, `""`

    :param user_agent: 下载链接的请求头中的 "user-agent"
    :param ensure_without_cookie_header: 是否确保链接不需要 cookie 请求头
    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 `id_to_dirnode` 中获取
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典    
    :param app: 使用指定 app（设备）的接口，若为 ""，则会自动确定
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件的下载链接
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)

    def fetch_pic_url(value, /):
        nonlocal size
        if size < 0:
            if isinstance(value, Mapping):
                size = value.get("size", -1)
        if 0 <= size <= 1024 * 1024 * 50:
            if size == 0:
                sha = "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
            else:
                sha = ""
                if isinstance(value, str):
                    sha = value
                elif isinstance(value, Mapping):
                    sha = value.get("sha1", "")
            if is_valid_sha1(sha) or sha.startswith(("fhnimg_", "fhnfile_")):
                return (yield get_pic_url(
                    client, 
                    sha, 
                    async_=async_, # type: ignore
                    **request_kwargs, 
                ))
        return ""

    is_open = app == "open" or not isinstance(client, P115Client)
    if share_code:
        def gen_step():
            assert isinstance(client, P115Client)
            if url := (yield from fetch_pic_url(value)):
                return url
            if is_open:
                raise TypeError("open APIs can't get download link for share")
            payload = dict(share_extract_payload(share_code))
            if receive_code:
                payload["receive_code"] = receive_code
            payload["file_id"] = yield share_get_id(
                client, 
                value=value, 
                **payload, 
                size=size, 
                cid=cid, 
                ensure_file=True, 
                id_to_dirnode=id_to_dirnode, 
                refresh=refresh, 
                async_=async_, # type: ignore
                **request_kwargs, 
            )
            if app:
                return client.share_download_url(
                    payload, 
                    app=app, 
                    user_agent=user_agent, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                try:
                    return client.share_download_url(
                        payload, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                except P115AccessError:
                    return client.share_download_url(
                        payload, 
                        app="web", 
                        user_agent=user_agent, 
                        async_=async_, 
                        **request_kwargs, 
                    )
    else:
        def gen_step():
            nonlocal app, size, type
            if url := (yield from fetch_pic_url(value)):
                return url
            is_custom_pickcode = False
            attr: Mapping = {}
            if isinstance(value, Mapping):
                attr = value
                pickcode = get_first(attr, "pickcode", "pick_code", default="")
                if not pickcode:
                    is_custom_pickcode = True
                    pickcode = _get_pickcode(client, attr)
                if size < 0:
                    size = attr.get("size", -1)
            elif isinstance(value, str) and is_valid_pickcode(value):
                pickcode = value
            elif not share_id:
                fid = yield get_id(
                    client, 
                    value=value, 
                    size=size, 
                    cid=cid, 
                    ensure_file=True, 
                    id_to_dirnode=id_to_dirnode, 
                    refresh=refresh, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
                pickcode = ""
                if isinstance(fid, P115ID):
                    attr = fid.__dict__
                    if size < 0:
                        size = attr.get("size", -1)
                    try:
                        pickcode = attr["pickcode"]
                    except KeyError:
                        pass
                if not pickcode:
                    pickcode = client.to_pickcode(fid)
                    is_custom_pickcode = True
            else:
                raise ValueError(f"As the `share_id` is not 0, please provide a valid `pickcode`: {value!r}")
            if not type:
                if not share_id and "name" not in attr:
                    if is_open:
                        attr = yield get_info(
                            client, 
                            pickcode, 
                            id_to_dirnode=id_to_dirnode, 
                            app=app, 
                            async_=async_, # type: ignore
                            **request_kwargs, 
                        )
                    else:
                        attr = yield get_attr(
                            client, 
                            pickcode, 
                            skim=True, 
                            ensure_parent_id=True, 
                            id_to_dirnode=id_to_dirnode, 
                            app=app, 
                            async_=async_, # type: ignore
                            **request_kwargs, 
                        )
                    if attr.get("is_dir"):
                        throw(errno.EISDIR, attr)
                    size = attr["size"]
                type = type_of_attr(attr)
            elif isinstance(type, str):
                type = type.lower()
            try:
                match try_parse_int(type):
                    case 1 | "doc" | "document":
                        if not is_open:
                            if 0 <= size <= 1024 * 1024 * 200 and (
                                app not in ("web", "desktop", "aps")
                                or 0 <= size <= 1024 * 1024 * 110
                            ):
                                if not app:
                                    app = "web" if size <= 1024 * 1024 * 110 else "android"
                                return (yield cast(P115Client, client).download_url_doc(
                                    pickcode, 
                                    share_id=share_id, 
                                    user_agent=user_agent, 
                                    app=app, 
                                    async_=async_, 
                                    **request_kwargs, 
                                ))
                    case 3 | "mus" | "music" | "aud" | "audio":
                        if not is_open:
                            return (yield cast(P115Client, client).download_url_music(
                                pickcode, 
                                share_id=share_id, 
                                user_agent=user_agent, 
                                app=app, 
                                async_=async_, 
                                **request_kwargs, 
                            ))
                    case 4 | "avi" | "vid" | "video" | "mov" | "movie":
                        return (yield client.download_url_video(
                            pickcode, 
                            share_id=share_id, 
                            user_agent=user_agent, 
                            app=app, 
                            async_=async_, 
                            **request_kwargs, 
                        ))
                    case 40 | "m3u" | "m3u8":
                        return (yield client.download_url_video(
                            pickcode, 
                            share_id=share_id, 
                            m3u8_first=True, 
                            user_agent=user_agent, 
                            app=app, 
                            async_=async_, 
                            **request_kwargs, 
                        ))
                    case 2 | "img" | "image" | 16 | "sub" | "subtitle" | 20 | "pic" | "picture" | "thumb":
                        if not is_open:
                            if size > 1024 * 1024 * 50:
                                pass
                            elif url := (yield from fetch_pic_url(attr)):
                                return url
            except (P115FileTooBig, P115InvalidArgumentError):
                pass
            if app or is_open:
                if ensure_without_cookie_header and not is_open and app in ("", "web", "desktop", "aps", "web2", "video"):
                    app = "web"
                    if not share_id and (is_custom_pickcode or not(0 <= size <= 1024 * 1024 * 200)):
                        attr = yield get_attr(
                            client, 
                            pickcode, 
                            skim=True, 
                            async_=async_, # type: ignore
                            **request_kwargs, 
                        )
                        if attr.get("is_dir"):
                            throw(errno.EISDIR, attr)
                        size = attr["size"]
                        pickcode = attr["pickcode"]
                    if 0 <= size <= 1024 * 1024 * 200:
                        request_kwargs["method"] = "GET"
                    else:
                        pickcode += ",0"
                return client.download_url(
                    pickcode, 
                    share_id=share_id, 
                    user_agent=user_agent, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                try:
                    if attr.get("is_collect"):
                        raise P115AccessError
                    url = yield client.download_url(
                        pickcode, 
                        share_id=share_id, 
                        user_agent=user_agent, 
                        app="os_windows", 
                        async_=async_, 
                        **request_kwargs, 
                    )
                except P115AccessError as e:
                    if is_custom_pickcode or size < 0:
                        if share_id:
                            if not(0 <= size <= 1024 * 1024 * 200):
                                raise
                        else:
                            attr = yield get_attr(
                                client, 
                                pickcode, 
                                skim=True, 
                                async_=async_, # type: ignore
                                **request_kwargs, 
                            )
                            if attr.get("is_dir"):
                                throw(errno.EISDIR, attr)
                            size = attr["size"]
                            pickcode = attr["pickcode"]
                    if 0 <= size <= 1024 * 1024 * 200:
                        try:
                            url = yield client.download_url(
                                pickcode, 
                                share_id=share_id, 
                                method="GET", 
                                user_agent=user_agent, 
                                app="web", 
                                async_=async_, 
                                **request_kwargs, 
                            )
                        except FileNotFoundError:
                            if ensure_without_cookie_header:
                                raise e from None
                            url = yield client.download_url(
                                pickcode, 
                                share_id=share_id, 
                                method="GET", 
                                user_agent=user_agent, 
                                app="web2", 
                                async_=async_, 
                                **request_kwargs, 
                            )
                    elif ensure_without_cookie_header:
                        url = yield client.download_url(
                            attr["pickcode"]+",0", 
                            share_id=share_id, 
                            user_agent=user_agent, 
                            app="web", 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    else:
                        url = yield client.download_url(
                            pickcode, 
                            share_id=share_id, 
                            user_agent=user_agent, 
                            app="web", 
                            async_=async_, 
                            **request_kwargs, 
                        )
                return url
    return run_gen_step(gen_step, async_)


@overload
def get_pic_url(
    client: str | PathLike | P115Client, 
    sha1: str, 
    select: None | Literal["life_v1", "life_v2", "note_v1", "note_v2"] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> str:
    ...
@overload
def get_pic_url(
    client: str | PathLike | P115Client, 
    sha1: Iterable[str], 
    select: None | Literal["life_v1", "life_v2", "note_v1", "note_v2"] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> list[str]:
    ...
@overload
def get_pic_url(
    client: str | PathLike | P115Client, 
    sha1: str, 
    select: None | Literal["life_v1", "life_v2", "note_v1", "note_v2"] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, str]:
    ...
@overload
def get_pic_url(
    client: str | PathLike | P115Client, 
    sha1: Iterable[str], 
    select: None | Literal["life_v1", "life_v2", "note_v1", "note_v2"] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, list[str]]:
    ...
def get_pic_url(
    client: str | PathLike | P115Client, 
    sha1: str | Iterable[str], 
    select: None | Literal["life_v1", "life_v2", "note_v1", "note_v2"] = None, 
    *, 
    _match_fhn_prefix=re_compile("^fhn[a-z]+_").match, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> str | list[str] | Coroutine[Any, Any, str] | Coroutine[Any, Any, list[str]]:
    """单个或批量获取图片链接

    .. note::
        不仅限于图片，每个文件必须限制在 50 MB 以内（含）

    :param client: 115 客户端或 cookies
    :param sha1: 图片的 sha1 或 ``f"{bucket}_{object}"`` （``bucket`` 是所在存储桶， ``object`` 是对象 id）
    :param select: 选择使用某个接口

        - "life_v1": 调用 ``P115Client.life_get_pic_url``
        - "life_v2": 调用 ``P115Client.life_get_pic_url2``
        - "note_v1": 调用 ``P115Client.note_get_pic_url``
        - "note_v2": 调用 ``P115Client.note_get_pic_url2``
        - None: 轮流使用以上接口，以分散压力，缓解风控

    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 图片链接的单个或列表
    """
    if select is None:
        select = cast(Literal["life_v1", "life_v2", "note_v1", "note_v2"], _get_pic_url_next_select())
    def formalize_sha1(sha1: str, /):
        if len(sha1) == 32:
            if not sha1.strip(ascii_uppercase+"234567"):
                return b32decode(sha1).hex().upper()
        elif len(sha1) == 40:
            if not sha1.lstrip(hexdigits):
                return sha1.upper()
        elif m := _match_fhn_prefix(sha1):
            if not sha1[m.end():].strip(hexdigits.lower()+"_"):
                return sha1
        raise ValueError(f"bad sha1: {sha1!r}")
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        match select:
            case "life_v1":
                call: Callable = client.life_get_pic_url
                def get_urls(resp: dict, /) -> list[str]:
                    if not (data := resp.get("data")):
                        return []
                    return [u["json"].replace("&i=0", "&i=1") for u in data]
            case "life_v2":
                call = client.life_get_pic_url2
                def get_urls(resp: dict, /) -> list[str]:
                    if not (data := resp.get("data")):
                        return []
                    return [u + "&i=1" for u in data["json"]]
            case "note_v1" | "note_v2":
                if select == "note_v1":
                    call = client.note_get_pic_url
                else:
                    call = client.note_get_pic_url2
                def get_urls(resp: dict, /) -> list[str]:
                    if not (data := resp.get("data")):
                        return []
                    return ["https://q.115.com/imgload?" + u[u.find("&")+1:] + "&i=1" for u in data]
        if isinstance(sha1, str):
            resp = yield call(
                formalize_sha1(sha1), 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            if urls := get_urls(resp):
                return urls[0]
            throw(errno.ENOENT, {"state": False, "sha1": sha1})
        else:
            resp = yield call(
                tuple(map(formalize_sha1, sha1)), 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            return get_urls(resp)
    return run_gen_step(gen_step, async_)


@overload
def get_m3u8_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    user_agent: str = "", 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> dict[int | str, str]:
    ...
@overload
def get_m3u8_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    user_agent: str = "", 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, dict[int | str, str]]:
    ...
def get_m3u8_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    user_agent: str = "", 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> dict[int | str, str] | Coroutine[Any, Any, dict[int | str, str]]:
    """获取视频的 m3u8 链接，仅允许视频

    .. tip::
        当用 web 接口时，``user_agent`` 为空则不会锁，因此不需要传

    .. note::
        M3U8 的有效期大约是 4 小时

    :param client: 115 客户端或 cookies
    :param pickcode: 提取码或者 id
    :param user_agent: 下载链接的请求头中的 "user-agent" （⚠️ 不用传，传了反而受限）
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 字典，key 是分辨率代码，value 是链接，分辨率代码如下

        - 1: SD 标清（约为 480p）
        - 3: HD 超清（约为 720p）
        - 4: UD 1080P（约为 1080p）
        - 5: BD 4K
        - 100: YH 原画（尺寸和原始的相同）
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    pickcode = _get_pickcode(client, pickcode)
    def gen_step():
        if not isinstance(client, P115Client) or app == "open":
            fs_video: Callable = client.fs_video_open
        elif app not in ("", "web", "desktop", "aps"):
            fs_video = partial(client.fs_video_app, app=app)
        else:
            content = yield client.fs_video_m3u8(
                pickcode, 
                user_agent=user_agent, 
                async_=async_, 
                **request_kwargs, 
            )
            parts = content.decode("ascii").split("\r\n")
            result: dict[int | str, str] = {}
            for i, part in enumerate(parts):
                if part.startswith("#EXT-X-STREAM-INF"):
                    definition = RESOLUTION_MAP[part[-3:-1]]
                    result[definition] = parts[i+1]
                elif part.startswith("#EXT-X-MEDIA:TYPE=AUDIO"):
                    items = dict(p.split("=", 1) for p in part[len("#EXT-X-MEDIA:"):].split(","))
                    name = items["NAME"].strip('"')
                    if "LANGUAGE" in items:
                        name += ":" + items["LANGUAGE"].strip('"')
                    result[name] = items["URI"].strip('"')
            return result
        resp = yield fs_video(pickcode, async_=async_, **request_kwargs)
        if not resp["state"] and "转码中" in resp.get("error", ""):
            return {}
        check_response(resp)
        return {
            info["definition"]: info["url"] 
            for info in resp["data"]["video_url"]
        }
    return run_gen_step(gen_step, async_)


@overload
def get_sub_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> P115URL:
    ...
@overload
def get_sub_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, P115URL]:
    ...
def get_sub_url(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> P115URL | Coroutine[Any, Any, P115URL]:
    """获取字幕的下载链接，仅允许字幕，包括：.ass、.ssa、.srt

    :param client: 115 客户端或 cookies
    :param pickcode: 提取码或者 id
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 链接
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if not isinstance(client, P115Client) or app == "open":
        fs_video_subtitle: Callable = client.fs_video_subtitle_open
    elif app in ("", "web", "desktop", "aps"):
        fs_video_subtitle = client.fs_video_subtitle
    else:
        fs_video_subtitle = client.fs_video_subtitle_app
        request_kwargs["app"] = app
    def gen_step():
        resp = yield fs_video_subtitle(
            _get_pickcode(client, pickcode), 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        info = resp["data"]["autoload"]
        if not info:
            throw(errno.EINVAL, {"state": False, "message": "不是字幕"})
        return P115URL(
            info["url"], 
            id=int(info["file_id"]), 
            name=info["file_name"], 
            sha1=info["sha1"], 
            pickcode=info["pick_code"], 
            parent_name=info.get("parent_name", ""), 
        )
    return run_gen_step(gen_step, async_)


@overload
def get_sub_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> dict:
    ...
@overload
def get_sub_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, dict]:
    ...
def get_sub_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcode: str | int | Mapping, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> dict | Coroutine[Any, Any, dict]:
    """获取和文件同一个目录下的字幕链接

    :param client: 115 客户端或 cookies
    :param pickcode: 提取码或者 id
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 链接
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if not isinstance(client, P115Client) or app == "open":
        fs_video_subtitle: Callable = client.fs_video_subtitle_open
    elif app in ("", "web", "desktop", "aps"):
        fs_video_subtitle = client.fs_video_subtitle
    else:
        fs_video_subtitle = client.fs_video_subtitle_app
        request_kwargs["app"] = app
    def gen_step():
        resp = yield fs_video_subtitle(
            _get_pickcode(client, pickcode), 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        return resp["data"]
    return run_gen_step(gen_step, async_)


@overload
def iter_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: int | str | Mapping | Iterator[int | str | Mapping] = 0, 
    user_agent: str = "", 
    batch_size: int = 10, 
    max_workers: None | int = 0, 
    app: str = "os_windows", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[P115URL]:
    ...
@overload
def iter_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: int | str | Mapping | Iterator[int | str | Mapping] | AsyncIterable[int | str | Mapping] = 0, 
    user_agent: str = "", 
    batch_size: int = 10, 
    max_workers: None | int = 0, 
    app: str = "os_windows", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[P115URL]:
    ...
def iter_urls(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: int | str | Mapping | Iterator[int | str | Mapping] | AsyncIterable[int | str | Mapping] = 0, 
    user_agent: str = "", 
    batch_size: int = 10, 
    max_workers: None | int = 0, 
    app: str = "os_windows", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[P115URL] | AsyncIterator[P115URL]:
    """批量获取下载链接

    .. attention::
        请确保所有的 pickcode 都是有效的，要么是现在存在的，要么是以前存在过被删除的。

        如果有目录的 pickcode 混在其中，则会自动排除。

    .. note::
        一次获取多个下载链接时，每多一个提取码，大约多耗时 50ms，因此 ``batch_size`` 指定得很大反而会拖慢响应速度。

    :param client: 115 客户端或 cookies
    :param pickcodes: 一组文件的 pickcode 或 id，或者一个顶层目录的 id 或 pickcode
    :param user_agent: "user-agent" 请求头的值
    :param batch_size: 每一个批次处理的个量
    :param max_workers: 并发工作数，如果为 None 或者 < 0，则自动确定
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 字典，key 是文件 id，value 是下载链接，自动忽略所有无效项目
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if isinstance(pickcodes, (int, str, Mapping)):
        if app == "open" or not isinstance(client, P115Client):
            pickcodes = iter_files(
                client, 
                pickcodes, 
                normalize_attr=normalize_attr_simple, 
                id_to_dirnode=..., 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        else:
            pickcodes = iter_download_nodes(
                client, 
                pickcodes, 
                async_=async_, 
                **request_kwargs, 
            )
    if headers := request_kwargs.get("headers"):
        request_kwargs["headers"] = dict(headers, **{"user-agent": user_agent})
    else:
        request_kwargs["headers"] = {"user-agent": user_agent}
    stable_point: str = client.pickcode_stable_point
    if batch_size <= 1:
        get_url: Callable = client.download_url
        return conmap(
            lambda pickcode, /: get_url(
                _get_pickcode(stable_point, pickcode), 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            ), 
            pickcodes, # type: ignore
            max_workers=max_workers, 
            async_=async_, # type: ignore
        )
    else:
        get_urls = client.download_urls
        return chain_from_iterable(
            do_map(
                methodcaller("values"), 
                conmap(
                    lambda pickcodes, /: get_urls(
                        ",".join(_get_pickcode(stable_point, p) for p in pickcodes), 
                        chunked(pickcodes, batch_size), 
                        app=app, 
                        async_=async_, # type: ignore
                        **request_kwargs, 
                    ), 
                ), 
            ), 
            async_=async_, 
        )


@overload
def iter_urls_for_subtitles(
    client: str | PathLike | P115Client | P115OpenClient, 
    file_ids: int | str | Mapping | Iterable[int | str | Mapping] = 0, 
    batch_size: int = 1_000, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_urls_for_subtitles(
    client: str | PathLike | P115Client | P115OpenClient, 
    file_ids: int | str | Mapping | Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping] = 0, 
    batch_size: int = 1_000, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_urls_for_subtitles(
    client: str | PathLike | P115Client | P115OpenClient, 
    file_ids: int | str | Mapping | Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping] = 0, 
    batch_size: int = 1_000, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """批量获取字幕文件的信息和下载链接

    .. caution::
        这个函数运行时，会把相关文件以 1,000 为一批，同一批次复制到同一个新建的目录，在批量获取链接后，自动把目录删除到回收站。

    .. attention::
        目前看来 115 只支持：".srt"、".ass"、".ssa"，如果不能被 115 识别为字幕，将会被自动略过

    :param client: 115 客户端或 cookies
    :param file_ids: 一组文件的 id 或 pickcode，或者一个顶层目录的 id 或 pickcode
    :param batch_size: 每一个批次处理的个量
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if batch_size <= 0:
        batch_size = 1_000
    from .edit import makedir, batch_copy, batch_delete
    if not isinstance(client, P115Client) or app == "open":
        fs_video_subtitle: Callable = client.fs_video_subtitle_open
    elif app in ("", "web", "desktop", "aps"):
        fs_video_subtitle = client.fs_video_subtitle
    else:
        fs_video_subtitle = partial(client.fs_video_subtitle_app, app=app)
    from .fs_files import fs_files
    def gen_step():
        nonlocal file_ids
        if isinstance(file_ids, (int, str, Mapping)):
            cid = _get_id(file_ids)
            file_ids = iter_files(
                client, 
                cid, 
                type=16, 
                id_to_dirnode=..., 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        with with_iter_next(chunked(file_ids, batch_size)) as get_next:
            while True:
                ids = map(_get_id, (yield get_next()))
                try:
                    scid = yield makedir(
                        client, 
                        f"subtitle-{uuid4()}", 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    resp = yield batch_copy(
                        ids, 
                        pid=scid, 
                        batch_size=0, 
                        app=app, 
                        async_=async_, # type: ignore
                        **request_kwargs, 
                    )
                    check_response(resp)
                    resp = yield fs_files(
                        client, 
                        scid, 
                        page_size=1, 
                        normalize_attr=normalize_attr_simple, 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    attr = normalize_attr_simple(resp["data"][0])
                    resp = yield fs_video_subtitle(
                        attr["pickcode"], 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    check_response(resp)
                    yield YieldFrom(filter(lambda info: "file_id" in info, resp["data"]["list"]))
                except (StopIteration, StopAsyncIteration):
                    pass
                finally:
                    yield batch_delete(
                        client, 
                        scid, 
                        batch_size=0, 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )
    return run_gen_step_iter(gen_step, async_)


@overload
def download_file(
    client: str | PathLike | P115Client | P115OpenClient, 
    fid: int | str | Mapping, 
    path: str = "", 
    resume: bool = True, 
    reporthook: None | Callable[[int], Any] = None, 
    app: str = "os_windows", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> TaskResultTuple:
    ...
@overload
def download_file(
    client: str | PathLike | P115Client | P115OpenClient, 
    fid: int | str | Mapping, 
    path: str = "", 
    resume: bool = True, 
    reporthook: None | Callable[[int], Any] = None, 
    app: str = "os_windows", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, TaskResultTuple]:
    ...
def download_file(
    client: str | PathLike | P115Client | P115OpenClient, 
    fid: int | str | Mapping, 
    path: str = "", 
    resume: bool = True, 
    reporthook: None | Callable[[int], Any] = None, 
    app: str = "os_windows", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> TaskResultTuple | Coroutine[Any, Any, TaskResultTuple]:
    """从 115 网盘下载一个文件到本地

    :param client: 115 客户端或 cookies
    :param fid: 待下载文件的 id、pickcode 或者信息字典
    :param path: 下载到本地路径，如果不提供或者以 "/" 结尾，则用网盘上的名字
    :param resume: 是否断点续传
    :param reporthook: 用于更新进度条
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 下载结果信息
    """
    def iter_wrap(resp, /):
        if hasattr(resp, "read") and argcount(resp.read) > 1 or hasattr(resp, "readinto"):
            if async_:
                resp = bio_chunk_async_iter(resp, can_buffer=True)
            else:
                resp = bio_chunk_iter(resp, can_buffer=True)
        elif isinstance(resp, Buffer):
            if async_:
                resp = bytes_to_chunk_async_iter(resp)
            else:
                resp = bytes_to_chunk_iter(resp)
        elif not isinstance(resp, (AsyncIterable, Iterable)):
            attrs: tuple[str, ...] = (
                "iter_content", "iter_chunks", "iter_chunked", "iter_bytes", 
                "iter_stream", "iter_raw", "content", "body", 
            )
            if async_:
                attrs = (
                    "aiter_content", "aiter_chunks", "aiter_chunked", "aiter_bytes", 
                    "aiter_stream", "aiter_raw", 
                ) + attrs
            for attr in attrs:
                if hasattr(resp, attr):
                    resp = getattr(resp, attr)
                    if callable(resp):
                        resp = resp()
                    break
            else:
                raise TypeError("can't read response body")
        if reporthook is not None:
            if async_:
                resp = wrap_aiter(resp, callnext=lambda b, /: reporthook(len(b)))
            else:
                resp = wrap_iter(resp, callnext=lambda b, /: reporthook(len(b)))
        return resp
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if isinstance(fid, Mapping):
        attr = fid
        if "pickcode" in attr:
            pickcode = attr["pickcode"]
            fid = cast(int, attr.get("id") or client.to_id(pickcode))
        else:
            fid = cast(int, attr["id"])
            pickcode = client.to_pickcode(fid)
    else:
        attr = None
        pickcode = client.to_pickcode(fid)
        fid = client.to_id(fid)
    def gen_step():
        nonlocal attr, path, resume
        if not path or path.endswith("/"):
            if not attr or "name" not in attr:
                if isinstance(client, P115Client):
                    attr = yield get_attr(
                        client, 
                        fid, 
                        skim=True, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                else:
                    attr = yield get_info(
                        client, 
                        fid, 
                        async_=async_, 
                        **request_kwargs, 
                    )
            path += attr["name"].replace("/", ":")
        start = 0
        try:
            if resume:
                try:
                    start = getsize(path)
                except FileNotFoundError:
                    pass
            if start:
                if not attr or "size" not in attr:
                    if isinstance(client, P115Client):
                        attr = yield get_attr(
                            client, 
                            fid, 
                            skim=True, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    else:
                        attr = yield get_info(
                            client, 
                            fid, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                if start == attr["size"]:
                    return TaskResultTuple(False, None)
                elif start > attr["size"]:
                    resume = False
                    start = 0
            if attr and attr.get("is_dir"):
                return TaskResultTuple(False, IsADirectoryError(errno.EISDIR, attr))
            try:
                url = yield get_url(
                    client, 
                    pickcode, 
                    async_=async_, 
                    **request_kwargs, 
                )
            except Exception as e:
                return TaskResultTuple(False, e)
            resp = yield client.open(url, start=start, async_=async_)
            try:
                try:
                    file = open(path, "ab" if resume else "wb")
                except FileNotFoundError:
                    makedirs(dirname(path), exist_ok=True)
                    file = open(path, "ab" if resume else "wb")
                fwrite = file.write
                if start and reporthook:
                    if async_:
                        ret = reporthook(start)
                        if isawaitable(ret):
                            yield ret
                    else:
                        yield reporthook(start)
                with with_iter_next(iter_wrap(resp)) as get_next:
                    while True:
                        chunk = yield get_next()
                        if async_:
                            yield to_thread(fwrite, chunk)
                        else:
                            fwrite(chunk)
            finally:
                if async_ and hasattr(resp, "aclose"):
                    yield resp.aclose()
                elif hasattr(resp, "close"):
                    yield resp.close()
        except Exception as e:
            return TaskResultTuple(False, e)
        else:
            return TaskResultTuple(True)
    return run_gen_step(gen_step, async_)


@overload
def get_remaining_open_count(
    client: str | PathLike | P115Client | P115OpenClient, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_remaining_open_count(
    client: str | PathLike | P115Client | P115OpenClient, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_remaining_open_count(
    client: str | PathLike | P115Client | P115OpenClient, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取剩余的可打开下载链接数

    .. note::
        假设总数是 n，通常总数是 10，偶尔会调整，如果已经有 m 个被打开的链接，则返回的数字是 n-m

    :param client: 115 客户端或 cookies
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 个数
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    get_url = client.download_url
    def gen_step():
        cache: list = []
        add_to_cache = cache.append
        try:
            if not isinstance(client, P115Client) or app == "open":
                it: Iterator[dict] | AsyncIterator[dict] = iter_files(
                    client, 
                    normalize_attr=normalize_attr_simple, 
                    id_to_dirnode=..., 
                    app=app, 
                    async_=async_, # type: ignore
                    **request_kwargs, 
                )
            else:
                it = iter_download_nodes(
                    client, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            with with_iter_next(it) as get_next:
                while True:
                    attr = yield get_next()
                    try:
                        url = yield get_url(attr["pickcode"], app=app, async_=async_)
                    except FileNotFoundError:
                        continue
                    request = Request(url, headers={"user-agent": ""})
                    if async_:
                        file = yield to_thread(urlopen, request)
                    else:
                        file = urlopen(request)
                    add_to_cache(file)
        finally:
            for f in cache:
                f.close()
            return len(cache)
    return run_gen_step(gen_step, async_)

