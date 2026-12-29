#!/usr/bin/env python3
# encoding: utf-8

__all__ = [
    "complete_url", "reduce_image_url_layers", "max_image_quality", 
    "load_final_image", "share_extract_payload", "unescape_115_charref", 
    "determine_part_size", "to_cdn_url", "is_valid_id", "is_valid_sha1", 
    "is_valid_name", "is_valid_pickcode", "posix_escape_name", "lock_as_async", 
    "call_with_lock", "get_stable_point", "set_stable_point", "get_user_key", 
    "set_user_key", "normalize_pickcode", "id_to_dirnode_set", "id_to_dirnode_pop", 
]
__doc__ = "这个模块提供了一些工具函数，且不依赖于 p115client.client 中的实现"

from asyncio import sleep as async_sleep
from collections import UserDict
from collections.abc import (
    Callable, Coroutine, Mapping, MutableMapping, Sequence, 
)
from contextlib import (
    contextmanager, asynccontextmanager, suppress, AbstractAsyncContextManager, 
)
from http import HTTPStatus
from inspect import isawaitable, iscoroutinefunction
from os import fsdecode, stat
from os.path import abspath
from re import compile as re_compile
from string import ascii_uppercase, digits, hexdigits
from typing import (
    cast, overload, Any, AsyncContextManager, ContextManager, Final, 
    Literal, TypedDict, 
)
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from filelock import FileLock
from iterutils import run_gen_step
loads: Callable
dumps: Callable[..., bytes]
try:
    from orjson import loads, dumps
except ImportError:
    from json import dumps as _dumps, loads
    dumps = lambda o, /: _dumps(o, ensure_ascii=False).encode("utf-8")
from p115pickcode import is_valid_pickcode, to_id, to_pickcode
from undefined import undefined, Undefined
from urllib3_future_request import request
from yarl import URL

from .const import _CACHE_DIR, SSOENT_TO_APP, ACTUAL_TYPE_TO_SUFFIXES, ID_TO_DIRNODE_CACHE


URL_PATH_TRANSTAB: Final = {b: f"%{b:X}" for b in b"?#"}
CRE_SHARE_LINK_search: Final = re_compile(r"(?:^|(?<=/))(?P<share_code>[a-z0-9]+)((?:[ :+-~_/.,]|\?(?:password|receive_code|code)=|\?)(?P<receive_code>[a-z0-9]{4})(?!==))?$").search
CRE_ERR_JPG_search: Final = re_compile(r"/err/([0-9]+).jpg$").search


class LockedJsonKV(UserDict):

    def __init__(self, path="data.json", dict=None, /, **kwargs):
        self._path = path = fsdecode(abspath(path))
        self._lock = FileLock(path + ".lock")
        try:
            self.data = loads(open(path, "rb").read() or "{}")
            self._mtime = stat(path).st_mtime_ns
        except FileNotFoundError:
            self.data = {}
            self._mtime = 0
        if dict or kwargs:
            self.update(dict, **kwargs)

    @contextmanager
    def with_lock(self, /, need_dump: bool = False):
        with self._lock:
            try:
                mtime = stat(self._path).st_mtime_ns
                if self._mtime < mtime:
                    self.data = loads(open(self._path, "rb").read())
                    self._mtime = mtime
            except FileNotFoundError:
                self.data = {}
                self._mtime = 0
            yield self
            if need_dump:
                data = dumps(self.data)
                open(self._path, "wb").write(data)
                self._mtime = stat(self._path).st_mtime_ns

    def __delitem__(self, key, /):
        with self.with_lock(True):
            del self.data[str(key)]

    def __getitem__(self, key, /):
        try:
            return self.data[str(key)]
        except KeyError as e:
            with self.with_lock():
                return self.data[str(key)]

    def __setitem__(self, key, val, /):
        with self.with_lock(True):
            self.data[str(key)] = val

    def update(self, /, *args, **kwargs):
        if any(args) or kwargs:
            with self.with_lock(True):
                update = super().update
                for arg in args:
                    update(arg)
                if kwargs:
                    update(kwargs)

    def discard(self, /, keys):
        with self.with_lock(True):
            data = self.data
            if isinstance(keys, str):
                with suppress(KeyError):
                    del data[keys]
            else:
                for key in keys:
                    with suppress(KeyError):
                        del data[key]


UID_TO_STABLE_POINT: Final = LockedJsonKV(_CACHE_DIR / "pickcode_stable_points.json")
UID_TO_USER_KEY: Final = LockedJsonKV(_CACHE_DIR / "userkey_stable_points.json")


class SharePayload(TypedDict):
    share_code: str
    receive_code: str


def _load_all_sub_modules():
    from importlib import import_module
    from importlib.machinery import all_suffixes
    from pathlib import Path
    from sys import _getframe

    f_globals = _getframe(1).f_globals
    __path__ = f_globals["__path__"]
    if isinstance(__path__, str):
        ppath = Path(__path__)
    else:
        ppath = Path(__path__[0])
    if ppath.is_file():
        ppath = ppath.parent

    module_prefix = f_globals["__name__"] + "."
    __all__ = f_globals.setdefault("__all__", [])
    for path in sorted(ppath.iterdir(), key=lambda a: a.is_dir()):
        if path.name.startswith(("_", "#")) or not path.stem.isidentifier():
            continue
        if path.is_file() and path.suffix not in all_suffixes():
            continue
        module = import_module(module_prefix + path.stem)
        module_all = getattr(module, "__all__", None)
        if module_all is None:
            module_all = [n for n in dir(module) if not n.startswith("_")]
        if module_all:
            __all__.extend(module_all)
            for attr in module_all:
                f_globals[attr] = getattr(module, attr)


def _colored_name(
    name: str, 
    is_dir: bool = False, 
    /, 
    _archive_part_search=re_compile(r"\.(?i:(?:zip|7z)\.[0-9]{3,}|(?:r|z)[0-9]{2,})$").search, 
) -> str:
    if is_dir:
        return f"\x1b[36;1;4m{name}\x1b[0m/"
    else:
        suffix_index = name.rfind(".")
        fg_color_str = ""
        if suffix_index > 0:
            suffix = name[suffix_index:].lower()
            if suffix in ACTUAL_TYPE_TO_SUFFIXES[16]:
                fg_color_str = "38;5;22;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[1]:
                fg_color_str = "38;5;214;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[2]:
                fg_color_str = "32;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[3]:
                fg_color_str = "31;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[4]:
                fg_color_str = "34;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[5] or _archive_part_search(name):
                fg_color_str = "35;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[6]:
                fg_color_str = "38;5;166;"
            elif suffix in ACTUAL_TYPE_TO_SUFFIXES[7]:
                fg_color_str = "38;5;11;"
        return f"\x1b[{fg_color_str}1;4m{name}\x1b[0m"


def complete_url(
    path: str | Callable[[], str] = "", 
    /, 
    base_url: str | Callable[[], str] = "", 
    app: str | Callable[[], str] = "", 
    version: str = "", 
    force_app: bool = False, 
    without_os_app: bool = False, 
    without_mini_app: bool = False, 
    domain: str | Callable[[], str] = "", 
    query: str | Mapping[str, Any] | Sequence[tuple[str, Any]] = (), 
) -> str:
    """完整 HTTP Web 接口 URL

    :param path: 请求路径
    :param base_url: 请求基地址，例如 "https://webapi.115.com"
    :param app: 使用此设备 app 的接口
    :param version: 接口版本，会作为 ``path`` 的前缀
    :param force_app: 【优先级较高】如果为 True，则传 ``app`` 什么就用什么，否则会将一些往往不可用的替换为 "android"
    :param without_os_app: 【优先级较低】是否不允许 `"os_"` 开头的 ``app``
    :param without_mini_app: 【优先级较低】是否不允许 "mini" 结尾的 ``app``
    :param domain: 域，如果 `base_url` 为空，那么 `base_url` 会被处理为 f"http://{domain}.115.com"
    :param query: 其它查询参数

    :return: 接口 URL

    .. note::
        大概有以下几种接口 URL

        - f"https://115.com{path}?{query}"
        - f"https://{domain}.115.com{path}?{query}"
        - f"https://115cdn.com/{domain}{path}?{query}"
        - f"https://115vod.com/{domain}{path}?{query}"
        - f"https://f.115.com/api/proxy/115?domain={domain}&path={path}&{query}"
        - f"https://n.115.com/api/proxy/115?domain={domain}&path={path}&{query}"

        其中 "https://f.115.com" 和 "https://n.115.com" 可以拼接查询参数 ``domain``，默认值是 "webapi"，请求时需要携带 "origin" 头。
        而曾经的 "http://anxia.com" 和 "http://v.anxia.com" 已经不可用了。
    """
    if callable(path):
        path = path()
    if not path.startswith("/"):
        path = "/" + path
    if version:
        path = f"/{version}{path}"
    if callable(base_url):
        base_url = base_url()
    if callable(app):
        app = app()
    app = SSOENT_TO_APP.get(app, app)
    if callable(domain):
        domain = domain()
    # NOTE: 曾经有测试地址 https://f.115.com/storage/allfiles 和 https://n.115.com/storage/allfiles
    if base_url.startswith(("http://f.115.com/api/proxy/115", "https://f.115.com/api/proxy/115", "http://n.115.com/api/proxy/115", "https://n.115.com/api/proxy/115")):
        url = base_url
        if "?" not in url:
            url += "?"
        if domain:
            url += "&domain=" + domain
        url += "&path=" + path
        if not isinstance(query, str):
            query = urlencode(query)
        if query:
            url += "?" + query
        return url
    if path and not path.startswith("/"):
        path = "/" + path
    if base_url:
        if not domain and base_url.endswith(("://115cdn.com", "://115vod.com")):
            domain = "site"
    else:
        if app or path.startswith("/open/"):
            base_url = "https://proapi.115.com"
        elif domain:
            if domain in ("web.api", "pro.api"):
                base_url = f"http://{domain}.115.com"
            else:
                base_url = f"https://{domain}.115.com"
        else:
            base_url = "https://webapi.115.com"
    if app in ("windows", "mac", "linux"):
        app = "os_" + app
    if app and not path.startswith("/open/"):
        if not force_app:
            if app in (
                # NOTE: 这几个值一定可用
                "android", "115android", "ios", "115ios", "115ipad", "harmony", 
                # NOTE: 这几个值往往可用
                # "os_windows", "os_mac", "os_linux", 
                # NOTE: 这几个值常常可用
                # "alipaymini", "wechatmini", 
                # NOTE: 这几个值基本不可用
                # "ipad", "qandroid", "qios", "qipad", "qharmony", "os_harmony", "tv", "apple_tv", 
                # NOTE: 这几个值一定不可用
                # "web", "desktop", "chrome", 
            ):
                pass
            elif app.startswith("os_"):
                if without_os_app:
                    app = "android"
                elif app not in ("os_windows", "os_mac", "os_linux"):
                    app = "os_windows"
            elif app.endswith("mini"):
                if without_mini_app:
                    app = "android"
                elif app not in ("alipaymini", "wechatmini"):
                    app = "wechatmini"
            elif app.endswith("ios"):
                app = "ios"
            elif app.endswith("ipad"):
                app = "115ipad"
            elif app.endswith("android"):
                app = "android"
            else:
                app = "android"
        path = "/" + app + path
    url = base_url
    if isinstance(query, str):
        query = parse_qsl(query)
    if path:
        url += path.translate(URL_PATH_TRANSTAB)
    if query_string := urlencode(query):
        sep = "&" if "?" in url else "?"
        url += sep + query_string
    return url


def reduce_image_url_layers(
    url: str, 
    /, 
    size: str | int = "", 
) -> str:
    """从图片的缩略图链接中提取信息，以减少一次 302 访问

    :param url: 图片缩略图链接
    :param size: 图片规格大小，如果为 0，则是原图大小

    :return: 提取后的图片缩略图链接
    """
    urlp = urlsplit(url)
    if urlp.hostname not in ("thumb.115.com", "thumbapi.115.com"):
        return url
    sha1, _, size0 = urlp.path.rsplit("/")[-1].partition("_")
    if size == "":
        size = size0 or "0"
    return f"https://imgjump.115.com/?sha1={sha1}&size={size}&{urlp.query}"


def max_image_quality(url: str, /) -> str:
    """将图片的链接调整为最高画质

    :param url: 图片缩略图链接

    :return: 调整后的链接
    """
    urlp = urlsplit(url)
    query = dict(parse_qsl(urlp.query))
    if "x-oss-process" in query:
        del query["x-oss-process"]
    elif urlp.hostname == "imgjump.115.com":
        query["size"] = "0"
    elif urlp.hostname in ("thumb.115.com", "thumbapi.115.com"):
        query["sha1"] = urlp.path.rsplit("/")[-1].partition("_")[0]
        query["size"] = "0"
        return "https://imgjump.115.com/?" + urlencode(query)
    elif urlp.path.endswith("/imgload"):
        query["i"] = "1"
    else:
        return url
    return urlunsplit(urlp._replace(query=urlencode(query)))


@overload
def load_final_image(
    url: str, 
    async_: Literal[False] = False, 
    request = request, 
) -> HTTPStatus | str:
    ...
@overload
def load_final_image(
    url: str, 
    async_: Literal[True], 
    request = request, 
) -> Coroutine[Any, Any, HTTPStatus | str]:
    ...
def load_final_image(
    url: str, 
    async_: Literal[False, True] = False, 
    request = request, 
) -> int | str | Coroutine[Any, Any, HTTPStatus | str]:
    """逐次 3XX 重定向，以获取最终的图片链接

    :param url: 图片链接
    :param async_: 是否异步

    :return: 最终的图片链接（如果期间发生错误，则返回 None）
    """
    def gen_step():
        nonlocal url
        while True:
            urlp = urlsplit(url)
            query = dict(parse_qsl(urlp.query))
            if urlp.path.endswith("/imgload") or query.get("ct") == "imgload":
                resp = yield request(url, "HEAD", follow_redirects=False, async_=async_)
                url = resp.headers["location"]
                if m := CRE_ERR_JPG_search(url):
                    return HTTPStatus(int(m[1]))
                url = reduce_image_url_layers(url)
            elif "x-oss-process" in query:
                if m := CRE_ERR_JPG_search(urlp.path):
                    return HTTPStatus(int(m[1]))
                del query["x-oss-process"]
                return urlunsplit(urlp._replace(query=urlencode(query)))
            elif urlp.hostname in ("thumb.115.com", "thumbapi.115.com"):
                query["sha1"], _, query["size"] = urlp.path.rsplit("/")[-1].partition("_")
                url = "https://imgjump.115.com/?" + urlencode(query)
            elif urlp.hostname == "imgjump.115.com":
                resp = yield request(url, "HEAD", follow_redirects=False, async_=async_)
                url = resp.headers["location"]
                if m := CRE_ERR_JPG_search(url):
                    return HTTPStatus(int(m[1]))
            else:
                return url
    return run_gen_step(gen_step, async_)


def share_extract_payload(link: str, /) -> SharePayload:
    """从链接中提取 share_code 和 receive_code

    :param link: 分享链接

    :return: 链接信息，是一个字典，包含 2 个 key
        - "share_code": 分享码
        - "receive_code": 提取码

    .. note::
        分享链接主要有如下几种格式：

        - `https://115cdn.com/s/{share_code}?password={receive_code}`
        - `https://115.com/s/{share_code}?password={receive_code}`
        - `https://share.115.com/{share_code}?password={receive_code}`
        - `{share_code}-{receive_code}`
        - `/{share_code}-{receive_code}/`
        - `#{share_code}-{receive_code}#`
    """
    link = link.strip(":/#?&=")
    if link.isalnum():
        return SharePayload(share_code=link, receive_code="")
    elif m := CRE_SHARE_LINK_search(link):
        return cast(SharePayload, m.groupdict())
    urlp = urlsplit(link)
    if urlp.path:
        payload = SharePayload(share_code=urlp.path.rstrip("/").rpartition("/")[-1], receive_code="")
        if urlp.query:
            for k, v in parse_qsl(urlp.query):
                if k == "password":
                    payload["receive_code"] = v
                    break
        return payload
    else:
        raise ValueError("can't extract share_code from {link!r}")


def unescape_115_charref(
    s: str, 
    /, 
    *, 
    _sub=re_compile(r"\[\x02([0-9]+)\]").sub, 
) -> str:
    """对 115 的字符引用进行解码

    :example:

        .. code:: python

            assert unescape_115_charref("[\x02128074]") == "👊"
    """
    return _sub(lambda a, /: chr(int(a[1])), s)


def determine_part_size(
    size: int, 
    min_part_size: int = 1024 * 1024 * 10, 
    max_part_count: int = 10 ** 4, 
) -> int:
    """确定分片上传（multipart upload）时的分片大小

    :param size: 数据大小
    :param min_part_size:  用户期望的分片大小
    :param max_part_count: 最大的分片个数

    :return: 分片大小
    """
    if size <= min_part_size:
        return size
    n = -(-size // max_part_count)
    part_size = min_part_size
    while part_size < n:
        part_size <<= 1
    return part_size


def to_cdn_url(
    url: str, 
    /, 
    host: str = "115cdn.com", 
) -> str:
    """尝试把 ``url`` 转换为特定 CDN 域名下的链接，如果不能转换，则原样输出

    :param url: 待转换的链接
    :param host: 域名，比如可取 "115cdn.com" 或 "https://115vod.com"

    :return: 转换后的链接
    """
    urlp = URL(url)
    original_host = urlp.host
    if original_host == "115.com":
        return str(urlp.with_host(host).with_path("/site" + urlp.path))
    elif not original_host or not original_host.endswith(".115.com") or len(original_host.split(".", 3)) > 3:
        return url
    prefix = original_host.partition(".")[0]
    if not prefix or prefix == "proapi":
        return url
    return str(urlp.with_host(host).with_path(prefix + urlp.path))


def is_valid_id(id: int | str, /) -> bool:
    if isinstance(id, int):
        return id >= 0
    if id == "0":
        return True
    return len(id) > 0 and not (id.startswith("0") or id.strip(digits))


def is_valid_sha1(sha1, /) -> bool:
    if not isinstance(sha1, str):
        return False
    if len(sha1) == 32:
        return not sha1.upper().lstrip(ascii_uppercase+"234567")
    return len(sha1) == 40 and not sha1.lstrip(hexdigits)


def is_valid_name(name: str, /) -> bool:
    return not (">" in name or "/" in name)


def posix_escape_name(name: str, /, repl: str = "|") -> str:
    """把文件名中的 "/" 转换为另一个字符

    .. note::
        默认把 "/" 替换成 "|"，借鉴 `alist`。
        更一般的，可借鉴 MacOSX，替换成 ":"。

    :param name: 文件名
    :param repl: 替换为的目标字符

    :return: 替换后的名字
    """
    return name.replace("/", repl)


@asynccontextmanager
async def lock_as_async(lock, check_interval: float = 0.001):
    acquire = lock.acquire
    if check_interval <= 0:
        while not acquire(False):
            pass
    else:
        while not acquire(False):
            await async_sleep(check_interval)
    try:
        yield
    finally:
        lock.release()


@overload
def call_with_lock[**Args, R](
    lock: ContextManager, 
    func: Callable[Args, R], 
    /, 
    *args: Args.args, 
    **kwds: Args.kwargs, 
) -> R:
    ...
@overload
def call_with_lock[**Args, R](
    lock: AsyncContextManager, 
    func: Callable[Args, Coroutine[Any, Any, R]] | Callable[Args, R], 
    /, 
    *args: Args.args, 
    **kwds: Args.kwargs, 
) -> Coroutine[Any, Any, R]:
    ...
def call_with_lock[**Args, R](
    lock: ContextManager | AsyncContextManager, 
    func: Callable[Args, Coroutine[Any, Any, R]] | Callable[Args, R], 
    /, 
    *args: Args.args, 
    **kwds: Args.kwargs, 
) -> R | Coroutine[Any, Any, R]:
    async def async_call(func, /, *args, **kwds):
        if isinstance(lock, AbstractAsyncContextManager):
            alock = lock
        else:
            alock = lock_as_async(lock)
        async with alock:
            ret = func(*args, **kwds)
            if isawaitable(ret):
                ret = await ret
            return ret
    if isinstance(lock, AbstractAsyncContextManager) or iscoroutinefunction(func):
        return async_call(func, *args, **kwds)
    else:
        with lock:
            return func(*args, **kwds)


def get_stable_point(user_id: int | str) -> str:
    return UID_TO_STABLE_POINT[user_id]


def set_stable_point(user_id: int | str, point_or_pickcode: str) -> str:
    from p115pickcode import get_stable_point
    point = get_stable_point(point_or_pickcode)
    with suppress(Exception):
        UID_TO_STABLE_POINT[user_id] = point
    return point


def get_user_key(user_id: int | str) -> str:
    return UID_TO_USER_KEY[user_id]


def set_user_key(user_id: int | str, user_key: str) -> str:
    with suppress(Exception):
        UID_TO_USER_KEY[user_id] = user_key
    return user_key


def normalize_pickcode(pickcode: str, /):
    if not pickcode.startswith("f"):
        return pickcode
    return to_pickcode(to_id(pickcode), stable_point=pickcode)


def id_to_dirnode_set(
    data: int | str | MutableMapping[int | tuple[str, int], tuple[str, int] | int], 
    key: int | tuple[str, int], 
    val: tuple[str, int] | int, 
    /, 
):
    if not isinstance(data, MutableMapping):
        data = ID_TO_DIRNODE_CACHE[data]
    if key in data:
        data.pop(data.get(key, 0), None)
    data[key] = val
    data[val] = key


@overload
def id_to_dirnode_pop(
    data: int | str | MutableMapping[int | tuple[str, int], tuple[str, int] | int], 
    key: int | tuple[str, int], 
    /, 
    default: Undefined = undefined, 
) -> tuple[str, int] | int:
    ...
@overload
def id_to_dirnode_pop[D](
    data: int | str | MutableMapping[int | tuple[str, int], tuple[str, int] | int], 
    key: int | tuple[str, int], 
    /, 
    default: D, 
) -> tuple[str, int] | int | D:
    ...
def id_to_dirnode_pop[D](
    data: int | str | MutableMapping[int | tuple[str, int], tuple[str, int] | int], 
    key: int | tuple[str, int], 
    /, 
    default: Undefined | D = undefined, 
) -> tuple[str, int] | int | D:
    if not isinstance(data, MutableMapping):
        data = ID_TO_DIRNODE_CACHE[data]
    try:
        val = data.pop(key)
        data.pop(val, None)
    except KeyError:
        if default is undefined:
            raise
        return cast(D, default)
    return val

