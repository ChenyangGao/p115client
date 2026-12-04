# encoding: utf-8
#!/usr/bin/env python3

__all__ = [
    "attr", "ancestors", "path", "listdir", "treedir", "listfile", 
    "search", "pic_url", "url", "m3u8", "music", "video", "download", 
    "listshare", 
]

from argparse import ArgumentParser
from collections.abc import Callable, Iterator, Iterable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import count, islice
from operator import itemgetter
from os import environ
from os.path import getsize, join as joinpath
from platform import system
from shlex import split as shlex_split
from subprocess import check_call, check_output, CalledProcessError, DEVNULL
from time import time

from posixpatht import escape

from .client import P115Client
from .const import ACTUAL_TYPE_TO_SUFFIXES
from .exception import P115OSError
from .tool import (
    get_id, get_attr, get_path, get_url, traverse_tree_dfs, traverse_tree_line, 
    iter_files_skim, share_get_id, share_iterdir, share_iter_files, share_get_attr, 
    share_get_ancestors, share_get_path, 
)
from .util import is_valid_id, is_valid_pickcode, share_extract_payload, _colored_name


dumps: Callable
json_dumps: Callable[..., str]
try:
    from orjson import dumps
    json_dumps = lambda o, /: dumps(o).decode("utf-8")
except ImportError:
    from json import dumps
    json_dumps = lambda o, /: dumps(o, separators=(",", ":"), ensure_ascii=False)

def clipboard_get() -> str:
    return ""

def filter_pos_int(vals: Iterable[str], /) -> Iterator[int]:
    for val in filter(str.isdecimal, vals):
        try:
            if vali := int(val):
                yield vali
        except Exception:
            pass

if "TERMUX_VERSION" in environ:
    from shutil import which
    if which("termux-clipboard-get"):
        def clipboard_get() -> str:
            result = check_output(["termux-clipboard-get"], stderr=DEVNULL, text=True)
            return result.removesuffix("\n")
else:
    try:
        from pyperclip import paste # type: ignore
        paste()
    except Exception:
        pass
    else:
        def clipboard_get() -> str:
            return paste()


CACHE_SHARE_ID_TO_ATTR: dict[tuple[str, int], dict] = {}
CACHE_SHARE_CID_TO_CHILDREN: dict[tuple[str, int], list[dict]] = {}


def attr(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取信息")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if share_code := args.share_code:
        payload = share_extract_payload(share_code)
        share_code_value = payload["share_code"]
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        if share_code:
            id = share_get_id(client, **payload, value=value)
            if not id:
                attr = {"is_dir": False, "id": 0, "name": "", "parent_id": 0}
            else:
                key = (share_code_value, id)
                if key in CACHE_SHARE_ID_TO_ATTR:
                    attr = CACHE_SHARE_ID_TO_ATTR[key]
                else:
                    attr = CACHE_SHARE_ID_TO_ATTR[key] = share_get_attr(client, **payload, id=id)
        else:
            id = get_id(client, value=value)
            attr = client.fs.get_attr(id, refresh=args.refresh)
        print(json_dumps(attr), flush=True)


def ancestors(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取祖先列表")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if share_code := args.share_code:
        payload = share_extract_payload(share_code)
        share_code_value = payload["share_code"]
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        if share_code:
            id = share_get_id(client, **payload, value=value)
            if not id:
                ancestors = [{"is_dir": False, "id": 0, "name": "", "parent_id": 0}]
            else:
                key = (share_code_value, id)
                if not (attr := CACHE_SHARE_ID_TO_ATTR.get(key)):
                    CACHE_SHARE_ID_TO_ATTR[key] = attr = share_get_attr(client, **payload, id=id)
                if parent_id := attr["parent_id"]:
                    ancestors = share_get_ancestors(client, **payload, id=parent_id)
                else:
                    ancestors = [{"is_dir": False, "id": 0, "name": "", "parent_id": 0}]
                ancestors.append(attr)
        else:
            if is_valid_id(value):
                value = int(value)
            elif is_valid_pickcode(value):
                value = client.to_id(value)
            ancestors = client.fs.get_ancestors(value, refresh=args.refresh)
        print(json_dumps(ancestors), flush=True)


def path(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取路径")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if share_code := args.share_code:
        payload = share_extract_payload(share_code)
        share_code_value = payload["share_code"]
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        if share_code:
            id = share_get_id(client, **payload, value=value)
            if not id:
                path = "/"
            else:
                key = (share_code_value, id)
                if not (attr := CACHE_SHARE_ID_TO_ATTR.get(key)):
                    CACHE_SHARE_ID_TO_ATTR[key] = attr = share_get_attr(client, **payload, id=id)
                if parent_id := attr["parent_id"]:
                    path = share_get_path(client, **payload, id=parent_id) + "/"
                else:
                    path = "/"
                path += escape(attr["name"])
        else:
            if is_valid_id(value):
                value = int(value)
            elif is_valid_pickcode(value):
                value = client.to_id(value)
            path = client.fs.get_path(value, refresh=args.refresh)
        print(path, flush=True)


def listdir(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列目录，获取名字")
    parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")
    parser.add_argument("-f", "--full-path", action="store_true", help="显示完整路径")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if share_code := args.share_code:
        payload = share_extract_payload(share_code)
        share_code_value = payload["share_code"]
    if (value := args.value) is None:
        value = next(filter_pos_int(clipboard_get().split()), "")
    if share_code:
        id = share_get_id(client, **payload, value=value, ensure_file=False)
        key = (share_code_value, id)
        if key in CACHE_SHARE_CID_TO_CHILDREN:
            it = CACHE_SHARE_CID_TO_CHILDREN[key]
        else:
            it = CACHE_SHARE_CID_TO_CHILDREN[key] = list(share_iterdir(client, **payload, cid=id))
    else:
        id = get_id(client, value=value, ensure_file=False)
        it = client.fs.readdir(id, refresh=args.refresh)
    if args.show_full_info:
        for a in it:
            print(json_dumps(a), flush=True)
    else:
        getval = itemgetter(("name", "path")[args.full_path])
        for i, a in enumerate(it, 1):
            name = getval(a)
            print(f"[\x1b[1m{i}\x1b[0m]", a["id"], _colored_name(name, a["is_dir"]), flush=True)


# TODO: 支持 share
def treedir(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列目录树")
    parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-f", "--full-path", action="store_true", help="显示完整路径")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    full_path = args.full_path
    if (value := args.value) is None:
        value = next(filter_pos_int(clipboard_get().split()), "")
    id = get_id(client, value=value, ensure_file=False)
    if args.show_full_info:
        for attr in traverse_tree_dfs(client, id, with_path=full_path, with_ancestors=full_path):
            print(json_dumps(attr), flush=True)
    else:
        n_dirs = 0
        n_files = -1
        start_t = time()
        for line in traverse_tree_line(client, id, with_id=True, full_path=full_path, colored=True):
            if line.endswith("/"):
                n_dirs += 1
            else:
                n_files += 1
            print(line, flush=True)
        print(f"\n{n_dirs} directories, {n_files} files, took {time()-start_t:.6f} seconds")


# TODO: 应当支持各种筛选参数
def listfile(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列所有文件（不含目录）")
    parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-f", "--full-path", action="store_true", help="显示完整路径")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")
    parser.add_argument("-r", "--recursive", action="store_true", help="是否穿透目录树")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    full_path = args.full_path
    recursive = args.recursive
    if (value := args.value) is None:
        value = next(filter_pos_int(clipboard_get().split()), "")
    if share_code := args.share_code:
        id = share_get_id(client, share_code, value=value, ensure_file=False)
        if recursive:
            it = share_iter_files(client, share_code, cid=id, with_path=full_path)
        else:
            it = share_iterdir(client, share_code, cid=id, with_path=full_path, ensure_file=True)
    else:
        id = get_id(client, value=value, ensure_file=False)
        if recursive:
            it = iter_files_skim(client, id, with_path=full_path)
        else:
            from .tool import iterdir
            it = iterdir(client, id, hold_top=True, ensure_file=True)
    if args.show_full_info:
        for a in it:
            print(json_dumps(a), flush=True)
    else:
        getval = itemgetter(("name", "path")[args.full_path])
        for i, a in enumerate(it, 1):
            name = getval(a)
            print(f"[\x1b[1m{i}\x1b[0m]", a["id"], _colored_name(name, a["is_dir"]), flush=True)


# TODO: 应当支持各种筛选参数
def search(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="搜索，支持网盘和分享")
    parser.add_argument("value", nargs="?", default=".", help="关键词")
    parser.add_argument("-c", "--cid", type=int, default=0, help="顶层目录 id")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-sf", "--suffix", default="", help="后缀，即扩展名")
    parser.add_argument("-tp", "--type", default=0, type=int, help="文件类型")
    parser.add_argument("-fc", default=0, type=int, help="筛选文件或目录：0:全部（默认） 1:只显示目录 2:只显示文件")
    parser.add_argument("-a", "--app", default="web", help="使用指定 app（设备）的接口")
    parser.add_argument("-n", "--number", default=0, type=int, help="获取数据条数，最大 10,000")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    value = args.value or "."
    cid = args.cid
    suffix = args.suffix
    type = args.type
    app = args.app
    number = args.number
    if number <= 0:
        number = 10_000
    if share_code := args.share_code:
        from .tool import share_search_iter
        it = share_search_iter(
            client, 
            share_code=share_code, 
            search_value=value, 
            cid=cid, 
            suffix=suffix, 
            type=type, 
            page_size=number, 
        )
    else:
        from .tool import search_iter
        it = search_iter(
            client, 
            search_value=value, 
            cid=cid, 
            suffix=suffix, 
            type=type, 
            app=app, 
            page_size=number, 
        )
    if args.show_full_info:
        for a in islice(it, number):
            print(json_dumps(a), flush=True)
    else:
        for i, a in enumerate(islice(it, number), 1):
            name = a["name"]
            print(f"[\x1b[1m{i}\x1b[0m]", a["id"], _colored_name(name, a["is_dir"]), flush=True)


def pic_url(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取不大于 50 MB 文件的下载链接（视为图片处理）")
    parser.add_argument("values", nargs="*", help="参数，可以是 sha1、id、pickcode、path 等，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    from os import stat
    from os.path import isdir, isfile

    from iterdir import iterdir

    from .tool import upload_host_image, get_id, get_attr, get_pic_url
    from .util import is_valid_sha1

    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        if not value:
            continue
        if isinstance(value, str):
            if isdir(value):
                for p in iterdir(value, predicate=lambda p: not p.name.startswith("."), max_depth=-1, follow_symlinks=True):
                    if p.is_file() and p.stat().st_size <= 1024 * 1024 * 50:
                        print(upload_host_image(client, p, base_url=True), "#path=", p.path, sep="", flush=True)
                continue
            elif isfile(value):
                if stat(value).st_size <= 1024 * 1024 * 50:
                    print(upload_host_image(client, value, base_url=True), "#path=", value, sep="", flush=True)
                continue
            elif is_valid_sha1(value) or value.startswith("fhnimg_"):
                sha1 = value
                print(get_pic_url(client, sha1), "#sha1=", sha1, sep="", flush=True)
                continue
        id = get_id(client, value=value)
        if not id:
            continue
        attr = get_attr(client, id, skim=True)
        if attr["is_dir"]:
            from .tool import iter_files
            for a in iter_files(client, attr["id"], type=2, max_size=1024 * 1024 * 50, max_workers=0, app="web"):
                print(get_pic_url(client, a["sha1"]), "#sha1=", a["sha1"], "&id=", a["id"], "&name=", a["name"], sep="", flush=True)
            continue
        elif attr["size"] >= 1024 * 1024 * 50:
            continue
        sha1 = attr["sha1"]
        print(get_pic_url(client, sha1), "#sha1=", sha1, "&id=", attr["id"], "&name=", attr["name"], sep="", flush=True)


def url(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取下载链接")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-c", "--cid", type=int, default=0, help="顶层目录 id")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-u", "--user-agent", default="", help="请求头中的 User-Agent")
    parser.add_argument("-a", "--app", default="os_windows", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    share_code = args.share_code
    cid = args.cid
    user_agent = args.user_agent
    app = args.app
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        if not value:
            continue
        url = get_url(
            client, 
            value, 
            share_code=share_code, 
            cid=cid, 
            user_agent=user_agent, 
            app=app, 
        )
        if share_code:
            print(url, "#value=", value, sep="", flush=True)
        else:
            print(url, "#value=", value, "&headers=", json_dumps(url["headers"]), sep="", flush=True)


def m3u8(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取 M3U8 链接")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-u", "--user-agent", default="", help="请求头中的 User-Agent")
    parser.add_argument("-a", "--app", default="android", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    user_agent = args.user_agent
    app = args.app
    if app == "open":
        fs_video: Callable = client.fs_video_open
    elif app in ("", "web", "desktop", "aps"):
        #fs_video = client.fs_video
        for value in values:
            id = get_id(client, value=value)
            if not id:
                continue
            content = client.request(
                url = f"https://115.com/api/video/m3u8/{client.to_pickcode(id)}.m3u8", 
                headers={"user-agent": user_agent}, 
                parse=False, 
                raise_for_status=False, 
            )
            if content:
                parts = content.decode("ascii").split("\r\n")
                print(max(
                    (int(attr.split(',')[2].partition("x")[2]), url) 
                    for attr, url in zip(parts[1::2], parts[2::2])
                )[1] + f"&id={id}", flush=True)
        return
    else:
        fs_video = partial(client.fs_video_app, app=app)

    for value in values:
        id = get_id(client, value=value)
        if not id:
            continue
        resp = fs_video(id)
        if resp["state"] and (ls := resp["data"]["video_url"]):
            print(max(ls, key=lambda a: a["height"])["url"] + f"&id={id}", flush=True)


def music(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取音乐播放链接")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-a", "--app", default="web", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    app = args.app
    get_url = client.download_url_music
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        id = get_id(client, value=value)
        if not id:
            continue
        try:
            url = get_url(id, app=app)
        except P115OSError:
            continue
        print(url + f"&id={id}", flush=True)


def video(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取音乐播放链接")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
    parser.add_argument("-u", "--user-agent", default="", help="请求头中的 User-Agent")
    parser.add_argument("-a", "--app", default="android", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    user_agent = args.user_agent
    app = args.app
    get_url = client.download_url
    if not (values := args.values):
        values = filter_pos_int(clipboard_get().split())
    for value in values:
        id = get_id(client, value=value)
        if not id:
            continue
        try:
            url = get_url(id, app=app, is_video=True, user_agent=user_agent)
        except P115OSError:
            continue
        print(url + f"&id={id}", flush=True)


# TODO: 增加 rich 进度条
# TODO: 最终要把失败的条目罗列出来，且有序号
def download(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser("下载文件或目录")
    parser.add_argument("value", nargs="?", default="", help="115 网盘的目录的路径、id 或者 pickcode")
    parser.add_argument("-t", "--target-dir", default="", help="文件保存的目录，默认是当前工作目录")
    parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")
    parser.add_argument("-m", "--max-workers", type=int, default=5, help="最大工作线程数，默认是 5（不要小于 1 或大于 10）")
    parser.add_argument("-r", "--resume", action="store_true", help="断点续传，会自动跳过已经完成的（名字和大小相同）")
    parser.add_argument("-w", "--with-root", action="store_true", help="下载目录时，直接合并到目标目录，而不是到与源目录同名的子目录")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    from download import download

    nskip = count(1).__next__
    ndown = count(1).__next__

    if args.resume:
        def download_file(attr: dict, path: str, /):
            resume = False
            try:
                local_file_size = getsize(path)
            except FileNotFoundError:
                pass
            else:
                if local_file_size == attr["size"]:
                    print(f"\x1b[1;33mSKIP({nskip()})\x1b[0m: {path}")
                    return False
                resume = local_file_size < attr["size"]
            url = get_url(client, attr["id"], share_code=share_code)
            download(url, path, resume=resume, headers=url.get("headers"))
            print(f"\x1b[1;32mSUCCESS({ndown()})\x1b[0m: {path}")
            return True
    else:
        def download_file(attr: dict, path: str, /):
            url = get_url(client, attr["id"], share_code=share_code)
            download(url, path, headers=url.get("headers"))
            print(f"\x1b[1;32mSUCCESS({ndown()})\x1b[0m: {path}")
            return True

    match system():
        case "Windows":
            transtab = str.maketrans({
                "/": "⧸", "\"": "″", "<": "ᐸ", ">": "ᐳ", ":": "∶", 
                "\\": "⧹", "|": "￨", "?": "﹖", "*": "∗", 
            })
            def escape(name: str, /) -> str:
                return name.translate(transtab)
        case "Darwin":
            transtab = str.maketrans({"/": ":", ":": "∶"})
            def escape(name: str, /) -> str:
                return name.translate(transtab)
        case _:
            def escape(name: str, /) -> str:
                return name.replace("/", "⧸")

    if share_code := args.share_code:
        id = share_get_id(client, share_code, value=args.value)
        attr = share_get_attr(client, share_code, id=id)
        attr["path"] = share_get_path(client, share_code, id=id, escape=escape)
    else:
        id = get_id(client, value=args.value)
        attr = get_attr(client, id)
    target_dir = args.target_dir
    if attr["is_dir"]:
        parent_id = attr["parent_id"]
        if args.with_root:
            if parent_id:
                path_index = len(get_path(client, parent_id, escape=escape)) + 1
            elif id:
                path_index = len(attr["name"]) + 2
            else:
                path_index = 1
        elif parent_id:
            path_index = len(get_path(client, id)) + 1
        else:
            path_index = 1
        if share_code:
            it = share_iter_files(
                client, 
                share_code, 
                cid=id, 
                with_path=True, 
                escape=escape, 
            )
        else:
            it = iter_files_skim(client, id, with_path=True, escape=escape)
        with ThreadPoolExecutor(args.max_workers) as executor:
            for attr in it:
                executor.submit(
                    download_file, 
                    attr, 
                    joinpath(target_dir, attr["path"][path_index:]), 
                )
    else:
        download_file(attr, joinpath(target_dir, escape(attr["name"])))


def upload(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser("上传文件或目录")
    parser.add_argument("value", nargs="?", default="", help="本地目录的路径")
    parser.add_argument("-t", "--target-dir", default="0", help="网盘上的目录的路径、id 或者 pickcode，默认是 0")
    parser.add_argument("-m", "--max-workers", type=int, default=5, help="最大工作线程数，默认是 5（不要小于 1 或大于 10）")
    parser.add_argument("-r", "--resume", action="store_true", help="断点续传，会自动跳过已经完成的（名字和大小相同）")
    parser.add_argument("-w", "--with-root", action="store_true", help="上传目录时，直接合并到目标目录，而不是到与源目录同名的子目录")
    parser.add_argument("-rm", "--remove-done", action="store_true", help="上传成功后，删除本地文件")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    ...


def listshare(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列你的所有分享")
    parser.add_argument("-sc", "--show-cancel-share", action="store_true", help="显示已经删除的分享")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    sharelist = client.share.list(show_cancel_share=args.show_cancel_share)
    if args.show_full_info:
        for info in sharelist:
            print(json_dumps(info), flush=True)
    else:
        length = len(str(len(sharelist)))
        for i, info in enumerate(sharelist, 1):
            match info["share_state"]:
                case 0:
                    style = "33"
                case 1:
                    style = "32"
                case 4:
                    style = "2"
                case _:
                    style = "35"
            print(f"[\x1b[1m{str(i).rjust(length)}\x1b[0m] \x1b[31m{info["share_code"]}\x1b[0m \x1b[1;4;{style}m{info["share_title"]}\x1b[0m", flush=True)


if "TERMUX_VERSION" in environ:
    def play_video(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8，唤起应用时视为 mp4 文件")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            resp = client.fs_video_app(id)
            if resp["state"] and (ls := resp["data"]["video_url"]):
                url = ls[0]["url"]
            else:
                return
        check_call(["xdg-open", url, "--content-type", "video/mp4"])

    def play_music(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放音乐，唤起应用时视为 mp3 文件")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            url = client.download_url_music(id)
        check_call(["xdg-open", url, "--content-type", "audio/mp3"])

    def play(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放多媒体，目前支持视频或音频")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return

        if share_code:
            url: str = get_url(client, id, share_code=share_code)
            name = url["name"].lower() # type: ignore
            if name.endswith(ACTUAL_TYPE_TO_SUFFIXES[3]):
                mimetype = "audio/mp3"
            elif name.endswith(ACTUAL_TYPE_TO_SUFFIXES[4]):
                mimetype = "video/mp4"
            else:
                return
        else:
            is_music = is_video = False
            if isinstance(value, str):
                value = value.lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if not (is_music or is_video):
                attr = get_attr(client, id, skim=True)
                if attr["is_dir"]:
                    return
                value = attr["name"].lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if is_music:
                mimetype = "audio/mp3"
                url = client.download_url_music(id)
            elif is_video:
                mimetype = "video/mp4"
                resp = client.fs_video_app(id)
                if resp["state"] and (ls := resp["data"]["video_url"]):
                    url = ls[0]["url"]
                else:
                    return
            else:
                return
        check_call(["xdg-open", url, "--content-type", mimetype])

    __all__.extend(("play_video", "play_music", "play"))
elif system() == "Darwin":
    def _cmd(cmd_argv: list[str], /) -> None | str:
        try:
            result = check_output(cmd_argv, stderr=DEVNULL, text=True)
            return result.partition("\n")[0]
        except (CalledProcessError, FileNotFoundError):
            return None

    def get_default_app(name_or_ext: str, /) -> None | str:
        return _cmd(["duti", "-x", name_or_ext])

    def get_buddle_id(*apps) -> None | str:
        for app in apps:
            if buddle_id := _cmd(["osascript", "-e", f'id of app "{app}"']):
                return buddle_id
        return None

    def play_video(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8，唤起应用时视为 mp4 文件")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", help="指定打开的应用，默认自动确定，保底是 'QuickTime Player'（可简写成 quicktime）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            resp = client.fs_video_app(id)
            if resp["state"] and (ls := resp["data"]["video_url"]):
                url = ls[0]["url"]
            else:
                return
        cmd_argv = ["open", "--url", url]
        if app := args.app or get_default_app(".mp4"):
            if app.lower() == "quicktime":
                app = "QuickTime Player"
            cmd_argv.extend(["-a", app])
        elif buddle_id := get_buddle_id("vlc", "iina", "mpv"):
            cmd_argv.extend(["-b", buddle_id])
        else:
            # 或者 cmd_argv.extend(["-b", "com.apple.QuickTimePlayerX"])
            cmd_argv.extend(["-a", "QuickTime Player"])
        check_call(cmd_argv)

    def play_music(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放音频，唤起应用时视为 mp3 文件")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", help="指定打开的应用，默认自动确定，保底是 'QuickTime Player'（可简写成 quicktime）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            url = client.download_url_music(id)
        cmd_argv = ["open", "--url", url]
        if app := args.app or get_default_app(".mp3"):
            if app.lower() == "quicktime":
                app = "QuickTime Player"
            cmd_argv.extend(["-a", app])
        elif buddle_id := get_buddle_id("vlc", "iina", "mpv"):
            cmd_argv.extend(["-b", buddle_id])
        else:
            # 或者 cmd_argv.extend(["-b", "com.apple.QuickTimePlayerX"])
            cmd_argv.extend(["-a", "QuickTime Player"])
        check_call(cmd_argv)

    def play(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放多媒体，目前支持视频或音频")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", help="指定打开的应用，默认自动确定，保底是 'QuickTime Player'（可简写成 quicktime）")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return

        if share_code:
            url: str = get_url(client, id, share_code=share_code)
            name = url["name"].lower() # type: ignore
            if name.endswith(ACTUAL_TYPE_TO_SUFFIXES[3]):
                suffix = ".mp3"
            elif name.endswith(ACTUAL_TYPE_TO_SUFFIXES[4]):
                suffix = ".mp4"
            else:
                return
        else:
            is_music = is_video = False
            if isinstance(value, str):
                value = value.lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if not (is_music or is_video):
                attr = get_attr(client, id, skim=True)
                if attr["is_dir"]:
                    return
                value = attr["name"].lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if is_music:
                suffix = ".mp3"
                url = client.download_url_music(id)
            elif is_video:
                suffix = ".mp4"
                resp = client.fs_video_app(id)
                if resp["state"] and (ls := resp["data"]["video_url"]):
                    url = ls[0]["url"]
                else:
                    return
            else:
                return
        cmd_argv = ["open", "--url", url]
        if app := args.app or get_default_app(suffix):
            if app.lower() == "quicktime":
                app = "QuickTime Player"
            cmd_argv.extend(["-a", app])
        elif buddle_id := get_buddle_id("vlc", "iina", "mpv"):
            cmd_argv.extend(["-b", buddle_id])
        else:
            # 或者 cmd_argv.extend(["-b", "com.apple.QuickTimePlayerX"])
            cmd_argv.extend(["-a", "QuickTime Player"])
        check_call(cmd_argv)

    __all__.extend(("play_video", "play_music", "play"))
elif system() == "Windows":
    def play_video(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", default="wmplayer.exe", help="指定打开的应用，默认使用 wmplayer.exe")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            resp = client.fs_video_app(id)
            if resp["state"] and (ls := resp["data"]["video_url"]):
                url = ls[0]["url"]
            else:
                return
        check_call(f'start "" "{args.app}" "{url}"', shell=True)

    def play_music(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放音频")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", default="wmplayer.exe", help="指定打开的应用，默认使用 wmplayer.exe")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            url = client.download_url_music(id)
        check_call(f'start "" "{args.app}" "{url}"', shell=True)

    def play(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放多媒体，目前支持视频或音频")
        parser.add_argument("value", nargs="?", help="取值，id、pickcode 或 path，如果不提供则从剪贴板获取（如果取得到的话，此时必须全是 id）")
        parser.add_argument("-a", "--app", default="wmplayer.exe", help="指定打开的应用，默认使用 wmplayer.exe")
        parser.add_argument("-s", "--share-code", help="分享码、分享口令或者分享链接")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        if (value := args.value) is None:
            value = next(filter_pos_int(clipboard_get().split()), "")
        if share_code := args.share_code:
            id = share_get_id(client, share_code, value=value)
        else:
            id = get_id(client, value=value)
        if not id:
            return
        if share_code:
            url: str = get_url(client, id, share_code=share_code)
        else:
            is_music = is_video = False
            if isinstance(value, str):
                value = value.lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if not (is_music or is_video):
                attr = get_attr(client, id, skim=True)
                if attr["is_dir"]:
                    return
                value = attr["name"].lower()
                is_music = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[3])
                is_video = value.endswith(ACTUAL_TYPE_TO_SUFFIXES[4])
            if is_music:
                url = client.download_url_music(id)
            elif is_video:
                resp = client.fs_video_app(id)
                if resp["state"] and (ls := resp["data"]["video_url"]):
                    url = ls[0]["url"]
                else:
                    return
            else:
                return
        check_call(f'start "" "{args.app}" "{url}"', shell=True)

    __all__.extend(("play_video", "play_music", "play"))

# TODO: 增加 %download, %upload，上传和下载允许指定数据库，以便下次继续，下载时，即使被和谐也能成功
