# encoding: utf-8
#!/usr/bin/env python3

__all__ = [
    "attr", "ancestors", "path", "listdir", "treedir", 
    "search", "pic_url", "url", "m3u8", "music", "video", 
]

from argparse import ArgumentParser
from collections.abc import Callable
from functools import partial
from itertools import islice
from operator import itemgetter
from os import environ
from platform import system
from shlex import split as shlex_split
from subprocess import check_call, check_output, CalledProcessError, PIPE
from time import time

from .client import P115Client
from .const import ACTUAL_TYPE_TO_SUFFIXES
from .exception import P115OSError
from .tool import get_id, traverse_tree_dfs, traverse_tree_line
from .util import is_valid_id, is_valid_pickcode


dumps: Callable
json_dumps: Callable[..., str]
try:
    from orjson import dumps
    json_dumps = lambda o, /: dumps(o).decode("utf-8")
except ImportError:
    from json import dumps
    json_dumps = lambda o, /: dumps(o, ensure_ascii=False)


def attr(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取信息")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if not (values := args.values):
        values = 0,
    for value in values:
        id = get_id(client, value=value)
        attr = client.fs.get_attr(id, refresh=args.refresh)
        print(json_dumps(attr), flush=True)


def ancestors(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取祖先列表")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if not (values := args.values):
        values = 0,
    for value in values:
        if is_valid_id(value):
            value = int(value)
        elif is_valid_pickcode(value):
            value = client.to_id(value)
        ancestors = client.fs.get_ancestors(value, refresh=args.refresh)
        print(json_dumps(ancestors), flush=True)


def path(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="获取路径")
    parser.add_argument("values", metavar="value", nargs="*", help="取值，id、pickcode 或 path")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if not (values := args.values):
        values = 0,
    for value in values:
        if is_valid_id(value):
            value = int(value)
        elif is_valid_pickcode(value):
            value = client.to_id(value)
        print(client.fs.get_path(value, refresh=args.refresh), flush=True)


def listdir(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列目录，获取名字")
    parser.add_argument("value", nargs="?", default=0, help="取值，id、pickcode 或 path")
    parser.add_argument("-r", "--refresh", action="store_true", help="是否刷新")
    parser.add_argument("-f", "--full-path", action="store_true", help="显示完整路径")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    id = get_id(client, value=args.value, ensure_file=False)
    getval = itemgetter(("name", "path")[args.full_path])
    it = client.fs.readdir(id, refresh=args.refresh)
    if args.show_full_info:
        for a in it:
            print(json_dumps(a), flush=True)
    else:
        for a in it:
            is_dir = a["is_dir"]
            name = getval(a)
            if is_dir:
                name = f"\x1b[36;1;4m{name}\x1b[0m"
            else:
                suffix_index = name.rfind(".")
                fg_color_str = ""
                if suffix_index > 0:
                    suffix = name[suffix_index:].lower()
                    if suffix in ACTUAL_TYPE_TO_SUFFIXES[1]:
                        fg_color_str = "38;5;214;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[2]:
                        fg_color_str = "32;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[3]:
                        fg_color_str = "31;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[4]:
                        fg_color_str = "34;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[5]:
                        fg_color_str = "35;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[6]:
                        fg_color_str = "38;5;166;"
                    elif suffix in ACTUAL_TYPE_TO_SUFFIXES[7]:
                        fg_color_str = "33;"
                name = f"\x1b[{fg_color_str}1;4m{name}\x1b[0m"
            print(a["id"], name+"/"[:a["is_dir"]], flush=True)


def treedir(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="罗列目录树，可获取名字")
    parser.add_argument("value", nargs="?", default=0, help="取值，id、pickcode 或 path")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    id = get_id(client, value=args.value, ensure_file=False)
    if args.show_full_info:
        for attr in traverse_tree_dfs(client, id):
            print(json_dumps(attr), flush=True)
    else:
        n_dirs = 0
        n_files = -1
        start_t = time()
        for line in traverse_tree_line(client, id, with_id=True, colored=True):
            if line.endswith("/"):
                n_dirs += 1
            else:
                n_files += 1
            print(line, flush=True)
        print(f"\n{n_dirs} directories, {n_files} files, took {time()-start_t:.6f} seconds")


def search(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="搜索，支持网盘和分享")
    parser.add_argument("value", help="关键词")
    parser.add_argument("-c", "--cid", type=int, default=0, help="顶层目录 id")
    parser.add_argument("-s", "--share-code", help="分享码")
    parser.add_argument("-r", "--receive-code", default="", help="提取码，也就是分享密码")
    parser.add_argument("-sf", "--suffix", default="", help="后缀，即扩展名")
    parser.add_argument("-tp", "--type", default=0, type=int, help="文件类型")
    parser.add_argument("-a", "--app", default="web", help="使用指定 app（设备）的接口")
    parser.add_argument("-n", "--number", default=0, type=int, help="获取数据条数，最大 10,000")
    parser.add_argument("-fi", "--show-full-info", action="store_true", help="输出完整信息字典")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    if value := args.value:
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
                receive_code=args.receive_code, 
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
            for i, a in enumerate(islice(it, number), 1):
                print(f"[\x1b[32;1m{i}\x1b[0m]\t{json_dumps(a)}", flush=True)
        else:
            for i, a in enumerate(islice(it, number), 1):
                print(f"[\x1b[32;1m{i}\x1b[0m]\t{a["id"]} {a["name"]+"/"[:a["is_dir"]]}", flush=True)


def pic_url(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取不大于 50 MB 文件的下载链接（视为图片处理）")
    parser.add_argument("values", nargs="+", help="参数，可以是 sha1、id、pickcode、path 等")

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

    for value in args.values:
        if isdir(value):
            for p in iterdir(value, predicate=lambda p: not p.name.startswith("."), max_depth=-1, follow_symlinks=True):
                if p.is_file() and p.stat().st_size <= 1024 * 1024 * 50:
                    print(upload_host_image(client, p, base_url=True), "#path=", p.path, sep="", flush=True)
        elif isfile(value):
            if stat(value).st_size <= 1024 * 1024 * 50:
                print(upload_host_image(client, value, base_url=True), "#path=", value, sep="", flush=True)
        else:
            if is_valid_sha1(value) or value.startswith("fhnimg_"):
                sha1 = value
                print(get_pic_url(client, sha1), "#sha1=", sha1, sep="", flush=True)
            else:
                id = get_id(client, value=value)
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
    parser.add_argument("values", metavar="value", nargs="+", help="取值，id、pickcode 或 path")
    parser.add_argument("-c", "--cid", type=int, default=0, help="顶层目录 id")
    parser.add_argument("-s", "--share-code", help="分享码")
    parser.add_argument("-r", "--receive-code", default="", help="提取码，也就是分享密码")
    parser.add_argument("-u", "--user-agent", default="", help="请求头中的 User-Agent")
    parser.add_argument("-a", "--app", default="os_windows", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    from .tool import get_url

    share_code = args.share_code
    receive_code = args.receive_code
    cid = args.cid
    user_agent = args.user_agent
    app = args.app
    for value in args.values: 
        url = get_url(
            client, 
            value, 
            share_code=share_code, 
            receive_code=receive_code, 
            cid=cid, 
            user_agent=user_agent, 
            app=app, 
        )
        print(url, "#value=", value, "&headers=", json_dumps(url["headers"], separators=(",", ":")), sep="", flush=True)


def m3u8(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取 M3U8 链接")
    parser.add_argument("values", metavar="value", nargs="+", help="取值，id、pickcode 或 path")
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
    if app == "open":
        fs_video: Callable = client.fs_video_open
    elif app in ("", "web", "desktop", "aps"):
        #fs_video = client.fs_video
        for value in args.values:
            id = get_id(client, value=value)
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

    for value in args.values:
        id = get_id(client, value=value)
        resp = fs_video(id)
        if resp["state"] and (ls := resp["data"]["video_url"]):
            print(max(ls, key=lambda a: a["height"])["url"] + f"&id={id}", flush=True)


def music(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取音乐播放链接")
    parser.add_argument("values", metavar="value", nargs="+", help="取值，id、pickcode 或 path")
    parser.add_argument("-a", "--app", default="web", help="使用指定 app（设备）的接口")

    if isinstance(argv, str):
        argv = shlex_split(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return

    app = args.app
    get_url = client.download_url_music
    for value in args.values:
        id = get_id(client, value=value)
        try:
            url = get_url(id, app=app)
        except P115OSError:
            continue
        print(url + f"&id={id}", flush=True)


def video(client: P115Client, argv: str | list[str]):
    parser = ArgumentParser(prog="批量获取音乐播放链接")
    parser.add_argument("values", metavar="value", nargs="+", help="取值，id、pickcode 或 path")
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
    for value in args.values:
        id = get_id(client, value=value)
        try:
            url = get_url(id, app=app, is_video=True, user_agent=user_agent)
        except P115OSError:
            continue
        print(url + f"&id={id}", flush=True)


open_m3u8: Callable
if "TERMUX_VERSION" in environ:
    def open_m3u8(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8，唤起应用时视为 mp4 文件")
        parser.add_argument("value", help="取值，id、pickcode 或 path")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        id = get_id(client, value=args.value)
        resp = client.fs_video_app(id)
        if resp["state"] and (ls := resp["data"]["video_url"]):
            url = ls[0]["url"]
            check_call(["xdg-open", url, "--content-type", "video/mp4"])

    __all__.append("open_m3u8")
elif system() == "Darwin":
    def _cmd(cmd_argv: list[str], /) -> None | str:
        try:
            result = check_output(cmd_argv, stderr=PIPE, text=True)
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

    def open_m3u8(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8，唤起应用时视为 mp4 文件")
        parser.add_argument("value", help="取值，id、pickcode 或 path")
        parser.add_argument("-a", "--app", help="指定打开的应用，默认自动确定，保底是 'QuickTime Player'（可简写成 quicktime）")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        id = get_id(client, value=args.value)
        resp = client.fs_video_app(id)
        if resp["state"] and (ls := resp["data"]["video_url"]):
            url = ls[0]["url"]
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

    __all__.append("open_m3u8")
elif system() == "Windows":
    def open_m3u8(client: P115Client, argv: str | list[str]):
        parser = ArgumentParser(prog="播放 m3u8")
        parser.add_argument("value", help="取值，id、pickcode 或 path")
        parser.add_argument("-a", "--app", default="wmplayer.exe", help="指定打开的应用，默认使用 wmplayer.exe")

        if isinstance(argv, str):
            argv = shlex_split(argv)
        try:
            args = parser.parse_args(argv)
        except SystemExit:
            return

        id = get_id(client, value=args.value)
        resp = client.fs_video_app(id)
        if resp["state"] and (ls := resp["data"]["video_url"]):
            url = ls[0]["url"]
            check_call(f'start "" "{args.app}" "{url}"', shell=True)

    __all__.append("open_m3u8")

# TODO: 增加 %download, %upload，上传和下载允许指定数据库，以便下次继续，下载时，即使被和谐也能成功
