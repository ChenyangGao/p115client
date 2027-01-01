#!/usr/bin/env python3
# encoding: utf-8

if __name__ == "__main__":
    from pathlib import Path
    from sys import path

    path[0] = str(Path(__file__).parents[1])

__author__ = "ChenyangGao <https://chenyanggao.github.io>"
__doc__ = f"""\
    ╭─────────────────────────── \x1b[31mWelcome to \x1b[1m115servedb\x1b[0m ────────────────────────────╮
    │                                                                              │
    │  \x1b[1;35mmaintained by\x1b[0m \x1b[3;5;31m❤\x1b[0m     \x1b[32mChenyangGao \x1b[4;34mhttps://chenyanggao.github.io\x1b[0m               │
    │                                                                              │
    │                      \x1b[32mGithub      \x1b[4;34mhttps://github.com/ChenyangGao/p115client/\x1b[0m  │
    │                                                                              │
    │                      \x1b[32mlicense     \x1b[4;34mhttps://www.gnu.org/licenses/gpl-3.0.txt\x1b[0m    │
    │                                                                              │
    │                      \x1b[32mversion     \x1b[1;36m{'.'.join(map(str, __import__("p115servedb").__version__))}\x1b[0m                                       │
    │                                                                              │
    ╰──────────────────────────────────────────────────────────────────────────────╯
"""

from argparse import ArgumentParser, Namespace, RawTextHelpFormatter

parser = ArgumentParser(description=__doc__, formatter_class=RawTextHelpFormatter)
parser.add_argument("dbfile", default="", nargs="?", help="数据库文件路径，如果不传，则自动确定")
parser.add_argument("-c", "--cookies", default="", help="cookies 字符串，优先级高于 -cp/--cookies-path")
parser.add_argument("-cp", "--cookies-path", default="", help="cookies 文件保存路径，默认为当前工作目录下的 115-cookies.txt")
parser.add_argument("-H", "--host", default="0.0.0.0", help="ip 或 hostname，默认值：'0.0.0.0'")
parser.add_argument("-P", "--port", default=8000, type=int, help="端口号，默认值：8000，如果为 0 则自动确定")
parser.add_argument("-o", "--strm-origin", default="", help="strm 所用的 302 服务地址，如果不传，则自动确定")
parser.add_argument("-p1", "--predicate", help="断言，当断言的结果为 True 时，文件或目录会被显示")
parser.add_argument(
    "-t1", "--predicate-type", default="ignore", 
    choices=("ignore", "ignore-file", "expr", "lambda", "stmt", "module", "file", "re"), 
    help="""断言类型，默认值为 'ignore'
    - ignore       （默认值）gitignore 配置文本（有多个时用空格隔开），在文件路径上执行模式匹配，匹配成功则断言为 False
                   NOTE: https://git-scm.com/docs/gitignore#_pattern_format
    - ignore-file  接受一个文件路径，包含 gitignore 的配置文本（一行一个），在文件路径上执行模式匹配，匹配成功则断言为 False
                   NOTE: https://git-scm.com/docs/gitignore#_pattern_format
    - expr         表达式，会注入一个名为 path 的类 pathlib.Path 对象
    - lambda       lambda 函数，接受一个类 pathlib.Path 对象作为参数
    - stmt         语句，当且仅当不抛出异常，则视为 True，会注入一个名为 path 的类 pathlib.Path 对象
    - module       模块，运行后需要在它的全局命名空间中生成一个 check 或 predicate 函数用于断言，接受一个类 pathlib.Path 对象作为参数
    - file         文件路径，运行后需要在它的全局命名空间中生成一个 check 或 predicate 函数用于断言，接受一个类 pathlib.Path 对象作为参数
    - re           正则表达式，模式匹配，如果文件的名字匹配此模式，则断言为 True
""")
parser.add_argument("-p2", "--strm-predicate", help="strm 断言（优先级高于 -p1/--predicate），当断言的结果为 True 时，文件会被显示为带有 .strm 后缀的文本文件，打开后是链接")
parser.add_argument(
    "-t2", "--strm-predicate-type", default="filter", 
    choices=("filter", "filter-file", "expr", "lambda", "stmt", "module", "file", "re"), 
    help="""断言类型，默认值为 'filter'
    - filter       （默认值）gitignore 配置文本（有多个时用空格隔开），在文件路径上执行模式匹配，匹配成功则断言为 True
                   请参考：https://git-scm.com/docs/gitignore#_pattern_format
    - filter-file  接受一个文件路径，包含 gitignore 的配置文本（一行一个），在文件路径上执行模式匹配，匹配成功则断言为 True
                   请参考：https://git-scm.com/docs/gitignore#_pattern_format
    - expr         表达式，会注入一个名为 path 的类 pathlib.Path 对象
    - lambda       lambda 函数，接受一个类 pathlib.Path 对象作为参数
    - stmt         语句，当且仅当不抛出异常，则视为 True，会注入一个名为 path 的类 pathlib.Path 对象
    - module       模块，运行后需要在它的全局命名空间中生成一个 check 或 predicate 函数用于断言，接受一个类 pathlib.Path 对象作为参数
    - file         文件路径，运行后需要在它的全局命名空间中生成一个 check 或 predicate 函数用于断言，接受一个类 pathlib.Path 对象作为参数
    - re           正则表达式，模式匹配，如果文件的名字匹配此模式，则断言为 True
""")
parser.add_argument("-fs", "--fast-strm", action="store_true", help="""快速实现 媒体筛选 和 虚拟 strm，此命令优先级较高，相当于命令行指定

    --strm-predicate-type expr \\
    --strm-predicate '(
        path.media_type.startswith(("video/", "audio/")) and
        path.suffix.lower() != ".ass" or
        path.suffix.lower() in (".divx", ".iso", ".m2ts", ".swf", ".xvid")
    )' \\
    --predicate-type expr \\
    --predicate '(
        path.is_dir() or
        path.media_type.startswith("image/") or
        path.suffix.lower() in (".nfo", ".ass", ".ssa", ".srt", ".idx", ".sub", ".txt", ".vtt", ".smi")
    )'
""")
parser.add_argument("--ftp", nargs="?", type=int, help="ftp 服务的端口号，默认值：8001，如果为 0 则自动确定")
parser.add_argument("--sftp", nargs="?", type=int, help="sftp 服务的端口号，默认值：8002，如果为 0 则自动确定")
parser.add_argument("--fuse", nargs="?", help="[mfusepy] 虚拟挂载的本地路径，如果为空则自动确定")
parser.add_argument("--fuse3", nargs="?", help="[pyfuse3] 虚拟挂载的本地路径，如果为空则自动确定")
parser.add_argument("-nc", "--not-cache-url", action="store_true", help="缓存下载链接")
parser.add_argument("-mf", "--m3u8-first", action="store_true", help="[WebDAV] 优先返回 m3u8")
parser.add_argument("-d", "--debug", action="store_true", help="启用调试，会输出更详细信息")
parser.add_argument("-uc", "--uvicorn-run-config-path", help="uvicorn 启动时的配置文件路径，会作为关键字参数传给 `uvicorn.run`，支持 JSON、YAML 或 TOML 格式，会根据扩展名确定，不能确定时视为 JSON")
parser.add_argument("-v", "--version", action="store_true", help="输出版本号")
parser.add_argument("-l", "--license", action="store_true", help="输出授权信息")


def parse_args(argv: None | list[str] = None, /) -> Namespace:
    args = parser.parse_args(argv)
    if args.version:
        from p115servedb import __version__
        print(".".join(map(str, __version__)))
        raise SystemExit(0)
    elif args.license:
        from p115servedb import __license__
        print(__license__)
        raise SystemExit(0)
    return args


def main(argv: None | list[str] = None, /):
    if argv is None:
        from sys import argv as sys_argv
        argv = sys_argv[1:]
    args = parse_args(argv)

    from p115client import P115Client

    if cookies := args.cookies.strip():
        client = P115Client(cookies)
    else:
        from pathlib import Path
        client = P115Client(Path(args.cookies_path or "115-cookies.txt"))

    from path_predicate import make_predicate

    if args.fast_strm:
        predicate = make_predicate("""(
    path.is_dir() or
    path.media_type.startswith("image/") or
    path.suffix.lower() in (".nfo", ".ass", ".ssa", ".srt", ".idx", ".sub", ".txt", ".vtt", ".smi")
)""", type="expr")
    elif predicate := args.predicate or None:
        predicate = make_predicate(predicate, {"re": __import__("re")}, type=args.predicate_type)
    if args.fast_strm:
        strm_predicate = make_predicate("""(
    path.media_type.startswith(("video/", "audio/")) and
    path.suffix.lower() != ".ass" or
    path.suffix.lower() in (".divx", ".iso", ".m2ts", ".swf", ".xvid")
)""", type="expr")
    elif strm_predicate := args.strm_predicate or None:
        strm_predicate = make_predicate(strm_predicate, {"re": __import__("re")}, type=args.strm_predicate_type)

    uvicorn_run_config_path = args.uvicorn_run_config_path
    if uvicorn_run_config_path:
        file = open(uvicorn_run_config_path, "rb")
        match Path(uvicorn_run_config_path).suffix.lower():
            case ".yml" | ".yaml":
                from yaml import load as yaml_load, Loader
                run_config = yaml_load(file, Loader=Loader)
            case ".toml":
                from tomllib import load as toml_load
                run_config = toml_load(file)
            case _:
                from orjson import loads as json_loads
                run_config = json_loads(file.read())
    else:
        run_config = {}

    from socket import create_connection

    def get_available_port(start: int = 1024, stop: int = 65536) -> int:
        for port in range(start, stop):
            try:
                with create_connection(("127.0.0.1", port), timeout=1):
                    pass
            except OSError:
                return port
        raise RuntimeError("no available ports")

    if args.host:
        run_config["host"] = args.host
    else:
        run_config.setdefault("host", "0.0.0.0")
    if args.port:
        run_config["port"] = args.port
    elif not run_config.get("port"):
        run_config["port"] = get_available_port(8000)

    run_config.setdefault("proxy_headers", True)
    run_config.setdefault("server_header", False)
    run_config.setdefault("forwarded_allow_ips", "*")
    run_config.setdefault("timeout_graceful_shutdown", 1)
    run_config.setdefault("access_log", False)

    print(__doc__)

    import logging
    from os import fsdecode
    from _thread import start_new_thread

    log_level = logging.DEBUG if args.debug else logging.INFO
    dbfile = args.dbfile
    dbfile = fsdecode(dbfile)
    if not dbfile:
        dbfile = f"p115tinydav-{client.user_id}.db"
    if not (strm_origin := args.strm_origin):
        host = run_config["host"]
        if host in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
            from socket import socket, AF_INET, SOCK_DGRAM
            def get_local_ip():
                try:
                    with socket(AF_INET, SOCK_DGRAM) as s:
                        s.connect(("8.8.8.8", 80))
                        return s.getsockname()[0]
                except Exception:
                    return "127.0.0.1"
            host = get_local_ip()
        strm_origin = f"http://{host}:{run_config["port"]}"

    last_port = run_config["port"]
    if "--ftp" in argv:
        from p115servedb.component import ftp

        ftp_port = args.ftp
        if ftp_port is None or ftp_port < 0:
            last_port = ftp_port = get_available_port(last_port+1)
        ftp.logger.level = log_level
        ftp_server = ftp.P115FS.make_server(
            client, 
            dbfile=dbfile, 
            strm_origin=strm_origin, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
            host=run_config["host"], 
            port=ftp_port, 
        )
        host, port = ftp_server.address
        print(f"\x1b[1;5;36mFTP\x1b[0m server running on \x1b[4;34mftp://{host}:{port}\x1b[0m")
        start_new_thread(ftp_server.serve_forever, ())

    if "--sftp" in argv:
        from p115servedb.component import sftp

        sftp_port = args.sftp
        if sftp_port is None or sftp_port < 0:
            last_port = sftp_port = get_available_port(last_port+1)
        sftp.logger.level = log_level
        sftp_server = sftp.P115RequestHandler.make_server(
            client, 
            dbfile=dbfile, 
            strm_origin=strm_origin, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
            host=run_config["host"], 
            port=sftp_port, 
        )
        host, port = sftp_server.server_address
        print(f"\x1b[1;5;36mSFTP\x1b[0m server running on \x1b[4;34msftp://{host}:{port}\x1b[0m")
        start_new_thread(sftp_server.serve_forever, ())

    if "--fuse" in argv:
        from p115servedb.component import fuse

        fuse.logger.level = log_level
        start_new_thread(lambda: fuse.P115FuseOperations(
            client, 
            dbfile=dbfile, 
            strm_origin=strm_origin, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
        ).run_forever(
            args.fuse, 
            foreground=True, 
            max_readahead=0, 
            noauto_cache=True, 
        ), ())

    if "--fuse3" in argv:
        from p115servedb.component import fuse3

        fuse3.logger.level = log_level
        start_new_thread(lambda: fuse3.P115FuseOperations(
            client, 
            dbfile=dbfile, 
            strm_origin=strm_origin, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
        ).run_forever(
            args.fuse3, 
        ), ())

    from p115servedb.component.dav import make_application

    app = make_application(
        client, 
        dbfile=dbfile, 
        strm_origin=strm_origin, 
        predicate=predicate, 
        strm_predicate=strm_predicate, 
        debug=args.debug, 
        cache_url=not args.not_cache_url, 
        m3u8_first=args.m3u8_first, 
    )

    from uvicorn import run

    run(app, **run_config)


if __name__ == "__main__":
    main()

