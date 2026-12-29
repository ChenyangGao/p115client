#!/usr/bin/env python3
# encoding: utf-8

if __name__ == "__main__":
    from pathlib import Path
    from sys import path

    path[0] = str(Path(__file__).parents[1])

__author__ = "ChenyangGao <https://chenyanggao.github.io>"
__doc__ = f"""\
    ╭───────────────────────────── \x1b[31mWelcome to \x1b[1m115dav\x1b[0m ──────────────────────────────╮
    │                                                                              │
    │  \x1b[1;35mmaintained by\x1b[0m \x1b[3;5;31m❤\x1b[0m     \x1b[32mChenyangGao \x1b[4;34mhttps://chenyanggao.github.io\x1b[0m               │
    │                                                                              │
    │                      \x1b[32mGithub      \x1b[4;34mhttps://github.com/ChenyangGao/p115client/\x1b[0m  │
    │                                                                              │
    │                      \x1b[32mlicense     \x1b[4;34mhttps://www.gnu.org/licenses/gpl-3.0.txt\x1b[0m    │
    │                                                                              │
    │                      \x1b[32mversion     \x1b[1;36m{'.'.join(map(str, __import__("p115tinydav").__version__))}\x1b[0m                                       │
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
parser.add_argument("--ftp", nargs="?", type=int, help="ftp 服务的端口号，默认值：8001，如果为 0 则自动确定")
parser.add_argument("--sftp", nargs="?", type=int, help="sftp 服务的端口号，默认值：8002，如果为 0 则自动确定")
parser.add_argument("--fuse", nargs="?", help="虚拟挂载的本地路径，如果为空则自动确定")
parser.add_argument("-nc", "--not-cache-url", action="store_true", help="缓存下载链接")
parser.add_argument("-pf", "--proxy-file", action="store_true", help="由服务器下载文件后转发给客户端")
parser.add_argument("-d", "--debug", action="store_true", help="启用调试，会输出更详细信息")
parser.add_argument("-uc", "--uvicorn-run-config-path", help="uvicorn 启动时的配置文件路径，会作为关键字参数传给 `uvicorn.run`，支持 JSON、YAML 或 TOML 格式，会根据扩展名确定，不能确定时视为 JSON")
parser.add_argument("-v", "--version", action="store_true", help="输出版本号")
parser.add_argument("-l", "--license", action="store_true", help="输出授权信息")


def parse_args(argv: None | list[str] = None, /) -> Namespace:
    args = parser.parse_args(argv)
    if args.version:
        from p115tinydav import __version__
        print(".".join(map(str, __version__)))
        raise SystemExit(0)
    elif args.license:
        from p115tinydav import __license__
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

    base_url = f"http://{run_config["host"]}:{run_config["port"]}"
    log_level = logging.DEBUG if args.debug else logging.INFO
    dbfile = args.dbfile
    dbfile = fsdecode(dbfile)
    if not dbfile:
        dbfile = f"p115tinydav-{client.user_id}.db"

    last_port = run_config["port"]
    if "--ftp" in argv:
        from p115tinydav.proxy import ftp

        ftp_port = args.ftp
        if ftp_port is None or ftp_port < 0:
            last_port = ftp_port = get_available_port(last_port+1)
        ftp.logger.level = log_level
        ftp_server = ftp.P115FS.make_server(
            dbfile=dbfile, 
            base_url=base_url, 
            host=run_config["host"], 
            port=ftp_port, 
        )
        host, port = ftp_server.address
        print(f"\x1b[1;5;36mFTP\x1b[0m server running on \x1b[4;34mftp://{host}:{port}\x1b[0m")
        start_new_thread(ftp_server.serve_forever, ())

    if "--sftp" in argv:
        from p115tinydav.proxy import sftp

        sftp_port = args.sftp
        if sftp_port is None or sftp_port < 0:
            last_port = sftp_port = get_available_port(last_port+1)
        sftp.logger.level = log_level
        sftp_server = sftp.P115RequestHandler.make_server(
            dbfile=dbfile, 
            base_url=base_url, 
            host=run_config["host"], 
            port=sftp_port, 
        )
        host, port = sftp_server.server_address
        print(f"\x1b[1;5;36mSFTP\x1b[0m server running on \x1b[4;34msftp://{host}:{port}\x1b[0m")
        start_new_thread(sftp_server.serve_forever, ())

    if "--fuse" in argv:
        from p115tinydav.proxy import fuse

        fuse.logger.level = log_level
        start_new_thread(lambda: fuse.P115FuseOperations(
            dbfile=dbfile, base_url=base_url, 
        ).run_forever(
            args.fuse, 
            foreground=True, 
            max_readahead=0, 
            noauto_cache=True, 
        ), ())

    from p115tinydav.app import make_application

    app = make_application(
        client, 
        dbfile=dbfile, 
        debug=args.debug, 
        cache_url=not args.not_cache_url, 
        proxy_file=args.proxy_file, 
    )

    from uvicorn import run

    run(app, **run_config)


if __name__ == "__main__":
    main()

