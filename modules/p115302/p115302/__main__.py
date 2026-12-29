#!/usr/bin/env python3
# encoding: utf-8

if __name__ == "__main__":
    from pathlib import Path
    from sys import path

    path[0] = str(Path(__file__).parents[1])

__doc__ = """\
    ╭──────────────────────────── \x1b[31mWelcome to \x1b[1m115 302\x1b[0m ──────────────────────────────╮
    │                                                                              │
    │  \x1b[1;35mmaintained by\x1b[0m \x1b[5;31m❤\x1b[0m     \x1b[32mChenyangGao \x1b[4;34mhttps://chenyanggao.github.io\x1b[0m               │
    │                                                                              │
    │                      \x1b[32mGithub      \x1b[4;34mhttps://github.com/ChenyangGao/p115client/\x1b[0m  │
    │                                                                              │
    │                      \x1b[32mlicense     \x1b[4;34mhttps://www.gnu.org/licenses/gpl-3.0.txt\x1b[0m    │
    │                                                                              │
    │                      \x1b[32mversion     \x1b[1;36m""" + '.'.join(map(str, __import__("p115302").__version__)) + """\x1b[0m                                       │
    │                                                                              │
    ╰──────────────────────────────────────────────────────────────────────────────╯

> 网盘：支持用 \x1b[36mid\x1b[0m、\x1b[36mpickcode\x1b[0m、\x1b[36msha1\x1b[0m 或 \x1b[36mpath\x1b[0m 查询（\x1b[1;3;31m此顺序即优先级从高到低\x1b[0m）
> 分享：支持用 \x1b[36mid\x1b[0m 或 \x1b[36mpath\x1b[0m 查询（\x1b[1;3;31m即优先级\x1b[0m）
> 参数：支持用 \x1b[36mrefresh\x1b[0m，于搜索 \x1b[36mpath\x1b[0m 或获取 \x1b[36m下载链接\x1b[0m 时忽略缓存（\x1b[1;3;31m强制刷新\x1b[0m）
> 参数：支持用 \x1b[36mshare_id\x1b[0m，可获取共享中的文件，此时必须提供 \x1b[36mpickcode\x1b[0m
> 参数：支持用 \x1b[36mtype\x1b[0m，可据此来决定用哪个接口获取下载链接

    - 文档: \x1b[1m1\x1b[0m, \x1b[1m"doc"\x1b[0m, \x1b[1m"document"\x1b[0m
    - 图片: \x1b[1m2\x1b[0m, \x1b[1m"img"\x1b[0m, \x1b[1m"image"\x1b[0m
    - 音频: \x1b[1m3\x1b[0m, \x1b[1m"mus"\x1b[0m, \x1b[1m"music"\x1b[0m, \x1b[1m"aud"\x1b[0m, \x1b[1m"audio"\x1b[0m
    - 视频: \x1b[1m4\x1b[0m, \x1b[1m"avi"\x1b[0m, \x1b[1m"vid"\x1b[0m, \x1b[1m"video"\x1b[0m, \x1b[1m"mov"\x1b[0m, \x1b[1m"movie"\x1b[0m
    - 字幕: \x1b[1m16\x1b[0m, \x1b[1m"sub"\x1b[0m, \x1b[1m"subtitle"\x1b[0m
    - 缩略图: \x1b[1m20\x1b[0m, \x1b[1m"pic"\x1b[0m, \x1b[1m"picture"\x1b[0m, \x1b[1m"thumb"\x1b[0m
    - M3U8: \x1b[1m40\x1b[0m, \x1b[1m"m3u"\x1b[0m, \x1b[1m"m3u8"\x1b[0m
    - 文件: \x1b[1m99\x1b[0m, \x1b[1m"file"\x1b[0m
    - <自动确定>: \x1b[1m0\x1b[0m, \x1b[1m""\x1b[0m

🌰 携带 sign

通过命令行参数 -t/--token 指定令牌后，你就必须在请求时携带签名，即 \x1b[36msign\x1b[0m 参数
计算方式为

    \x1b[34mhashlib\x1b[0m.\x1b[31msha1\x1b[0m(\x1b[31mbytes\x1b[0m(f\x1b[32m"302@115-{\x1b[1;3;36mtoken\x1b[0m\x1b[32m}-{\x1b[1;3;36mt\x1b[0m\x1b[32m}-{\x1b[1;3;36mvalue\x1b[0m\x1b[32m}"\x1b[0m, \x1b[32m"utf-8"\x1b[0m)).\x1b[31mhexdigest\x1b[0m()

其中：

    1. \x1b[36mtoken\x1b[0m 就是命令行所传入的令牌
    2. \x1b[36mt\x1b[0m 为过期时间点（\x1b[1;3;31m默认值为 0，即永不过期\x1b[0m）
    3. \x1b[36mvalue\x1b[0m 就是值，像这样的链接，优先级顺序为 \x1b[36mid\x1b[0m > \x1b[36mpickcode\x1b[0m > \x1b[36msha1\x1b[0m > \x1b[36mpath\x1b[0m

        \x1b[4;34mhttp://localhost:8000/{\x1b[1;3;36mpath\x1b[0m\x1b[4;34m}?id={\x1b[1;3;36mid\x1b[0m\x1b[4;34m}&pickcode={\x1b[1;3;36mpickcode\x1b[0m\x1b[4;34m}&sha1={\x1b[1;3;36msha1\x1b[0m\x1b[4;34m}\x1b[0m

🌰 查询示例：

    1. 查询 \x1b[36mid\x1b[0m 或 \x1b[36mpickcode\x1b[0m
        \x1b[4;34mhttp://localhost:8000?id=2580033742990999218\x1b[0m
        \x1b[4;34mhttp://localhost:8000?id=e10yh25pbu8rxzlvx\x1b[0m
        \x1b[4;34mhttp://localhost:8000?pickcode=e10yh25pbu8rxzlvx\x1b[0m
    2. 带（任意）名字查询 \x1b[36mid\x1b[0m 或 \x1b[36mpickcode\x1b[0m
        \x1b[4;34mhttp://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?id=2580033742990999218\x1b[0m
        \x1b[4;34mhttp://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?id=e10yh25pbu8rxzlvx\x1b[0m
        \x1b[4;34mhttp://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?pickcode=e10yh25pbu8rxzlvx\x1b[0m
    3. 查询 \x1b[36msha1\x1b[0m
        \x1b[4;34mhttp://localhost:8000?sha1=8CFF99F115DBB5A1F4400A5CF08D136116C9A813\x1b[0m
        \x1b[4;34mhttp://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?sha1=8CFF99F115DBB5A1F4400A5CF08D136116C9A813\x1b[0m
    4. 查询 \x1b[36mpath\x1b[0m（不要有 \x1b[36mpickcode\x1b[0m、\x1b[36mid\x1b[0m 和 \x1b[36msha1\x1b[0m）
        \x1b[4;34mhttp://localhost:8000/盗火纪录片/06286 [国家地理] 宇宙时空之旅：未知世界 ／ Cosmos Possible Worlds/Cosmos.Possible.Worlds.S01.1080p.AMZN.WEBRip.DDP5.1.x264-iKA[rartv]/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv\x1b[0m
    5. 分享：查询 \x1b[36mid\x1b[0m（必须有 \x1b[36mshare_code\x1b[0m，可以是\x1b[1m分享码（自己的）\x1b[0m、\x1b[1m分享口令\x1b[0m或\x1b[1m分享链接\x1b[0m）
        \x1b[4;34mhttp://localhost:8000?share_code=sw68md23w8m-q353&id=2580033742990999218\x1b[0m
        \x1b[4;34mhttp://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?share_code=sw68md23w8m-q353&id=2580033742990999218\x1b[0m
    6. 分享：查询 \x1b[36mpath\x1b[0m（不要有 \x1b[36mid\x1b[0m）
        \x1b[4;34mhttp://localhost:8000/盗火纪录片/06286 [国家地理] 宇宙时空之旅：未知世界 ／ Cosmos Possible Worlds/Cosmos.Possible.Worlds.S01.1080p.AMZN.WEBRip.DDP5.1.x264-iKA[rartv]/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?share_code=sw68md23w8m-q353\x1b[0m
"""

from argparse import ArgumentParser, Namespace, RawTextHelpFormatter

parser = ArgumentParser(description=__doc__, formatter_class=RawTextHelpFormatter)
parser.add_argument("-c", "--cookies", default="", help="cookies 字符串，优先级高于 -cp/--cookies-path")
parser.add_argument("-cp", "--cookies-path", default="", help="cookies 文件保存路径，默认为当前工作目录下的 115-cookies.txt")
parser.add_argument("-t", "--token", default="", help="签名所用的 token，如果提供，则请求必须携带签名，即 sign 查询参数")
parser.add_argument("-H", "--host", default="0.0.0.0", help="ip 或 hostname，默认值：'0.0.0.0'")
parser.add_argument("-P", "--port", default=8000, type=int, help="端口号，默认值：8000，如果为 0 则自动确定")
parser.add_argument("-cu", "--cache-url", action="store_true", help="缓存下载链接")
parser.add_argument("-d", "--debug", action="store_true", help="启用调试，会输出更详细信息")
parser.add_argument("-uc", "--uvicorn-run-config-path", help="uvicorn 启动时的配置文件路径，会作为关键字参数传给 \x1b[36muvicorn.run\x1b[0m，支持 JSON、YAML 或 TOML 格式，会根据扩展名确定，不能确定时视为 JSON")
parser.add_argument("-v", "--version", action="store_true", help="输出版本号")
parser.add_argument("-l", "--license", action="store_true", help="输出授权信息")


def parse_args(argv: None | list[str] = None, /) -> Namespace:
    args = parser.parse_args(argv)
    if args.version:
        from p115302 import __version__
        print(".".join(map(str, __version__)))
        raise SystemExit(0)
    elif args.license:
        from p115302 import __license__
        print(__license__)
        raise SystemExit(0)
    return args


def main(argv: None | list[str] | Namespace = None, /):
    if isinstance(argv, Namespace):
        args = argv
    else:
        args = parse_args(argv)

    from p115client import P115Client

    if cookies := args.cookies.strip():
        client = P115Client(cookies)
    else:
        client = P115Client.from_path(args.cookies_path or "115-cookies.txt")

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
                from json import load as json_load
                run_config = json_load(file)
    else:
        run_config = {}

    if args.host:
        run_config["host"] = args.host
    else:
        run_config.setdefault("host", "0.0.0.0")
    if args.port:
        run_config["port"] = args.port
    elif not run_config.get("port"):
        from socket import create_connection

        def get_available_ip(start: int = 1024, stop: int = 65536) -> int:
            for port in range(start, stop):
                try:
                    with create_connection(("127.0.0.1", port), timeout=1):
                        pass
                except OSError:
                    return port
            raise RuntimeError("no available ports")

        run_config["port"] = get_available_ip()

    run_config.setdefault("proxy_headers", True)
    run_config.setdefault("server_header", False)
    run_config.setdefault("forwarded_allow_ips", "*")
    run_config.setdefault("timeout_graceful_shutdown", 1)
    run_config.setdefault("access_log", False)

    from p115302.app import make_application
    from uvicorn import run

    print(__doc__)
    app = make_application(
        client, 
        debug=args.debug, 
        token=args.token, 
        cache_url=args.cache_url, 
    )
    run(app, **run_config)


if __name__ == "__main__":
    main()

