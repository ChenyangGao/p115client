# 115 302 backend

```console
$ p115302 -h
usage: p115302 [-h] [-c COOKIES] [-cp COOKIES_PATH] [-t TOKEN] [-H HOST] [-P PORT] [-cu] [-d]
               [-uc UVICORN_RUN_CONFIG_PATH] [-v] [-l]

    ╭──────────────────────────── Welcome to 115 302 ──────────────────────────────╮
    │                                                                              │
    │  maintained by ❤     ChenyangGao https://chenyanggao.github.io               │
    │                                                                              │
    │                      Github      https://github.com/ChenyangGao/p115client/  │
    │                                                                              │
    │                      license     https://www.gnu.org/licenses/gpl-3.0.txt    │
    │                                                                              │
    │                      version     0.0.2                                       │
    │                                                                              │
    ╰──────────────────────────────────────────────────────────────────────────────╯

> 网盘：支持用 id、pickcode、sha1 或 path 查询（此顺序即优先级从高到低）
> 分享：支持用 id 或 path 查询（即优先级）
> 参数：支持用 refresh，于搜索 path 或获取 下载链接 时忽略缓存（强制刷新）
> 参数：支持用 share_id，可获取共享中的文件，此时必须提供 pickcode
> 参数：支持用 type，可据此来决定用哪个接口获取下载链接

    - 文档: 1, "doc", "document"
    - 图片: 2, "img", "image"
    - 音频: 3, "mus", "music", "aud", "audio"
    - 视频: 4, "avi", "vid", "video", "mov", "movie"
    - 字幕: 16, "sub", "subtitle"
    - 缩略图: 20, "pic", "picture", "thumb"
    - M3U8: 40, "m3u", "m3u8"
    - 文件: 99, "file"
    - <自动确定>: 0, ""

🌰 携带 sign

通过命令行参数 -t/--token 指定令牌后，你就必须在请求时携带签名，即 sign 参数
计算方式为

    hashlib.sha1(bytes(f"302@115-{token}-{t}-{value}", "utf-8")).hexdigest()

其中：

    1. token 就是命令行所传入的令牌
    2. t 为过期时间点（默认值为 0，即永不过期）
    3. value 就是值，像这样的链接，优先级顺序为 id > pickcode > sha1 > path

        http://localhost:8000/{path}?id={id}&pickcode={pickcode}&sha1={sha1}

🌰 查询示例：

    1. 查询 id 或 pickcode
        http://localhost:8000?id=2580033742990999218
        http://localhost:8000?id=e10yh25pbu8rxzlvx
        http://localhost:8000?pickcode=e10yh25pbu8rxzlvx
    2. 带（任意）名字查询 id 或 pickcode
        http://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?id=2580033742990999218
        http://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?id=e10yh25pbu8rxzlvx
        http://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?pickcode=e10yh25pbu8rxzlvx
    3. 查询 sha1
        http://localhost:8000?sha1=8CFF99F115DBB5A1F4400A5CF08D136116C9A813
        http://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?sha1=8CFF99F115DBB5A1F4400A5CF08D136116C9A813
    4. 查询 path（不要有 pickcode、id 和 sha1）
        http://localhost:8000/盗火纪录片/06286 [国家地理] 宇宙时空之旅：未知世界 ／ Cosmos Possible Worlds/Cosmos.Possible.Worlds.S01.1080p.AMZN.WEBRip.DDP5.1.x264-iKA[rartv]/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv
    5. 分享：查询 id（必须有 share_code，可以是分享码（自己的）、分享口令或分享链接）
        http://localhost:8000?share_code=sw68md23w8m-q353&id=2580033742990999218
        http://localhost:8000/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?share_code=sw68md23w8m-q353&id=2580033742990999218
    6. 分享：查询 path（不要有 id）
        http://localhost:8000/盗火纪录片/06286 [国家地理] 宇宙时空之旅：未知世界 ／ Cosmos Possible Worlds/Cosmos.Possible.Worlds.S01.1080p.AMZN.WEBRip.DDP5.1.x264-iKA[rartv]/Cosmos.S01E01.1080p.AMZN.WEB-DL.DD+5.1.H.264-iKA.mkv?share_code=sw68md23w8m-q353

options:
  -h, --help            show this help message and exit
  -c, --cookies COOKIES
                        cookies 字符串，优先级高于 -cp/--cookies-path
  -cp, --cookies-path COOKIES_PATH
                        cookies 文件保存路径，默认为当前工作目录下的 115-cookies.txt
  -t, --token TOKEN     签名所用的 token，如果提供，则请求必须携带签名，即 sign 查询参数
  -H, --host HOST       ip 或 hostname，默认值：'0.0.0.0'
  -P, --port PORT       端口号，默认值：8000，如果为 0 则自动确定
  -cu, --cache-url      缓存下载链接
  -d, --debug           启用调试，会输出更详细信息
  -uc, --uvicorn-run-config-path UVICORN_RUN_CONFIG_PATH
                        uvicorn 启动时的配置文件路径，会作为关键字参数传给 uvicorn.run，支持 JSON、YAML 或 TOML 格式，会根据扩展名确定，不能确定时视为 JSON
  -v, --version         输出版本号
  -l, --license         输出授权信息
```
