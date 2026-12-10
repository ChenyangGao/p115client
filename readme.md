![license](https://img.shields.io/github/license/ChenyangGao/p115client)
![PyPI - Python Version](https://img.shields.io/pypi/pyversions/p115client)
![PyPI - Version](https://img.shields.io/pypi/v/p115client)
![PyPI - Downloads](https://img.shields.io/pypi/dm/p115client)
![PyPI - Format](https://img.shields.io/pypi/format/p115client)
![PyPI - Status](https://img.shields.io/pypi/status/p115client)

# p115client

[p115client](https://github.com/ChenyangGao/p115client) 是一个 [115 网盘](https://115.com) 的客户端  [Python](https://python.org) 模块，支持同步和异步操作，封装了很多 **web**、**app** 和 **[open](https://www.yuque.com/115yun/open/)** 接口。

## 原创玄幻小说《叶不凡修仙记》

- GitHub: [https://github.com/chenyangGao/adventures-of-super-ye](https://github.com/chenyangGao/adventures-of-super-ye)

## 安装

你可以从 [pypi](https://pypi.org/project/p115client/) 安装最新版本

```console
pip install -U p115client
```

或者从 [github](https://github.com/ChenyangGao/p115client) 安装最新版本

```console
pip install -U git+https://github.com/ChenyangGao/p115client@main
```

## 入门介绍

### 1. 导入模块

导入模块

```python
from p115client import P115Client
```

### 2. 创建实例

#### 1. 用 cookies 创建实例

创建客户端对象，需要传入 <kbd>[cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies)</kbd>，如果不传，则需要扫码登录

```python
cookies = "UID=...; CID=...; SEID=...; KID=..."
client = P115Client(cookies)
```

如果你的 <kbd>cookies</kbd> 保存在 `~/115-cookies.txt`

```python
from pathlib import Path

client = P115Client(Path("~/115-cookies.txt").expanduser())

# 或者简便写法
client = P115Client.from_path()
```

你也可以直接扫码登录，此时要选择一个 `app`，默认为 "alipaymini"

```python
client = P115Client(app="alipaymini")
```

各种 app，可以查看

```python
from p115client.const import AVAILABLE_APPS
```

| No. | ssoent | app        | description          |
|-----|--------|------------|----------------------|
| 01  | A1     | web        | 115生活_网页端       |
| 02  | D1     | ios        | 115生活_苹果端       |
| 03  | D3     | 115ios     | 115_苹果端           |
| 04  | F1     | android    | 115生活_安卓端       |
| 05  | F3     | 115android | 115_安卓端           |
| 06  | H1     | ipad       | 115生活_苹果平板端   |
| 07  | H3     | 115ipad    | 115_苹果平板端       |
| 08  | I1     | tv         | 115生活_安卓电视端   |
| 09  | I2     | apple_tv   | 115生活_苹果电视端   |
| 10  | M1     | qandriod   | 115管理_安卓端       |
| 11  | N1     | qios       | 115管理_苹果端       |
| 12  | O1     | qipad      | 115管理_苹果平板端   |
| 13  | P1     | os_windows | 115生活_Windows端    |
| 14  | P2     | os_mac     | 115生活_macOS端      |
| 15  | P3     | os_linux   | 115生活_Linux端      |
| 16  | P7     | os_harmony | 115生活_鸿蒙电脑端   |
| 17  | R1     | wechatmini | 115生活_微信小程序端 |
| 18  | R2     | alipaymini | 115生活_支付宝小程序 |
| 19  | S1     | harmony    | 115_鸿蒙端           |
| 20  | S2     | qharmony   | 115管理_鸿蒙端       |

#### 2. 用 AppID 创建实例

如果你有一个通过申请的开放接口的应用，则可以创建开放接口的客户端实例。

你可以直接从一个 `P115Client` 实例拿到授权（自动扫码登录并授权）

```python
# 开放接口应用的 AppID，默认值 100195125
app_id = 100195125
client_open = client.login_another_open(app_id)
```

也可以直接在 `P115Client` 实例上使用开放接口，此时会使用 `P115OpenClient` 的对应方法，但名字多一个 "_open" 后缀

```python
# 此时 client.fs_files_open 相当于 client_open.fs_files
client.login_another_open(app_id, replace=True)
```

也可以用一个已经授权得到的 `refresh_token` (一次性使用)

```python
from p115client import P115OpenClient

client_open = P115OpenClient(refresh_token)
```

或者依靠手动扫码登录

```python
client_open = P115OpenClient(app_id)
```

各种 AppID，可以查看

```python
from p115client.const import OPEN_APP_IDS
```

### 3. 接口调用

> **研究**或**实验**时，我强烈推荐你使用 [`ipython`](https://ipython.readthedocs.io/en/latest/) 
> 
> ![ipython](https://life.115.com/imgload?h=fhnimg_6b1a1cd14aa24ee438307604a682a5914e1f7df6_0_0&i=1&t=0&ss=aafcc355792f43d8dd91003c237a61bac58de114&tt=1796873426 "ipython")
> 
> 或 [`xonsh`](https://xon.sh/contents.html) 
> 
> ![xonsh](https://q.115.com/imgload?r=fhnimg_6b1a1cd2b9c69f7ad0de5c5eea47d3277995495e_0_0&u=wDcjn2&s=CRGt2goKJUhscgAYVKaglQ&e=5&st=0&i=1 "xonsh")
> 
> 作为执行环境，可以交互式地执行代码和分析结果，并且我还为这两个环境添加了一些命令行工具，这同样在 [`ptipython`](https://pypi.org/project/ptipython/)、[`jupyter`](https://jupyter.org)、[`qtconsole`](https://qtconsole.readthedocs.io/en/stable/) 等用到 `ipython` 的工具中生效。

所有需要直接或间接执行 HTTP 请求的接口，都有同步和异步的调用方式

```python
# 同步调用
client.method(payload)
client.method(payload, async_=False)
```

```python
# 异步调用
await client.method(payload, async_=True)
```

还有一个 request 方法，可以在请求时，自动附上认证的 cookie 或 authorization 头部

```python
url = "https://webapi.115.com/files"
response = client.request(url=url, params={"cid": 0, "show_dir": 1}, async_=False)
```

当你需要构建自己的扩展模块，以增加一些新的 115 接口封装时，就需要用到 request 方法了

```python
from collections.abc import Coroutine
from typing import overload, Any, Literal

from p115client import P115Client

class MyCustom115Client(P115Client):

    @overload
    def foo(
        self, 
        payload: dict, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def foo(
        self, 
        payload: dict, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def foo(
        self, 
        payload: dict, 
        /, 
        async_: bool = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        api = "https://webapi.115.com/foo"
        return self.request(
            api, 
            method="GET", 
            params=payload, 
            async_=async_, 
            **request_kwargs, 
        )

    @overload
    def bar(
        self, 
        payload: dict, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def bar(
        self, 
        payload: dict, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def bar(
        self, 
        payload: dict, 
        /, 
        async_: bool = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        api = "https://webapi.115.com/bar"
        return self.request(
            api, 
            method="POST", 
            data=payload, 
            async_=async_, 
            **request_kwargs, 
        )
```

### 4. 检查响应

接口被调用后，如果返回的是 [dict](https://docs.python.org/3/library/stdtypes.html#mapping-types-dict) 类型的数据（说明原本是 [JSON](https://www.json.org)），则可以用 `p115client.check_response` 执行检查。首先会查看其中名为 "state" 的键的对应值，如果为  True、1 或不存在，则原样返回被检查的数据；否则，"state" 的对应值大概是 False 或 0，说明有问题出现，会根据实际情况抛出一个异常，都是 `p115client.P115OSError` 的实例。

```python
from p115client import check_response

# 检查同步调用
data = check_response(client.method(payload))

# 检查异步调用
data = check_response(await client.method(payload, async_=True))
# 或者
data = await check_response(client.method(payload, async_=True))
```

### 5. 辅助工具

一些进一步的封装工具可能是必要的，特别是能整合 web、app 和 open 接口的通用版本，以及在若干次试验后，配置出的最有效、最能规避风控的组合。

[https://p115client.readthedocs.io/en/latest/reference/tool/](https://p115client.readthedocs.io/en/latest/reference/tool/)

```python
from p115client import tool
```

### 6. 实用案例

我还写了几篇文章，介绍了 <kbd>p115client</kbd> 的一些实践案例。

[https://p115client.readthedocs.io/en/latest/example/](https://p115client.readthedocs.io/en/latest/example/)

这些文章的内容，也可能随着版本的更新而变得错误，请自行验证判断。

## 其它资源

- 如果你需要更详细的文档，特别是关于各种接口的信息，可以阅读

    [https://p115client.readthedocs.io/en/latest/](https://p115client.readthedocs.io/en/latest/)

- 如果你想要获得此项目的衍生模块，可以访问

    [p115client/modules](https://github.com/ChenyangGao/p115client/tree/main/modules)
