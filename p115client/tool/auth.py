#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["open_deauth", "open_app_check", "open_app_name", "pass_captcha"]
__doc__ = "这个模块提供了一些和账号状况有关的函数"

from collections import defaultdict
from collections.abc import Awaitable, Callable, Coroutine
from inspect import isawaitable
from os import PathLike
from typing import cast, overload, Any, Literal

from iterutils import run_gen_step

from ..client import check_response, P115Client, P115OpenClient


@overload
def open_deauth(
    client: str | PathLike | P115Client, 
    predicate: None | Callable = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> None:
    ...
@overload
def open_deauth(
    client: str | PathLike | P115Client, 
    predicate: None | Callable = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, None]:
    ...
def open_deauth(
    client: str | PathLike | P115Client, 
    predicate: None | Callable = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> None | Coroutine[Any, Any, None]:
    """批量解绑开放应用

    :param client: 115 客户端或 cookies
    :param predicate: 筛选条件
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        resp = yield client.login_open_auth_list(
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        for info in filter(predicate, resp["data"]):
            yield client.login_open_deauth(
                info["auth_id"], 
                async_=async_, 
                **request_kwargs, 
            )
    return run_gen_step(gen_step, async_)


@overload
def open_app_check(
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> bool:
    ...
@overload
def open_app_check(
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, bool]:
    ...
def open_app_check(
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> bool | Coroutine[Any, Any, bool]:
    """检查 open 平台的某个 ``app_id`` 是否可用

    :param app_id: AppID （也叫 `client_id`）
    :param base_url: 接口的基地址
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 是否可用
    """
    def gen_step():
        if app_id < 0 or app_id % 2 == 0:
            return False
        resp = yield P115OpenClient.login_qrcode_token_open(
            app_id, 
            base_url=base_url, 
            async_=async_, 
            **request_kwargs, 
        )
        return bool(resp["state"])
    return run_gen_step(gen_step, async_)


@overload
def open_app_name(
    client: str | PathLike | P115Client, 
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> None | str:
    ...
@overload
def open_app_name(
    client: str | PathLike | P115Client, 
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, None | str]:
    ...
def open_app_name(
    client: str | PathLike | P115Client, 
    app_id: int, 
    base_url: str = "https://hnqrcodeapi.115.com", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> None | str | Coroutine[Any, Any, None | str]:
    """获取 open 平台的某个 ``app_id`` 对应的名字

    :param client: 115 客户端或 cookies
    :param app_id: AppID （也叫 `client_id`）
    :param base_url: 接口的基地址
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 名字，如果为 None，说明此应用不可用
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        if app_id < 0 or app_id % 2 == 0:
            return None
        resp = yield P115OpenClient.login_qrcode_token_open(
            app_id, 
            base_url=base_url, 
            async_=async_, 
            **request_kwargs, 
        )
        if not resp["state"]:
            return None
        resp = yield client.login_qrcode_scan(
            resp["data"]["uid"], 
            base_url=base_url, 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        # NOTE: 后缀是 "已经过115生活认证"，长度为 10
        return resp["data"]["tip_txt"][:-10].removeprefix("\ufeff")
    return run_gen_step(gen_step, async_)


@overload
def pass_captcha(
    client: str | PathLike | P115Client, 
    ocr: Callable[[bytes], str], 
    n_hits: int = 3, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> bool:
    ...
@overload
def pass_captcha(
    client: str | PathLike | P115Client, 
    ocr: Callable[[bytes], str] | Callable[[bytes], Awaitable[str]], 
    n_hits: int = 3, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, bool]:
    ...
def pass_captcha(
    client: str | PathLike | P115Client, 
    ocr: Callable[[bytes], str] | Callable[[bytes], Awaitable[str]], 
    n_hits: int = 3, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> bool | Coroutine[Any, Any, bool]:
    """自动通过图片验证码

    .. note::
        115 的图片验证码包含 4 个中文字，然后要求你从 10 张单个中文字的图片中按顺序挑出 4 张作为识别结果

    .. attention::
        请尽量使用一个准确率较高的识别模型，不然反复失败，会非常耗时

    :param client: 115 客户端或 cookies
    :param ocr: 识别验证码图片，输入图片的二进制数据，输出识别的字符串
    :param n_hits: 单个中文字图片的识别命中次数，每次获取图片，文字都会有所变化，只要多次识别都是同一个结果率先达到 `n_hits` 次，就认为这张图片就是这个字
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 是否识别成功

    你可以反复尝试，直到成功

    .. code:: python

        # NOTE: 你可以使用任何文字识别程序或者 AI
        from ddddocr import DdddOcr
        ocr = DdddOcr(show_ad=False).classification

        while not pass_captcha(client, ocr=ocr):
            print("失败重试 ...")

    通常，你需要先检测是否触发了验证码拦截

    .. code:: python

        # NOTE: 这里，只是测试获取下载链接时是否会触发验证码
        resp = client.download_url_web("a")
        if not resp["state"] and resp.get("code") == 911:
            print("😨 发现验证码，尝试识别！")
            if pass_captcha(client, ocr=ocr):
                print("😂 通过")
            else:
                print("😭 失败")
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if n_hits <= 0:
        n_hits = 1
    def gen_step():
        captcha: str | Awaitable[str] = ""
        for _ in range(n_hits):
            image = yield client.captcha_code(async_=async_, **request_kwargs)
            captcha = ocr(image)
            if async_ and isawaitable(captcha):
                captcha = yield captcha
            captcha = cast(str, captcha)
            if len(captcha) == 4 and all("\u4E00" <= char <= "\u9FFF" for char in captcha):
                break
        captcha = cast(str, captcha)
        if not captcha:
            return False
        ls = ["", "", "", ""]
        for i in range(10):
            d: defaultdict[str, int] = defaultdict(int)
            while True:
                image = yield client.captcha_single(i, async_=async_, **request_kwargs)
                if not image:
                    return False
                char = ocr(image)
                if async_ and isawaitable(char):
                    char = yield char
                char = cast(str, char)
                if len(char) == 1 and "\u4E00" <= char <= "\u9FFF":
                    d[char] += 1
                    if d[char] >= n_hits:
                        if (j := captcha.find(char)) >= 0:
                            ls[j] = str(i)
                        break
            n = ls.count("")
            if not n:
                break
            elif n > 9 - i:
                return False
        code = "".join(ls)
        resp = yield client.captcha_verify(code, async_=async_, **request_kwargs)
        return resp["state"]
    return run_gen_step(gen_step, async_)

