#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115LabelList"]
__doc__ = "这个模块提供了【标签】的封装类"

from collections.abc import AsyncIterator, Coroutine, Iterator
from operator import itemgetter
from os import PathLike
from typing import overload, Any, Literal

from asynctools import async_collect
from iterutils import run_gen_step, run_gen_step_iter, YieldFrom
from undefined import undefined

from ..client import check_response, P115Client
from ..tool import iterdir


List = list


class P115LabelList:
    "标签列表"
    client: P115Client

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client, 
    ):
        if isinstance(client, (str, PathLike)):
            client = P115Client(client)
        self.client = client

    def __contains__(self, id_or_name: int | str, /) -> bool:
        return self.has(id_or_name)

    def __delitem__(self, id_or_name: int | str, /):
        self.remove(id_or_name)

    def __getitem__(self, id_or_name: int | str, /) -> dict:
        return self.get(id_or_name)

    def __setitem__(self, id_or_name: int | str, value: str | dict, /):
        self.edit(id_or_name, value)

    def __aiter__(self, /) -> AsyncIterator[dict]:
        return self.iter(async_=True)

    def __iter__(self, /) -> Iterator[dict]:
        return self.iter()

    def __len__(self, /) -> int:
        "计算共有多少个标签"
        return self.get_length()

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"<{cls.__module__}.{cls.__qualname__}(client={self.client!r}) at {hex(id(self))}>"

    @overload
    def add(
        self, 
        label: str, 
        /, 
        *labels: str, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[dict]:
        ...
    @overload
    def add(
        self, 
        label: str, 
        /, 
        *labels: str, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[dict]]:
        ...
    def add(
        self, 
        label: str, 
        /, 
        *labels: str, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """添加（若干个）标签，格式是 "{label_name}" 或 "{label_name}\x07{color}"，例如 "tag\x07#FF0000"
        """
        def gen_step():
            resp = yield self.client.fs_label_add(
                [label, *labels], 
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["data"]
        return run_gen_step(gen_step, async_)

    @overload
    def clear(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def clear(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def clear(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """清空标签列表
        """
        def gen_step():
            if async_:
                ids = ",".join((yield async_collect(
                    (item["id"] async for item in self), 
                )))
            else:
                ids = ",".join(item["id"] for item in self)
            return self.client.fs_label_del(
                ids, 
                async_=async_, 
                **request_kwargs, 
            )
        return run_gen_step(gen_step, async_)

    @overload
    def edit(
        self, 
        id_or_name: int | str, 
        /, 
        value: str | dict, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def edit(
        self, 
        id_or_name: int | str, 
        /, 
        value: str | dict, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def edit(
        self, 
        id_or_name: int | str, 
        /, 
        value: str | dict, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用名称或 id 查询并编辑标签，如果 value 是 str，则视为修改标签的名称，否则视为 payload

        payload:
            - name: str = <default>  # 标签名
            - color: str = <default> # 标签颜色，支持 css 颜色语法
            - sort: int = <default>  # 序号
        """
        def gen_step():
            id = yield self.id_of(
                id_or_name, 
                async_=async_, 
                **request_kwargs, 
            )
            if isinstance(value, str):
                payload = {"id": id, "name": value}
            else:
                payload = {**value, "id": id}
            return self.client.fs_label_edit(
                payload, 
                async_=async_, 
                **request_kwargs, 
            )
        return run_gen_step(gen_step, async_)

    @overload
    def get(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用名称或 id 查询标签信息
        """
        def gen_step():
            if isinstance(id_or_name, int):
                getval = itemgetter("id")
                val = str(id_or_name)
                it: Any = self.iter(async_=async_, **request_kwargs)
            else:
                getval = itemgetter("name")
                val = id_or_name
                it = self.iter(keyword=val, async_=async_, **request_kwargs)
            if async_:
                ret = yield anext(
                    (item async for item in it if getval(item) == val), 
                    undefined, 
                )
            else:
                ret = next(
                    (item for item in it if getval(item) == val), 
                    undefined, 
                )
            if ret is undefined:
                raise LookupError(f"no such item: {id_or_name!r}")
            return ret
        return run_gen_step(gen_step, async_)

    @overload
    def get_length(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> int:
        ...
    @overload
    def get_length(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, int]:
        ...
    def get_length(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> int | Coroutine[Any, Any, int]:
        """获取标签总数
        """
        def gen_step():
            resp = yield self.client.fs_label_list(
                {"limit": 1}, 
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["data"]["total"]
        return run_gen_step(gen_step, async_)

    @overload
    def has(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> bool:
        ...
    @overload
    def has(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, bool]:
        ...
    def has(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> bool | Coroutine[Any, Any, bool]:
        """用名称或 id 查询标签是否存在
        """
        def gen_step():
            if isinstance(id_or_name, int):
                resp = yield self.client.fs_label_edit(
                    {"id": id_or_name}, 
                    async_=async_, 
                    **request_kwargs, 
                )
                return resp.get("code") != 21005
            else:
                try:
                    yield self.get(id_or_name, async_=async_, **request_kwargs)
                    return True
                except LookupError:
                    return False
        return run_gen_step(gen_step, async_)

    @overload
    def id_of(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> int:
        ...
    @overload
    def id_of(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, int]:
        ...
    def id_of(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> int | Coroutine[Any, Any, int]:
        "获取名称对应的 id"
        def gen_step():
            if isinstance(id_or_name, int):
                return id_or_name
            item = yield self.get(
                id_or_name, 
                async_=async_, 
                **request_kwargs, 
            )
            return int(item["id"])
        return run_gen_step(gen_step, async_)

    @overload
    def iter(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 11500, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        count_file: bool = False, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> Iterator[dict]:
        ...
    @overload
    def iter(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 11500, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        count_file: bool = False, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> AsyncIterator[dict]:
        ...
    def iter(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 11500, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        count_file: bool = False, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """迭代获取标签信息

        :param offset: 索引偏移，从 0 开始
        :param page_size: 一页大小
        :param keyword: 搜索关键词
        :param sort: 排序字段:

            - "name": 名称
            - "create_time": 创建时间
            - "update_time": 更新时间

        :param order: 排序顺序："asc"(升序), "desc"(降序)
        :param count_file: 是否统计关联的文件和目录总数
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 迭代器
        """
        if start < 0:
            start = 0
        if page_size <= 0:
            page_size = 11500
        def gen_step():
            label_list = self.client.fs_label_list
            payload: dict = {
                "offset": start, 
                "limit": page_size, 
                "keyword": keyword, 
                "sort": sort, 
                "order": order, 
                "count_file": int(count_file), 
            }
            count = -1
            while True:
                resp = yield label_list(
                    payload, 
                    async_=async_, 
                    **request_kwargs, 
                )
                check_response(resp)
                total = resp["data"]["total"]
                if count < 0:
                    count = total
                elif count != total:
                    raise RuntimeError("detected count changes during iteration")
                yield YieldFrom(resp["data"]["list"])
                if len(resp["data"]["list"]) < page_size:
                    break
                payload["offset"] += page_size
        return run_gen_step_iter(gen_step, async_)

    @overload
    def iterdir(
        self, 
        id_or_name: int | str, 
        /, 
        page_size: int = 0, 
        first_page_size: int = 0, 
        start: int = 0, 
        suffix: str = "", 
        type: int = 99, 
        order: Literal["", "file_name", "file_size", "file_type", "user_utime", "user_ptime", "user_otime"] = "", 
        asc: Literal[0, 1] | bool = 1, 
        min_size: int = 0, 
        max_size: int = 0, 
        show_dir: Literal[0, 1] | bool = 1, 
        cur: Literal[0, 1] | bool = 1, 
        fc_mix: Literal[0, 1] | bool = 1, 
        star: Literal[0, 1] | bool = 0, 
        cooldown: None | float = None, 
        max_workers: None | int = 0, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> Iterator[dict]:
        ...
    @overload
    def iterdir(
        self, 
        id_or_name: int | str, 
        /, 
        page_size: int = 0, 
        first_page_size: int = 0, 
        start: int = 0, 
        suffix: str = "", 
        type: int = 99, 
        order: Literal["", "file_name", "file_size", "file_type", "user_utime", "user_ptime", "user_otime"] = "", 
        asc: Literal[0, 1] | bool = 1, 
        min_size: int = 0, 
        max_size: int = 0, 
        show_dir: Literal[0, 1] | bool = 1, 
        cur: Literal[0, 1] | bool = 1, 
        fc_mix: Literal[0, 1] | bool = 1, 
        star: Literal[0, 1] | bool = 0, 
        cooldown: None | float = None, 
        max_workers: None | int = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> AsyncIterator[dict]:
        ...
    def iterdir(
        self, 
        id_or_name: int | str, 
        /, 
        page_size: int = 0, 
        first_page_size: int = 0, 
        start: int = 0, 
        suffix: str = "", 
        type: int = 99, 
        order: Literal["", "file_name", "file_size", "file_type", "user_utime", "user_ptime", "user_otime"] = "", 
        asc: Literal[0, 1] | bool = 1, 
        min_size: int = 0, 
        max_size: int = 0, 
        show_dir: Literal[0, 1] | bool = 1, 
        cur: Literal[0, 1] | bool = 1, 
        fc_mix: Literal[0, 1] | bool = 1, 
        star: Literal[0, 1] | bool = 0, 
        cooldown: None | float = None, 
        max_workers: None | int = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """用名字或 id 罗列打上此标签的文件，返回迭代器

        :param id_or_name: 标签 id 或者 name
        :param page_size: 分页大小
        :param first_page_size: 首次拉取的分页大小，如果 <= 0，则和 `page_size` 相同
        :param start: 开始索引，从 0 开始
        :param suffix: 后缀名（优先级高于 type）
        :param type: 文件类型

            - 1: 文档
            - 2: 图片
            - 3: 音频
            - 4: 视频
            - 5: 压缩包
            - 6: 应用
            - 7: 书籍
            - 99: 所有文件

        :param order: 排序

            - "file_name": 文件名
            - "file_size": 文件大小
            - "file_type": 文件种类
            - "user_utime": 修改时间
            - "user_ptime": 创建时间
            - "user_otime": 上一次打开时间

        :param asc: 升序排列。0: 否，1: 是
        :param min_size: 最小的文件大小
        :param max_size: 最大的文件大小（含），0 表示不限
        :param show_dir: 展示文件夹。0: 否，1: 是
        :param cur: 是否当前目录
        :param fc_mix: 文件夹置顶。0: 文件夹在文件之前，1: 文件和文件夹混合并按指定排序
        :param star: 是否星标
        :param cooldown: 冷却时间，单位为秒。如果为 None，则用默认值（非并发时为 0，并发时为 1/2）
        :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 迭代器
        """
        def gen_step():
            label_id = yield self.id_of(
                id_or_name, 
                async_=async_, 
                **request_kwargs, 
            )
            yield YieldFrom(iterdir(
                label_id=label_id, 
                page_size=page_size, 
                first_page_size=first_page_size, 
                start=start,  
                suffix=suffix, 
                type=type, 
                order=order, 
                asc=asc, 
                min_size=min_size, 
                max_size=max_size, 
                show_dir=show_dir, 
                cur=cur, 
                fc_mix=fc_mix, 
                star=star, 
                cooldown=cooldown, 
                max_workers=max_workers, 
                async_=async_, # type: ignore
                **request_kwargs, 
            ))
        return run_gen_step_iter(gen_step, async_)

    @overload
    def list(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[dict]:
        ...
    @overload
    def list(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[dict]]:
        ...
    def list(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        keyword: str = "", 
        sort: Literal["", "name", "create_time", "update_time"] = "", 
        order: Literal["", "asc", "desc"] = "", 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """获取标签信息列表

        :param start: 索引偏移，从 0 开始
        :param limit: 返回数据条数，如果小于等于 0，则不限
        :param keyword: 搜索关键词
        :param sort: 排序字段:

            - 名称: "name"
            - 创建时间: "create_time"
            - 更新时间: "update_time"

        :param order: 排序顺序："asc"(升序), "desc"(降序)
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 标签信息列表
        """
        def gen_step():
            if limit <= 0:
                if async_:
                    return (yield async_collect(
                        self.iter(
                            start, 
                            keyword=keyword, 
                            sort=sort, 
                            order=order, 
                            async_=True, 
                            **request_kwargs, 
                        ), 
                    ))
                else:
                    return list(self.iter(
                        start, 
                        keyword=keyword, 
                        sort=sort, 
                        order=order, 
                        **request_kwargs, 
                    ))
            resp = yield self.client.fs_label_list(
                {
                    "offset": max(0, start), 
                    "limit": limit, 
                    "keyword": keyword, 
                    "sort": sort, 
                    "order": order, 
                }, 
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["data"]["list"]
        return run_gen_step(gen_step, async_)

    @overload
    def remove(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def remove(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def remove(
        self, 
        id_or_name: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用名字或 id 查询并删除标签"
        """
        def gen_step():
            id = yield self.id_of(
                id_or_name, 
                async_=async_, 
                **request_kwargs, 
            )
            return self.client.fs_label_del(
                id, 
                async_=async_, 
                **request_kwargs, 
            )
        return run_gen_step(gen_step, async_)

    det = remove
    set = edit

