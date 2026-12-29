#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115Recyclebin"]
__doc__ = "这个模块提供了【回收站】的封装类"

from collections.abc import AsyncIterator, Coroutine, Iterable, Iterator
from os import PathLike
from typing import overload, Any, Literal

from iterutils import collect, run_gen_step, run_gen_step_iter, YieldFrom

from ..client import check_response, P115Client
from ..tool import iterdir


List = list


class P115Recyclebin:
    "回收站"
    client: P115Client
    password: str

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client, 
        password: str = "", 
    ):
        if isinstance(client, (str, PathLike)):
            client = P115Client(client)
        self.client = client
        self.password = password

    def __contains__(self, id: int | str, /) -> bool:
        return self.has(id)

    def __delitem__(self, id: int | str, /):
        return self.remove(id)

    def __getitem__(self, id: int | str, /) -> dict:
        return self.get(id)

    def __aiter__(self, /) -> AsyncIterator[dict]:
        return self.iter(async_=True)

    def __iter__(self, /) -> Iterator[dict]:
        return self.iter()

    def __len__(self, /) -> int:
        return self.get_length()

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"<{cls.__module__}.{cls.__qualname__}(client={self.client!r}) at {hex(id(self))}>"

    @overload
    def clear(
        self, 
        /, 
        password: str = "", 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def clear(
        self, 
        /, 
        password: str = "", 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def clear(
        self, 
        /, 
        password: str = "", 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """清空回收站
        """
        return check_response(self.client.recyclebin_clean(
            {"password": password or self.password}, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get(
        self, 
        id: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get(
        self, 
        id: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get(
        self, 
        id: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用 id 查询回收站中的文件信息
        """
        def gen_step():
            resp = yield self.client.recyclebin_info(id, async_=async_, **request_kwargs)
            if resp["state"]:
                data = resp["data"]
                data["id"] = id
                return data
            elif resp.get("errno") == 980006:
                raise LookupError(f"no such id: {id!r}")
            else:
                check_response(resp)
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
        """计算回收站中的文件和文件夹数（不含文件夹内的递归计算）
        """
        def gen_step():
            resp = yield self.client.recyclebin_list(
                {"limit": 1}, 
                async_=async_, 
                **request_kwargs, 
            )
            return int(check_response(resp)["count"])
        return run_gen_step(gen_step, async_)

    @overload
    def has(
        self, 
        id: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> bool:
        ...
    @overload
    def has(
        self, 
        id: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, bool]:
        ...
    def has(
        self, 
        id: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> bool | Coroutine[Any, Any, bool]:
        """用 id 查询文件是否存在
        """
        def gen_step():
            try:
                yield self.get(id, async_=async_, **request_kwargs)
                return True
            except LookupError:
                return False
        return run_gen_step(gen_step, async_)

    @overload
    def iter(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 1150, 
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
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
        page_size: int = 1150, 
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> AsyncIterator[dict]:
        ...
    def iter(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 1150, 
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """迭代获取回收站的文件信息
        """
        if start < 0:
            start = 0
        if page_size <= 0:
            page_size = 1150
        def gen_step():
            recyclebin_list = self.client.recyclebin_list
            payload: dict = {"offset": start, "limit": page_size, "o": order, "asc": asc}
            count = -1
            while True:
                resp = yield recyclebin_list(
                    payload, 
                    async_=async_, 
                    **request_kwargs, 
                )
                resp = check_response(resp)
                if resp["offset"] != payload["offset"]:
                    return
                if count == -1:
                    count = int(resp["count"])
                    if not count:
                        break
                elif count != int(resp["count"]):
                    raise RuntimeError("detected count changes during iteration")
                yield YieldFrom(resp["data"])
                if len(resp["data"]) < resp["page_size"]:
                    return
                payload["offset"] += len(resp["data"])
        return run_gen_step_iter(gen_step, async_)

    @overload
    def iter_aid_7(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 1150, 
        order: str = "user_utime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> Iterator[dict]:
        ...
    @overload
    def iter_aid_7(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 1150, 
        order: str = "user_utime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> AsyncIterator[dict]:
        ...
    def iter_aid_7(
        self, 
        /, 
        start: int = 0, 
        page_size: int = 1150, 
        order: str = "user_utime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """迭代获取回收站的文件信息，用 "https://webapi.115.com/files" 接口

        .. caution::
            可能包含一些虽然在回收站，但没有回收站 id 的条目，可能是被直接上传到回收站的
        """
        if start < 0:
            start = 0
        if page_size <= 0:
            page_size = 1150
        def gen_step():
            yield YieldFrom(iterdir(
                self.client, 
                start=start, 
                page_size=page_size, 
                order=order, 
                asc=asc, 
                payload={"aid": 7}, 
                async_=async_, 
                **request_kwargs, 
            ))
        return run_gen_step_iter(gen_step, async_)

    @overload
    def list(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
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
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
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
        order: Literal["", "dtime", "file_size"] = "dtime", 
        asc: Literal["", 0, 1] | bool = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """获取回收站的文件信息列表
        """
        def gen_step():
            if limit <= 0:
                return collect(self.iter(start, async_=async_, **request_kwargs))
            resp = yield self.client.recyclebin_list(
                {"offset": max(0, start), "limit": limit, "o": order, "asc": asc}, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            if resp["offset"] != start:
                return []
            return resp["data"]
        return run_gen_step(gen_step, async_)

    @overload
    def list_with_attr(
        self, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[dict]:
        ...
    @overload
    def list_with_attr(
        self, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[dict]]:
        ...
    def list_with_attr(
        self, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """获取回收站的文件信息列表，包含字段 "attr"，是其在网盘中的信息
        """
        def gen_step():
            rcflist = yield self.list(async_=async_, **request_kwargs)
            if rcflist:
                flist = yield collect(iterdir(
                    self.client, 
                    order="user_utime", 
                    asc=0, 
                    payload={"aid": 7}, 
                    async_=async_, 
                    **request_kwargs, 
                ))
                d_dir: dict = {}
                d_file: dict = {}
                for attr in flist:
                    name = attr["name"]
                    if attr["is_dir"]:
                        d = d_dir
                        key = name
                    else:
                        d = d_file
                        key = name, attr["size"]
                    if key in d:
                        d[key].append(attr)
                    else:
                        d[key] = [attr]
                for info in rcflist:
                    name = info["file_name"]
                    is_dir = info["type"] == "2"
                    if is_dir:
                        d = d_dir
                        key = name
                    else:
                        d = d_file
                        key = name, int(info["file_size"])
                    ls = d[key]
                    if len(ls) > 1:
                        info2: dict = yield self.get(
                            info["id"], 
                            async_=async_, 
                            **request_kwargs, 
                        )
                        info.update(info)
                        comp = int(info2["ptime"]), int(info2["utime"])
                        for attr in ls:
                            if (attr["ctime"], attr["mtime"]) == comp:
                                info["attr"] = attr
                                ls.remove(attr)
                                break
                    else:
                        info["attr"] = ls[0]
                        d.pop(key)
            return rcflist
        return run_gen_step(gen_step, async_)

    @overload
    def remove(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        password: str = "", 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def remove(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        password: str = "", 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def remove(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        password: str = "", 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """从回收站删除文件（即永久删除）
        """
        if isinstance(ids, (int, str)):
            payload = {"rid[0]": ids}
        else:
            payload = {f"rid[{i}]": id for i, id in enumerate(ids)}
        payload["password"] = password or self.password
        return check_response(self.client.recyclebin_clean(
            payload, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def revert(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def revert(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def revert(
        self, 
        ids: int | str | Iterable[int | str], 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """恢复已删除文件
        """
        if isinstance(ids, (int, str)):
            payload = {"rid[0]": ids}
        else:
            payload = {f"rid[{i}]": id for i, id in enumerate(ids)}
        return check_response(self.client.recyclebin_revert(
            payload, 
            async_=async_, 
            **request_kwargs, 
        ))

    det = remove
    rev = revert

