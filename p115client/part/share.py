#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115ShareList"]
__doc__ = "这个模块提供了【分享列表】的封装类"

from collections.abc import AsyncIterator, Coroutine, Iterable, Iterator
from os import PathLike
from typing import overload, Any, Literal

from iterutils import collect, run_gen_step, run_gen_step_iter, YieldFrom
from undefined import undefined

from ..client import check_response, P115Client
from ..fs import P115Path, P115ShareFileSystem


List = list


class P115ShareList:
    "自己的分享列表"
    client: P115Client

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client, 
    ):
        if isinstance(client, (str, PathLike)):
            client = P115Client(client)
        self.client = client

    def __contains__(self, code_or_id: int | str, /) -> bool:
        return self.has(code_or_id)

    def __delitem__(self, codes: str | Iterable[str], /):
        return self.remove(codes)

    def __getitem__(self, code_or_id: int | str, /) -> dict:
        return self.get(code_or_id)

    def __setitem__(self, codes: str | Iterable[str], payload: dict, /) -> dict:
        return self.edit(codes, payload)

    def __aiter__(self, /) -> AsyncIterator[dict]:
        return self.iter(async_=True)

    def __iter__(self, /) -> Iterator[dict]:
        return self.iter()

    def __len__(self, /) -> int:
        return self.get_length()

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"<{cls.__module__}.{cls.__qualname__}(client={self.client!r}) at {hex(id(self))}>"

    @property
    def receive_path(self, /) -> P115Path:
        return self.get_receive_path()

    @overload
    def activate(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def activate(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def activate(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """激活分享
        """
        return self.client.share_activate(
            codes, 
            async_=async_, 
            **request_kwargs, 
        )

    @overload
    def add(
        self, 
        file_ids: int | str | Iterable[int | str], 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def add(
        self, 
        file_ids: int | str | Iterable[int | str], 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def add(
        self, 
        file_ids: int | str | Iterable[int | str], 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """创建分享链接

        :param file_ids: 一组文件或目录 id，有多个时用逗号 "," 隔开或者传入可迭代
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 接口响应
        """
        return check_response(self.client.share_send(
            file_ids, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def cancel(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def cancel(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def cancel(
        self, 
        codes: str | Iterable[str], 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """取消分享
        """
        return self.edit(
            codes, 
            {"action": "cancel"}, 
            async_=async_, 
            **request_kwargs, 
        )

    @overload
    def cancel_all(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def cancel_all(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def cancel_all(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """取消所有分享
        """
        def gen_step():
            return self.cancel(
                (item["share_code"] for item in (
                    yield self.list(async_=async_, **request_kwargs)
                )), 
                async_=async_, 
                **request_kwargs, 
            )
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
        """清空所有分享
        """
        def gen_step():
            return self.remove(
                (item["share_code"] for item in (
                    yield self.list(
                        show_cancel_share=1, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                )), 
                async_=async_, 
                **request_kwargs, 
            )
        return run_gen_step(gen_step, async_)

    @overload
    def code_of(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> str:
        ...
    @overload
    def code_of(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, str]:
        ...
    def code_of(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> str | Coroutine[Any, Any, str]:
        """获取 id 对应的分享码
        """
        def gen_step():
            nonlocal code_or_id
            if isinstance(code_or_id, str):
                try:
                    code_or_id = int(code_or_id)
                except ValueError:
                    return code_or_id
            return (yield self.get(
                code_or_id, 
                async_=async_, 
                **request_kwargs, 
            ))["share_code"]
        return run_gen_step(gen_step, async_)

    @overload
    def edit(
        self, 
        codes: str | Iterable[str], 
        /, 
        payload: dict, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def edit(
        self, 
        codes: str | Iterable[str], 
        /, 
        payload: dict, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def edit(
        self, 
        codes: str | Iterable[str], 
        /, 
        payload: dict, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用分享码或 id 查询并更新分享信息
        """
        if not isinstance(codes, str):
            share_code = ",".join(codes)
        return check_response(self.client.share_update(
            {"share_code": share_code, **payload}, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get(
        self, 
        code_or_id: int | str, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get(
        self, 
        code_or_id: int | str, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get(
        self, 
        code_or_id: int | str, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用分享码或 id 查询分享信息
        """
        def gen_step():
            nonlocal code_or_id
            if isinstance(code_or_id, str):
                try:
                    int(code_or_id)
                except ValueError:
                    resp = yield self.client.share_info(
                        code_or_id, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    if resp["state"]:
                        return resp["data"]
                    elif resp.get("errno") == 4100010:
                        raise LookupError(f"no such share_code: {code_or_id!r}") from None
                    else:
                        check_response(resp)
            snap_id = str(code_or_id)
            if async_:
                ret = yield anext(
                    (item async for item in self if item["snap_id"] == snap_id), 
                    undefined, 
                )
            else:
                ret = next(
                    (item for item in self if item["snap_id"] == snap_id), 
                    undefined, 
                )
            if ret is undefined:
                raise LookupError(f"no such snap_id: {snap_id}")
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
        """共有多少个分享
        """
        def gen_step():
            resp = yield self.client.share_list(
                {"limit": 1}, 
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["count"]
        return run_gen_step(gen_step, async_)

    @overload
    def get_receive_path(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> P115Path:
        ...
    @overload
    def get_receive_path(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, P115Path]:
        ...
    def get_receive_path(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> P115Path | Coroutine[Any, Any, P115Path]:
        return self.client.fs.as_path("/我的接收", async_=async_, **request_kwargs)

    @overload
    def has(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> bool:
        ...
    @overload
    def has(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, bool]:
        ...
    def has(
        self, 
        code_or_id: int | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> bool | Coroutine[Any, Any, bool]:
        """用 id 或分享码查询分享是否存在
        """
        def gen_step():
            try:
                yield self.get(code_or_id, async_=async_, **request_kwargs)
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
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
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
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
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
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """迭代获取分享信息
        """
        if start < 0:
            start = 0
        if page_size <= 0:
            page_size = 1150
        def gen_step():
            share_list = self.client.share_list
            payload: dict = {
                "offset": start, 
                "limit": page_size, 
                "order": order, 
                "asc": asc, 
                "show_cancel_share": int(show_cancel_share), 
                "share_state": share_state, 
            }
            count = -1
            while True:
                resp = yield share_list(
                    payload, 
                    async_=async_, 
                    **request_kwargs, 
                )
                check_response(resp)
                if count == -1:
                    count = resp["count"]
                    if not count:
                        break
                elif count != resp["count"]:
                    raise RuntimeError("detected count changes during iteration")
                yield YieldFrom(resp["list"])
                if len(resp["list"]) < page_size:
                    break
                payload["offset"] += len(resp["list"])
        return run_gen_step_iter(gen_step, async_)

    @overload
    def list(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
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
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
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
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """获取分享信息列表
        """
        def gen_step():
            if limit <= 0:
                return collect(self.iter(
                    start, 
                    order=order, 
                    asc=asc, 
                    show_cancel_share=show_cancel_share, 
                    share_state=share_state, 
                    async_=async_, 
                    **request_kwargs, 
                ))
            resp = yield self.client.share_list(
                {
                    "offset": start, 
                    "limit": limit, 
                    "order": order, 
                    "asc": asc, 
                    "show_cancel_share": show_cancel_share, 
                    "share_state": share_state, 
                }, 
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["list"]
        return run_gen_step(gen_step, async_)

    @overload
    def list_fs(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[P115ShareFileSystem]:
        ...
    @overload
    def list_fs(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[P115ShareFileSystem]]:
        ...
    def list_fs(
        self, 
        /, 
        start: int = 0, 
        limit: int = 0, 
        order: str = "", 
        asc: Literal["", 0, 1] = "", 
        show_cancel_share: Literal[0, 1] | bool = 0, 
        share_state: Literal[0, 1] = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[P115ShareFileSystem] | Coroutine[Any, Any, List[P115ShareFileSystem]]:
        """获取分享信息所对应的文件系统对象列表
        """
        def gen_step():
            ls = yield self.list(
                start, 
                limit, 
                order=order, 
                asc=asc, 
                show_cancel_share=show_cancel_share, 
                share_state=share_state, 
                async_=async_, 
                **request_kwargs, 
            )
            client = self.client
            return [P115ShareFileSystem(
                client, 
                info["share_code"], 
                info["receive_code"], 
            ) for info in ls]
        return run_gen_step(gen_step, async_)

    @overload
    def remove(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def remove(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def remove(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """删除分享
        """
        return self.edit(
            codes, 
            {"action": "delete"}, 
            async_=async_, 
            **request_kwargs, 
        )

    @overload
    def reshare(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def reshare(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def reshare(
        self, 
        codes: str | Iterable[str], 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """续期分享
        """
        return check_response(self.client.share_reshare(
            codes, 
            async_=async_, 
            **request_kwargs, 
        ))

    det = remove
    set = edit

