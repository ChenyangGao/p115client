#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115Clouddownload", "P115ClouddownloadClearEnum"]
__doc__ = "这个模块提供了【云下载】的封装类"

from asyncio import run
from base64 import b32decode
from collections.abc import AsyncIterator, Callable, Coroutine, Iterable, Iterator, Mapping
from enum import Enum
from hashlib import sha1
from os import PathLike
from typing import cast, overload, Any, Literal, Self

from errno2 import errno
from iterutils import collect, run_gen_step, run_gen_step_iter, YieldFrom
from p115pickcode import is_valid_pickcode, to_id

from ..client import check_response, P115Client
from ..exception import throw
from ..fs import P115Path
from ..tool import get_pic_url, get_url, get_attr
from ..util import is_valid_id, is_valid_sha1, load_final_image


List = list


class P115ClouddownloadClearEnum(Enum):
    completed = 0
    all = 1
    failed = 2
    downloading = 3
    completed_and_files = 4
    failed_and_files = 5

    @classmethod
    def of(cls, val, /) -> Self:
        if isinstance(val, cls):
            return val
        try:
            if isinstance(val, str):
                return cls[val]
        except KeyError:
            pass
        return cls(val)


class P115Clouddownload:
    "离线任务列表"
    client: P115Client

    def __init__(
        self, 
        /, 
        client: str | PathLike | P115Client, 
    ):
        if isinstance(client, (str, PathLike)):
            client = P115Client(client)
        self.client = client

    def __contains__(self, info_hash: str | Mapping, /) -> bool:
        return self.has(info_hash)

    def __delitem__(self, info_hash: str | Mapping, /):
        return self.remove(info_hash)

    def __getitem__(self, info_hash: str | Mapping, /) -> dict:
        return self.get(info_hash)

    def __aiter__(self, /) -> AsyncIterator[dict]:
        return self.iter(async_=True)

    def __iter__(self, /) -> Iterator[dict]:
        return self.iter()

    def __len__(self, /) -> int:
        return self.count_total

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"<{cls.__module__}.{cls.__qualname__}(client={self.client!r}) at {hex(id(self))}>"

    @property
    def count_downloading(self, /) -> int:
        """离线下载任务统计：正在下载
        """
        return self.get_count()["downloading_count"]

    @property
    def count_failed(self, /) -> int:
        """离线下载任务统计：下载失败
        """
        return self.get_count()["failed_count"]

    @property
    def count_finished(self, /) -> int:
        """离线下载任务统计：完成记录
        """
        return self.get_count()["finished_count"]

    @property
    def count_total(self, /) -> int:
        """离线下载任务统计：全部
        """
        return self.get_count()["total_count"]

    @property
    def download_paths_raw(self, /) -> List[dict]:
        """离线下载的目录列表
        """
        return self.get_download_paths_raw()

    @property
    def download_paths(self, /) -> List[P115Path]:
        """离线下载的目录列表
        """
        return self.get_download_paths()

    @property
    def quota(self, /) -> int:
        """离线配额剩余
        """
        return self.quota_info["quota"]

    @property
    def quota_total(self, /) -> int:
        """离线配额总数
        """
        return self.quota_info["total"]

    @property
    def quota_info(self, /) -> dict:
        "获取当前离线配额信息（简略）"
        return self.get_quota_info()

    @property
    def quota_package_array(self, /) -> dict:
        "获取当前离线配额信息（详细-列表）"
        return self.get_quota_package_array()

    @property
    def quota_package_info(self, /) -> dict:
        "获取当前离线配额信息（详细-字典）"
        return self.get_quota_package_info()

    @property
    def sign(self, /) -> dict:
        """获取关于离线的限制的信息
        """
        return self.get_sign()

    @property
    def torrent_path(self, /) -> P115Path:
        "添加 BT 种子任务的默认上传路径"
        return self.get_torrent_path()

    @overload
    def add(
        self, 
        urls: str | Iterable[str], 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def add(
        self, 
        urls: str | Iterable[str], 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def add(
        self, 
        urls: str | Iterable[str], 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用（1 个或若干个）链接创建离线任务
        """
        if isinstance(urls, str):
            payload: dict = {"url": urls}
        else:
            payload = {f"url[{i}]": url for i, url in enumerate(urls)}
        if pid is not None:
            payload["wp_path_id"] = pid
        if savepath:
            payload["savepath"] = savepath
        return check_response(self.client.clouddownload_task_add_urls(
            payload, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def add_torrent(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        predicate: None | str | Callable[[dict], bool] = None, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def add_torrent(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        predicate: None | str | Callable[[dict], bool] = None, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def add_torrent(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        pid: None | int = None, 
        savepath: None | str = None, 
        predicate: None | str | Callable[[dict], bool] = None, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用 BT 种子创建离线任务
        """
        def gen_step():
            resp = yield self.torrent_info(
                torrent_or_magnet_or_sha1_or_fid, 
                async_=async_, 
                **request_kwargs, 
            )
            if predicate is None:
                wanted = ",".join(
                    str(i) for i, info in enumerate(resp["torrent_filelist_web"])
                    if info["wanted"]
                )
            elif isinstance(predicate, str):
                wanted = predicate
            else:
                wanted = ",".join(
                    str(i) for i, info in enumerate(resp["torrent_filelist_web"]) 
                    if predicate(info)
                )
            payload = {
                "info_hash": resp["info_hash"], 
                "wanted": wanted, 
                "savepath": resp["torrent_name"] if savepath is None else savepath, 
            }
            if pid is not None:
                payload["wp_path_id"] = pid
            return check_response(self.client.clouddownload_task_add_bt(
                payload, 
                async_=async_, 
                **request_kwargs, 
            ))
        return run_gen_step(gen_step, async_)

    @overload
    def clear(
        self, 
        /, 
        flag: int | str | P115ClouddownloadClearEnum = P115ClouddownloadClearEnum.all, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def clear(
        self, 
        /, 
        flag: int | str | P115ClouddownloadClearEnum = P115ClouddownloadClearEnum.all, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def clear(
        self, 
        /, 
        flag: int | str | P115ClouddownloadClearEnum = P115ClouddownloadClearEnum.all, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """清空离线任务列表

        :param flag: 操作目标

            - 已完成: 0, 'completed', P115ClouddownloadClearEnum.completed
            - 全部: 1, 'all', P115ClouddownloadClearEnum.all # 默认值
            - 已失败: 2, 'failed', P115ClouddownloadClearEnum.failed
            - 进行中: 3, 'downloading', P115ClouddownloadClearEnum.downloading
            - 已完成+删除源文件: 4, 'completed_and_files', P115ClouddownloadClearEnum.completed_and_files
            - 全部+删除源文件: 5, 'failed_and_files', P115ClouddownloadClearEnum.failed_and_files

        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 接口响应
        """
        flag = P115ClouddownloadClearEnum.of(flag)
        return check_response(self.client.clouddownload_task_clear(
            flag.value, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用 info_hash 查询离线任务
        """
        if isinstance(info_hash, Mapping):
            info_hash = cast(str, info_hash["info_hash"])
        info_hash = cast(str, info_hash)
        def gen_step():
            resp = yield self.client.clouddownload_task(
                info_hash, async_=async_, **request_kwargs)
            if resp["state"]:
                return resp
            elif resp.get("errcode") == 10021:
                raise LookupError(f"no such info_hash: {info_hash!r}")
            else:
                check_response(resp)
        return run_gen_step(gen_step, async_)

    @overload
    def get_count(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_count(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_count(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """共有多少个离线任务
        """
        return check_response(self.client.clouddownload_task_count(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_download_paths_raw(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[dict]:
        ...
    @overload
    def get_download_paths_raw(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[dict]]:
        ...
    def get_download_paths_raw(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """离线下载的目录列表
        """
        def gen_step():
            resp = yield self.client.clouddownload_downpath(
                async_=async_, 
                **request_kwargs, 
            )
            return check_response(resp)["data"]
        return run_gen_step(gen_step, async_)

    @overload
    def get_download_paths(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[P115Path]:
        ...
    @overload
    def get_download_paths(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[P115Path]]:
        ...
    def get_download_paths(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[P115Path] | Coroutine[Any, Any, List[P115Path]]:
        """离线下载的目录列表
        """
        def gen_step():
            ls = yield self.get_download_paths_raw(async_=async_, **request_kwargs)
            fs = self.client.fs
            return [P115Path(fs, int(a["file_id"])) for a in ls]
        return run_gen_step(gen_step, async_)

    @overload
    def get_sign(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_sign(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_sign(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """获取关于离线的限制的信息
        """
        return check_response(self.client.clouddownload_sign(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_quota_info(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_quota_info(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_quota_info(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """获取当前离线配额信息（简略）
        """
        return check_response(self.client.clouddownload_quota_info(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_quota_package_array(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_quota_package_array(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_quota_package_array(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """获取当前离线配额信息（详细-列表）
        """
        return check_response(self.client.clouddownload_quota_package_array(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_quota_package_info(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_quota_package_info(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_quota_package_info(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """获取当前离线配额信息（详细-字典）
        """
        return check_response(self.client.clouddownload_quota_package_info(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_torrent_path_raw(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def get_torrent_path_raw(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def get_torrent_path_raw(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """添加 BT 种子任务的默认上传路径
        """
        return check_response(self.client.clouddownload_get_id(
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def get_torrent_path(
        self, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> P115Path:
        ...
    @overload
    def get_torrent_path(
        self, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, P115Path]:
        ...
    def get_torrent_path(
        self, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> P115Path | Coroutine[Any, Any, P115Path]:
        """添加 BT 种子任务的默认上传路径
        """
        def gen_step():
            resp = yield self.get_torrent_path_raw(
                async_=async_, 
                **request_kwargs, 
            )
            return int(self.client.fs.as_path(int(resp["cid"])))
        return run_gen_step(gen_step, async_)

    @overload
    def has(
        self, 
        info_hash: str | Mapping, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> bool:
        ...
    @overload
    def has(
        self, 
        info_hash: str | Mapping, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, bool]:
        ...
    def has(
        self, 
        info_hash: str | Mapping, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> bool | Coroutine[Any, Any, bool]:
        """用 info_hash 查询任务是否存在
        """
        def gen_step():
            try:
                yield self.get(info_hash, async_=async_, **request_kwargs)
                return True
            except LookupError:
                return False
        return run_gen_step(gen_step, async_)

    @overload
    def iter(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 30, 
        stat: int = 0, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> Iterator[dict]:
        ...
    @overload
    def iter(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 30, 
        stat: int = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> AsyncIterator[dict]:
        ...
    def iter(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 30, 
        stat: int = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> Iterator[dict] | AsyncIterator[dict]:
        """迭代获取离线任务

        :param page_start: 开始页数，从 1 开始计数，迭代从这个页数开始，到 ``page_end`` 结束
        :param page_end: 结束页数（含），如果 <= 0，则到最大页
        :param page_size: 分页大小
        :param stat: 状态，已知：<=0:全部 1-9:已失败 10-11:已完成 12:进行中 >=13:同10
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 迭代器
        """
        if page_start <= 0:
            page_start = 1
        if page_size <= 0:
            page_size = 30
        def gen_step():
            task_list = self.client.clouddownload_task_list
            payload = {"page": page_start, "page_size": page_size, "stat": stat}
            count = -1
            while page_end <= 0 or payload["page"] <= page_end:
                resp = yield task_list(
                    payload, 
                    async_=async_, 
                    **request_kwargs, 
                )
                check_response(resp)
                if count == -1:
                    count = resp["count"]
                    if not count:
                        return
                elif count != resp["count"]:
                    raise RuntimeError("detected count changes during iteration")
                yield YieldFrom(resp["tasks"])
                if resp["page"] >= resp["page_count"]:
                    break
                payload["page"] += 1
        return run_gen_step_iter(gen_step, async_)

    @overload
    def list(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 11500, 
        stat: int = 0, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> List[dict]:
        ...
    @overload
    def list(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 11500, 
        stat: int = 0, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, List[dict]]:
        ...
    def list(
        self, 
        /, 
        page_start: int = 1, 
        page_end: int = 0, 
        page_size: int = 11500, 
        stat: int = 0, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> List[dict] | Coroutine[Any, Any, List[dict]]:
        """获取离线任务列表

        :param page_start: 开始页数，从 1 开始计数，迭代从这个页数开始，到 ``page_end`` 结束
        :param page_end: 结束页数（含），如果 <= 0，则到最大页
        :param page_size: 分页大小
        :param stat: 状态，已知：<=0:全部 1-9:已失败 10-11:已完成 12:进行中 >=13:同10
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 信息列表
        """
        return collect(self.iter( # type: ignore
            page_start=page_start, 
            page_end=page_end, 
            page_size=page_size, 
            stat=stat, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def pause(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def pause(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def pause(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """暂停任务
        """
        if isinstance(info_hash, Mapping):
            info_hash = cast(str, info_hash["info_hash"])
        return check_response(self.client.clouddownload_task_pause(
            info_hash, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def remove(
        self, 
        hashes: str | Mapping | Iterable[str | Mapping], 
        /, 
        remove_files: bool = False, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def remove(
        self, 
        hashes: str | Mapping | Iterable[str | Mapping], 
        /, 
        remove_files: bool = False, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def remove(
        self, 
        hashes: str | Mapping | Iterable[str | Mapping], 
        /, 
        remove_files: bool = False, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """用 info_hash 查询并移除（1 个或若干个）离线任务

        :param hashes: （1 个或若干个）离线任务的 info_hash
        :param remove_files: 移除任务时是否也删除已转存的文件
        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 接口响应
        """
        get_hash = lambda h: h["info_hash"] if isinstance(h, Mapping) else h
        if isinstance(hashes, (str, dict)):
            payload = {"hash[0]": get_hash(hashes)}
        else:
            payload = {f"hash[{i}]": get_hash(h) for i, h in enumerate(hashes)}
        if remove_files:
            payload["flag"] = "1"
        return check_response(self.client.clouddownload_task_del(
            payload, 
            async_=async_, 
            **request_kwargs, 
        ))

    @overload
    def restart(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def restart(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def restart(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """重试任务
        """
        if isinstance(info_hash, Mapping):
            info_hash = cast(str, info_hash["info_hash"])
        return check_response(self.client.clouddownload_task_restart(
            info_hash, async_=async_, **request_kwargs))

    @overload
    def resume(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def resume(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def resume(
        self, 
        info_hash: str | Mapping, 
        /, 
        *, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """恢复任务
        """
        if isinstance(info_hash, Mapping):
            info_hash = cast(str, info_hash["info_hash"])
        return check_response(self.client.clouddownload_task_resume(
            info_hash, async_=async_, **request_kwargs))

    @overload
    def torrent_info(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> dict:
        ...
    @overload
    def torrent_info(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, dict]:
        ...
    def torrent_info(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> dict | Coroutine[Any, Any, dict]:
        """获取种子的信息

        :param torrent_or_magnet_or_sha1_or_fid: BT 种子

            - int: 种子文件在你的网盘上的文件 id
            - bytes: 种子的二进制数据（如果种子从未被人上传过 115，就会先被上传）
            - str:
                - 磁力链接
                - HTTP 下载链接
                - 种子文件的 sha1，但要求这个种子曾被人上传到 115
                - id 或者 pickcode

        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 接口响应
        """
        client = self.client
        def gen_step():
            nonlocal torrent_or_magnet_or_sha1_or_fid
            torrent = b""
            sha = ""
            if isinstance(torrent_or_magnet_or_sha1_or_fid, str):
                s = torrent_or_magnet_or_sha1_or_fid
                if is_valid_id(s):
                    torrent_or_magnet_or_sha1_or_fid = int(s)
                elif is_valid_pickcode(s):
                    torrent_or_magnet_or_sha1_or_fid = to_id(s)
                elif s.startswith(("magnet:", "urn:", "btih:", "btmh:")):
                    link = s
                    if not link.startswith("magnet:"):
                        if not link.startswith("urn:"):
                            link = "urn:" + link
                        link = "magnet:?xt=" + link

                    from magnet2torrent import Magnet2Torrent # type: ignore

                    m2t = Magnet2Torrent(link)
                    if async_:
                        _, torrent = yield m2t.retrieve_torrent()
                    else:
                        _, torrent = run(m2t.retrieve_torrent())
                elif s.startswith(("fhnimg_", "fhnfile_")):
                    url = yield get_pic_url(client, s, select="life_v2", async_=async_)
                    res = yield client.request(url, "HEAD", parse=..., async_=async_)
                    sha = res.headers["x-oss-hash-value"]
                elif s.startswith(("http://", "https://")):
                    torrent = yield client.request(s, parse=False, async_=async_)
            if not torrent:
                if isinstance(torrent_or_magnet_or_sha1_or_fid, int):
                    resp = yield client.fs_file_skim(
                        torrent_or_magnet_or_sha1_or_fid, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    sha = check_response(resp)["data"][0]["sha1"]
                elif isinstance(torrent_or_magnet_or_sha1_or_fid, bytes):
                    torrent = torrent_or_magnet_or_sha1_or_fid
                elif is_valid_sha1(torrent_or_magnet_or_sha1_or_fid):
                    sha = torrent_or_magnet_or_sha1_or_fid
                    if len(sha) == 32:
                        sha = b32decode(sha).hex()
                    sha = sha.upper()
                else:
                    raise ValueError(f"bad value: {torrent_or_magnet_or_sha1_or_fid!r}")
            if torrent:
                sha = sha1(torrent).hexdigest().upper()
                try:
                    resp = yield client.clouddownload_torrent(
                        sha, async_=async_, **request_kwargs)
                except Exception:
                    name = f"{sha}.torrent"
                    yield check_response(client.upload_file_sample(
                        torrent, 
                        pid="U_12_0", 
                        filename=name, 
                        async_=async_, 
                        **request_kwargs, 
                    ))
                    resp = yield client.clouddownload_torrent(
                        sha, async_=async_, **request_kwargs)
            elif sha:
                resp = yield client.clouddownload_torrent(
                    sha, async_=async_, **request_kwargs)
            else:
                raise ValueError("empty torrent file data")
            check_response(resp)
            resp["sha1"] = sha
            return resp
        return run_gen_step(gen_step, async_)

    @overload
    def torrent_to_magnet(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[False] = False, 
        **request_kwargs, 
    ) -> str:
        ...
    @overload
    def torrent_to_magnet(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[True], 
        **request_kwargs, 
    ) -> Coroutine[Any, Any, str]:
        ...
    def torrent_to_magnet(
        self, 
        torrent_or_magnet_or_sha1_or_fid: int | bytes | str, 
        /, 
        async_: Literal[False, True] = False, 
        **request_kwargs, 
    ) -> str | Coroutine[Any, Any, str]:
        """获取种子的对应的磁力链接

        .. tip::
            如果直接添加种子，一次只能添加一个，如果想要批量添加，可以先将它们导出为磁力链接，然后作为链接批量添加

        :param torrent_or_magnet_or_sha1_or_fid: BT 种子

            - int: 种子文件在你的网盘上的文件 id
            - bytes: 种子的二进制数据（如果种子从未被人上传过 115，就会先被上传）
            - str:
                - 磁力链接
                - HTTP 下载链接
                - 种子文件的 sha1，但要求这个种子曾被人上传到 115
                - id 或者 pickcode

        :param async_: 是否异步
        :param request_kwargs: 其它请求参数

        :return: 磁力链接
        """
        client = self.client
        def gen_step():
            nonlocal torrent_or_magnet_or_sha1_or_fid
            torrent = b""
            sha = ""
            if isinstance(torrent_or_magnet_or_sha1_or_fid, str):
                s = torrent_or_magnet_or_sha1_or_fid
                if is_valid_id(s):
                    torrent_or_magnet_or_sha1_or_fid = int(s)
                elif is_valid_pickcode(s):
                    torrent_or_magnet_or_sha1_or_fid = to_id(s)
                elif s.startswith(("magnet:", "urn:", "btih:", "btmh:")):
                    link = s
                    if not link.startswith("magnet:"):
                        if not link.startswith("urn:"):
                            link = "urn:" + link
                        link = "magnet:?xt=" + link
                    return link
                elif s.startswith(("fhnimg_", "fhnfile_")):
                    url = yield get_pic_url(client, s, select="life_v2", async_=async_)
                    torrent = yield client.request(url, parse=False, async_=async_)
                elif s.startswith(("http://", "https://")):
                    torrent = yield client.request(s, parse=False, async_=async_)
            if not torrent:
                if (isinstance(torrent_or_magnet_or_sha1_or_fid, str) and 
                    is_valid_sha1(torrent_or_magnet_or_sha1_or_fid)
                ):
                    sha = torrent_or_magnet_or_sha1_or_fid
                    if len(sha) == 32:
                        sha = b32decode(sha).hex()
                    url = yield get_pic_url(client, s, select="life_v2", async_=async_)
                    r = yield load_final_image(url, async_=async_)
                    if isinstance(r, int):
                        if r == 404:
                            throw(errno.ENOENT, {"state": False, "sha1": sha})
                        resp = yield client.fs_shasearch(sha.upper(), async_=async_)
                        check_response(resp)
                        torrent_or_magnet_or_sha1_or_fid = int(resp["data"]["file_id"])
                    else:
                        url = r
                        torrent = yield client.request(url, parse=False, async_=async_)
                if isinstance(torrent_or_magnet_or_sha1_or_fid, int):
                    fid = torrent_or_magnet_or_sha1_or_fid
                    attr = yield get_attr(
                        client, 
                        fid, 
                        skim=True, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    if attr["is_dir"]:
                        throw(errno.EISDIR, attr)
                    url = yield get_url(client, attr, async_=async_)
                    torrent = yield client.open(url, parse=False, async_=async_)
                elif isinstance(torrent_or_magnet_or_sha1_or_fid, bytes):
                    torrent = torrent_or_magnet_or_sha1_or_fid
                else:
                    raise ValueError(f"bad value: {torrent_or_magnet_or_sha1_or_fid!r}")
            from torrent_tool import torrent_to_magnet
            return torrent_to_magnet(torrent)
        return run_gen_step(gen_step, async_)

    det = remove

