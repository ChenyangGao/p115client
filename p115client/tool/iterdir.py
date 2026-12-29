#!/usr/bin/env python3
# encoding: utf-8

__all__ = [
    "ensure_path", "iterdir", "iterdir_skim", "iter_dirs", "iter_files", 
    "iter_files_skim", "traverse_tree", "traverse_tree_dfs", 
    "traverse_tree_line", "traverse_walk", "search_iter", "share_iterdir", 
    "share_iter_files", "share_traverse_tree_dfs", "share_traverse_tree_line", 
    "share_search_iter", "extract_iterdir", "extract_iter_files", 
    "iter_3_ancestor_names", "iter_keyed_ids", "iter_keyed_dupfiles", 
]
__doc__ = "这个模块提供了一些和目录信息罗列有关的函数"

from asyncio import create_task, sleep as async_sleep, Task
from collections import defaultdict, deque
from collections.abc import (
    AsyncIterable, AsyncIterator, Callable, Coroutine, Generator, 
    Iterable, Iterator, Mapping, MutableMapping, Sequence, 
)
from contextlib import contextmanager
from concurrent.futures import Future
from copy import copy
from functools import partial
from itertools import groupby
from operator import itemgetter
from os import PathLike
from time import sleep
from types import EllipsisType
from typing import cast, overload, Any, Literal

from asynctools import async_collect, async_groupby
from call_sleep import call_sleep
from concurrenttools import run_in_thread, conmap
from dicttools import get_first
from errno2 import errno
from iterutils import (
    as_gen_step, chunked, chain_from_iterable, collect, 
    run_gen_step, run_gen_step_iter, through, with_iter_next, 
    map as do_map, filter as do_filter, Yield, YieldFrom, 
)
from iter_collect import iter_keyed_dups, SupportsLT

from ..client import check_response, P115Client, P115OpenClient
from ..const import ID_TO_DIRNODE_CACHE
from ..exception import throw, P115FileNotFoundError
from ..util import (
    posix_escape_name, share_extract_payload, id_to_dirnode_set, _colored_name, 
)

from .attr import normalize_attr, _get_id, update_resp_ancestors, overview_attr
from .iter_nodes import iter_fs_nodes


def make_path_binder(
    id_to_dirnode: Mapping[int | tuple[str, int], tuple[str, int] | int], 
    with_ancestors: bool = False, 
    with_path: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    key_of_ancestors: str = "ancestors", 
    key_of_path: str = "path", 
) -> Callable:
    if isinstance(escape, bool):
        if escape:
            from posixpatht import escape
        else:
            escape = posix_escape_name
    escape = cast(None | Callable[[str], str], escape)
    if escape is not None:
        from functools import lru_cache
        escape = lru_cache(maxsize=None)(escape)
    id_to_ancestors = {0: [{"id": 0, "parent_id": 0, "name": ""}]}
    def get_ancestors(id: int, attr: None | Mapping | tuple[str, int] = None, /) -> list[dict]:
        if not id:
            return id_to_ancestors[0]
        is_dir = True
        if not attr:
            name, pid = cast(tuple[str, int], id_to_dirnode[id])
        elif isinstance(attr, Mapping):
            pid = attr["parent_id"]
            name = attr["name"]
            is_dir = attr.get("is_dir", is_dir)
        else:
            name, pid = attr
        try:
            pancestors = id_to_ancestors[pid]
        except KeyError:
            get_ancestors(pid)
            pancestors = id_to_ancestors[pid]
        ancestors = [*pancestors, {"id": id, "parent_id": pid, "name": name}]
        if is_dir:
            id_to_ancestors[id] = ancestors
        return ancestors
    id_to_path: dict[int, str] = {0: "/"}
    def get_path(id: int, attr: None | Mapping | tuple[str, int] = None, /) -> str:
        if not id:
            return id_to_path[0]
        is_dir = True
        if not attr:
            name, pid = cast(tuple[str, int], id_to_dirnode[id])
        elif isinstance(attr, Mapping):
            pid = attr["parent_id"]
            name = attr["name"]
            is_dir = attr.get("is_dir", is_dir)
        else:
            name, pid = attr
        if escape is not None:
            name = escape(name)
        try:
            dirname = id_to_path[pid]
        except KeyError:
            get_path(pid)
            dirname = id_to_path[pid]
        path = dirname + name
        if is_dir:
            id_to_path[id] = path + "/"
        return path
    if with_ancestors or with_path:
        def bind[D: dict](attr: D, /) -> D:
            if "name" in attr:
                fid = attr["id"]
                if with_ancestors:
                    attr[key_of_ancestors] = get_ancestors(fid, attr)
                if with_path:
                    attr[key_of_path] = get_path(fid, attr)
            else:
                pid = attr["parent_id"]
                if with_ancestors:
                    attr[key_of_ancestors] = get_ancestors(pid)
                if with_path:
                    attr[key_of_path] = get_path(pid)
            return attr
    else:
        bind = lambda attr, /: attr
    setattr(bind, "get_ancestors", get_ancestors)
    setattr(bind, "get_path", get_path)
    return bind


@overload
@contextmanager
def cache_loading[T](
    it: Iterator[T], 
    /, 
) -> Generator[tuple[list[T], Future]]:
    ...
@overload
@contextmanager
def cache_loading[T](
    it: AsyncIterator[T], 
    /, 
) -> Generator[tuple[list[T], Task]]:
    ...
@contextmanager
def cache_loading[T](
    it: Iterator[T] | AsyncIterator[T], 
    /, 
) -> Generator[tuple[list[T], Future | Task]]:
    cache: list[T] = []
    add_to_cache = cache.append
    running = True
    if isinstance(it, AsyncIterator):
        async def arunner():
            async for e in it:
                add_to_cache(e)
                if not running:
                    break
        task: Future | Task = create_task(arunner())
    else:
        def runner():
            for e in it:
                add_to_cache(e)
                if not running:
                    break
        task = run_in_thread(runner)
    try:
        yield (cache, task)
    finally:
        running = False


@overload
def ensure_path[D: dict](
    client: str | PathLike | P115Client | P115OpenClient, 
    attrs: Iterable[D], 
    cid: None | int | str | Mapping = None, 
    with_ancestors: bool = False, 
    with_path: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    path_already: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterable[D]:
    ...
@overload
def ensure_path[D: dict](
    client: str | PathLike | P115Client | P115OpenClient, 
    attrs: AsyncIterable[D], 
    cid: None | int | str | Mapping = None, 
    with_ancestors: bool = False, 
    with_path: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    path_already: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterable[D]:
    ...
def ensure_path[D: dict](
    client: str | PathLike | P115Client | P115OpenClient, 
    attrs: Iterable[D] | AsyncIterable[D], 
    cid: None | int | str | Mapping = None, 
    with_ancestors: bool = False, 
    with_path: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    path_already: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterable[D] | AsyncIterable[D]:
    """为一组文件信息添加 "path" 字段，可选 "path" 或 "ancestors" 字段

    :param client: 115 客户端或 cookies
    :param attrs: 一组文件或目录的信息
    :param cid: 顶层目录 id 或 pickcode，如果为 None 或负数，则只会根据每条数据的 "parent_id" 进行向上逐层拉取，否则拉取此目录下所有子目录后再进行关联
    :param with_ancestors: 文件信息中是否要包含 "ancestors"
    :param with_path: 文件信息中是否要包含 "path"
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典，如果为 ...，则忽略
    :param path_already: 如果为 True，则说明 ``id_to_dirnode`` 中已经具备构建路径所需要的目录节点，所以不会再去拉取目录节点的信息
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器
    """
    if not (with_ancestors or with_path):
        return attrs
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ...:
        id_to_dirnode = {}
        path_already = False
    bind = make_path_binder(
        id_to_dirnode, 
        with_ancestors=with_ancestors, 
        with_path=with_path, 
        escape=escape, 
    )
    from .attr import get_ancestors
    if path_already:
        def gen_step():
            ok_ids: set[int] = set((0,))
            ok_ids_update = ok_ids.update
            dangling_ids: set[int] = set()
            with with_iter_next(attrs) as get_next:
                while True:
                    attr = yield get_next()
                    pid  = attr["parent_id"]
                    if pid and pid not in ok_ids:
                        ls_pid: list[int] = []
                        while pid and pid in id_to_dirnode:
                            if pid in ok_ids:
                                ok_ids_update(ls_pid)
                                break
                            pid = cast(tuple[str, int], id_to_dirnode[pid])[1]
                            ls_pid.append(pid)
                        else:
                            if pid:
                                if pid not in dangling_ids:
                                    try:
                                        ancestors = yield get_ancestors(
                                            client, 
                                            pid, 
                                            id_to_dirnode=id_to_dirnode, 
                                            ensure_file=False, 
                                            app=app, 
                                            async_=async_, 
                                            **request_kwargs, 
                                        )
                                        ok_ids_update(ls_pid)
                                        ok_ids_update(a["id"] for a in ancestors)
                                    except P115FileNotFoundError:
                                        dangling_ids.add(pid)
                            else:
                                ok_ids_update(ls_pid)
                    yield Yield(bind(attr))
    elif cid is None or _get_id(cid) < 0:
        def gen_step():
            nonlocal attrs
            if not isinstance(attrs, Sequence):
                attrs = cast(list[D], (yield collect(attrs)))
            if attrs:
                for attr in attrs:
                    if attr["is_dir"]:
                        id_to_dirnode_set(id_to_dirnode, attr["id"], (attr["name"], attr["parent_id"]))
                pids = {a["parent_id"] for a in attrs}
                if len(pids) > 3:
                    from .iter_nodes import iter_nodes_and_ancestors
                    yield through(iter_nodes_and_ancestors(
                        client, 
                        {a["parent_id"] for a in attrs}, 
                        id_to_dirnode=id_to_dirnode, 
                        async_=async_, # type: ignore
                        **request_kwargs, 
                    ))
                else:
                    for pid in pids:
                        yield get_ancestors(
                            client, 
                            pid, 
                            id_to_dirnode=id_to_dirnode, 
                            ensure_file=False, 
                            app=app, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                for attr in attrs:
                    yield Yield(bind(attr))
    else:
        from .iter_nodes import iter_download_nodes
        class BoolRaise:
            def __init__(self, /, exception):
                self.exception = exception
            def __bool__(self, /):
                raise self.exception
        path_not_already: bool | BoolRaise = True
        def set_path_already(fu, /):
            nonlocal path_not_already
            exc = fu.exception()
            if exc is None:
                path_not_already = False
            else:
                path_not_already = BoolRaise(exc)
        @as_gen_step
        def load_dirs(cid, /):
            if cid:
                yield get_ancestors(
                    client, 
                    cid, 
                    ensure_file=False, 
                    id_to_dirnode=id_to_dirnode, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            yield through(iter_download_nodes(
                client, 
                cid, 
                files=False, 
                id_to_dirnode=id_to_dirnode, 
                max_workers=None, 
                app="os_windows", 
                async_=async_, # type: ignore
                **request_kwargs, 
            ))
        def gen_step():
            cache: list[dict] = []
            add_to_cache = cache.append
            if async_:
                task: Any = create_task(load_dirs(cid))
            else:
                task = run_in_thread(load_dirs, cid)
            task.add_done_callback(set_path_already)
            with with_iter_next(attrs) as get_next:
                while path_not_already:
                    add_to_cache((yield get_next()))
                if cache:
                    yield YieldFrom(map(bind, cache))
                    cache.clear()
                while True:
                    yield Yield(bind((yield get_next())))
            if cache:
                if async_:
                    yield task
                else:
                    task.result()
                bool(path_not_already)
                yield YieldFrom(map(bind, cache))
    return run_gen_step_iter(gen_step, async_)


@overload
def iterdir(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    start: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal["", 0, 1] | bool = 1, 
    min_size: int = 0, 
    max_size: int = 0, 
    show_dir: Literal[0, 1] | bool = 1, 
    cur: Literal[0, 1] | bool = 1, 
    fc_mix: Literal[0, 1] | bool = 1, 
    star: Literal[0, 1] | bool = 0, 
    label_id: int = 0, 
    payload: dict = {}, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iterdir(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    start: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal["", 0, 1] | bool = 1, 
    min_size: int = 0, 
    max_size: int = 0, 
    show_dir: Literal[0, 1] | bool = 1, 
    cur: Literal[0, 1] | bool = 1, 
    fc_mix: Literal[0, 1] | bool = 1, 
    star: Literal[0, 1] | bool = 0, 
    label_id: int = 0, 
    payload: dict = {}, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iterdir(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    start: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal["", 0, 1] | bool = 1, 
    min_size: int = 0, 
    max_size: int = 0, 
    show_dir: Literal[0, 1] | bool = 1, 
    cur: Literal[0, 1] | bool = 1, 
    fc_mix: Literal[0, 1] | bool = 1, 
    star: Literal[0, 1] | bool = 0, 
    label_id: int = 0, 
    payload: dict = {}, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """迭代目录，获取文件和目录信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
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
        - 16: 字幕
        - 99: 所有文件

    :param order: 排序

        - "file_name": 文件名
        - "file_size": 文件大小
        - "file_type": 文件种类
        - "user_utime": 修改时间
        - "user_ptime": 创建时间
        - "user_otime": 上一次打开时间
        - "star_time": 打星标时间

    :param asc: 升序排列。0: 否，1: 是
    :param min_size: 最小的文件大小
    :param max_size: 最大的文件大小（含），0 表示不限
    :param show_dir: 展示文件夹。0: 否，1: 是
    :param cur: 是否当前目录
    :param fc_mix: 文件夹置顶。0: 文件夹在文件之前，1: 文件和文件夹混合并按指定排序
    :param star: 是否星标
    :param label_id: 标签 id
    :param payload: 其它查询参数（优先级较高）
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param use_media_api: 是否使用 ``P115Client.fs_files_media`` 接口，仅限桌面和客户端
    :param use_folder_api: 是否使用 ``P115Client.fs_folder_app`` 接口，优先级低于 ``use_media_api``，仅限客户端
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param hold_top: 保留顶层目录信息，返回字段增加 "top_id", "top_ancestors", "top_path"
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param cooldown: 冷却时间，单位为秒。如果为 None，则用默认值（非并发时为 0，并发时为 1/2）
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件信息（文件和目录）
    """
    suffix = suffix.strip(".")
    if use_media_api:
        if suffix:
            raise ValueError("media api does not support filtering by suffix")
        if min_size or max_size:
            raise ValueError("media api does not support filtering by size")
    if isinstance(cid, Mapping):
        cid = cast(int | str, get_first(cid, "id", "pickcode"))
    payload = {
        "asc": int(asc), "cid": _get_id(cid), "cur": int(cur), "count_folders": 1, 
        "fc_mix": int(fc_mix), "min_size": min_size, "max_size": max_size, 
        "o": order, "offset": start, "show_dir": int(show_dir), "star": int(star), 
        "suffix": suffix, "type": type, **payload, 
    }
    if label_id > 0:
        app = "label"
        payload["label_id"] = label_id
    return iter_fs_nodes(
        client, 
        payload, 
        page_size=page_size, 
        first_page_size=first_page_size, 
        normalize_attr=normalize_attr, 
        id_to_dirnode=id_to_dirnode, 
        use_media_api=use_media_api, 
        use_folder_api=use_folder_api, 
        raise_for_change=raise_for_change, 
        ensure_file=ensure_file, 
        hold_top=hold_top, 
        escape=escape, 
        app=app, 
        cooldown=cooldown, 
        max_workers=max_workers, 
        async_=async_, # type: ignore
        **request_kwargs, 
    )


# TODO: 应该支持并发，以加快速度
@overload
def iterdir_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    page_size: int = 10_000, 
    user_id: int = 0, 
    max_depth: int = 1, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    cooldown: float = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iterdir_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    page_size: int = 10_000, 
    user_id: int = 0, 
    max_depth: int = 1, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    cooldown: float = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iterdir_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    page_size: int = 10_000, 
    user_id: int = 0, 
    max_depth: int = 1, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    cooldown: float = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """迭代目录，但只获取目录信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param page_size: 分页大小
    :param user_id: 用户 id，如果 <= 0，则默认是 ``client`` 所对应的用户 id
    :param max_depth: 最大递归拉取深度

        - <= 0: 无限 ♾️
        - >= 1: 特定的深度，目前最多支持 25 个层级

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param cooldown: 冷却时间，单位为秒
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，仅返回此目录内的目录信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if user_id <= 0:
        user_id = client.user_id
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[user_id]
    # NOTE: 目前目录最多支持 25 个层级
    if not (1 <= max_depth <= 25):
        max_depth = 25
    fs_folder: Callable = client.fs_folder_app
    if cooldown > 0:
        fs_folder = call_sleep(fs_folder, duration=cooldown, async_=async_)
    def gen_step():
        nonlocal cid
        def normalize_attr(info, /):
            cid = int(info["cid"])
            pid = int(info["pid"])
            name = info["name"]
            if id_to_dirnode is not ...:
                id_to_dirnode_set(id_to_dirnode, cid, (name, pid))
            return {
                "is_dir": True, 
                "id": cid, 
                "parent_id": pid, 
                "name": name, 
                "is_share": int(info["is_share"]), 
                "pickcode": info["pick_code"], 
                "category_cover": info["category_cover"], 
                "ancestors": [*ancestors, {"id": cid, "parent_id": pid, "name": name}], 
            }
        if isinstance(cid, Mapping):
            cid = cast(int | str, get_first(cid, "id", "pickcode"))
        cid = _get_id(cid)
        dq: deque[tuple[int, int]] = deque()
        get, put = dq.popleft, dq.append
        put((max_depth, cid))
        while dq:
            remaining_depth, cid = get()
            payload = {"user_id": user_id, "p_id": cid, "limit": page_size, "offset": 0}
            is_first_loop = True
            while True:
                resp = yield fs_folder(payload, async_=async_, **request_kwargs)
                check_response(resp)
                if cid and int(resp["path"][-1]["cid"]) != cid:
                    throw(errno.ENOENT, cid)
                if is_first_loop:
                    update_resp_ancestors(resp, id_to_dirnode)
                    ancestors = resp["ancestors"]
                    is_first_loop = False
                data = resp["data"]
                if not data:
                    break
                if remaining_depth > 1:
                    for attr in map(normalize_attr, data):
                        yield Yield(attr)
                        put((remaining_depth-1, attr["id"]))
                else:
                    yield YieldFrom(map(normalize_attr, data))
                payload["offset"] += len(data)
                if payload["offset"] >= resp["count"]:
                    break
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_dirs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_dirs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_dirs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """遍历目录树，获取目录信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param keep_order: 是否保留先后顺序，允许乱序会更快
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的（仅目录）文件信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ... and (with_path or with_ancestors):
        id_to_dirnode = {}
    if with_path or with_ancestors:
        keep_order = True
    cid = _get_id(cid)
    from .iter_nodes import iter_download_nodes
    attrs = iter_download_nodes(
        client, 
        cid, 
        files=False, 
        id_to_dirnode=id_to_dirnode, 
        keep_order=keep_order, 
        raise_for_change=raise_for_change, 
        cooldown=cooldown, 
        max_workers=max_workers, 
        app=app, 
        async_=async_, 
        **request_kwargs, 
    )
    if with_path or with_ancestors:
        def gen_step(attrs, /):
            yield YieldFrom(ensure_path(
                client, 
                attrs, 
                cid=cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                path_already=True, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            ))
        return run_gen_step_iter(gen_step(attrs), async_)
    return attrs


@overload
def iter_files(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    cur: Literal[0, 1] = 0, 
    min_size: int = 0, 
    max_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    raise_for_change: bool = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_files(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    cur: Literal[0, 1] = 0, 
    min_size: int = 0, 
    max_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    raise_for_change: bool = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_files(
    client: str | PathLike | P115Client | P115OpenClient, 
    cid: int | str | Mapping = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    suffix: str = "", 
    type: int = 99, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    cur: Literal[0, 1] = 0, 
    min_size: int = 0, 
    max_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    use_media_api: bool = False, 
    raise_for_change: bool = True, 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """遍历目录树，获取文件信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param page_size: 分页大小
    :param first_page_size: 首次拉取的分页大小，如果 <= 0，则和 `page_size` 相同
    :param suffix: 后缀名（优先级高于 type）
    :param type: 文件类型

        - 1: 文档
        - 2: 图片
        - 3: 音频
        - 4: 视频
        - 5: 压缩包
        - 6: 应用
        - 7: 书籍
        - 16: 字幕
        - 99: 所有文件

    :param order: 排序

        - "file_name": 文件名
        - "file_size": 文件大小
        - "file_type": 文件种类
        - "user_utime": 修改时间
        - "user_ptime": 创建时间
        - "user_otime": 上一次打开时间
        - "star_time": 打星标时间

    :param asc: 升序排列。0: 否，1: 是
    :param min_size: 最小的文件大小
    :param max_size: 最大的文件大小（含），0 表示不限
    :param cur: 仅当前目录。0: 否（将遍历子目录树上所有叶子节点），1: 是
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param path_already: 如果为 True，则说明 ``id_to_dirnode`` 中已经具备构建路径所需要的目录节点，所以不会再去拉取目录节点的信息
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param use_media_api: 是否使用 ``P115Client.fs_files_media`` 接口，仅限桌面和客户端
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒。如果为 None，则用默认值（非并发时为 0，并发时为 1/2）
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的（所有文件）文件信息
    """
    suffix = suffix.strip(".")
    if use_media_api:
        if suffix:
            raise ValueError("media api does not support filtering by suffix")
        if min_size or max_size:
            raise ValueError("media api does not support filtering by size")
    if not (type or suffix):
        raise ValueError("please set the non-zero value of suffix or type")
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    cid = _get_id(cid)
    payload: dict = {
        "asc": asc, "cid": cid, "count_folders": 0, "cur": cur, 
        "max_size": max_size, "min_size": min_size, "o": order, 
        "offset": 0, "show_dir": 0, 
    }
    if suffix:
        payload["suffix"] = suffix
    elif type != 99:
        payload["type"] = type
    attrs = iter_fs_nodes(
        client, 
        payload=payload, 
        page_size=page_size, 
        first_page_size=first_page_size, 
        normalize_attr=normalize_attr, 
        id_to_dirnode=id_to_dirnode, 
        use_media_api=use_media_api, 
        raise_for_change=raise_for_change, 
        ensure_file=True, 
        cooldown=cooldown, 
        max_workers=max_workers, 
        app=app, 
        async_=async_, # type: ignore
        **request_kwargs, 
    )
    if with_path or with_ancestors:
        attrs = ensure_path(
            client, 
            attrs, 
            cid=cid, 
            with_ancestors=with_ancestors, 
            with_path=with_path, 
            escape=escape, 
            id_to_dirnode=id_to_dirnode, 
            path_already=path_already, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        )
    return attrs


@overload
def iter_files_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_files_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_files_skim(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    path_already: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """遍历目录树，获取文件信息（包含 "path"，可选 "ancestors"）

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param use_supervision: 如果为 True，则调用 ``client.fs_supervison_list``，虽然稍慢，但会得到更多信息（"is_collect" 和 "type" 等）
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param path_already: 如果为 True，则说明 ``id_to_dirnode`` 中已经具备构建路径所需要的目录节点，所以不会再去拉取目录节点的信息
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param keep_order: 是否保留先后顺序，允许乱序会更快
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的（所有文件）文件信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    cid = _get_id(cid)
    from .iter_nodes import iter_download_nodes
    return ensure_path(
        client, 
        iter_download_nodes(
            client, 
            cid, 
            ensure_name=True, 
            use_supervision=use_supervision, 
            keep_order=keep_order, 
            raise_for_change=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        ), 
        cid=cid, 
        with_ancestors=with_ancestors, 
        with_path=with_path, 
        escape=escape, 
        id_to_dirnode=id_to_dirnode, 
        path_already=path_already, 
        app=app, 
        async_=async_, # type: ignore
        **request_kwargs, 
    )


@overload
def traverse_tree(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def traverse_tree(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def traverse_tree(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """遍历目录树，获取文件或目录节点的信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param use_supervision: 如果为 True，则调用 ``client.fs_supervison_list``，虽然稍慢，但会得到更多信息（"is_collect" 和 "type" 等）
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param keep_order: 是否保留先后顺序，允许乱序会更快
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件或目录节点的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    cid = _get_id(cid)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ... and (with_path or with_ancestors):
        id_to_dirnode = {}
    from .iter_nodes import iter_download_nodes
    to_pickcode = client.to_pickcode
    def fulfill_dir_node(attr: dict, /) -> dict:
        attr["pickcode"] = to_pickcode(attr["id"], "fa")
        attr["size"] = 0
        attr["sha1"] = ""
        if use_supervision:
            attr["is_collect"] = 0
            attr["type"] = 0
        return attr
    def gen_step():
        files = iter_download_nodes(
            client, 
            cid, 
            files=True,
            ensure_name=True, 
            use_supervision=use_supervision, 
            id_to_dirnode=id_to_dirnode, 
            keep_order=keep_order, 
            raise_for_change=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        with cache_loading(files) as (cache, task):
            yield YieldFrom(do_map(fulfill_dir_node, iter_dirs(
                client, 
                cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                keep_order=keep_order, 
                raise_for_change=raise_for_change, 
                cooldown=cooldown, 
                max_workers=max_workers, 
                async_=async_, 
                **request_kwargs, 
            )))
        if async_:
            yield task
        else:
            task.result()
        if with_path or with_ancestors:
            yield YieldFrom(ensure_path(
                client, 
                chain_from_iterable((cache, files), async_=async_), # type: ignore
                cid=cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                path_already=True, 
                app=app, 
                async_=async_, # type: ignore
                **request_kwargs, 
            ))
        else:
            yield YieldFrom(cache)
            yield YieldFrom(files)
    return run_gen_step_iter(gen_step, async_)


@overload
def traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    show_empty_dirs: bool = True, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    show_empty_dirs: bool = True, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    show_empty_dirs: bool = True, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """深度优先遍历目录树，获取文件或目录节点的信息

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param show_empty_dirs: 是否输出空目录（即不含文件）
    :param use_supervision: 如果为 True，则调用 ``client.fs_supervison_list``，虽然稍慢，但会得到更多信息（"is_collect" 和 "type" 等）
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件或目录节点的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ... and (with_path or with_ancestors):
        id_to_dirnode = {}
    if isinstance(cid, Mapping):
        depth0 = cid["depth"]
    else:
        depth0 = 0
    cid = _get_id(cid)

    from .iter_nodes import iter_download_nodes

    to_pickcode = client.to_pickcode
    def fulfill_dir_node(attr: dict, /) -> dict:
        attr["pickcode"] = to_pickcode(attr["id"], "fa")
        attr["size"] = 0
        attr["sha1"] = ""
        if use_supervision:
            attr["is_collect"] = 0
            attr["type"] = 0
        return attr
    def gen_step():
        if not cid:
            dirs: list[dict] = []
            files: list[dict] = []
            with with_iter_next(iterdir(
                client, 
                cid, 
                id_to_dirnode=id_to_dirnode, 
                raise_for_change=raise_for_change, 
                hold_top=with_path or with_ancestors, 
                escape=escape, 
                max_workers=max_workers, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    attr["depth"] = 1
                    if attr["is_dir"]:
                        dirs.append(attr)
                    else:
                        files.append(attr)
                    yield YieldFrom(files)
            for attr in dirs:
                yield YieldFrom(traverse_tree_dfs(
                    client, 
                    attr, 
                    show_empty_dirs=show_empty_dirs, 
                    use_supervision=use_supervision, 
                    with_ancestors=with_ancestors, 
                    with_path=with_path, 
                    escape=escape, 
                    id_to_dirnode=id_to_dirnode, 
                    raise_for_change=raise_for_change, 
                    cooldown=cooldown, 
                    max_workers=max_workers, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                ))
            return
        it_files = iter_download_nodes(
            client, 
            cid, 
            files=True,
            ensure_name=True, 
            use_supervision=use_supervision, 
            id_to_dirnode=id_to_dirnode, 
            keep_order=True, 
            raise_for_change=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        map_id_to_dir: dict[int, dict] = {}
        with cache_loading(it_files) as (cache, task):
            with with_iter_next(iter_dirs(
                client, 
                cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                raise_for_change=raise_for_change, 
                cooldown=cooldown, 
                max_workers=None, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    fulfill_dir_node(attr)
                    map_id_to_dir[attr["id"]] = attr
        if async_:
            yield task
        else:
            task.result()

        def groups(it, key=None, /):
            if key is not None:
                it = ((key(a), a) for a in it)
            d = defaultdict(list)
            append = list.append
            for k, a in it:
                append(d[k], a)
            return d

        map_pid_to_cids = groups((a["parent_id"], id) for id, a in map_id_to_dir.items())
        map_id_to_depth: dict[int, int] = {cid: depth0}

        def trace_ancestors(id: int, /):
            if a := map_id_to_dir.pop(id, None):
                pid = a["parent_id"]
                yield from trace_ancestors(pid)
                depth = map_id_to_depth[id] = map_id_to_depth[pid] + 1
                if show_empty_dirs:
                    try:
                        stack[depth-depth0] = id
                    except IndexError:
                        stack.append(id)
                a["depth"] = depth
                yield fulfill(a)

        def dir_dfs(pid: int, /):
            if gp := map_pid_to_cids.pop(pid, None):
                depth = map_id_to_depth[pid] + 1
                for id in gp:
                    if a := map_id_to_dir.pop(id, None):
                        a["depth"] = map_id_to_depth[id] = depth
                        yield fulfill(a)
                        yield from dir_dfs(id)

        if show_empty_dirs:
            stack = [cid]
            last_pid = cid
            cnt = defaultdict(int)
            d_total = {id: len(cids) for id, cids in map_pid_to_cids.items()}
            def fulfill(a, /):
                pid = a["parent_id"]
                cnt[pid] += 1
                a["is_last"] = cnt[pid] == d_total[pid]
                return a
        else:
            fulfill = lambda x, /: x

        it_files = chain_from_iterable((cache, it_files), async_=async_)
        if with_path or with_ancestors:
            it_files = ensure_path(
                client, 
                it_files, 
                cid=cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                path_already=True, 
                app=app, 
                async_=async_, # type: ignore
                **request_kwargs, 
            )

        if async_:
            file_groups: Any = async_groupby(it_files, key=itemgetter("parent_id"))
        else:
            file_groups = groupby(it_files, key=itemgetter("parent_id"))

        pid: int
        with with_iter_next(file_groups) as get_next:
            while True:
                pid, group_it = yield get_next()
                group: list[dict] = yield collect(group_it)
                if show_empty_dirs:
                    d_total[pid] = d_total.get(pid, 0) + len(group)
                    pid1 = pid
                    while pid1 in map_id_to_dir:
                        pid1 = map_id_to_dir[pid1]["parent_id"]
                    if last_pid != pid1:
                        for i in range(map_id_to_depth[last_pid]-depth0, stack.index(pid1), -1):
                            yield YieldFrom(dir_dfs(stack[i]))
                    last_pid = pid
                yield YieldFrom(trace_ancestors(pid))
                depth = map_id_to_depth[pid] + 1
                for attr in group:
                    attr["depth"] = depth
                    yield Yield(fulfill(attr))
        if show_empty_dirs:
            for i in range(map_id_to_depth[last_pid]-depth0, -1, -1):
                yield YieldFrom(dir_dfs(stack[i]))
    return run_gen_step_iter(gen_step, async_)


@overload
def traverse_tree_line(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[str]:
    ...
@overload
def traverse_tree_line(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[str]:
    ...
def traverse_tree_line(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[str] | AsyncIterator[str]:
    """深度优先遍历目录树，获取文件或目录节点的信息

    .. tip::
        可以输出类似这样的格式：

            .
            ├── dir/
            │   └── file
            ...

        .. code:: python

            for line in traverse_tree_line(client, top_cid):
                print(line)

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param with_id: 是否同时输出 id
    :param full_path: 输出完整路径
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param colored: 为文件和目录的添加一些控制字符，以便在命令行呈现醒目的颜色
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件或目录节点的名字，就像 linux 的 tree 命令输出
    """
    def gen_step():
        if with_id:
            yield Yield(f"{_get_id(cid)} \x1b[36m.\x1b[0m")
        else:
            yield Yield("\x1b[36m.\x1b[0m")
        prefixes: list[str] = []
        getval = itemgetter("path") if full_path else itemgetter("name")
        with with_iter_next(traverse_tree_dfs(
            client, 
            cid, 
            with_path=full_path, 
            escape=escape, 
            id_to_dirnode=id_to_dirnode, 
            raise_for_change=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        )) as get_next:
            while True:
                attr = yield get_next()
                depth: int = attr["depth"]
                is_last: bool = attr["is_last"]
                connector = "└── " if is_last else "├── "
                prefix = "".join(prefixes[:depth-1])
                if with_id:
                    connector = f"{connector}{attr["id"]} "
                is_dir = attr["is_dir"]
                name = getval(attr)
                if colored:
                    name = _colored_name(name, is_dir)
                yield Yield(f"{prefix}{connector}{name}")
                if is_dir:
                    prefix = "    " if is_last else "│   "
                    try:
                        prefixes[depth-1] = prefix
                    except IndexError:
                        prefixes.append(prefix)
    return run_gen_step_iter(gen_step, async_)


@overload
def traverse_walk(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[tuple[int, list[dict], list[dict]]]:
    ...
@overload
def traverse_walk(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[tuple[int, list[dict], list[dict]]]:
    ...
def traverse_walk(
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    use_supervision: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_workers: None | int = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[tuple[int, list[dict], list[dict]]] | AsyncIterator[tuple[int, list[dict], list[dict]]]:
    """深度优先遍历目录树，获取文件或目录节点的信息，返回类似 ``os.walk`` 的结果

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param use_supervision: 如果为 True，则调用 ``client.fs_supervison_list``，虽然稍慢，但会得到更多信息（"is_collect" 和 "type" 等）
    :param with_ancestors: 文件信息中是否要包含 "ancestors" 字段
    :param with_path: 文件信息中是否要包含 "path" 字段
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 冷却时间，单位为秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件或目录节点的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    copy_id_to_dirnode = True
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ...:
        id_to_dirnode = {}
        copy_id_to_dirnode = False
    cid = _get_id(cid)

    from .iter_nodes import iter_download_nodes

    to_pickcode = client.to_pickcode
    def fulfill_dir_node(attr: dict, /) -> dict:
        attr["pickcode"] = to_pickcode(attr["id"], "fa")
        attr["size"] = 0
        attr["sha1"] = ""
        if use_supervision:
            attr["is_collect"] = 0
            attr["type"] = 0
        return attr

    def gen_step():
        if not cid:
            dirs: list[dict] = []
            files: list[dict] = []
            with with_iter_next(iterdir(
                client, 
                cid, 
                id_to_dirnode=id_to_dirnode, 
                raise_for_change=raise_for_change, 
                hold_top=with_path or with_ancestors, 
                escape=escape, 
                max_workers=max_workers, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    attr["depth"] = 1
                    if attr["is_dir"]:
                        dirs.append(attr)
                    else:
                        files.append(attr)
                    yield Yield((cid, dirs, files))
            for attr in dirs:
                yield YieldFrom(traverse_walk(
                    client, 
                    attr, 
                    use_supervision=use_supervision, 
                    with_ancestors=with_ancestors, 
                    with_path=with_path, 
                    escape=escape, 
                    id_to_dirnode=id_to_dirnode, 
                    raise_for_change=raise_for_change, 
                    cooldown=cooldown, 
                    max_workers=max_workers, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                ))
            return
        it_files = iter_download_nodes(
            client, 
            cid, 
            files=True,
            ensure_name=True, 
            use_supervision=use_supervision, 
            id_to_dirnode=id_to_dirnode, 
            keep_order=True, 
            raise_for_change=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        map_dirs: defaultdict[int, list[dict]] = defaultdict(list)
        with cache_loading(it_files) as (cache, task):
            with with_iter_next(iter_dirs(
                client, 
                cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                raise_for_change=raise_for_change, 
                cooldown=cooldown, 
                max_workers=None, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    fulfill_dir_node(attr)
                    map_dirs[attr["parent_id"]].append(attr)
        if async_:
            yield task
        else:
            task.result()

        if copy_id_to_dirnode:
            id_to_dirnode_copy = copy(id_to_dirnode)
        else:
            id_to_dirnode_copy = id_to_dirnode

        def trace(id: int, /):
            if id not in id_to_dirnode_copy:
                return
            pid = id_to_dirnode_copy[id][1]
            if pid in map_dirs:
                yield from trace(pid)
                yield (pid, map_dirs.pop(pid), [])

        it_files = chain_from_iterable((cache, it_files), async_=async_)
        if with_path or with_ancestors:
            it_files = ensure_path(
                client, 
                it_files, 
                cid=cid, 
                with_ancestors=with_ancestors, 
                with_path=with_path, 
                escape=escape, 
                id_to_dirnode=id_to_dirnode, 
                path_already=True, 
                app=app, 
                async_=async_, # type: ignore
                **request_kwargs, 
            )

        if async_:
            file_groups: Any = async_groupby(it_files, key=itemgetter("parent_id"))
        else:
            file_groups = groupby(it_files, key=itemgetter("parent_id"))

        pid: int
        with with_iter_next(file_groups) as get_next:
            while True:
                pid, group_it = yield get_next()
                group: list[dict] = yield collect(group_it)
                yield YieldFrom(trace(pid))
                yield Yield((pid, map_dirs.pop(pid, []), list(group)))
        for pid, dirs in map_dirs.items():
            yield Yield((pid, dirs, []))
    return run_gen_step_iter(gen_step, async_)


@overload
def search_iter(
    client: str | PathLike | P115Client | P115OpenClient, 
    search_value: int | str = "", 
    cid: int | str | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def search_iter(
    client: str | PathLike | P115Client | P115OpenClient, 
    search_value: int | str = "", 
    cid: int | str | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def search_iter(
    client: str | PathLike | P115Client | P115OpenClient, 
    search_value: int | str = "", 
    cid: int | str | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """搜索然后迭代返回结果

    .. attention::
        最多可取回 10,000，但接口有 bug，即使总数 >= 10,000，能取回的往往少于 10,000

    :param client: 115 客户端或 cookies
    :param search_value: 如果为 str，则是搜索关键词，搜索到的文件名必须包含这个字符串；如果为 int，则是标签 id
    :param cid: 目录 id 或 pickcode
    :param suffix: 后缀名（优先级高于 type）
    :param type: 文件类型

        - 1: 文档
        - 2: 图片
        - 3: 音频
        - 4: 视频
        - 5: 压缩包
        - 6: 应用
        - 7: 书籍
        - 16: 字幕
        - 99: 所有文件

    :param offset: 开始索引，从 0 开始，要求 <= 10,000
    :param first_page_size: 首次拉取的分页大小，如果 <= 0，则和 `page_size` 相同
    :param page_size: 分页大小，要求 ``offset + page_size <= 10,000``
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 返回文件信息，如果没有，则是 None
    """
    if isinstance(cid, Mapping):
        cid = cast(int | str, get_first(cid, "id", "pickcode"))
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if not isinstance(client, P115Client) or app == "open":
        fs_search: Callable = client.fs_search_open
    elif app in ("", "web", "desktop", "aps"):
        fs_search = client.fs_search
    else:
        fs_search = partial(client.fs_search_app, app=app)
    if cooldown > 0:
        fs_search = call_sleep(fs_search, duration=cooldown, async_=async_)
    if offset < 0:
        offset = 0
    if page_size <= 0:
        page_size = 10_000
    if first_page_size <= 0:
        first_page_size = page_size
    prior_payload = payload
    def gen_step():
        nonlocal page_size, offset
        if offset >= 10_000:
            return
        payload = {
            "cid": _get_id(cid), 
            "suffix": suffix, 
            "type": type, 
            "limit": first_page_size, 
            "offset": offset, 
        }
        if ensure_file is not None:
            payload["fc"] = 2 if ensure_file else 1
        if prior_payload:
            payload.update(prior_payload)
        if isinstance(search_value, int):
            payload["file_label"] = search_value
        else:
            payload["search_value"] = search_value
        while offset < 10_000:
            if offset + page_size > 10_000:
                page_size = 10_000 - offset
            payload["limit"] = page_size
            resp = yield fs_search(
                payload, 
                async_=async_, 
                **request_kwargs, 
            )
            if ensure_file and get_first(resp, "errno", "errNo", default=0) == 20021:
                if "suffix" in payload:
                    payload.pop("suffix")
                    resp = yield fs_search(
                        payload, 
                        async_=async_, 
                        **request_kwargs, 
                    )
            check_response(resp)
            data_list = resp["data"]
            if not data_list:
                return
            if normalize_attr is None:
                yield YieldFrom(data_list)
            else:
                yield YieldFrom(map(normalize_attr, data_list))
            offset += len(data_list)
            if offset >= resp["count"]:
                break
            payload["offset"] = offset
            payload["limit"] = page_size
    return run_gen_step_iter(gen_step, async_)


@overload
def share_iterdir(
    client: None | str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    page_size: int = 0, 
    start: int = 0, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    ensure_file: None | bool = None, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def share_iterdir(
    client: None | str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    page_size: int = 0, 
    start: int = 0, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    ensure_file: None | bool = None, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def share_iterdir(
    client: None | str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    page_size: int = 0, 
    start: int = 0, 
    order: str = "", 
    asc: Literal[0, 1] = 1, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    ensure_file: None | bool = None, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """对分享链接迭代目录，获取文件信息

    .. note::
        当 `app="web"`（默认），则 `client` 可以传 None，即可以不登录获取数据

    :param client: 115 客户端或 cookies
    :param share_code: 分享码或链接
    :param receive_code: 访问码
    :param cid: 目录的 id
    :param page_size: 分页大小
    :param start: 开始索引，从 0 开始
    :param order: 排序

        - "file_name": 文件名
        - "file_size": 文件大小
        - "file_type": 文件种类
        - "user_utime": 修改时间
        - "user_ptime": 创建时间
        - "user_otime": 上一次打开时间

    :param asc: 升序排列。0: 否，1: 是
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param with_ancestors: 文件信息中是否要包含 "ancestors"
    :param with_path: 是否输出完整路径 "path"
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件信息（文件和目录）
    """
    if isinstance(escape, bool):
        if escape:
            from posixpatht import escape
        else:
            escape = posix_escape_name
    escape = cast(None | Callable[[str], str], escape)
    if escape is not None:
        from functools import lru_cache
        escape = lru_cache(maxsize=None)(escape)
    if isinstance(cid, Mapping):
        cid = cast(int, cid["id"])
    if not client:
        client = P115Client("")
        app = "web"
    elif isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        share_snap: Callable = client.share_snap
    else:
        share_snap = partial(client.share_snap_app, app=app)
    if cooldown > 0:
        share_snap = call_sleep(share_snap, duration=cooldown, async_=async_)
    if page_size <= 0:
        page_size = 1_000
    payload = cast(dict, share_extract_payload(share_code))
    if receive_code:
        payload["receive_code"] = receive_code
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[payload["share_code"]]
    elif id_to_dirnode is ...:
        id_to_dirnode = {}
    def gen_step():
        if with_ancestors:
            from .attr import share_get_ancestors
            ancestors = yield share_get_ancestors(
                client, 
                payload["share_code"], 
                payload.get("receive_code", ""), 
                cid, 
                id_to_dirnode=id_to_dirnode, 
                async_=async_, 
                **request_kwargs, 
            )
        if with_path:
            from .attr import share_get_path
            if cid:
                dir = yield share_get_path(
                    client, 
                    payload["share_code"], 
                    payload.get("receive_code", ""), 
                    cid, 
                    escape=escape, 
                    id_to_dirnode=id_to_dirnode, 
                    async_=async_, 
                    **request_kwargs, 
                )
                dir += "/"
            else:
                dir = "/"
        offset = start
        payload.update({
            "cid": cid, 
            "limit": page_size, 
            "offset": offset, 
            "asc": asc, 
            "o": order, 
        })
        while True:
            resp = yield share_snap(
                payload, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            count = resp["data"]["count"]
            if not count:
                return
            for attr in resp["data"]["list"]:
                attr["share_code"] = share_code
                attr["receive_code"] = receive_code
                if id_to_dirnode is not ...:
                    oattr = overview_attr(attr)
                    if oattr.is_dir:
                        id_to_dirnode_set(id_to_dirnode, oattr.id, (oattr.name, oattr.parent_id))
                if normalize_attr is not None:
                    attr = normalize_attr(attr)
                if ensure_file is None or ensure_file ^ attr["is_dir"]:
                    if with_ancestors:
                        attr["ancestors"] = [*ancestors, {
                            "id": attr["id"], 
                            "name": attr["name"], 
                            "parent_id": attr["parent_id"], 
                        }]
                    if with_path:
                        name = attr["name"]
                        if escape:
                            name = escape(name)
                        attr["path"] = dir + name
                    yield Yield(attr)
            offset += len(resp["data"]["list"])
            if offset >= count:
                break
            payload["offset"] = offset
    return run_gen_step_iter(gen_step, async_)


@overload
def share_iter_files(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    escape: None | Callable[[str], str] = None, 
    with_root: bool = True, 
    with_path: bool = False, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def share_iter_files(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    escape: None | Callable[[str], str] = None, 
    with_root: bool = True, 
    with_path: bool = False, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def share_iter_files(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    escape: None | Callable[[str], str] = None, 
    with_root: bool = True, 
    with_path: bool = False, 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """批量获取分享链接下的文件列表

    :param client: 115 客户端或 cookies
    :param share_code: 分享码或链接
    :param receive_code: 访问码
    :param cid: 顶层目录的 id，从此开始遍历
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典，如果为 ...，则忽略
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param with_root: 相对路径 "relpath" 是否从根目录开始，如果为 False，则从次一级开始
    :param with_path: 是否输出完整路径 "path"
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此分享链接下的（所有文件）文件信息，由于接口返回信息有限，所以比较简略

        .. code:: python

            {
                "id": int, 
                "sha1": str, 
                "name": str, 
                "size": int, 
                "path": str, 
            }
    """
    if isinstance(cid, Mapping):
        cid = cast(int, cid["id"])
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        share_downlist: Callable = client.share_downlist
    else:
        share_downlist = partial(client.share_downlist_app, app=app)
    def gen_step():
        nonlocal id_to_dirnode
        payload = cast(dict, share_extract_payload(share_code))
        if receive_code:
            payload["receive_code"] = receive_code
        if id_to_dirnode is None:
            id_to_dirnode = ID_TO_DIRNODE_CACHE[payload["share_code"]]
        def load_cid_snap_first(cid: int, reldir: str = "", dir: str = ""):
            payload["cid"] = cid
            if reldir:
                reldir += "/"
            if dir:
                dir += "/"
            elif not cid:
                dir = "/"
            elif with_path:
                from .attr import share_get_path
                dir = yield share_get_path(
                    client, 
                    payload["share_code"], 
                    payload.get("receive_code", ""), 
                    cid, 
                    escape=escape, 
                    id_to_dirnode=id_to_dirnode, 
                    async_=async_, 
                    **request_kwargs, 
                )
                dir += "/"
            with with_iter_next(share_iterdir(
                client, 
                **payload, 
                id_to_dirnode=id_to_dirnode, 
                cooldown=cooldown, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    name = attr["name"]
                    if escape is not None:
                        name = escape(name)
                    if attr.get("is_dir"):
                        yield from load_cid(attr["id"], reldir+name, dir + name if with_path else "")
                    else:
                        attr["relpath"] = reldir + name
                        if with_path:
                            attr["path"] = dir + name
                        yield Yield(attr)
        top_id = cid
        def load_cid(cid: int, reldir: str = "", dir: str = ""):
            payload["cid"] = cid
            resp = yield share_downlist(
                payload, 
                async_=async_, 
                **request_kwargs, 
            )
            if resp.get("errno") == 4100030:
                yield from load_cid_snap_first(cid, reldir, dir)
            else:
                check_response(resp)
                start_index = 0
                if top_id != cid or not with_root:
                    start_index = len(resp["data"]["name"]) + 1
                if reldir:
                    reldir += "/"
                if dir:
                    dir += "/"
                elif not cid:
                    dir = "/"
                elif with_path:
                    from .attr import share_get_path
                    dir = yield share_get_path(
                        client, 
                        payload["share_code"], 
                        payload.get("receive_code", ""), 
                        cid, 
                        escape=escape, 
                        id_to_dirnode=id_to_dirnode, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    dir += "/"
                for info in resp["data"]["list"]:
                    fid, _, hash = info["fid"].partition("_")
                    attr: dict = {"id": int(fid), "is_dir": False}
                    if hash:
                        attr["hash"] = hash
                    if "fn" in info:
                        attr["size"] = int(info["si"])
                        attr["name"] = name = info["fn"]
                        reldir2 = info["pt"]
                        if start_index:
                            reldir2 = reldir2[start_index:]
                        if escape is None:
                            if reldir2:
                                reldir2 += "/"
                            relpath2 = reldir2 + name
                        else:
                            relpath2 = "/".join(map(escape, (*reldir2.split("/"), name)))
                        attr["relpath"] = reldir + relpath2
                        if with_path:
                            attr["path"] = dir + relpath2
                    else:
                        reldir2 = info["pt"]
                        if start_index:
                            reldir2 = reldir2[start_index:]
                        if escape is not None:
                            reldir2 = "/".join(map(escape, reldir2.split("/")))
                        attr["reldir"] = reldir + reldir2
                        if with_path:
                            attr["dir"] = dir + reldir2
                    yield Yield(attr)
        if cid:
            yield from load_cid(cid)
        else:
            yield from load_cid_snap_first(cid)
    return run_gen_step_iter(gen_step, async_)


@overload
def share_traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> list[dict]:
    ...
@overload
def share_traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, list[dict]]:
    ...
def share_traverse_tree_dfs(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> list[dict] | Coroutine[Any, Any, list[dict]]:
    """分享：深度优先遍历目录树，获取文件或目录节点的信息

    :param client: 115 客户端或 cookies
    :param cid: 顶层目录的 id，从此开始遍历
    :param share_code: 分享码或链接
    :param receive_code: 访问码
    :param full_path: 输出完整路径
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 返回此目录内的文件或目录节点的信息列表
    """
    def gen_step():
        items = yield collect(share_iter_files(
            client, 
            share_code=share_code, 
            receive_code=receive_code, 
            cid=cid, 
            id_to_dirnode=id_to_dirnode, 
            escape=escape, 
            with_path=full_path, 
            with_root=False, 
            cooldown=cooldown, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        ))
        items.sort(key=lambda a: a["relpath"])
        seen: set[str] = set()
        def supplement(depth, relpath, attr=""):
            reldir, _, name = relpath.rpartition("/")
            if isinstance(attr, str):
                path = attr
                attr = {
                    "is_dir": True, 
                    "name": name, 
                    "relpath": relpath, 
                    "depth": depth, 
                }
                if full_path:
                    attr["path"] = path = path.rpartition("/")[0]
                items.append(attr)
                seen.add(relpath)
            else:
                attr["depth"] = depth
                path = attr.get("path", "")
            if reldir in seen:
                attr["is_last"] = False
            else:
                attr["is_last"] = True
                if reldir:
                    supplement(depth-1, reldir, path)
                else:
                    seen.add("")
        for attr in reversed(items):
            supplement(attr["relpath"].count("/") + 1, attr["relpath"], attr)
        items.sort(key=lambda a: a["relpath"])
        return items
    return run_gen_step(gen_step, async_)


@overload
def share_traverse_tree_line(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[str]:
    ...
@overload
def share_traverse_tree_line(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[str]:
    ...
def share_traverse_tree_line(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    cid: int = 0, 
    with_id: bool = False, 
    full_path: bool = False, 
    escape: None | Callable[[str], str] = None, 
    colored: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    cooldown: float = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[str] | AsyncIterator[str]:
    """分享：深度优先遍历目录树，获取文件或目录节点的信息

    .. tip::
        可以输出类似这样的格式：

            .
            ├── dir/
            │   └── file
            ...

        .. code:: python

            for line in traverse_tree_line(client, top_cid):
                print(line)

    :param client: 115 客户端或 cookies
    :param cid: 顶层目录的 id，从此开始遍历
    :param share_code: 分享码或链接
    :param receive_code: 访问码
    :param with_id: 是否同时输出 id
    :param full_path: 输出完整路径
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param colored: 为文件和目录的添加一些控制字符，以便在命令行呈现醒目的颜色
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件或目录节点的名字，就像 linux 的 tree 命令输出
    """
    def gen_step():
        items = yield share_traverse_tree_dfs(
            client, 
            share_code=share_code, 
            receive_code=receive_code, 
            cid=cid, 
            full_path=full_path, 
            escape=escape, 
            id_to_dirnode=id_to_dirnode, 
            cooldown=cooldown, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        )
        if with_id:
            yield Yield(f"{_get_id(cid)} \x1b[36m.\x1b[0m")
        else:
            yield Yield("\x1b[36m.\x1b[0m")
        prefixes: list[str] = []
        getval = itemgetter("path") if full_path else itemgetter("name")
        for attr in items:
            depth: int = attr["depth"]
            is_last: bool = attr["is_last"]
            connector = "└── " if is_last else "├── "
            prefix = "".join(prefixes[:depth-1])
            if with_id:
                connector = f"{connector}{attr.get("id", "<NA>")} "
            is_dir = attr["is_dir"]
            name = getval(attr)
            if colored:
                name = _colored_name(name, is_dir)
            yield Yield(f"{prefix}{connector}{name}")
            if is_dir:
                prefix = "    " if is_last else "│   "
                try:
                    prefixes[depth-1] = prefix
                except IndexError:
                    prefixes.append(prefix)
    return run_gen_step_iter(gen_step, async_)


@overload
def share_search_iter(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    search_value: str = ".", 
    cid: int | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def share_search_iter(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    search_value: str = ".", 
    cid: int | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def share_search_iter(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    search_value: str = ".", 
    cid: int | Mapping = 0, 
    suffix: str = "", 
    type: int = 0, 
    offset: int = 0, 
    first_page_size: int = 0, 
    page_size: int = 1000, 
    ensure_file: None | bool = None, 
    payload: None | Mapping = None, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    cooldown: float = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """在分享链接下搜索然后迭代返回结果

    :param client: 115 客户端或 cookies
    :param share_code: 分享码或链接
    :param receive_code: 访问码
    :param search_value: 搜索关键词，搜索到的文件名必须包含这个字符串
    :param cid: 目录 id
    :param suffix: 后缀名（优先级高于 type）
    :param type: 文件类型

        - 1: 文档
        - 2: 图片
        - 3: 音频
        - 4: 视频
        - 5: 压缩包
        - 6: 应用
        - 7: 书籍
        - 16: 字幕
        - 99: 所有文件

    :param offset: 开始索引，从 0 开始，要求 <= 10,000
    :param first_page_size: 首次拉取的分页大小，如果 <= 0，则和 `page_size` 相同
    :param page_size: 分页大小，要求 ``offset + page_size <= 10,000``
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param payload: 其它查询参数（优先级较高）
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param cooldown: 冷却时间，单位为秒
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 返回文件信息，如果没有，则是 None
    """
    if isinstance(cid, Mapping):
        cid = cast(int, cid["id"])
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if offset < 0:
        offset = 0
    if page_size <= 0:
        page_size = 1_000
    if first_page_size <= 0:
        first_page_size = page_size
    share_search: Callable = client.share_search
    if cooldown > 0:
        share_search = call_sleep(share_search, duration=cooldown, async_=async_)
    prior_payload = payload
    def gen_step():
        nonlocal page_size, offset
        if offset >= 10_000:
            return
        payload = cast(dict, share_extract_payload(share_code))
        if receive_code:
            payload["receive_code"] = receive_code
        if ensure_file is not None:
            payload["fc"] = 2 if ensure_file else 1
        payload.update(
            cid=cid, 
            search_value=search_value, 
            suffix=suffix, 
            type=type, 
            limit=first_page_size, 
            offset=offset, 
        )
        if prior_payload:
            payload.update(prior_payload)
        while offset < 10_000:
            if offset + page_size > 10_000:
                page_size = 10_000 - offset
            payload["limit"] = page_size
            resp = yield share_search(
                payload, 
                async_=async_, 
                **request_kwargs, 
            )
            if ensure_file and get_first(resp, "errno", "errNo", default=0) == 20021:
                if "suffix" in payload:
                    payload.pop("suffix")
                    resp = yield share_search(
                        payload, 
                        async_=async_, 
                        **request_kwargs, 
                    )
            check_response(resp)
            data_list = resp["data"]["list"]
            if not data_list:
                return
            if normalize_attr is None:
                yield YieldFrom(data_list)
            else:
                yield YieldFrom(map(normalize_attr, data_list))
            offset += len(data_list)
            if offset >= resp["count"]:
                break
            payload["offset"] = offset
            payload["limit"] = page_size
    return run_gen_step_iter(gen_step, async_)


@overload
def extract_iterdir(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    page_size: int = 999, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def extract_iterdir(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    page_size: int = 999, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def extract_iterdir(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    page_size: int = 999, 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """对压缩包迭代目录，获取文件信息

    :param client: 115 客户端或 cookies
    :param pickcode: 压缩文件的 pickcode 或 id
    :param path: 压缩包内（目录）路径，为空则是压缩包的根目录
    :param page_size: 分页大小，最大 999
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件信息（文件和目录）
    """
    if isinstance(pickcode, Mapping):
        pickcode = cast(str | int, get_first(pickcode, "pickcode", "id"))
    if isinstance(path, Mapping):
        path = cast(str, path["path"])
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    extract_list: Callable = client.extract_list
    if cooldown > 0:
        extract_list = call_sleep(extract_list, duration=cooldown, async_=async_)
    pickcode = client.to_pickcode(pickcode)
    def gen_step():
        next_marker = ""
        while True:
            resp = yield extract_list(
                pickcode, 
                path=path, 
                next_marker=next_marker, 
                page_count=page_size, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            dirname = path.rstrip("/") + "/"
            for info in resp["data"]["list"]:
                attr: dict = {}
                attr["pickcode"] = pickcode
                attr["is_dir"] = not info["file_category"]
                attr["name"] = info["file_name"]
                attr["path"] = dirname + info["file_name"]
                attr["size"] = info["size"]
                attr["ctime"] = attr["mtime"] = info["time"] or 0
                yield Yield(attr)
            next_marker = resp["data"]["next_marker"]
            if not next_marker:
                break
    return run_gen_step_iter(gen_step, async_)


@overload
def extract_iter_files(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def extract_iter_files(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def extract_iter_files(
    client: str | PathLike | P115Client, 
    pickcode: str | int | Mapping, 
    path: str | Mapping = "/", 
    cooldown: float = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """批量获取压缩包中的文件列表

    :param client: 115 客户端或 cookies
    :param pickcode: 压缩文件的 pickcode 或 id
    :param path: 压缩包内（目录）路径，为空则是压缩包的根目录
    :param cooldown: 冷却时间，单位为秒
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此分享链接下的（所有文件）文件信息，由于接口返回信息有限，所以比较简略

        .. code:: python

            {
                "id": int, 
                "sha1": str, 
                "name": str, 
                "size": int, 
                "path": str, 
            }
    """
    if isinstance(pickcode, Mapping):
        pickcode = cast(str | int, get_first(pickcode, "pickcode", "id"))
    if isinstance(path, Mapping):
        path = cast(str, path["path"])
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    pickcode = client.to_pickcode(pickcode)
    if app in ("", "web", "desktop", "aps"):
        extract_folders: Callable = client.extract_folders
    else:
        extract_folders = partial(client.extract_folders_app, app=app)
    def gen_step():
        def load_path(path: str, /):
            resp = yield extract_folders(
                {"pick_code": pickcode, "full_dir_name": path.strip("/")}, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            for info in resp["data"]:
                yield Yield({
                    "name": info["fn"], 
                    "size": int(info["si"]), 
                    "path": "/" + info["pt"] + "/" + info["fn"], 
                })
        if path.strip("/"):
            yield from load_path(path)
        else:
            with with_iter_next(extract_iterdir(
                client, 
                pickcode, 
                cooldown=cooldown, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                while True:
                    attr = yield get_next()
                    if attr.get("is_dir"):
                        yield from load_path(attr["path"])
                    else:
                        attr["path"] = "/" + attr["name"]
                        yield Yield(attr)
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_3_ancestor_names(
    client: str | PathLike | P115Client, 
    ids: Iterable[int], 
    max_workers: None | int = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[tuple[int, tuple[str, str, str]]]:
    ...
@overload
def iter_3_ancestor_names(
    client: str | PathLike | P115Client, 
    ids: Iterable[int] | AsyncIterable[int], 
    max_workers: None | int = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[tuple[int, tuple[str, str, str]]]:
    ...
def iter_3_ancestor_names(
    client: str | PathLike | P115Client, 
    ids: Iterable[int] | AsyncIterable[int], 
    max_workers: None | int = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[tuple[int, tuple[str, str, str]]] | AsyncIterator[tuple[int, tuple[str, str, str]]]:
    """获取一批 id 的上级目录，最多获取 3 级的名字（不包括被查询的 id 自身这一级）

    :param client: 115 客户端或 cookies
    :param ids: 一批文件或目录的 id
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生 id 和 最近 3 级目录名的元组的 2 元组
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def fix_overflow(t: tuple[str, ...], /) -> tuple[str, ...]:
        try:
            start = t.index("文件") + 1
            return t[start:][::-1] + ("",) * start
        except ValueError:
            return t[::-1]
    set_names = client.fs_rename_set_names
    reset_names = client.fs_rename_reset_names
    @as_gen_step(async_=async_)
    def get_parents(ids: Sequence[int], /):
        data: dict = {f"file_list[{i}][file_id]": str(id) for i, id in enumerate(ids)}
        resp = yield set_names(data, async_=async_, **request_kwargs)
        check_response(resp)
        req_id = resp["req_id"]
        data = {
            "req_id": req_id, 
            "func_list[0][name]": "addParent", 
            "func_list[0][config][level]": "1", 
            "func_list[0][config][position]": "1", 
            "func_list[0][config][separator]": "0", 
        }
        # NOTE: 如果要一次性获取最近三级祖先目录，可以用下面的请求数据，用 '>' 作为路径分隔符
        # data = {
        #     "req_id": req_id, 
        #     "func_list[0][name]": "addParent", 
        #     "func_list[0][config][level]": "1", 
        #     "func_list[0][config][position]": "1", 
        #     "func_list[0][config][separator]": "0", 
        #     "func_list[1][name]": "addStr", 
        #     "func_list[1][config][pos]": "1", 
        #     "func_list[1][config][str]": ">", 
        #     "func_list[2][name]": "addParent", 
        #     "func_list[2][config][level]": "2", 
        #     "func_list[2][config][position]": "1", 
        #     "func_list[2][config][separator]": "0", 
        #     "func_list[3][name]": "addStr", 
        #     "func_list[3][config][pos]": "1", 
        #     "func_list[3][config][str]": ">", 
        #     "func_list[4][name]": "addParent", 
        #     "func_list[4][config][level]": "3", 
        #     "func_list[4][config][position]": "1", 
        #     "func_list[4][config][separator]": "0", 
        # }
        while True:
            resp = yield reset_names(data, async_=async_, **request_kwargs)
            if resp["data"][0]["file_name"]:
                l1 = [d["file_name"] for d in resp["data"]]
                break
            if async_:
                yield async_sleep(0.25)
            else:
                sleep(0.25)
        if len(ids) - l1.count("文件") <= 0:
            return ((id, ("" if name == "文件" else name, "", "")) for id, name in zip(ids, l1))
        def call(i):
            return check_response(reset_names(
                {**data, "func_list[0][config][level]": i}, 
                async_=async_, 
                **request_kwargs, 
            ))
        ret = conmap(call, (2, 3), max_workers=2, async_=async_)
        if async_:
            ret = yield async_collect(ret)
        resp2, resp3 = cast(Iterable, ret)
        l2 = [d["file_name"] for d in resp2["data"]]
        l3 = (d["file_name"] for d in resp3["data"])
        return ((id, fix_overflow(t)) for id, t in zip(ids, zip(l3, l2, l1)))
    return chain_from_iterable(
        conmap(
            get_parents, 
            chunked(do_filter(None, ids), 1150), 
            max_workers=max_workers, 
            async_=async_, 
        ), 
        async_=async_, 
    )


@overload
def iter_keyed_ids[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[tuple[K, int]]:
    ...
@overload
def iter_keyed_ids[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[tuple[K, int]]:
    ...
def iter_keyed_ids[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[tuple[K, int]] | AsyncIterator[tuple[K, int]]:
    """遍历以迭代获得所有文件的 id

    .. note::
        直接用 ("sha1", "size") 作为 key，不支持自己指定

    .. note::
        可以作为一个依据，用来找寻其它目录中，已经在此目录中的重复文件

        .. code:: python

            from p115client import P115Client
            from p115client.tool import *
            client = P115Client.from_path()

            # NOTE: cid1 是作为基准的目录 id，其它目录中是否有重复文件以此为准
            cid1 = ...
            seen = {key for key, _ in iter_keyed_ids(client, cid1)}
            # NOTE: cid2 是目标 id，用来找寻重复文件
            cid2 = ...
            n = 0
            for key, file_id in iter_keyed_ids(client, cid2):
                if key in seen:
                    n += 1
                    print(f"[{n}] 发现重复文件: {key=!r}, {file_id=!r}")

    :param client: 115 客户端或 cookies
    :param cid: 待被遍历的目录 id 或 pickcode
    :param keep_order: 是否保留先后顺序，允许乱序会更快
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回 key 和 文件 id 的元组
    """
    from .iter_nodes import iter_download_nodes
    request_kwargs["app"] = "os_windows"
    return do_map(
        lambda info, /: ((info["sha1"], info["fs"]), _get_id(info["pc"])), 
        iter_download_nodes(
            client, 
            cid, 
            files=True, 
            get_raw=True, 
            keep_order=keep_order, 
            raise_for_change=raise_for_change, 
            max_workers=max_workers, 
            async_=async_, 
            **request_kwargs, 
        ), 
    )


@overload
def iter_keyed_dupfiles[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    key: Callable[[dict], K] = itemgetter("sha1", "size"), 
    keep_first: None | bool | Callable[[dict], SupportsLT] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    is_skim: bool = True, 
    with_path: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[tuple[K, dict]]:
    ...
@overload
def iter_keyed_dupfiles[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    key: Callable[[dict], K] = itemgetter("sha1", "size"), 
    keep_first: None | bool | Callable[[dict], SupportsLT] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    is_skim: bool = True, 
    with_path: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[tuple[K, dict]]:
    ...
def iter_keyed_dupfiles[K](
    client: str | PathLike | P115Client, 
    cid: int | str | Mapping = 0, 
    key: Callable[[dict], K] = itemgetter("sha1", "size"), 
    keep_first: None | bool | Callable[[dict], SupportsLT] = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    raise_for_change: bool = True, 
    max_workers: None | int = None, 
    is_skim: bool = True, 
    with_path: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[tuple[K, dict]] | AsyncIterator[tuple[K, dict]]:
    """遍历以迭代获得所有重复文件信息

    .. tip::
        批量删除某个目录内所有重复文件

        .. code:: python

            from p115client import P115Client
            from p115client.tool import batch_delete, iter_keyed_dupfiles

            client = P115Client.from_path()
            # NOTE: 指定目录 id
            cid=0
            attrs = [a for k, a in iter_keyed_dupfiles(client, cid, keep_first=True)]
            batch_delete(client, attrs)

    :param client: 115 客户端或 cookies
    :param cid: 待被遍历的目录 id 或 pickcode
    :param key: 函数，用来给文件分组，当多个文件被分配到同一组时，它们相互之间是重复文件关系
    :param keep_first: 保留某个重复文件不输出，除此以外的重复文件都输出

        - 如果为 None，则输出所有重复文件（不作保留）
        - 如果为 True，则保留最早入组的那个文件
        - 如果为 False，则保留最晚入组的那个文件
        - 如果是 Callable，则会对文件信息进行计算，保留值最小的那个文件

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param is_skim: 是否拉取简要信息
    :param with_path: 是否需要 "path" 和 "ancestors" 字段
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回 key 和 重复文件信息 的元组
    """
    if is_skim:
        call: Callable = partial(iter_files_skim, keep_order=True)
    else:
        call = iter_files
    return iter_keyed_dups(
        call(
            client, 
            cid, 
            id_to_dirnode=id_to_dirnode, 
            raise_for_change=raise_for_change, 
            max_workers=max_workers, 
            with_path=with_path, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        ), 
        key=key, 
        keep_first=keep_first, 
    )

