#!/usr/bin/env python3
# encoding: utf-8

__all__ = [
    "iter_fs_nodes", "iter_download_nodes", "iter_nodes", "iter_nodes_and_ancestors", 
    "iter_nodes_by_file_skim", "iter_nodes_by_supervision_list", "iter_nodes_by_label", 
    "iter_nodes_by_file", "iter_nodes_by_supervision", "iter_nodes_by_info", 
    "iter_nodes_by_update", "iter_nodes_by_event",  "iter_nodes_by_browse_event", 
    "iter_nodes_by_star", "iter_nodes_by_downurl", "iter_id_by_sha1", 
]
__doc__ = "这个模块提供了一些和罗列节点信息有关的函数"

from asyncio import sleep as async_sleep
from base64 import b85encode
from collections import defaultdict
from collections.abc import (
    AsyncIterable, AsyncIterator, Callable, Iterable, Iterator, 
    Mapping, MutableMapping, Sequence, 
)
from functools import partial
from itertools import count, batched, filterfalse
try:
    from os import process_cpu_count
except ImportError:
    from os import cpu_count as process_cpu_count
from os import PathLike
from operator import itemgetter
from time import sleep, time
from types import EllipsisType
from typing import cast, overload, Any, Literal
from uuid import uuid4
from warnings import warn

from concurrenttools import conmap, iter_page, iter_page_multi
from dicttools import get_first
from errno2 import errno
from http_response import get_status_code, is_timeouterror
from iterutils import (
    chunked, as_gen_step, chain_from_iterable, run_gen_step_iter, with_iter_next, 
    map as do_map, filter as do_filter, Yield, 
)
from p115pickcode import to_id

from ..client import check_response, json_maybe_decrypt_parse, P115Client, P115OpenClient
from ..const import ID_TO_DIRNODE_CACHE
from ..exception import throw, P115Warning
from ..util import posix_escape_name, id_to_dirnode_set
from .attr import (
    normalize_attr, normalize_attr_simple, _get_id, _get_pickcode, 
    update_resp_ancestors, overview_attr, OverviewAttr, 
)
from .edit import batch_label, update_desc, update_star, post_event, update_label
from .fs_files import fs_files_iter
from .life import iter_life_behavior_once, life_show


# TODO: 允许指定终点 offset，在此 offset 之后的数据不会被罗列，因此在执行时当终点快到达时，page_size 也要做出相应调整，避免多取
@overload
def iter_fs_nodes(
    client: str | PathLike | P115Client | P115OpenClient, 
    payload: int | str | dict = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    app_api_suffix: Literal[1, 2, 3] = 1, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    app: str = "web", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_fs_nodes(
    client: str | PathLike | P115Client | P115OpenClient, 
    payload: int | str | dict = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    app_api_suffix: Literal[1, 2, 3] = 1, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    app: str = "web", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_fs_nodes(
    client: str | PathLike | P115Client | P115OpenClient, 
    payload: int | str | dict = 0, 
    page_size: int = 0, 
    first_page_size: int = 0, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    app_api_suffix: Literal[1, 2, 3] = 1, 
    use_media_api: bool = False, 
    use_folder_api: bool = False, 
    raise_for_change: bool = True, 
    ensure_file: None | bool = None, 
    hold_top: bool = True, 
    escape: None | bool | Callable[[str], str] = True, 
    app: str = "web", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """迭代目录、标签、星标，获取文件信息

    .. note::
        这个函数可以罗列某个目录、标签（``app="label"``）、星标（``payload={"star": 1}``）下的所有文件或目录，支持一些筛选条件

    .. tip::
        当 ``app="web"`` 时，还可以获取其它 ``aid`` 的文件列表，例如，你可以用下面的代码获取所有已经被永久删除且不超过 200 MB 的文件信息

        .. code:: python

            from p115client import P115Client
            from p115client.tool import iter_fs_nodes

            client = P115Client.from_path()

            # NOTE: 你还可以指定 suffix 或 type，做进一步筛选
            files = list(iter_fs_nodes(
                client, 
                {"aid": 120, "show_dir": 0, "max_size": 1024*1024*200}, 
                max_workers=None, 
            ))

        更进一步的，你还可以获取已经被删除的所有文件和一级目录，这些文件可以随时用于恢复（如果你知道怎么做的话）

        .. code:: python

            from p115client import P115Client
            from p115client.tool import iter_fs_nodes
            client = P115Client.from_path()

            folders = list(iter_fs_nodes(client, {"aid": 120, "nf": 1}, max_workers=None))
            files = list(iter_fs_nodes(client, {"aid": 120, "show_dir": 0}, max_workers=None, cooldown=0.1))

    :param client: 115 客户端或 cookies
    :param payload: 请求参数（字典）或 id 或 pickcode
    :param page_size: 分页大小
    :param first_page_size: 首次拉取的分页大小，如果 <= 0，则和 `page_size` 相同
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app_api_suffix: 当 ``app`` 不是 web 端且 ``use_media_api=False``时，调用 ``getattr(client, "fs_files_app" + str(app_api_suffix))``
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

    :param app: 使用指定 app（设备）的接口
    :param cooldown: 冷却时间，单位为秒。如果为 None，则用默认值（非并发时为 0，并发时为 1/2）
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，返回此目录内的文件信息（文件和目录）
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if isinstance(payload, (int, str)):
        payload = {"cid": _get_id(payload)}
    suffix = payload.get("suffix")
    if suffix:
        use_media_api = False
    show_files = bool(suffix or payload.get("type"))
    if show_files:
        payload.setdefault("show_dir", 0)
    if not ensure_file:
        payload["count_folders"] = 1
    if ensure_file:
        payload["show_dir"] = 0
        payload.setdefault("cur", 0 if show_files else 1)
    elif ensure_file is False:
        payload["show_dir"] = 1
        payload.setdefault("cur", 1)
        payload["nf"] = 1
    if payload.get("type") == 99:
        payload.pop("type", None)
    if payload.get("show_dir"):
        use_media_api = False
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    if isinstance(escape, bool):
        if escape:
            from posixpatht import escape
        else:
            escape = posix_escape_name
    escape = cast(None | Callable[[str], str], escape)
    hold_top = hold_top and app != "label"
    counter: dict = defaultdict(int)
    get_next_num = count(1).__next__
    def check_dup(info: dict, /):
        fid = get_first(info, "fid", "cid", "file_id", "category_id")
        cnt = counter[fid] = counter[fid] + 1
        if cnt > 1:
            message = f"{get_next_num()}: cid={payload["cid"]} found duplicate data during iteration: {cnt}× id={fid} => {info!r}"
            if raise_for_change:
                throw(errno.EBUSY, message)
            else:
                warn(message, category=P115Warning)
    def gen_step():
        top_id = int(payload.get("cid") or 0)
        with with_iter_next(fs_files_iter(
            client, 
            payload, 
            page_size=page_size, 
            first_page_size=first_page_size, 
            app=app, 
            app_api_suffix=app_api_suffix, 
            use_media_api=use_media_api, 
            use_folder_api=use_folder_api, 
            raise_for_changed_count=raise_for_change, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            async_=async_, 
            **request_kwargs, 
        )) as get_next:
            while True:
                resp = yield get_next()
                if hold_top:
                    update_resp_ancestors(resp, id_to_dirnode)
                    if top_ancestors := resp.get("ancestors"):
                        if escape is None:
                            top_path = "/".join(a["name"] for a in top_ancestors)
                        else:
                            top_path = "/".join(escape(a["name"]) for a in top_ancestors)
                        if top_path:
                            topdir = top_path + "/"
                        else:
                            topdir = top_path = "/"
                for info in resp["data"]:
                    check_dup(info)
                    if normalize_attr is None:
                        attr: Mapping | OverviewAttr = overview_attr(info)
                    else:
                        attr = info = normalize_attr(info)
                    if attr["is_dir"]:
                        if id_to_dirnode is not ...:
                            id_to_dirnode_set(id_to_dirnode, attr["id"], (attr["name"], attr["parent_id"]))
                        if ensure_file is True:
                            continue
                    elif ensure_file is False:
                        continue
                    if hold_top:
                        info["top_id"]            = top_id
                        if top_ancestors:
                            info["top_ancestors"] = top_ancestors
                            info["top_path"]      = top_path
                    if attr["parent_id"] == top_id:
                        name = attr["name"]
                        if escape is not None:
                            name = escape(name)
                        if hold_top and top_ancestors:
                            info["ancestors"] = [
                                *top_ancestors, 
                                {"name": attr["name"], "id": attr["id"], "parent_id": top_id}, 
                            ]
                            info["path"] = topdir + name
                    yield Yield(info)
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_download_nodes(
    client: str | PathLike | P115Client, 
    pickcodes: str | int | Mapping | Iterable[str | int | Mapping] = "", 
    page_size: int = 5000, 
    files: bool = True, 
    ensure_name: bool = False, 
    use_supervision: bool = False, 
    get_raw: bool = False, 
    start_depth: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_page: int = 0, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_download_nodes(
    client: str | PathLike | P115Client, 
    pickcodes: str | int | Mapping | Iterable[str | int | Mapping] = "", 
    page_size: int = 5000, 
    files: bool = True, 
    ensure_name: bool = False, 
    use_supervision: bool = False, 
    get_raw: bool = False, 
    start_depth: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_page: int = 0, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_download_nodes(
    client: str | PathLike | P115Client, 
    pickcodes: str | int | Mapping | Iterable[str | int | Mapping] = "", 
    page_size: int = 5000, 
    files: bool = True, 
    ensure_name: bool = False, 
    use_supervision: bool = False, 
    get_raw: bool = False, 
    start_depth: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = ..., 
    keep_order: bool = False, 
    raise_for_change: bool = True, 
    cooldown: float = 0, 
    max_page: int = 0, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一个目录内所有的文件或者目录的信息（简略）

    .. caution::
        应该是 BUG，当拉取目录列表（``files=False``），即使数目正确，也可能因为重复而遗漏，因为不能保证服务器后台的排序在整个拉取过程中保持一致

    :param client: 115 客户端或 cookies
    :param pickcodes: 若干个目录的 pickcode 或 id，如果为空，则是根目录
    :param page_size: 分页大小，取值范围 1~5000
    :param files: 如果为 True，则只获取文件，否则只获取目录
    :param ensure_name: 确保返回数据中有 "name" 字段
    :param use_supervision: 如果为 True，则调用 ``client.fs_supervison_list``，虽然稍慢，但会得到更多信息（"is_collect" 和 "type" 等）
    :param get_raw: 返回原始数据
    :param start_depth: 开始深度，在此深度之前，先用 ``p115client.tool.iterdir()``
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param keep_order: 是否保留先后顺序，允许乱序会更快
    :param raise_for_change: 分批拉取时，发现发生变化后，是否报错
    :param cooldown: 接口调用冷却时间，单位：秒
    :param max_page: 最大页数，如果 <= 0，则不作限定。如果可调用，不接受参数时，直接调用它以获取最大页数，否则，接受 call 的返回数据来获取最大页数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生文件或者目录的简略信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if max_workers is None or max_workers < 0:
        max_workers = 20 if async_ else min(32, (process_cpu_count() or 1) + 4)
    if not 0 < page_size <= 5000:
        page_size = 5000
    get_nodes: Callable
    if files:
        if app in ("", "web", "desktop", "aps"):
            get_nodes = client.download_files
        else:
            get_nodes = partial(client.download_files_app, app=app)
    else:
        ensure_name = False
        if app in ("", "web", "desktop", "aps"):
            get_nodes = client.download_folders
        else:
            get_nodes = partial(client.download_folders_app, app=app)
        if id_to_dirnode is None:
            id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    counter: dict = defaultdict(int)
    key_id = "pc" if files else "fid"
    get_next_num = count(1).__next__
    def check_dup(info: dict, /):
        fid = info[key_id]
        cnt = counter[fid] = counter[fid] + 1
        if cnt > 1:
            message = f"{get_next_num()}: found duplicate data during iteration: {cnt}× {key_id}={fid!r} => {info!r}"
            if raise_for_change:
                throw(errno.EBUSY, message)
            else:
                warn(message, category=P115Warning)
    def parse(_, content: bytes, /) -> dict:
        resp = json_maybe_decrypt_parse(_, content)
        check_response(resp)
        if ls := resp["data"].get("list"):
            if get_raw:
                for info in ls:
                    check_dup(info)
            elif files:
                for i, info in enumerate(ls):
                    check_dup(info)
                    ls[i] = {
                        "is_dir": False, 
                        "id": to_id(info["pc"]), 
                        "pickcode": info["pc"], 
                        "parent_id": int(info["pid"]), 
                        "size": info["fs"], 
                    }
                    if "sha1" in info:
                        ls[i]["sha1"] = info["sha1"]
            else:
                for i, info in enumerate(ls):
                    check_dup(info)
                    ls[i] = {
                        "is_dir": True, 
                        "id": int(info["fid"]), 
                        "name": info["fn"], 
                        "parent_id": int(info["pid"]), 
                    }
                if id_to_dirnode is not ... and id_to_dirnode is not None:
                    for attr in ls:
                        id_to_dirnode_set(id_to_dirnode, attr["id"], (attr["name"], attr["parent_id"]))
        return resp
    call = partial(get_nodes, **dict(request_kwargs, parse=parse, async_=async_))
    is_multi = True
    if isinstance(pickcodes, (int, str, Mapping)):
        pickcode = _get_pickcode(client, pickcodes)
        if not pickcode or start_depth > 0:
            pickcodes = pickcode,
        else:
            is_multi = False
    else:
        pickcodes = tuple(dict.fromkeys(_get_pickcode(client, pc) for pc in pickcodes))
        if not pickcodes or "" in pickcodes:
            pickcodes = "",
        elif len(pickcodes) == 1:
            pickcode = pickcodes[0]
            if is_multi := start_depth > 0:
                pickcodes = pickcode,
    if is_multi:
        from .iterdir import iterdir
        def gen_step():
            nonlocal pickcodes, start_depth
            pickcodes = cast(Sequence[str], pickcodes)
            if not pickcodes[0] or start_depth > 0:
                pcs = pickcodes
                pickcodes = []
                add_pickcode = pickcodes.append
                attrs: list[dict] = []
                add_attr = attrs.append
                for pc in pcs:
                    with with_iter_next(iterdir(
                        client, 
                        pc, 
                        ensure_file=None if files else False, 
                        normalize_attr=normalize_attr_simple, 
                        id_to_dirnode=id_to_dirnode, 
                        raise_for_change=raise_for_change, 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )) as get_next:
                        while True:
                            attr = yield get_next()
                            if get_raw:
                                if attr["is_dir"]:
                                    if not files:
                                        add_attr({
                                            "fid": attr["id"], 
                                            "fn": attr["name"], 
                                            "pid": attr["parent_id"], 
                                        })
                                    add_pickcode(attr["pickcode"])
                                elif files:
                                    add_attr({
                                        "pid": attr["parent_id"], 
                                        "pc": attr["pickcode"], 
                                        "fn": attr["name"], 
                                        "fs": attr["size"], 
                                        "sha1": attr["sha1"], 
                                    })
                            else:
                                if attr["is_dir"]:
                                    if not files:
                                        add_attr(attr)
                                    add_pickcode(attr["pickcode"])
                                elif files:
                                    add_attr(attr)
                    if attrs:
                        yield Yield(attrs)
                    del add_pickcode, attrs, add_attr
            start_depth -= 1
            if keep_order or start_depth > 0:
                for pickcode in pickcodes:
                    yield Yield(iter_download_nodes(
                        client, 
                        pickcode, 
                        page_size=page_size, 
                        files=files, 
                        ensure_name=ensure_name, 
                        get_raw=get_raw, 
                        start_depth=start_depth, 
                        id_to_dirnode=id_to_dirnode, 
                        keep_order=keep_order, 
                        raise_for_change=raise_for_change, 
                        cooldown=cooldown, 
                        max_workers=max_workers, 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    ))
            else:
                with with_iter_next(iter_page_multi(
                    call, 
                    ({"pickcode": pc} for pc in pickcodes), 
                    check_for_stop=lambda _, _2, resp: not resp["data"]["has_next_page"], 
                    retry_for_exception=lambda e, /: is_timeouterror(e) or isinstance(e, Exception) and 0 < get_status_code(e) < 400, 
                    page_size=page_size, 
                    key_page_size="per_page", 
                    cooldown=cooldown, 
                    max_workers=max_workers, 
                    async_=async_, # type: ignore
                )) as get_next:
                    while True:
                        resp = yield get_next()
                        check_response(resp)
                        data = resp["data"]
                        if id_to_dirnode is not ... and id_to_dirnode and (root := data.get("root")):
                            cid = int(root["fid"])
                            name = root["fn"]
                            if (t := cast(tuple[str, int] | None, id_to_dirnode.get(cid))) and name != t[0]:
                                id_to_dirnode_set(id_to_dirnode, cid, (name, t[1]))
                        if ls := data.get("list"):
                            yield Yield(ls)
    else:
        def gen_step():
            with with_iter_next(iter_page(
                call, 
                {"pickcode": pickcode}, 
                check_for_stop=lambda _, _2, resp: not resp["data"]["has_next_page"], 
                retry_for_exception=lambda e, /: is_timeouterror(e) or isinstance(e, Exception) and 0 < get_status_code(e) < 400, 
                page_size=page_size, 
                max_page=max_page, 
                key_page_size="per_page", 
                keep_order=keep_order, 
                cooldown=cooldown, 
                max_workers=max_workers, 
                async_=async_, # type: ignore
            )) as get_next:
                while True:
                    resp = yield get_next()
                    check_response(resp)
                    data = resp["data"]
                    if id_to_dirnode is not ... and id_to_dirnode and (root := data.get("root")):
                        cid = int(root["fid"])
                        name = root["fn"]
                        if (t := cast(tuple[str, int] | None, id_to_dirnode.get(cid))) and name != t[0]:
                            id_to_dirnode_set(id_to_dirnode, cid, (name, t[1]))
                    if ls := data.get("list"):
                        yield Yield(ls)
    it = run_gen_step_iter(gen_step, async_)
    if ensure_name:
        if use_supervision:
            if app in ("", "web", "desktop", "aps"):
                fs_supervision_list: Callable = client.fs_supervision_list
            else:
                fs_supervision_list = client.fs_supervision_list_app
            def update_attrs_by_data(attrs, data, /):
                if get_raw:
                    for attr in attrs:
                        if info := data.get(attr["pc"]):
                            attr["fn"] = info["file_name"]
                            attr["sha1"] = info["file_sha1"]
                else:
                    for attr in attrs:
                        if info := data.get(attr["pickcode"]):
                            attr.update(normalize_attr_simple(info))
            def ensure_names(attrs: Sequence[dict], /):
                if not attrs:
                    return attrs
                get_key = itemgetter("pc" if get_raw else "pickcode")
                if async_:
                    async def request(attrs=attrs, /):
                        resp = await fs_supervision_list(
                            map(get_key, attrs), 
                            async_=True, 
                            **request_kwargs, 
                        )
                        if resp.get("error") != "文件不存在":
                            check_response(resp)
                            update_attrs_by_data(attrs, resp["data"])
                        return attrs
                    return request()
                else:
                    resp = fs_supervision_list(
                        map(get_key, attrs), 
                        **request_kwargs, 
                    )
                    check_response(resp)
                    update_attrs_by_data(attrs, resp["data"])
                return attrs
        else:
            file_skim = client.fs_file_skim
            def update_attrs_by_data(attrs, data, /):
                if get_raw:
                    f_pickcode, f_name = "pc", "fn"
                else:
                    f_pickcode, f_name = "pickcode", "name"
                if "sha1" in attrs[0]:
                    nodes: dict = {
                        node["pick_code"]: node["file_name"]
                        for node in data
                    }
                    for attr in attrs:
                        if name := nodes.get(attr[f_pickcode]):
                            attr[f_name] = name
                else:
                    nodes = {
                        node["pick_code"]: (
                            node["file_name"], 
                            node["sha1"], 
                        ) for node in data
                    }
                    for attr in attrs:
                        if name_sha1 := nodes.get(attr[f_pickcode]):
                            attr[f_name] = name_sha1[0]
                            attr["sha1"] = name_sha1[1]
            def ensure_names(attrs: Sequence[dict], /):
                if not attrs:
                    return attrs
                elif async_:
                    async def request(attrs=attrs, /):
                        while True:
                            resp = await file_skim(
                                (a["id"] for a in attrs), 
                                method="POST", 
                                async_=True, 
                                **request_kwargs, 
                            )
                            if resp["state"] or resp.get("error") != "参数错误。":
                                break
                        if resp.get("error") != "文件不存在":
                            check_response(resp)
                            update_attrs_by_data(attrs, resp["data"])
                        return attrs
                    return request()
                else:
                    while True:
                        resp = file_skim(
                            (a["id"] for a in attrs), 
                            method="POST", 
                            **request_kwargs, 
                        )
                        if resp["state"] or resp.get("error") != "参数错误。":
                            break
                    if resp.get("error") != "文件不存在":
                        check_response(resp)
                        update_attrs_by_data(attrs, resp["data"])
                return attrs
        it = conmap(
            ensure_names, 
            it, # type: ignore
            max_workers=max_workers, 
            async_=async_, # type: ignore
        )
    return chain_from_iterable(it, async_=async_)


@overload
def iter_nodes(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    all_pickcodes: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    path_already: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    all_pickcodes: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    path_already: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    all_pickcodes: bool = False, 
    with_ancestors: bool = False, 
    with_path: bool = False, 
    path_already: bool = False, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 的信息

    :param client: 115 客户端或 cookies
    :param ids: 一组目录的 id 或 pickcode（如果包括文件，则会被忽略）
    :param skim: 是否只获取简略信息，如果为 False，则获取各种完整信息
    :param all_pickcodes: 保证 ``ids`` 里全都是/有 pickcode（此时就可以直接用 ``client.fs_supervision_list()`` 接口，节约一些时间）
    :param with_ancestors: 文件信息中是否要包含 "ancestors"
    :param with_path: 文件信息中是否要包含 "path"
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 `posix_escape_name` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param path_already: 如果为 True，则说明 ``id_to_dirnode`` 中已经具备构建路径所需要的目录节点，所以不会再去拉取目录节点的信息
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典，如果为 ...，则忽略
    :param batch_size: 批次大小，分批次，每次提交的 id 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param sleep_interval: （``skim=False`` 时）拉取文件列表时，发现文件数不对时，睡眠一定时间后重试
    :param no_deletion: （``skim=False`` 时）确定所有 id 都是有效的，不会有已被删除的
    :param replace_label: （``skim=False`` 时）是否替换所有标签，如果为 True，速度会快得多，但会清空所有标签
    :param app: （``skim=False`` 时）使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    from .iterdir import ensure_path
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    payload: dict = {}
    if batch_size > 0:
        payload["batch_size"] = batch_size
    if skim:
        if all_pickcodes:
            call_iter: Callable = iter_nodes_by_supervision_list
            request_kwargs["app"] = app
        else:
            call_iter = iter_nodes_by_file_skim
            payload["ensure_parent_id"] = True
    else:
        call_iter = iter_nodes_by_label
        payload["sleep_interval"] = sleep_interval
        payload["no_deletion"] = no_deletion
        payload["replace_label"] = replace_label
        request_kwargs["app"] = app
    it = call_iter(
        client, 
        ids, 
        max_workers=max_workers, 
        **payload, 
        async_=async_, 
        **request_kwargs, 
    )
    if with_path or with_ancestors:
        request_kwargs["app"] = app
        it = ensure_path(
            client, 
            it, 
            cid=None, 
            with_ancestors=with_ancestors, 
            with_path=with_path, 
            path_already=path_already, 
            escape=escape, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )
    return it


@overload
def iter_nodes_and_ancestors(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_and_ancestors(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_and_ancestors(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    skim: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    batch_size: int = 5_000, 
    max_workers: None | int = None, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 以及它们的祖先节点的信息

    :param client: 115 客户端或 cookies
    :param ids: 一组目录的 id 或 pickcode（如果包括文件，则会被忽略）
    :param skim: 是否只获取简略信息，如果为 False，则获取各种完整信息
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典，如果为 ...，则忽略
    :param batch_size: 批次大小，分批次，每次提交的 id 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param sleep_interval: （``skim=False`` 时）拉取文件列表时，发现文件数不对时，睡眠一定时间后重试
    :param no_deletion: （``skim=False`` 时）确定所有 id 都是有效的，不会有已被删除的
    :param replace_label: （``skim=False`` 时）是否替换所有标签，如果为 True，速度会快得多，但会清空所有标签
    :param app: （``skim=False`` 时）使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    elif id_to_dirnode is ...:
        id_to_dirnode = {}
    payload: dict = {}
    if batch_size > 0:
        payload["batch_size"] = batch_size
    if skim:
        call_iter: Callable = iter_nodes_by_file_skim
        payload["ensure_parent_id"] = True
    else:
        call_iter = iter_nodes_by_label
        payload["sleep_interval"] = sleep_interval
        payload["no_deletion"] = no_deletion
        payload["replace_label"] = replace_label
        request_kwargs["app"] = app
    def gen_step():
        fids = set(map(_get_id, ids))
        add_fid = fids.add
        while fids:
            with with_iter_next(call_iter(
                client, 
                tuple(fids), 
                **payload, 
                max_workers=max_workers, 
                async_=async_, 
                **request_kwargs, 
            )) as get_next:
                fids.clear()
                while True:
                    attr = yield get_next()
                    fid, pid = attr["id"], attr["parent_id"]
                    if attr["is_dir"] and fid not in id_to_dirnode:
                        id_to_dirnode_set(id_to_dirnode, fid, (attr["name"], pid))
                    if pid and pid not in id_to_dirnode:
                        add_fid(pid)
                    yield Yield(attr)
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_nodes_by_file_skim(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    ensure_parent_id: bool = False, 
    batch_size: int = 50_000, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_file_skim(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping], 
    ensure_parent_id: bool = False, 
    batch_size: int = 50_000, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_file_skim(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping], 
    ensure_parent_id: bool = False, 
    batch_size: int = 50_000, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组节点的简略信息

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id 或 pickcode
    :param ensure_parent_id: 确保 "parent_id" 字段存在
    :param batch_size: 批次大小，分批次，每次提交的 id 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，获取节点的简略信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    @as_gen_step
    def get_nodes(ids, /):
        resp = yield client.fs_file_skim(
            map(_get_id, ids), 
            method="POST", 
            async_=async_, 
            **request_kwargs, 
        )
        if resp.get("error") == "文件不存在":
            return []
        check_response(resp)
        nodes = resp["data"]
        for node in nodes:
            node["id"] = int(node.pop("file_id"))
            node["name"] = node.pop("file_name")
            node["size"] = int(node.pop("file_size"))
            node["pickcode"] = node["pick_code"]
        if ensure_parent_id:
            resp = yield client.fs_supervision_list((a["pickcode"] for a in nodes), async_=async_, **request_kwargs)
            check_response(resp)
            d = {pc: normalize_attr(node) for pc, node in resp["data"].items()}
            for node in nodes:
                node.update(d[node["pickcode"]])
        return nodes
    return chain_from_iterable(
        conmap(
            get_nodes, 
            chunked(ids, batch_size), # type: ignore
            max_workers=max_workers, 
            async_=async_, # type: ignore
        ), 
        async_=async_, 
    )


@overload
def iter_nodes_by_supervision_list(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | Mapping], 
    batch_size: int = 40_000, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_supervision_list(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | Mapping], 
    batch_size: int = 40_000, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_supervision_list(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | Mapping], 
    batch_size: int = 40_000, 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 pickcode 的信息

    .. caution::
        pickcode 必须是实际的值，不能自己计算出来，不然会和数据库的对不上，导致搜索失败

    :param client: 115 客户端或 cookies
    :param pickcodes: 一组文件或目录的 pickcode
    :param batch_size: 批次大小，分批次，每次提交的 pickcode 数
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        fs_supervision_list: Callable = client.fs_supervision_list
    else:
        fs_supervision_list = client.fs_supervision_list_app
        request_kwargs["app"] = app
    @as_gen_step
    def get_nodes(pickcodes: dict, /):
        resp = yield fs_supervision_list(
            (_get_pickcode(client, p) for p in pickcodes), 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        it: Iterator[dict] = filterfalse(itemgetter("check_code"), resp["data"])
        if normalize_attr is not None:
            it = map(normalize_attr, resp["data"].values())
        return it
    return chain_from_iterable(
        conmap(
            get_nodes, 
            chunked(pickcodes, batch_size), 
            max_workers=max_workers, 
            async_=async_, 
        ), 
        async_=async_, 
    )


@overload
def iter_nodes_by_label(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    batch_size: int = 5_000, 
    max_workers: None | int = 0, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_label(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    batch_size: int = 5_000, 
    max_workers: None | int = 0, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_label(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    batch_size: int = 5_000, 
    max_workers: None | int = 0, 
    sleep_interval: float = 1, 
    no_deletion: bool = False, 
    replace_label: bool = True, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """通过先加标签，然后用文件列表接口获取一组 id 的信息

    .. note::
        可以对一组 id 批量获得各种信息，但如果想要获得备注 "desc"，要求指定 ``batch_size <= 1150``，且 ``app`` 不能是 ""、"web"、"desktop"、"aps"

        .. code:: python

            ids = (...)
            id_to_desc = {a["id"]: a["desc"] for a in iter_nodes_by_label(client, ids, replace_label=False, batch_size=1150, max_workers=None)}

    .. tip::
        如果发现有遗漏的，而且你确信它们是现存的，你只要另外再对这些遗漏的拉取一次即可

    :param client: 115 客户端或 cookies
    :param ids: 一组目录的 id 或 pickcode（如果包括文件，则会被忽略）
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param batch_size: 批次大小，分批次，每次提交的 id 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param sleep_interval: 拉取文件列表时，发现文件数不对时，睡眠一定时间后重试
    :param no_deletion: 确定所有 id 都是有效的，不会有已被删除的
    :param replace_label: 是否替换所有标签，如果为 True，速度会快得多，但会清空所有标签
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if batch_size <= 0:
        batch_size = 5_000
    elif batch_size > 10_000:
        batch_size = 10_000
    if max_workers is None or max_workers < 0:
        if async_:
            max_workers = 32
        else:
            max_workers = min(32, (process_cpu_count() or 1) + 4)
    is_webapi = app in ("", "web", "desktop", "aps")
    @as_gen_step
    def get_response(batch, /):
        label_name = b85encode(uuid4().bytes).decode("ascii")
        while True:
            if is_webapi:
                resp = yield client.fs_label_add(
                    label_name, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                resp = yield client.fs_label_add_app(
                    label_name[:20], 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            if resp.get("code") != 21001:
                check_response(resp)
                label_name = resp["data"][0]["name"]
                break
        label_id = int(resp["data"][0]["id"])
        try:
            if replace_label:
                yield update_label(
                    client, 
                    batch, 
                    label_id, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                yield batch_label(
                    client, 
                    batch, 
                    {"action": "add", "file_label": label_id}, 
                    async_=async_, 
                    **request_kwargs, 
                )
            count = -1
            size = len(batch)
            while True:
                if label_name:
                    if is_webapi:
                        resp = yield client.fs_label_list(
                            {
                                "keyword": label_name, 
                                "sort": "create_time", 
                                "order": "desc", 
                                "limit": 1, 
                                "count_file": 1, 
                            }, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    else:
                        resp = yield client.fs_label_list_app(
                            {
                                "keyword": label_name, 
                                "sort": "create_time", 
                                "order": "desc", 
                                "limit": 1, 
                                "count_file": 1, 
                            }, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    check_response(resp)
                    count_ = resp["data"]["list"][0]["file_count"]
                else:
                    if is_webapi:
                        resp = yield client.fs_search(
                            {"file_label": label_id, "limit": 1}, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    else:
                        resp = yield client.fs_search_app(
                            {"file_label": label_id, "limit": 1}, 
                            app=app, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    check_response(resp)
                    count_ = resp["count"]
                if count_ == size or not no_deletion and count_ == count:
                    if is_webapi:
                        if app:
                            resp = yield client.fs_label_files(
                                {"label_id": label_id, "limit": size}, 
                                async_=async_, 
                                **request_kwargs, 
                            )
                        else:
                            resp = yield client.fs_search(
                                {"file_label": label_id, "limit": size}, 
                                async_=async_, 
                                **request_kwargs, 
                            )
                    elif size <= 1150:
                        resp = yield client.fs_search_app(
                            {"file_label": label_id, "limit": size}, 
                            app=app, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    else:
                        # NOTE: 使用 search 接口，但还用 web 端接口，因为 app 端接口一次最多获取 1150 条
                        resp = yield client.fs_search(
                            {"file_label": label_id, "limit": size}, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                    check_response(resp)
                    if count_ == (count_ := resp["count"]):
                        if count_ != size:
                            warn(f"{label_id=!r} may be missing data or deleted items, expected {size!r}, got {count_!r}", category=P115Warning)
                        break
                count = count_
                if sleep_interval > 0:
                    if async_:
                        yield async_sleep(sleep_interval)
                    else:
                        sleep(sleep_interval)
            if normalize_attr is None:
                return resp["data"]
            return map(normalize_attr, resp["data"])
        finally:
            if is_webapi:
                yield client.fs_label_del(
                    label_id, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                yield client.fs_label_del_app(
                    label_id, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
    return chain_from_iterable(
        conmap(
            get_response, 
            batched(map(_get_id, ids), batch_size), 
            max_workers=max_workers, 
            async_=async_, 
        ), 
        async_=async_, 
    )


@overload
def iter_nodes_by_file(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_file(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_file(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 的信息

    .. caution::
        风控比较严重，请谨慎使用

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        fs_file: Callable = client.fs_file
    else:
        fs_file = client.fs_file_app
    def project(resp: dict, /) -> None | dict:
        if "已删除" in resp.get("message", ""):
            return None
        check_response(resp)
        info = resp["data"]
        if not isinstance(info, dict):
            info = info[0]
        if normalize_attr is not None:
            info = normalize_attr(info)
        return info
    return do_filter(None, do_map(
        project, 
        conmap(
            partial(fs_file, async_=async_, **request_kwargs), 
            map(_get_id, ids), 
            max_workers=max_workers, 
            async_=async_, 
        ), 
    ))


@overload
def iter_nodes_by_supervision(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | int | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_supervision(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | int | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_supervision(
    client: str | PathLike | P115Client, 
    pickcodes: Iterable[str | int | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 的信息

    :param client: 115 客户端或 cookies
    :param pickcodes: 一组文件或目录的 pickcode 或 id
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        fs_supervision: Callable = client.fs_supervision
    elif app == "document":
        fs_supervision = client.fs_document
    else:
        fs_supervision = client.fs_supervision_app
        request_kwargs["app"] = app
    def project(resp: dict, /) -> None | dict:
        if app == "document":
            if (data := resp.get("data")) and data.get("file_name"):
                resp["state"] = True
        elif not resp["data"]["file_name"] if resp["state"] else resp.get("msg") == "必传参数少了":
            return None
        check_response(resp)
        return resp["data"]
    return do_filter(None, do_map(
        project, 
        conmap(
            partial(fs_supervision, async_=async_, **request_kwargs), 
            (_get_pickcode(client, p) for p in pickcodes), 
            max_workers=max_workers, 
            async_=async_, 
        )))


@overload
def iter_nodes_by_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 的信息

    .. caution::
        风控比较严重，且速度较慢，请斟酌使用

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if not isinstance(client, P115Client) or app == "open":
        fs_info: Callable = client.fs_info_open
    elif app in ("", "web", "desktop", "aps"):
        fs_info = client.fs_category_get
    else:
        fs_info = client.fs_category_get_app
        request_kwargs["app"] = app
    def project(resp: dict, /) -> None | dict:
        if not resp or resp.get("errno") == 70005 or resp.get("data") == []:
            return None
        check_response(resp)
        return resp
    return do_filter(None, do_map(
        project, 
        conmap(
            partial(fs_info, async_=async_, **request_kwargs), 
            map(_get_id, ids), 
            max_workers=max_workers, 
            async_=async_, 
        )
    ))


@overload
def iter_nodes_by_update(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_update(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_update(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组 id 的信息

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id 或 pickcode
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def project(resp: dict, /) -> None | dict:
        if error := resp.get("error"):
            if "不存在" in error:
                return None
        check_response(resp)
        return resp["data"]
    return do_filter(None, do_map(
        project, 
        conmap(
            partial(client.fs_files_update_app, app=app, async_=async_, **request_kwargs), 
            ({"file_id": _get_id(id), "show_play_long": 0} for id in ids), 
            max_workers=max_workers, 
            async_=async_, # type: ignore
        )
    ))


# TODO: 再增加打星标（"star_image"和"star_file"）和打标签（"folder_label"），并且还要支持一种分块推送、拉取的模式，而不是一次性推送完，然后拉取
@overload
def iter_nodes_by_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    app: str = "web", 
    cooldown: float = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    app: str = "web", 
    cooldown: float = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    app: str = "web", 
    cooldown: float = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """通过先发送事件，然后收集这个事件，来获取一组 id 的信息

    .. note::
        如果未收集到事件，则说明文件 id 不存在或者已删除，你也可以因此找出所有的无效 id

    .. note::
        如果 ``app="web"``，则最多一次获取前 10,000 条数据，此时必须克制 ``ids`` 的规模在 10,000 以下

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id 或 pickcode
    :param type: 事件类型

        - "doc": 推送 "browse_document" 事件
        - "img": 推送 "browse_image" 事件

    :param app: 使用指定 app（设备）的接口
    :param cooldown: 冷却时间，大于 0 时，两次拉取操作事件的接口调用之间至少间隔这么多秒
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if type == "doc":
        event_name = "browse_document"
    else:
        event_name = "browse_image"
    def gen_step():
        ts = int(time())
        fids = set(map(_get_id, ids))
        yield life_show(client, async_=async_, **request_kwargs)
        yield post_event(
            client, 
            fids, 
            type=type, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        discard = fids.discard
        with with_iter_next(iter_life_behavior_once(
            client, 
            from_time=ts, 
            type=event_name, 
            app=app, 
            cooldown=cooldown, 
            async_=async_, 
            **request_kwargs, 
        )) as get_next:
            while fids:
                event: dict = yield get_next()
                fid = int(event["file_id"])
                if fid in fids:
                    yield Yield(event)
                    discard(fid)
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_nodes_by_browse_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    big_batch: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_browse_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    big_batch: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_browse_event(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    type: Literal["doc", "img"] = "img", 
    big_batch: bool = False, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """通过先发送事件，然后收集这个事件，来获取一组 id 的信息

    .. note::
        如果未收集到事件，则说明文件 id 不存在或者已删除，你也可以因此找出所有的无效 id

    .. attention::
        不要并发使用此函数，如果发现有遗漏，且确信遗漏的是存在的，可以专门对遗漏的再跑一次

    :param client: 115 客户端或 cookies
    :param ids: 一组文件或目录的 id 或 pickcode
    :param type: 事件类型

        - "doc": 推送 "browse_document" 事件
        - "img": 推送 "browse_image" 事件

    :param big_batch: 是否大批量，小批量一次推 90 个， 大批量一次推 950 个
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if type == "doc":
        event_name = "browse_document"
    else:
        event_name = "browse_image"
    iter_items: Callable
    if big_batch:
        # NOTE: 每次最多获取 1,000 条，考虑到推送约需 8 秒，空出 50 条应对期间的随机混入
        batch_size = 950
        if app in ("", "web", "desktop", "aps"):
            iter_items = client.life_behavior_detail
        else:
            iter_items = partial(client.life_behavior_detail_app, app=app)
    else:
        # NOTE: 每次最多获取 100 条，考虑到推送约需 1 秒，空出 5 条应对期间的随机混入
        batch_size = 95
        iter_items = partial(client.life_recent_operation_items, app=app)
    def gen_step():
        yield life_show(client, async_=async_, **request_kwargs)
        for fids in batched(map(_get_id, ids), batch_size):
            yield post_event(
                client, 
                fids, 
                type=type, 
                app=app, 
                max_workers=0, 
                async_=async_, 
                **request_kwargs, 
            )
            resp = yield iter_items(
                event_name, 
                async_=async_, 
                **request_kwargs, 
            )
            sids = set(map(str, fids))
            for item in resp["data"]["list"]:
                if item["file_id"] in sids:
                    yield Yield(item)
    return run_gen_step_iter(gen_step, async_)



# TODO: 支持分批处理，首先去除所有的星标，然后按批进行打星标和获取文件信息，获取完成后清空星标，如此可以控制规模，加快拉取速度
# TODO: client.fs_files 支持按星标时间排序，似乎很实用，但打星标比打标签慢，而且删掉星标也很慢
@overload
def iter_nodes_by_star(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "android", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_star(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "android", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_star(
    client: str | PathLike | P115Client, 
    ids: Iterable[int | str | Mapping], 
    normalize_attr: None | Callable[[dict], dict] = normalize_attr, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "android", 
    cooldown: None | float = None, 
    max_workers: None | int = 0, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """通过先打星标，然后用文件列表接口获取一组 id 的信息

    .. caution::
        在打星标后，随即还会把备注清空（借助于设置备注，以改变更新时间）

    .. caution::
        如果有任一 id 已经被删除，则打星标时会报错

    .. note::
        为稳妥起见，尽量只传入目录的 id，而不要有任何文件的 id，除非你确定用 web 端接口。
        目前只有 web 端的文件列表拉取接口，支持按打星标时间排序，其它能用上的，也就按照更新时间排序，也就是需要有个步骤来批量更新它们的更新时间，目前是利用更新备注来引发改变更新时间，但这只对目录有效，对文件无效。

    :param client: 115 客户端或 cookies
    :param ids: 一组目录的 id 或 pickcode（如果包括文件，则会被忽略）
    :param normalize_attr: 把数据进行转换处理，使之便于阅读
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param cooldown: 冷却时间，大于 0 时，两次接口调用之间至少间隔这么多秒
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，产生详细的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "chrome") and isinstance(client, P115Client):
        order = ""
        key_mtime = "star_time"
    else:
        order = "user_utime"
        key_mtime = "mtime"
    def gen_step():
        ts = int(time())
        fids = set(map(_get_id, ids))
        discard = fids.discard
        yield update_star(
            client, 
            fids, 
            max_workers=max_workers, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        if order:
            # NOTE: 非 web 端文件列表接口并不能按照星标时间排序，只能利用更新时间排序，但是只有在更新目录的备注后，才会改变更新时间，文件是不会改变的
            yield update_desc(
                client, 
                fids, 
                max_workers=max_workers, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        from .iterdir import iterdir
        with with_iter_next(iterdir(
            client, 
            asc=0, 
            cur=0, 
            order=order, 
            star=1, 
            first_page_size=min(len(fids), 1150), 
            id_to_dirnode=id_to_dirnode, 
            normalize_attr=normalize_attr, 
            app=app, 
            cooldown=cooldown, 
            max_workers=max_workers, 
            async_=async_, # type: ignore
            **request_kwargs, 
        )) as get_next:
            while fids:
                info: dict = yield get_next()
                if normalize_attr is None:
                    attr: Any = normalize_attr_simple(info)
                else:
                    attr = info
                if attr[key_mtime] < ts:
                    break
                cid = attr["id"]
                if cid in fids:
                    yield Yield(info)
                    discard(cid)
    return run_gen_step_iter(gen_step, async_)


@overload
def iter_nodes_by_downurl(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: Iterable[int | str | Mapping], 
    batch_size: int = 50, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[dict]:
    ...
@overload
def iter_nodes_by_downurl(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping], 
    batch_size: int = 50, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[dict]:
    ...
def iter_nodes_by_downurl(
    client: str | PathLike | P115Client | P115OpenClient, 
    pickcodes: Iterable[int | str | Mapping] | AsyncIterable[int | str | Mapping], 
    batch_size: int = 50, 
    max_workers: None | int = 0, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[dict] | AsyncIterator[dict]:
    """获取一组节点的简略信息

    .. tip::
        最好全是目录，不要有文件，不然会尝试获取下载链接（每多一个约多耗时 50ms），导致耗时过长。
        一般不建议使用这个接口，除非有特别的实验或研究需要。

    .. attention::
        此接口响应较慢，且若其中有已经被删除或者不存在，会被忽略

    .. attention::
        并没有使用 web 接口，因为它只能获取文件而不能获取目录的信息，它还要求 pickcode 必须和实际一致，如此看来，靠自己生成会有 4/5 概率失败

    :param client: 115 客户端或 cookies
    :param pickcodes: 一组文件或目录的 id 或 pickcode
    :param batch_size: 批次大小，分批次，每次提交的 id 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，获取节点的简略信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if not isinstance(client, P115Client) or app == "open":
        download_info: Callable = client.download_url_info_open
    else:
        download_info = client.download_url_app
        if app in ("", "chrome", "web", "desktop", "aps"):
            app = "chrome"
        else:
            app = "os_windows"
        request_kwargs["app"] = app
    to_pickcode = client.to_pickcode
    @as_gen_step
    def get_nodes(pickcodes, /):
        resp = yield download_info(
            ",".join(map(to_pickcode, pickcodes)), 
            async_=async_, 
            **request_kwargs, 
        )
        if resp.get("errno") in (50003, 50015):
            return []
        if not resp["state"] and resp.get("code"):
            check_response(resp)
        for id, node in resp["data"].items():
            node["id"] = int(id)
            node["name"] = node.pop("file_name")
            node["size"] = int(node.pop("file_size"))
            node["pickcode"] = node["pick_code"]
        return list(resp["data"].values())
    return chain_from_iterable(
        conmap(
            get_nodes, 
            chunked(pickcodes, batch_size), # type: ignore
            max_workers=max_workers, 
            async_=async_, # type: ignore
        ), 
        async_=async_, 
    )


@overload
def iter_id_by_sha1(
    client: str | PathLike | P115Client, 
    sha1s: str | Iterable[str], 
    batch_size: int = 1_000, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> Iterator[tuple[str, int]]:
    ...
@overload
def iter_id_by_sha1(
    client: str | PathLike | P115Client, 
    sha1s: str | Iterable[str], 
    batch_size: int = 1_000, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> AsyncIterator[tuple[str, int]]:
    ...
def iter_id_by_sha1(
    client: str | PathLike | P115Client, 
    sha1s: str | Iterable[str], 
    batch_size: int = 1_000, 
    max_workers: None | int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> Iterator[tuple[str, int]] | AsyncIterator[tuple[str, int]]:
    """获取一组 sha1 对应的 id

    :param client: 115 客户端或 cookies
    :param sha1s: 一组文件的 sha1，必须未被删除
    :param batch_size: 批次大小，分批次，每次提交的 sha1 数
    :param max_workers: 最大并发数，如果为 None 或 < 0 则自动确定，如果为 0 则单工作者惰性执行
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 迭代器，获取 ``(sha1, id)`` 的元组
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if isinstance(sha1s, str):
        sha1s = sha1s.strip(",").split(",")
    def iter_pairs(resp: dict, /) -> Iterable[tuple[str, int]]:
        check_response(resp)
        return resp["data"].items()
    return chain_from_iterable(
        do_map(
            iter_pairs, 
            conmap(
                partial(client.fs_by_sha1s_app, app=app, async_=async_, **request_kwargs), 
                batched(sha1s, batch_size), 
                max_workers=max_workers, 
                async_=async_, # type: ignore
            ), 
        ), 
        async_=async_, 
    )

# TODO: 还可以把某些一个目录设为共享，就能用罗列共享目录的接口来获取文件信息
# TODO: 还可以分享一些文件，然后直接罗列分享链接里面的文件列表，获取信息，但因此得不到父目录 id
# TODO: 把文件列表添加到我听、我看、听单、相册等，然后从中拉取文件信息列表，可能因此也得不到父目录 id
# TODO: 基于合集的拉取：更一般的来讲，把一堆 id 添加到某个合集，从此合集中获取信息，最后删除此合集
