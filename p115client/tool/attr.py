#!/usr/bin/env python3
# encoding: utf-8

__all__ = [
    "normalize_attr", "normalize_attr_simple", "normalize_attr_web", 
    "normalize_attr_app", "normalize_attr_app2", "type_of_attr", 
    "get_attr", "get_info", "get_ancestors", "get_path", "get_id", 
    "get_id_to_path", "get_id_to_sha1", "get_id_to_name", "get_parent_id", 
    "share_get_attr", "share_get_ancestors", "share_get_path", 
    "share_get_id", "share_get_id_to_path", "share_get_id_to_name", 
    "share_get_parent_id", "share_get_receive_code", "get_file_count", 
    "get_dir_count", "get_pickcode_stable_point", 
]
__doc__ = "这个模块提供了一些和文件或目录信息有关的函数"

from base64 import b32decode
from collections.abc import (
    Callable, Coroutine, Iterable, Mapping, MutableMapping, Sequence, 
)
from contextlib import suppress
from dataclasses import dataclass
from itertools import cycle, dropwhile
from os import PathLike
from re import compile as re_compile
from time import mktime, strptime
from types import EllipsisType
from typing import cast, overload, Any, Final, Literal
from warnings import warn

from dicttools import get_first
from errno2 import errno
from integer_tool import try_parse_int
from iterutils import run_gen_step, first_if, with_iter_next
from p115pickcode import to_id, to_pickcode, get_stable_point
from posixpatht import path_is_dir_form, splitext, splits

from ..client import check_response, P115Client, P115OpenClient
from ..const import CLASS_TO_TYPE, SUFFIX_TO_TYPE, ID_TO_DIRNODE_CACHE
from ..exception import throw, P115Warning
from ..type import AncestorDict, IdToDirnodeProxy, P115ID
from ..util import (
    posix_escape_name, share_extract_payload, is_valid_id, is_valid_sha1, 
    is_valid_name, is_valid_pickcode, id_to_dirnode_set, 
)


CRE_SPLIT_ARCHIVE_match = re_compile(r"\.(?i:(?:zip|7z)\.[0-9]{3,}|(?:r|z)[0-9]{2,})$").search

_get_webapi_origin_fs_info: Final = cycle((
    "https://webapi.115.com", "https://115cdn.com/webapi", "https://115vod.com/webapi", 
    "https://f.115.com/api/proxy/115", "https://n.115.com/api/proxy/115", 
)).__next__


def _get_id(id: int | str | Mapping, /) -> int:
    if isinstance(id, Mapping):
        id = cast(int | str, get_first(id, "file_id", "id", "pickcode", "pick_code"))
    return to_id(id)


def _get_pickcode(
    stable_point: str | P115OpenClient, 
    pickcode: int | str | Mapping, 
    /, 
) -> str:
    if isinstance(pickcode, Mapping):
        pickcode = cast(str | int, get_first(pickcode, "pickcode", "pick_code", "file_id", "id"))
    if not isinstance(stable_point, str):
        stable_point = cast(str, stable_point.pickcode_stable_point)
    return to_pickcode(pickcode, stable_point=stable_point)


@dataclass(frozen=True, unsafe_hash=True)
class OverviewAttr:
    is_dir: bool
    id: int
    parent_id: int
    name: str
    ctime: int
    mtime: int

    def __getitem__(self, key, /):
        try:
            return getattr(self, key)
        except AttributeError as e:
            raise LookupError(key) from e


def overview_attr(info: Mapping, /) -> OverviewAttr:
    if "n" in info:
        is_dir = "fid" not in info
        name = info["n"]
        if is_dir:
            id = int(info["cid"])
            pid = int(info["pid"])
        else:
            id = int(info["fid"])
            pid = int(info["cid"])
        tp = info.get("tp")
        if not tp:
            tp = info.get("t", "0") 
            if "-" in tp:
                tp = mktime(strptime(tp, "%Y-%m-%d %H:%M"))
        ctime = int(tp)
        mtime = int(info.get("te", ctime))
    elif "fn" in info:
        is_dir = info["fc"] == "0"
        name = info["fn"]
        id = int(info["fid"])
        pid = int(info["pid"])
        ctime = int(info.get("uppt", 0))
        mtime = int(info.get("upt", ctime))
    elif "file_name" in info:
        if "file_category" in info:
            is_dir = int(info["file_category"]) == 0
        elif "sha1" in info:
            is_dir = not info["sha1"]
        elif "file_sha1" in info:
            is_dir = not info["file_sha1"]
        elif "category_id" in info:
            is_dir = "file_id" not in info
        else:
            is_dir = not ("file_size" in info or "size" in info)
        name = get_first(info, "category_name", "file_name")
        id = int(get_first(info, "file_id", "category_id"))
        pid = int(get_first(info, "parent_id", "category_id"))
        ctime = int(get_first(info, "user_pptime", "pptime", default=0))
        mtime = int(get_first(info, "user_ptime", "ptime", default=ctime))
    else:
        raise ValueError(f"can't overview attr data: {info!r}")
    return OverviewAttr(is_dir, id, pid, name, ctime, mtime)


def update_resp_ancestors(
    resp: dict, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    /, 
    error: None | OSError = FileNotFoundError(errno.ENOENT, "not found"), 
) -> dict:
    ancestors: list[dict] = []
    add_ancestor = ancestors.append
    need_update_id_to_dirnode = id_to_dirnode not in (..., None)
    if "path" in resp:
        resp["ancestors"] = ancestors
        start_idx = 1 - (int(resp["path"][0]["cid"]) > 0)
        if start_idx:
            add_ancestor({"id": 0, "parent_id": 0, "name": ""})
        for info in resp["path"][start_idx:]:
            id, name, pid = int(info["cid"]), info["name"], int(info["pid"])
            add_ancestor({"id": id, "parent_id": pid, "name": name})
            if need_update_id_to_dirnode:
                cast(MutableMapping, id_to_dirnode)[id] = (name, pid)
    elif "offset" in resp:
        return resp
    else:
        if resp and "paths" not in resp:
            check_response(resp)
            resp = resp["data"]
        if not resp:
            if error is None:
                return resp
            raise error
        if "file_id" in resp:
            resp["file_id"] = int(resp["file_id"])
        else:
            resp["file_id"] = _get_id(resp["pick_code"])
        resp["ancestors"] = ancestors
        info = resp["paths"][0]
        pid = int(info["file_id"])
        if pid:
            name = info["file_name"]
            ancestors.append({"id": pid, "name": name})
            warn(f"found a dangling node: {resp!r}", category=P115Warning)
        else:
            ancestors.append({"id": 0, "parent_id": 0, "name": ""})
        for info in resp["paths"][1:]:
            id = int(info["file_id"])
            name = info["file_name"]
            add_ancestor({"id": id, "parent_id": pid, "name": name})
            if need_update_id_to_dirnode:
                cast(MutableMapping, id_to_dirnode)[id] = (name, pid)
            pid = id
        resp["parent_id"] = pid
        id = resp["id"] = resp["file_id"]
        name = resp["name"] = resp["file_name"]
        is_dir = resp["is_dir"] = not resp["sha1"]
        add_ancestor({"id": id, "parent_id": pid, "name": name})
        if need_update_id_to_dirnode and is_dir:
            cast(MutableMapping, id_to_dirnode)[id] = (name, pid)
    return resp


def normalize_attr_web(
    info: Mapping[str, Any], 
    /, 
    simple: bool = False, 
    keep_raw: bool = False, 
    parse_int: bool = True, 
    default: None | Mapping[str, Any] | Iterable[tuple[str, Any]] = None, 
) -> dict[str, Any]:
    """翻译 ``P115Client.fs_files()``、``P115Client.fs_search()``、``P115Client.share_snap()`` 等方法响应的文件信息数据，使之便于阅读

    :param info: 原始数据
    :param simple: 只提取少量必要字段 "is_dir", "id", "parent_id", "name", "sha1", "size", "pickcode", "is_collect", "ctime", "mtime", "type"
    :param keep_raw: 是否保留原始数据，如果为 True，则保存到 "raw" 字段
    :param parse_int: 是否尝试将字符串转换为整数
    :param default: 一些预设值，可被覆盖

    :return: 翻译后的 dict 类型数据
    """
    if parse_int:
        to_int: Callable = try_parse_int
    else:
        to_int = lambda x, /: x
    attr: dict[str, Any] = {}
    if default:
        attr.update(default)
    if "fc" in info:
        is_dir = int(info["fc"]) == 0
    elif "sha" in info:
        is_dir = not info["sha"]
    elif "sha1" in info:
        is_dir = not info["sha1"]
    elif "cid" in info:
        is_dir = "fid" not in info
    else:
        is_dir = not ("s" in info or "fs" in info)
    attr["is_dir"] = is_dir
    if is_dir:
        attr["id"] = to_int(info["cid"])        # category_id
        attr["parent_id"] = to_int(info["pid"]) # parent_id
    else:
        attr["id"] = to_int(info["fid"])        # file_id
        attr["parent_id"] = to_int(info["cid"]) # category_id
    attr["name"] = info.get("n") or info.get("fn") or info.get("name") or info["file_name"]
    attr["sha1"] = info.get("sha") or info.get("sha1") or ""
    attr["size"] = to_int(info.get("s") or info.get("fs") or 0)
    if "pc" in info:
        attr["pickcode"] = info["pc"]
    if simple:
        if "c" in info:
            attr["is_collect"] = to_int(info["c"])
        if "tp" in info:
            attr["ctime"] = to_int(info["tp"])
        if "te" in info:
            attr["mtime"] = to_int(info["te"])
        if "star_time" in info:
            attr["star_time"] = to_int(info["star_time"] or 0)
    else:
        if "pickcode" in attr:
            attr["pick_code"] = attr["pickcode"]
        attr["ico"] = info.get("ico", "folder" if is_dir else "")
        if "te" in info:
            attr["mtime"] = attr["user_utime"] = to_int(info["te"])
        if "tp" in info:
            attr["ctime"] = attr["user_ptime"] = to_int(info["tp"])
        if "to" in info:
            attr["atime"] = attr["user_otime"] = to_int(info["to"])
        if "tu" in info:
            attr["utime"] = to_int(info["tu"])
        if t := info.get("t"):
            attr["time"] = to_int(t)
        if "star_time" in info:
            attr["star_time"] = to_int(info["star_time"] or 0)
        if "fdes" in info:
            val = info["fdes"]
            if isinstance(val, str):
                attr["desc"] = val
            attr["has_desc"] = 1 if val else 0
        for key, name in (
            ("aid", "area_id"), 
            ("all_skip_login", "all_skip_login"), 
            ("audio_play_long", "audio_play_long"), 
            ("category_cover", "category_cover"), 
            ("c", "is_collect"), 
            ("cc", "cover"), 
            ("cc", "category_cover"), 
            # ("check_code", "check_code"), 
            # ("check_msg", "check_msg"), 
            ("class", "class"), 
            ("current_time", "current_time"), 
            ("d", "has_desc"), 
            ("dp", "dir_path"), 
            ("e", "pick_expire"), 
            ("fl", "labels"), 
            ("hdf", "is_private"), 
            ("is_share", "is_share"), 
            ("is_skip_login", "is_skip_login"), 
            ("is_top", "is_top"), 
            ("ispl", "show_play_long"), 
            ("issct", "is_shortcut"), 
            ("iv", "is_video"), 
            ("last_time", "last_time"), 
            ("m", "is_mark"), 
            ("m", "star"), 
            ("ns", "name_show"), 
            ("p", "has_pass"), 
            ("play_long", "play_long"), 
            ("played_end", "played_end"), 
            ("pt", "pick_time"), 
            ("q", "is_q"), 
            ("score", "score"), 
            ("sh", "is_share"), 
            ("sta", "status"), 
            ("style", "style"), 
            ("u", "thumb"), 
            ("uid", "user_id"), 
            ("fuuid", "user_id"), 
        ):
            if key in info:
                attr[name] = to_int(info[key])
        if vdi := info.get("vdi"):
            attr["defination"] = vdi
            match vdi:
                case 1:
                    attr["defination_str"] = "video-sd"
                case 2:
                    attr["defination_str"] = "video-hd"
                case 3:
                    attr["defination_str"] = "video-fhd"
                case 4:
                    attr["defination_str"] = "video-1080p"
                case 5:
                    attr["defination_str"] = "video-4k"
                case 100:
                    attr["defination_str"] = "video-origin"
                case _:
                    attr["defination_str"] = "video-sd"
    if is_dir:
        attr["type"] = 0
    elif info.get("iv") or "vdi" in info:
        attr["type"] = 4
    elif type_ := CLASS_TO_TYPE.get(attr.get("class", "")):
        attr["type"] = type_
    elif type_ := SUFFIX_TO_TYPE.get(splitext(attr["name"])[1].lower()):
        attr["type"] = type_
    else:
        attr["type"] = 99
    if keep_raw:
        attr["raw"] = info
    return attr


def normalize_attr_app(
    info: Mapping[str, Any], 
    /, 
    simple: bool = False, 
    keep_raw: bool = False, 
    parse_int: bool = True, 
    default: None | Mapping[str, Any] | Iterable[tuple[str, Any]] = None, 
) -> dict[str, Any]:
    """翻译 ``P115Client.fs_files_app()`` 方法响应的文件信息数据，使之便于阅读

    :param info: 原始数据
    :param simple: 只提取少量必要字段 "is_dir", "id", "parent_id", "name", "sha1", "size", "pickcode", "is_collect", "ctime", "mtime", "type"
    :param keep_raw: 是否保留原始数据，如果为 True，则保存到 "raw" 字段
    :param parse_int: 是否尝试将字符串转换为整数
    :param default: 一些预设值，可被覆盖

    :return: 翻译后的 dict 类型数据
    """
    if parse_int:
        to_int: Callable = try_parse_int
    else:
        to_int = lambda x, /: x
    attr: dict[str, Any] = {}
    if default:
        attr.update(default)
    if "fc" in info:
        is_dir = int(info["fc"]) == 0
    elif "sha" in info:
        is_dir = not info["sha"]
    elif "sha1" in info:
        is_dir = not info["sha1"]
    else:
        is_dir = not ("s" in info or "fs" in info)
    attr["is_dir"] = is_dir
    attr["id"] = to_int(info["fid"])               # file_id
    attr["parent_id"] = to_int(info["pid"])        # parent_id
    attr["name"] = info.get("fn") or info.get("n") or info.get("name") or info["file_name"]
    sha1 = attr["sha1"] = info.get("sha1") or info.get("sha") or ""
    attr["size"] = to_int(info.get("fs") or info.get("s") or 0)
    if "pc" in info:
        attr["pickcode"] = info["pc"]
    if simple:
        if "ic" in info:
            attr["is_collect"] = to_int(info["ic"])
        if "uppt" in info:
            attr["ctime"] = to_int(info["uppt"])
        if "upt" in info:
            attr["mtime"] = to_int(info["upt"])
    else:
        if "pickcode" in attr:
            attr["pick_code"] = attr["pickcode"]
        attr["ico"] = info.get("ico", "folder" if attr["is_dir"] else "")
        if "thumb" in info:
            thumb = info["thumb"]
            if thumb.startswith("?"):
                thumb = f"https://imgjump.115.com{thumb}&size=0&sha1={sha1}"
            attr["thumb"] = thumb
        if "uppt" in info: # pptime
            attr["ctime"] = attr["user_ptime"] = to_int(info["uppt"])
        if "upt" in info: # ptime
            attr["mtime"] = attr["user_utime"] = to_int(info["upt"])
        if "uet" in info: # utime
            attr["utime"] = to_int(info["uet"])
        for key, name in (
            ("aid", "area_id"),           # 域 id，表示文件的状态：1:正常 7:删除(回收站) 120:彻底删除
            ("all_skip_login", "all_skip_login"), # 是否支持免登录下载
            ("audio_play_long", "audio_play_long"), # 音频长度
            ("current_time", "current_time"), # 视频当前播放位置（从头开始到此为第 ``current_time`` 秒）
            ("d_img", "d_img"),           # 目录封面
            ("def", "defination"),        # 视频清晰度：1:标清 2:高清 3:超清 4:1080P 5:4k 100:原画
            ("def2", "defination2"),      # 视频清晰度：1:标清 2:高清 3:超清 4:1080P 5:4k 100:原画
            ("fatr", "audio_play_long"),  # 音频长度
            ("fco", "cover"),             # 目录封面
            ("fco", "folder_cover"),      # 目录封面
            ("fdesc", "desc"),            # 文件备注
            ("fl", "labels"),             # 文件标签，得到 1 个字典列表
            ("fflabel", "fflabel"),        # 文件标签（一般为空）
            ("fta", "status"),            # 文件状态：0/2:未上传完成，1:已上传完成
            ("ftype", "file_type"),       # 文件类型代码
            ("fuuid", "user_id"),         # 用户 id
            ("ic", "is_collect"),         # 是否违规
            ("is_skip_login", "is_skip_login"), # 是否开启免登录下载
            ("is_top", "is_top"),         # 是否置顶
            ("ism", "is_mark"),           # 是否星标
            ("ism", "star"),              # 是否星标（别名）
            ("isp", "is_private"),        # 是否加密隐藏（隐藏模式中显示）
            ("ispl", "show_play_long"),   # 是否统计目录下视频时长
            ("iss", "is_share"),          # 是否共享
            ("issct", "is_shortcut"),     # 是否在快捷入口
            ("isv", "is_video"),          # 是否为视频
            ("last_time", "last_time"),   # 视频上次播放时间戳（秒）
            ("muc", "cover"),             # 封面
            ("muc", "music_cover"),       # 音乐封面
            ("multitrack", "multitrack"), # 音轨数量 
            ("play_long", "play_long"),   # 音视频时长
            ("played_end", "played_end"), # 是否播放完成
            ("unzip_status", "unzip_status"), # 解压状态：0(或无值):未解压或已完成 1:解压中
            ("uo", "source_url"),         # 原图地址
            ("v_img", "video_img_url"),   # 图片封面
        ):
            if key in info:
                attr[name] = to_int(info[key])
    if is_dir:
        attr["type"] = 0
    elif (thumb := info.get("thumb")) and thumb.startswith("?"):
        attr["type"] = 2
    elif "muc" in info:
        attr["type"] = 3
    elif info.get("isv") or "def" in info or "def2" in info or "v_img" in info:
        attr["type"] = 4
    elif type_ := SUFFIX_TO_TYPE.get(splitext(attr["name"])[1].lower()):
        attr["type"] = type_
    else:
        attr["type"] = 99
    if keep_raw:
        attr["raw"] = info
    return attr


def normalize_attr_app2(
    info: Mapping[str, Any], 
    /, 
    simple: bool = False, 
    keep_raw: bool = False, 
    parse_int: bool = True, 
    default: None | Mapping[str, Any] | Iterable[tuple[str, Any]] = None, 
) -> dict[str, Any]:
    """翻译 ``P115Client.fs_files_app2()`` 方法响应的文件信息数据，使之便于阅读

    :param info: 原始数据
    :param simple: 只提取少量必要字段 "is_dir", "id", "parent_id", "name", "sha1", "size", "pickcode", "is_collect", "ctime", "mtime", "type"
    :param keep_raw: 是否保留原始数据，如果为 True，则保存到 "raw" 字段
    :param parse_int: 是否尝试将字符串转换为整数
    :param default: 一些预设值，可被覆盖

    :return: 翻译后的 dict 类型数据
    """
    if parse_int:
        to_int: Callable = try_parse_int
    else:
        to_int = lambda x, /: x
    attr: dict[str, Any] = {}
    if default:
        attr.update(default)
    if "file_category" in info:
        is_dir = int(info["file_category"]) == 0
    elif "sha1" in info:
        is_dir = not info["sha1"]
    elif "file_sha1" in info:
        is_dir = not info["file_sha1"]
    elif "category_id" in info:
        is_dir = "file_id" not in info
    else:
        is_dir = not ("file_size" in info or "size" in info)
    attr["is_dir"] = is_dir
    attr["id"] = to_int(get_first(info, "file_id", "category_id"))
    attr["parent_id"] = to_int(get_first(info, "parent_id", "category_id"))
    attr["name"] = get_first(info, "file_name", "category_name")
    attr["sha1"] = info.get("sha1") or info.get("file_sha1") or ""
    attr["size"] = to_int(info.get("file_size") or 0)
    if "pick_code" in info:
        attr["pickcode"] = info["pick_code"]
    if simple:
        if "is_collect" in info:
            attr["is_collect"] = to_int(info["is_collect"])
        if "user_pptime" in info:
            attr["ctime"] = to_int(info["user_pptime"])
        elif "pptime" in info:
            attr["ctime"] = to_int(info["pptime"])
        if "user_ptime" in info:
            attr["mtime"] = to_int(info["user_ptime"])
        elif "ptime" in info:
            attr["mtime"] = to_int(info["ptime"])
    else:
        if "pickcode" in attr:
            attr["pick_code"] = attr["pickcode"]
        if is_dir:
            if "category_desc" in info:
                attr["desc"] = info["category_desc"]
            if "category_cover" in info:
                attr["cover"] = info["category_cover"]
        else:
            if "thumb_url" in info:
                attr["thumb"] = info["thumb_url"]
            if "file_description" in info:
                attr["desc"] = info["file_description"]
            if "file_tag" in info:
                attr["file_type"] = to_int(info["file_tag"])
            if "music_cover" in info:
                attr["cover"] = info["music_cover"]
        if "user_pptime" in info:
            attr["ctime"] = attr["user_ptime"] = to_int(info["user_pptime"])
        elif "pptime" in info:
            attr["ctime"] = attr["user_ptime"] = to_int(info["pptime"])
        if "user_ptime" in info:
            attr["mtime"] = attr["user_utime"] = to_int(info["user_ptime"])
        elif "ptime" in info:
            attr["mtime"] = attr["user_utime"] = to_int(info["ptime"])
        if "user_utime" in info:
            attr["utime"] = to_int(info["user_utime"])
        elif "utime" in info:
            attr["utime"] = to_int(info["utime"])
        if "real_user_ptime" in info:
            attr["time"] = to_int(info["real_user_ptime"])
        attr["ico"] = info.get("ico", "folder" if attr["is_dir"] else "")
        if "fl" in info:
            attr["labels"] = info["fl"]
        for name in (
            "area_id", 
            "can_delete", 
            "cate_mark", 
            "category_file_count", 
            "category_order", 
            "current_time", 
            "d_img", 
            "definition", 
            "definition2", 
            "file_answer", 
            "file_category", 
            "file_eda", 
            "file_name_sort", 
            "file_question", 
            "file_sort", 
            "file_status", 
            "has_desc", 
            "has_pass", 
            "is_collect", 
            "is_family_share", 
            "is_mark", 
            "is_private", 
            "is_share", 
            "is_top", 
            "is_video", 
            "last_time", 
            "password", 
            "pick_expire", 
            "pick_time", 
            "play_long", 
            "play_url", 
            "played_end", 
            "show_play_long", 
            "user_id", 
            "video_img_url", 
        ):
            if name in info:
                attr[name] = to_int(info[name])
        if "is_mark" in attr:
            attr["star"] = attr["is_mark"]
    if is_dir:
        attr["type"] = 0
    elif "thumb_url" in info:
        attr["type"] = 2
    elif "music_cover" in info or "play_url" in info:
        attr["type"] = 3
    elif (
        info.get("is_video") or 
        "definition" in info or 
        "definition2" in info or 
        "video_img_url" in info
    ):
        attr["type"] = 4
    elif type_ := SUFFIX_TO_TYPE.get(splitext(attr["name"])[1].lower()):
        attr["type"] = type_
    else:
        attr["type"] = 99
    if keep_raw:
        attr["raw"] = info
    return attr


def normalize_attr(
    info: Mapping[str, Any], 
    /, 
    simple: bool = False, 
    keep_raw: bool = False, 
    parse_int: bool = True, 
    default: None | Mapping[str, Any] | Iterable[tuple[str, Any]] = None, 
) -> dict[str, Any]:
    """翻译获取自罗列目录、搜索、获取文件信息等接口的数据，使之便于阅读

    :param info: 原始数据
    :param simple: 只提取少量必要字段 "is_dir", "id", "parent_id", "name", "sha1", "size", "pickcode", "is_collect", "ctime", "mtime"
    :param keep_raw: 是否保留原始数据，如果为 True，则保存到 "raw" 字段
    :param parse_int: 是否尝试将字符串转换为整数
    :param default: 一些预设值，可被覆盖

    :return: 翻译后的 dict 类型数据
    """
    if "fn" in info:
        call = normalize_attr_app
    elif "file_id" in info or "category_id" in info:
        call = normalize_attr_app2
    else:
        call = normalize_attr_web
    return call(info, simple=simple, keep_raw=keep_raw, parse_int=parse_int, default=default)


def normalize_attr_simple(
    info: Mapping[str, Any], 
    /, 
    keep_raw: bool = False, 
    default: None | Mapping[str, Any] | Iterable[tuple[str, Any]] = None, 
) -> dict[str, Any]:
    """翻译获取自罗列目录、搜索、获取文件信息等接口的数据，使之便于阅读

    .. note::
        只提取少量必要字段 "is_dir", "id", "parent_id", "name", "sha1", "size", "pickcode", "is_collect", "ctime", "mtime"

    :param info: 原始数据
    :param keep_raw: 是否保留原始数据，如果为 True，则保存到 "raw" 字段
    :param default: 一些预设值，可被覆盖

    :return: 翻译后的 dict 类型数据
    """
    return normalize_attr(
        info, 
        simple=True, 
        keep_raw=keep_raw, 
        default=default, 
    )


def type_of_attr(attr: str | Mapping, /) -> int:
    """推断文件信息所属类型（试验版，未必准确）

    .. note::
        如果直接传入文件名，则视为文件，在获取不到时，返回 99（如果你已知这是目录，你直接自己就能计作 0）

    :param attr: 文件名或文件信息

    :return: 返回类型代码

        - 0: 目录
        - 1: 文档
        - 2: 图片
        - 3: 音频
        - 4: 视频
        - 5: 压缩包
        - 6: 应用
        - 7: 书籍
        - 99: 其它文件
"""
    if not attr:
        return 0
    if isinstance(attr, str):
        suffix = splitext(attr)[1]
        if not suffix:
            return 99
        return SUFFIX_TO_TYPE.get(suffix, 99)
    if attr.get("is_dir"):
        return 0
    type: None | int
    if type := CLASS_TO_TYPE.get(attr.get("class", "")):
        return type
    if type := SUFFIX_TO_TYPE.get(splitext(attr["name"])[1].lower()):
        return type
    if CRE_SPLIT_ARCHIVE_match(attr["name"]):
        return 5
    if attr.get("is_video") or "defination" in attr:
        return 4
    return 99


@overload
def get_attr(
    client: str | PathLike | P115Client, 
    id: int | str | Mapping = 0, 
    skim: bool = False, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> dict:
    ...
@overload
def get_attr(
    client: str | PathLike | P115Client, 
    id: int | str | Mapping = 0, 
    skim: bool = False, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, dict]:
    ...
def get_attr(
    client: str | PathLike | P115Client, 
    id: int | str | Mapping = 0, 
    skim: bool = False, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> dict | Coroutine[Any, Any, dict]:
    """获取文件或目录的信息

    :param client: 115 客户端或 cookies
    :param id: 文件或目录的 id 或 pickcode
    :param skim: 是否获取简要信息（可避免风控）
    :param ensure_parent_id: 确保一定有 ``parent_id`` 字段
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    id = _get_id(id)
    def gen_step():
        if skim:
            if not id:
                return {
                    "is_dir": True, 
                    "id": 0, 
                    "parent_id": 0, 
                    "name": "", 
                    "pickcode": "", 
                    "sha1": "", 
                    "size": 0, 
                }
            if ensure_parent_id:
                if app in ("", "web", "desktop", "aps"):
                    resp = yield client.fs_supervision(
                        client.to_pickcode(id), 
                        async_=async_, 
                        **request_kwargs, 
                    )
                elif app == "document":
                    resp = yield client.fs_document(
                        client.to_pickcode(id), 
                        async_=async_, 
                        **request_kwargs, 
                    )
                    if (data := resp.get("data")) and data.get("file_name"):
                        resp["state"] = True
                else:
                    resp = yield client.fs_supervision_app(
                        client.to_pickcode(id), 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )
                check_response(resp)
                info = resp["data"]
                name = info["file_name"]
                if not name:
                    throw(errno.ENOENT, id)
                attr = {
                    "is_dir": not info["file_sha1"], 
                    "id": int(info["file_id"]), 
                    "parent_id": int(info["parent_id"]), 
                    "name": name, 
                    "pickcode": info["pick_code"], 
                    "sha1": info["file_sha1"], 
                    "size": int(info["file_size"]), 
                    "file_type": try_parse_int(info["file_type"]), 
                    "is_collect": try_parse_int(info["is_collect"]), 
                }
            else:
                resp = yield client.fs_file_skim(
                    id, 
                    async_=async_, 
                    **request_kwargs, 
                )
                check_response(resp)
                info = resp["data"][0]
                return {
                    "id": int(info["file_id"]), 
                    "name": info["file_name"], 
                    "pickcode": info["pick_code"], 
                    "sha1": info["sha1"], 
                    "size": int(info["file_size"]), 
                    "is_dir": not info["sha1"], 
                }
        else:
            if not id:
                return {
                    "is_dir": True,
                    "id": 0, 
                    "parent_id": 0, 
                    "name": "", 
                    "sha1": "", 
                    "size": 0, 
                    "pickcode": "", 
                    "pick_code": "", 
                    "ico": "folder", 
                    "mtime": 0, 
                    "user_utime": 0, 
                    "ctime": 0, 
                    "user_ptime": 0, 
                    "atime": 0, 
                    "user_otime": 0, 
                    "utime": 0, 
                    "time": 0, 
                    "has_desc": 0, 
                    "area_id": 1, 
                    "cover": "", 
                    "category_cover": "", 
                    "pick_expire": "", 
                    "labels": [], 
                    "is_private": 0, 
                    "is_top": 0, 
                    "show_play_long": 0, 
                    "is_shortcut": 0, 
                    "is_mark": 0, 
                    "star": 0, 
                    "score": 0, 
                    "is_share": 0, 
                    "thumb": "", 
                    "type": 0, 
                }
            if app in ("", "web", "desktop", "aps"):
                resp = yield client.fs_file(id, async_=async_, **request_kwargs)
                check_response(resp)
                attr = normalize_attr_web(resp["data"][0])
            else:
                resp = yield client.fs_file_app(id, app=app, async_=async_, **request_kwargs)
                check_response(resp)
                attr = normalize_attr_app(resp["data"])
        if attr["is_dir"] and id_to_dirnode is not ...:
            id_to_dirnode_set(id_to_dirnode, attr["id"], (attr["name"], attr["parent_id"]))
        return attr
    return run_gen_step(gen_step, async_)


@overload
def get_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> dict:
    ...
@overload
def get_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, dict]:
    ...
def get_info(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> dict | Coroutine[Any, Any, dict]:
    """获取文件或目录的信息

    .. caution::
        如果是目录，还包含其内（子目录树下）所有的文件数和目录数，数量越多，响应越久，所以对于目录要慎用

    :param client: 115 客户端或 cookies
    :param id: 文件或目录的 id 或 pickcode
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    id = _get_id(id)
    def gen_step():
        if not isinstance(client, P115Client) or app == "open":
            resp = yield client.fs_info_open(
                id, 
                async_=async_, 
                **request_kwargs, 
            )
        elif app in ("", "web", "desktop", "aps"):
            request_kwargs.setdefault("base_url", _get_webapi_origin_fs_info)
            resp = yield client.fs_category_get(
                id, 
                async_=async_, 
                **request_kwargs, 
            )
        else:
            resp = yield client.fs_category_get_app(
                id, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        return update_resp_ancestors(
            resp, 
            id_to_dirnode, 
            error=FileNotFoundError(errno.ENOENT, f"not found: {id!r}"), 
        )
    return run_gen_step(gen_step, async_)


@overload
def get_ancestors(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> list[AncestorDict]:
    ...
@overload
def get_ancestors(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, list[AncestorDict]]:
    ...
def get_ancestors(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> list[AncestorDict] | Coroutine[Any, Any, list[AncestorDict]]:
    """获取某个节点对应的祖先节点列表（只有 "id"、"parent_id" 和 "name" 的信息）

    :param client: 115 客户端或 cookies
    :param id: 待查询节点 id 或 pickcode 或信息字典（必须有 "id"，可选有 "parent_id" 或 "is_dir"）
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param ensure_file: 是否确保为文件

        - True:  确定是文件
        - False: 确定是目录
        - None:  不确定

    :param refresh: 是否强制刷新，如果为 False，则尽量从 ``id_to_dirnode`` 获取，以减少接口调用
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 对应的祖先信息列表，每一条的结构如下

        .. code:: python

            {
                "id": int, # 目录的 id
                "parent_id": int, # 上级目录的 id
                "name": str, # 名字
            }
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    def get_ancestors_for_cid(cid: int, /) -> None | list[AncestorDict]:
        if not cid:
            return [{"id": 0, "parent_id": 0, "name": ""}]
        elif not refresh and id_to_dirnode is not ... and cid in id_to_dirnode:
            with suppress(KeyError):
                return IdToDirnodeProxy(id_to_dirnode).get_ancestors(cid)
        return None
    if app not in ("open", "aps") and isinstance(client, P115Client):
        def get_ancestors_by_info(id: int, /):
            attr = yield get_attr(
                client, 
                id, 
                skim=True, 
                ensure_parent_id=True, 
                id_to_dirnode=id_to_dirnode, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            pid = attr["parent_id"]
            ancestors = yield from get_ancestors_by_folder(pid)
            ancestors.append(cast(AncestorDict, {
                "id": id, 
                "parent_id": pid, 
                "name": attr["name"], 
            }))
            return ancestors
        def get_ancestors_by_folder(cid: int, /):
            ancestors = get_ancestors_for_cid(cid)
            if ancestors is not None:
                return ancestors
            if app in ("", "web", "desktop", "aps"):
                resp = yield client.fs_files_media(
                    {"cid": cid, "limit": 1, "type": 6, "nf": 1}, 
                    async_=async_, 
                    **request_kwargs, 
                )
            else:
                resp = yield client.fs_folder_app(
                    {"p_id": cid, "limit": 1}, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            check_response(resp)
            update_resp_ancestors(resp, id_to_dirnode)
            if cid and cid != resp["ancestors"][-1]["id"]:
                throw(errno.ENOENT, cid)
            return resp["ancestors"]
    else:
        from .fs_files import fs_files
        def get_ancestors_by_info(id: int, /):
            resp = yield get_info(
                client, 
                id, 
                id_to_dirnode=id_to_dirnode, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            return resp["ancestors"]
        def get_ancestors_by_folder(cid: int, /):
            ancestors = get_ancestors_for_cid(cid)
            if ancestors is not None:
                return ancestors
            resp = yield fs_files(
                client, 
                {"cur": 1, "nf": 1, "hide_data": 1, "show_dir": 0, "cid": cid}, 
                page_size=1, 
                id_to_dirnode=id_to_dirnode, 
                normalize_attr=None, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            update_resp_ancestors(resp, id_to_dirnode)
            return resp["ancestors"]
    def get_ancestors(id: int, /, ensure_file: None | bool = None):
        if ensure_file is None:
            if isinstance(id_to_dirnode, Mapping) and id_to_dirnode:
                ensure_file = id not in id_to_dirnode
            else:
                try:
                    return (yield from get_ancestors_by_folder(id))
                except (FileNotFoundError, NotADirectoryError):
                    return (yield from get_ancestors_by_info(id))
        if ensure_file:
            return (yield from get_ancestors_by_info(id))
        else:
            return (yield from get_ancestors_by_folder(id))
    def gen_step():
        nonlocal id, ensure_file
        if not id:
            return [{"id": 0, "parent_id": 0, "name": ""}]
        if isinstance(id, dict):
            attr = id
            if not (id := int(attr["id"])):
                return [{"id": 0, "parent_id": 0, "name": ""}]
            is_dir: None | bool = attr.get("is_dir")
            if is_dir is None:
                if "parent_id" in attr:
                    pid = int(attr["parent_id"])
                    if "name" in attr:
                        name = attr["name"]
                    elif isinstance(client, P115Client):
                        attr = yield get_attr(
                            client, 
                            id, 
                            skim=True, 
                            async_=async_, 
                            **request_kwargs, 
                        )
                        name = cast(dict, attr)["name"]
                    else:
                        name = ""
                    if name:
                        ancestors = yield from get_ancestors(pid, ensure_file=False)
                        ancestors.append(cast(AncestorDict, {"id": id, "parent_id": pid, "name": name}))
                        return ancestors
            else:
                ensure_file = not is_dir
        elif not (id := _get_id(id)):
            return [{"id": 0, "parent_id": 0, "name": ""}]
        return (yield from get_ancestors(id, ensure_file))
    return run_gen_step(gen_step, async_)


@overload
def get_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    root_id: None | int | str = None, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> str:
    ...
@overload
def get_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    root_id: None | int | str = None, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, str]:
    ...
def get_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    root_id: None | int | str = None, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> str | Coroutine[Any, Any, str]:
    """获取对应的路径（绝对路径或相对路径）

    :param client: 115 客户端或 cookies
    :param id: 待查询节点 id 或 pickcode 或信息字典（必须有 "id"，可选有 "parent_id" 或 "is_dir"）
    :param root_id: 根目录 id 或 pickcode，如果指定此参数且不为 None，则返回相对路径，否则返回绝对路径
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 ``posix_escape_name`` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param ensure_file: 是否确保为文件

        - True:  确定是文件
        - False: 确定是目录
        - None:  不确定

    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 ``id_to_dirnode`` 中获取
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 对应的绝对路径或相对路径
    """
    if isinstance(escape, bool):
        if escape:
            from posixpatht import escape
        else:
            escape = posix_escape_name
    escape = cast(None | Callable[[str], str], escape)
    id = _get_id(id)
    if root_id is not None:
        root_id = _get_id(root_id)
    def gen_step():
        if id == root_id:
            return ""
        ancestors = yield get_ancestors(
            client, 
            id, 
            id_to_dirnode=id_to_dirnode, 
            ensure_file=ensure_file, 
            refresh=refresh, 
            app=app, 
            async_=async_, # type: ignore
            **request_kwargs, 
        )
        if root_id is None:
            parts = (a["name"] for a in ancestors)
        elif ancestors[0]["id"] == root_id:
            parts = (a["name"] for a in ancestors[1:])
        else:
            parts = (a["name"] for a in dropwhile(lambda a: a["parent_id"] != root_id, ancestors))
        if escape is None:
            return "/".join(parts)
        else:
            return "/".join(map(escape, parts))
    return run_gen_step(gen_step, async_)


@overload
def get_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Sequence[str] | Mapping = -1, 
    pickcode: str = "", 
    sha1: str = "", 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Sequence[str] | Mapping = -1, 
    pickcode: str = "", 
    sha1: str = "", 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Sequence[str] | Mapping = -1, 
    pickcode: str = "", 
    sha1: str = "", 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取 id

    .. note::
        优先级，``id > pickcode > name > path > value``

    :param client: 115 客户端或 cookies
    :param id: id 或某种可借以取得 id 的信息
    :param pickcode: 提取码
    :param sha1: 文件的 sha1 散列值（hex 或 base32 编码）
    :param name: 名称
    :param path: 路径
    :param value: 当 ``id``、``pickcode``、``name`` 和 ``path`` 不可用时生效，将会自动决定所属类型
    :param size: 文件大小
    :param cid: 顶层目录 id
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 ``id_to_dirnode`` 中获取
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if isinstance(id, int):
        if id >= 0:
            return id
    elif isinstance(id, (str, Sequence)):
        value = id
    else:
        attr = id
        if "id" in attr:
            return int(attr["id"])
        if "pickcode" in attr:
            pickcode = attr["pickcode"]
        if "path" in attr:
            path = attr["path"]
        if "sha1" in attr:
            sha1 = attr["sha1"]
        if "size" in attr:
            size = attr["size"]
    if isinstance(value, Mapping) and not (pickcode or sha1 or name or path):
        attr = value
        if "id" in attr:
            return int(attr["id"])
        if "pickcode" in attr:
            pickcode = attr["pickcode"]
        if "path" in attr:
            path = attr["path"]
        if "sha1" in attr:
            sha1 = attr["sha1"]
        if "size" in attr:
            size = attr["size"]
    if pickcode:
        return to_id(pickcode)
    elif sha1:
        return get_id_to_sha1(
            client, 
            sha1=sha1, 
            size=size, 
            cid=cid, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
    elif name:
        return get_id_to_name(
            client, 
            name=name, 
            size=size, 
            cid=cid, 
            ensure_file=ensure_file, 
            refresh=refresh, 
            id_to_dirnode=id_to_dirnode, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
    elif path:
        return get_id_to_path(
            client, 
            path=path, 
            cid=cid, 
            ensure_file=ensure_file, 
            refresh=refresh, 
            id_to_dirnode=id_to_dirnode, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
    else:
        if isinstance(value, (int, str)):
            if is_valid_id(value):
                id = int(value)
                if id or not ensure_file:
                    return id
                value = str(id)
            value = cast(str, value)
            if is_valid_pickcode(value):
                return to_id(value)
            elif ensure_file is not False and is_valid_sha1(value):
                return get_id_to_sha1(
                    client, 
                    sha1=value, 
                    size=size, 
                    cid=cid, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            elif is_valid_name(value):
                return get_id_to_name(
                    client, 
                    name=value, 
                    size=size, 
                    cid=cid, 
                    ensure_file=ensure_file, 
                    refresh=refresh, 
                    id_to_dirnode=id_to_dirnode, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
        value = cast(str | Sequence[str], value)
        return get_id_to_path(
            client, 
            path=value, 
            cid=cid, 
            ensure_file=ensure_file, 
            refresh=refresh, 
            id_to_dirnode=id_to_dirnode, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )


@overload
def get_id_to_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    path: str | Sequence[str], 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_id_to_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    path: str | Sequence[str], 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_id_to_path(
    client: str | PathLike | P115Client | P115OpenClient, 
    path: str | Sequence[str], 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取 path 对应的 id

    :param client: 115 客户端或 cookies
    :param path: 路径
    :param cid: 顶层目录的 id
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 ``id_to_dirnode`` 中获取
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
    def gen_step():
        nonlocal ensure_file, cid
        if isinstance(path, str):
            if path in (".", "..", "/"):
                if ensure_file:
                    raise IsADirectoryError(errno.EISDIR, path)
                if path == "/":
                    return 0
                elif path == ".":
                    return cid
                else:
                    return get_parent_id(
                        client, 
                        cid, 
                        refresh=refresh, 
                        id_to_dirnode=id_to_dirnode, 
                        app=app, 
                        async_=async_, 
                        **request_kwargs, 
                    )
            if path.startswith("/"):
                cid = 0
            elif path.startswith("根目录 > "):
                cid = 0
                patht = path.split(" > ")[1:]
            elif path.startswith("根目录 / ") and path.count(" / ") == path.count("/"):
                cid = 0
                patht = path.split(" / ")[1:]
            else:
                if ensure_file is None and path_is_dir_form(path):
                    ensure_file = False
                patht, _ = splits(path.lstrip("/"))
        else:
            if path and not path[0]:
                cid = 0
                patht = list(path[1:])
            else:
                patht = [p for p in path if p]
        if not patht:
            if ensure_file:
                raise IsADirectoryError(errno.EISDIR, path)
            return cid
        error = FileNotFoundError(errno.ENOENT, f"no such path: {path!r}")
        if not isinstance(client, P115Client) or app == "open":
            attr = yield get_info(
                client, 
                ">" + ">".join(patht), 
                id_to_dirnode=id_to_dirnode, 
                app="open", 
                async_=async_, 
                **request_kwargs, 
            )
            if ensure_file is None or ensure_file ^ attr["is_dir"]:
                return P115ID(attr["id"], attr, about="path")
            raise error

        from .iterdir import iterdir

        def get_dir_id(names, cid, /, *, _getid=client.fs_dir_getid2):
            resp = yield _getid(
                {"path": "/".join(names), "parent_id": cid}, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            info = resp["data"]
            if fid := info["file_id"]:
                return int(fid)
            return 0

        id_to_dirnode_is_ready = not refresh and id_to_dirnode is not ... and id_to_dirnode
        i = 0
        cache_names: list[str] = []
        for i in range(len(patht) - bool(ensure_file)):
            name = patht[i]
            if not cache_names and id_to_dirnode_is_ready:
                with suppress(KeyError):
                    cid = cast(MutableMapping, id_to_dirnode)[(name, cid)]
                    i += 1
                    continue
            if "/" in name:
                if cache_names:
                    if cid := (yield from get_dir_id(cache_names, cid)):
                        cache_names.clear()
                    else:
                        raise error
                if attr := (yield first_if(
                    lambda attr, /: attr["name"] == name, 
                    iterdir(
                        client, 
                        cid, 
                        ensure_file=False, 
                        app=app, 
                        id_to_dirnode=id_to_dirnode, 
                        async_=async_, 
                        **request_kwargs, 
                    ), 
                    default=None, 
                )):
                    if len(patht) == i + 1:
                        return P115ID(attr["id"], attr, about="path")
                    cid = attr["id"]
                    i += 1
                elif ensure_file is None and len(patht) == i + 1:
                    break
                else:
                    raise error
            else:
                cache_names.append(name)
        if cache_names:
            if pid := (yield from get_dir_id(cache_names, cid)):
                cid = pid
                i += 1
            elif ensure_file is False:
                raise error
            if ensure_file is None:
                cache_names = cache_names[:-1]
                if cache_names and not (cid := (yield from get_dir_id(cache_names, cid))):
                    raise error
        if i == len(patht):
            return cid
        name = patht[-1]
        if attr := (yield first_if(
            lambda attr, /: attr["name"] == name, 
            iterdir(
                client, 
                cid, 
                ensure_file=True, 
                app=app, 
                id_to_dirnode=id_to_dirnode, 
                async_=async_, 
                **request_kwargs, 
            ), 
            default=None, 
        )):
            return P115ID(attr["id"], attr, about="path")
        raise error
    return run_gen_step(gen_step, async_)


@overload
def get_id_to_sha1(
    client: str | PathLike | P115Client | P115OpenClient, 
    sha1: str, 
    size: int = -1, 
    cid: int | str = 0, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> P115ID:
    ...
@overload
def get_id_to_sha1(
    client: str | PathLike | P115Client | P115OpenClient, 
    sha1: str, 
    size: int = -1, 
    cid: int | str = 0, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, P115ID]:
    ...
def get_id_to_sha1(
    client: str | PathLike | P115Client | P115OpenClient, 
    sha1: str, 
    size: int = -1, 
    cid: int | str = 0, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> P115ID | Coroutine[Any, Any, P115ID]:
    """获取 sha1 对应的文件的 id

    :param client: 115 客户端或 cookies
    :param sha1: 文件的 sha1 哈希值（hex 或 base32 编码）
    :param size: 文件大小
    :param cid: 顶层目录 id
    :param recursive: 如果为 False，只搜索直属一级，否则搜索目录树
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if not is_valid_sha1(sha1):
        raise ValueError(f"bad sha1: {sha1!r}")
    if len(sha1) == 32:
        sha1 = b32decode(sha1).hex()
    sha1 = sha1.upper()
    assert size or sha1 == "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        if not cid and size < 0 and isinstance(client, P115Client) and app in ("", "web", "desktop", "aps"):
            resp: dict = yield client.fs_shasearch(sha1, async_=async_, **request_kwargs)
            check_response(resp)
            attr = normalize_attr(resp["data"])
            return P115ID(attr["id"], attr, about="sha1", sha1=sha1)
        from .iterdir import search_iter
        if attr := (yield first_if(
            lambda attr, /: attr["sha1"] == sha1 and (recursive or attr["parent_id"] == cid) and (
                size < 0 or attr["size"] == size
            ), 
            search_iter(
                client, 
                search_value=sha1, 
                cid=cid, 
                first_page_size=10, 
                page_size=1110, 
                ensure_file=True, 
                async_=async_, 
                **request_kwargs, 
            ), 
            default=None, 
        )):
            return P115ID(attr["id"], attr, about="sha1", sha1=sha1)
        throw(
            errno.ENOENT, 
            {
                "state": False, 
                "user_id": client.user_id, 
                "sha1": sha1, 
                "size": size, 
                "cid": cid, 
                "error": "not found", 
            }, 
        )
    return run_gen_step(gen_step, async_)


@overload
def get_id_to_name(
    client: str | PathLike | P115Client | P115OpenClient, 
    name: str, 
    size: int = -1, 
    cid: int | str = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> P115ID:
    ...
@overload
def get_id_to_name(
    client: str | PathLike | P115Client | P115OpenClient, 
    name: str, 
    size: int = -1, 
    cid: int | str = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, P115ID]:
    ...
def get_id_to_name(
    client: str | PathLike | P115Client | P115OpenClient, 
    name: str, 
    size: int = -1, 
    cid: int | str = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    recursive: bool = True, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> P115ID | Coroutine[Any, Any, P115ID]:
    """获取 name 对应的文件的 id

    :param client: 115 客户端或 cookies
    :param name: 文件名
    :param size: 文件大小
    :param cid: 顶层目录 id 或 pickcode
    :param ensure_file: 是否确保为文件

        - True:  确定是文件
        - False: 确定是目录
        - None:  不确定

    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 ``id_to_dirnode`` 中获取
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param recursive: 如果为 False，只搜索直属一级，否则搜索目录树
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    cid = to_id(cid)
    def gen_step():
        if not name:
            return cid
        nonlocal id_to_dirnode
        if not refresh and not ensure_file and id_to_dirnode is not ...:
            if id_to_dirnode is None:
                id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
            if id_to_dirnode:
                if recursive:
                    with suppress(RuntimeError):
                        for k, v in id_to_dirnode.items():
                            if isinstance(v, int):
                                continue
                            if name == cast(tuple[str, int], v)[0]:
                                return cast(int, k)
                else:
                    with suppress(KeyError):
                        return id_to_dirnode[(name, cid)]

        from .iterdir import iterdir, search_iter

        if recursive:
            suffix = ""
            if ensure_file:
                suffix = name.rpartition(".")[-1]
                if not suffix.isalnum():
                    suffix = ""
            it = search_iter(
                client, 
                search_value=name, 
                cid=cid, 
                first_page_size=10, 
                page_size=1110, 
                suffix=suffix, 
                ensure_file=ensure_file, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        else:
            it = iterdir(
                client, 
                cid=cid, 
                ensure_file=ensure_file, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
        if attr := (yield first_if(
            lambda attr, /: attr["name"] == name and (
                not ensure_file or 
                size < 0 or 
                attr["size"] == size
            ), it, default=None, 
        )):
            return P115ID(attr["id"], attr, about="name", name=name)
        throw(
            errno.ENOENT, 
            {
                "state": False, 
                "user_id": client.user_id, 
                "name": name, 
                "size": size, 
                "cid": cid, 
                "error": "not found", 
            }, 
        )
    return run_gen_step(gen_step, async_)


@overload
def get_parent_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_parent_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_parent_id(
    client: str | PathLike | P115Client | P115OpenClient, 
    id: int | str | Mapping = 0, 
    ensure_file: None | bool = None, 
    refresh: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取父目录 id

    :param client: 115 客户端或 cookies
    :param id: 文件或目录的 id 或 pickcode
    :param ensure_file: 是否确保为文件

        - True:  确定是文件
        - False: 确定是目录
        - None:  不确定

    :param refresh: 是否刷新。如果为 True，则会执行网络请求以查询；如果为 False，则直接从 ``id_to_dirnode`` 中获取
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 父目录 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        nonlocal id, id_to_dirnode
        if isinstance(id, Mapping) and "parent_id" in id:
            return id["parent_id"]
        id = _get_id(id)
        if id <= 0:
            return 0
        if not refresh and not ensure_file and id_to_dirnode is not ...:
            if id_to_dirnode is None:
                id_to_dirnode = ID_TO_DIRNODE_CACHE[client.user_id]
            if id_to_dirnode:
                with suppress(KeyError): 
                    return IdToDirnodeProxy(id_to_dirnode).get_parent_id(id)
        if not isinstance(client, P115Client) or app == "open":
            ancestors = yield get_ancestors(
                client, 
                id, 
                id_to_dirnode=id_to_dirnode, 
                ensure_file=ensure_file, 
                refresh=refresh, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            return ancestors[-1]["parent_id"]
        else:
            attr = yield get_attr(
                client, 
                id, 
                ensure_parent_id=True, 
                id_to_dirnode=id_to_dirnode, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            return attr["parent_id"]
    return run_gen_step(gen_step, async_)


@overload
def share_get_attr(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> dict:
    ...
@overload
def share_get_attr(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, dict]:
    ...
def share_get_attr(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    ensure_parent_id: bool = False, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> dict | Coroutine[Any, Any, dict]:
    """分享：获取文件或目录的信息

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 访问码
    :param id: 文件或目录的 id
    :param ensure_parent_id: 确保一定有 ``parent_id`` 字段
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的信息
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    payload = cast(dict, share_extract_payload(share_code))
    if receive_code:
        payload["receive_code"] = receive_code
    if id_to_dirnode is None:
        id_to_dirnode = ID_TO_DIRNODE_CACHE[payload["share_code"]]
    def gen_step():
        if id <= 0:
            return {"is_dir": True, "id": 0, "name": "", "parent_id": 0}
        if id_to_dirnode is not ... and id_to_dirnode and (ans := cast(tuple[str, int] | None, id_to_dirnode.get(id))):
            return {"is_dir": True, "id": id, "name": ans[0], "parent_id": ans[1]}
        payload["file_id"] = id
        resp = yield client.share_download_url_app(payload, async_=async_, **request_kwargs)
        check_response(resp)
        info = resp["data"]
        if not info:
            payload["state"] = False
            raise throw(errno.ENOENT, payload)
        is_dir = not info["url"]
        name = info["fn"]
        attr = {
            "is_dir": is_dir, 
            "id": int(info["fid"]), 
            "name": name, 
            "size": int(info["fs"]), 
        }
        if not is_dir:
            attr["url"] = info["url"]["url"]
        if ensure_parent_id:
            if id_to_dirnode is not ... and id_to_dirnode and (ans := cast(tuple[str, int] | None, id_to_dirnode.get(attr["id"]))):
                attr["parent_id"] = ans[1]
            else:
                from .iterdir import share_search_iter
                suffix = ""
                if not is_dir:
                    suffix = name.rpartition(".")[-1]
                    if not suffix.isalnum():
                        suffix = ""
                with with_iter_next(share_search_iter(
                    client, 
                    share_code=payload["share_code"], 
                    receive_code=payload.get("receive_code", ""), 
                    search_value=name, 
                    suffix=suffix, 
                    ensure_file=not is_dir, 
                    first_page_size=10, 
                    page_size=1110, 
                    async_=async_, 
                    **request_kwargs, 
                )) as get_next:
                    while True:
                        attr_full = yield get_next()
                        if is_dir and id_to_dirnode is not ...:
                            id_to_dirnode_set(id_to_dirnode, attr_full["id"], (attr_full["name"], attr_full["parent_id"]))
                        if attr_full["id"] == attr["id"]:
                            attr_full.pop("name_show", None)
                            attr.update(attr_full)
                            break
                    else:
                        warn(f"can't get parent_id for {attr!r}", category=P115Warning)
        return attr
    return run_gen_step(gen_step, async_)


@overload
def share_get_ancestors(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> list[dict]:
    ...
@overload
def share_get_ancestors(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, list[dict]]:
    ...
def share_get_ancestors(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> list[dict] | Coroutine[Any, Any, list[dict]]:
    """分享：获取某个节点对应的祖先节点列表（只有 "id"、"parent_id" 和 "name" 的信息）

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 访问码
    :param id: 文件或目录的 id
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 对应的祖先信息列表，每一条的结构如下

        .. code:: python

            {
                "id": int, # 目录的 id
                "parent_id": int, # 上级目录的 id
                "name": str, # 名字
            }
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        ancestors = [{"is_dir": True, "id": 0, "name": "", "parent_id": 0}]
        if id <= 0:
            return ancestors
        cid = id
        while cid:
            attr = yield share_get_attr(
                client, 
                share_code, 
                receive_code, 
                cid, 
                ensure_parent_id=True, 
                id_to_dirnode=id_to_dirnode, 
                async_=async_, 
                **request_kwargs, 
            )
            ancestors.insert(1, attr)
            cid = attr["parent_id"]
        return ancestors
    return run_gen_step(gen_step, async_)


@overload
def share_get_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> str:
    ...
@overload
def share_get_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, str]:
    ...
def share_get_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    escape: None | bool | Callable[[str], str] = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> str | Coroutine[Any, Any, str]:
    """分享：获取对应的路径

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 访问码
    :param id: 文件或目录的 id
    :param escape: 对文件名进行转义

        - 如果为 None，则不处理；否则，这个函数用来对文件名中某些符号进行转义，例如 "/" 等
        - 如果为 True，则使用 `posixpatht.escape`，会对文件名中 "/"，或单独出现的 "." 和 ".." 用 "\\" 进行转义
        - 如果为 False，则使用 ``posix_escape_name`` 函数对名字进行转义，会把文件名中的 "/" 转换为 "|"
        - 如果为 Callable，则用你所提供的调用，以获取转义后的名字

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 对应的绝对路径或相对路径
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if isinstance(escape, bool):
        if escape:
            from posixpatht import escape
        else:
            escape = posix_escape_name
    escape = cast(None | Callable[[str], str], escape)
    if escape is not None:
        from functools import lru_cache
        escape = lru_cache(maxsize=None)(escape)
    def gen_step():
        if id <= 0:
            return "/"
        ancestors = yield share_get_ancestors(
            client, 
            share_code, 
            receive_code, 
            id, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )
        if escape is None:
            return "/".join(a["name"] for a in ancestors)
        else:
            return "/".join(escape(a["name"]) for a in ancestors)
    return run_gen_step(gen_step, async_)


@overload
def share_get_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int | str | Sequence[str] | Mapping = -1, 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def share_get_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int | str | Sequence[str] | Mapping = -1, 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def share_get_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int | str | Sequence[str] | Mapping = -1, 
    name: str = "", 
    path: str | Sequence[str] = "", 
    value: int | str | Sequence[str] | Mapping = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """分享：获取 id

    .. note::
        优先级，``name > path > value``

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 接收码
    :param id: id
    :param name: 名称
    :param path: 路径
    :param value: 当 ``id``、``name`` 和 ``path`` 不可用时生效，将会自动决定所属类型
    :param size: 文件大小
    :param cid: 顶层目录 id
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if isinstance(id, int):
        if id >= 0:
            return id
    elif isinstance(id, (str, Sequence)):
        value = id
    else:
        attr = id
        if "id" in attr:
            return attr["id"]
        if "path" in attr:
            path = attr["path"]
        if "size" in attr:
            size = attr["size"]
    if isinstance(value, Mapping) and not (name or path):
        attr = value
        if "id" in attr:
            return attr["id"]
        if "path" in attr:
            path = attr["path"]
        if "size" in attr:
            size = attr["size"]
    if name:
        return share_get_id_to_name(
            client, 
            share_code=share_code, 
            receive_code=receive_code, 
            name=name, 
            size=size, 
            cid=cid, 
            ensure_file=ensure_file, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )
    elif path:
        return share_get_id_to_path(
            client, 
            path=path, 
            share_code=share_code, 
            receive_code=receive_code, 
            cid=cid, 
            ensure_file=ensure_file, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )
    else:
        if isinstance(value, (int, str)):
            if is_valid_id(value):
                id = int(value)
                if id or not ensure_file:
                    return id
                value = str(id)
            value = cast(str, value)
            if is_valid_name(value):
                return share_get_id_to_name(
                    client, 
                    share_code=share_code, 
                    receive_code=receive_code, 
                    name=value, 
                    size=size, 
                    cid=cid, 
                    ensure_file=ensure_file, 
                    id_to_dirnode=id_to_dirnode, 
                    async_=async_, 
                    **request_kwargs, 
                )
        value = cast(str | Sequence[str], value)
        return share_get_id_to_path(
            client, 
            path=value, 
            share_code=share_code, 
            receive_code=receive_code, 
            cid=cid, 
            ensure_file=ensure_file, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )


@overload
def share_get_id_to_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    path: str | Sequence[str] = "", 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def share_get_id_to_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    path: str | Sequence[str] = "", 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def share_get_id_to_path(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    path: str | Sequence[str] = "", 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """分享：获取 path 对应的 id

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 接收码
    :param path: 路径
    :param cid: 顶层目录的 id
    :param ensure_file: 是否确保为文件

        - True: 必须是文件
        - False: 必须是目录
        - None: 可以是目录或文件

    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        nonlocal ensure_file, cid, id_to_dirnode
        payload = cast(dict, share_extract_payload(share_code))
        if receive_code:
            payload["receive_code"] = receive_code
        if id_to_dirnode is None:
            id_to_dirnode = ID_TO_DIRNODE_CACHE[payload["share_code"]]
        if isinstance(path, str):
            if path in (".", "..", "/"):
                if ensure_file:
                    raise IsADirectoryError(errno.EISDIR, path)
                if path == "/":
                    return 0
                elif path == ".":
                    return cid
                else:
                    return share_get_parent_id(
                        client, 
                        **payload, 
                        id=cid, 
                        id_to_dirnode=id_to_dirnode, 
                        async_=async_, 
                        **request_kwargs, 
                    )
            if path.startswith("/"):
                cid = 0
            elif path.startswith("根目录 > "):
                cid = 0
                patht = path.split(" > ")[1:]
            elif path.startswith("根目录 / ") and path.count(" / ") == path.count("/"):
                cid = 0
                patht = path.split(" / ")[1:]
            else:
                if ensure_file is None and path_is_dir_form(path):
                    ensure_file = False
                patht, _ = splits(path.lstrip("/"))
        else:
            if path and not path[0]:
                cid = 0
                patht = list(path[1:])
            else:
                patht = [p for p in path if p]
        if not patht:
            if ensure_file:
                raise IsADirectoryError(errno.EISDIR, path)
            return cid

        from .iterdir import share_iterdir

        error = FileNotFoundError(errno.ENOENT, f"no such path: {path!r}")
        id_to_dirnode_is_ready = id_to_dirnode is not ... and id_to_dirnode
        i = 0
        for i in range(len(patht) - bool(ensure_file)):
            name = patht[i]
            if id_to_dirnode_is_ready:
                with suppress(KeyError):
                    cid = cast(MutableMapping, id_to_dirnode)[(name, cid)]
                    i += 1
                    continue
            if attr := (yield first_if(
                lambda attr, /: attr["name"] == name, 
                share_iterdir(
                    client, 
                    **payload, 
                    cid=cid, 
                    ensure_file=False, 
                    id_to_dirnode=id_to_dirnode, 
                    async_=async_, 
                    **request_kwargs, 
                ), 
                default=None, 
            )):
                if len(patht) == i + 1:
                    return P115ID(attr["id"], attr, about="path")
                cid = attr["id"]
                i += 1
            elif ensure_file is None and len(patht) == i + 1:
                break
            else:
                raise error
        if i == len(patht):
            return cid
        name = patht[-1]
        if attr := (yield first_if(
            lambda attr, /: attr["name"] == name, 
            share_iterdir(
                client, 
                **payload, 
                cid=cid, 
                ensure_file=True, 
                id_to_dirnode=id_to_dirnode, 
                async_=async_, 
                **request_kwargs, 
            ), 
            default=None, 
        )):
            return P115ID(attr["id"], attr, about="path")
        raise error
    return run_gen_step(gen_step, async_)


@overload
def share_get_id_to_name(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    name: str = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    recursive: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> P115ID:
    ...
@overload
def share_get_id_to_name(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    name: str = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    recursive: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, P115ID]:
    ...
def share_get_id_to_name(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    name: str = "", 
    size: int = -1, 
    cid: int = 0, 
    ensure_file: None | bool = None, 
    recursive: bool = True, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> P115ID | Coroutine[Any, Any, P115ID]:
    """分享：获取 name 对应的文件或目录的 id

    .. caution::
        这个函数使用搜索来定位文件属性，且不会检查输入的 ``name`` 是否合法，所以即使存在，也可能失败

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 接收码
    :param name: 文件名
    :param size: 文件大小
    :param cid: 顶层目录 id
    :param ensure_file: 是否确保为文件

        - True:  确定是文件
        - False: 确定是目录
        - None:  不确定

    :param recursive: 如果为 False，只搜索直属一级，否则搜索目录树
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 文件或目录的 id
    """
    assert share_code
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        if not name:
            return cid
        nonlocal id_to_dirnode
        payload = cast(dict, share_extract_payload(share_code))
        if receive_code:
            payload["receive_code"] = receive_code
        if not ensure_file and id_to_dirnode is not ...:
            if id_to_dirnode is None:
                id_to_dirnode = ID_TO_DIRNODE_CACHE[payload["share_code"]]
            if id_to_dirnode:
                if recursive:
                    with suppress(RuntimeError):
                        for k, v in id_to_dirnode.items():
                            if isinstance(v, int):
                                continue
                            if name == cast(tuple[str, int], v)[0]:
                                return cast(int, k)
                else:
                    with suppress(KeyError):
                        return id_to_dirnode[(name, cid)]

        from .iterdir import share_iterdir, share_search_iter

        if recursive:
            suffix = ""
            if ensure_file:
                suffix = name.rpartition(".")[-1]
                if not suffix.isalnum():
                    suffix = ""
            it = share_search_iter(
                client, 
                **payload, 
                search_value=name, 
                cid=cid, 
                ensure_file=ensure_file, 
                suffix=suffix, 
                first_page_size=10, 
                page_size=1110, 
                async_=async_, 
                **request_kwargs, 
            )
        else:
            it = share_iterdir(
                client, 
                **payload, 
                cid=cid, 
                ensure_file=ensure_file, 
                async_=async_, 
                **request_kwargs, 
            )
        if attr := (yield first_if(
            lambda attr, /: attr["name"] == name and (
                not ensure_file or 
                size < 0 or 
                attr["size"] == size
            ), it, default=None, 
        )):
            return P115ID(attr["id"], attr, about="name", name=name)
        throw(
            errno.ENOENT, 
            {
                "state": False, 
                "share_code": share_code, 
                "name": name, 
                "size": size, 
                "cid": cid, 
                "error": "not found", 
            }, 
        )
    return run_gen_step(gen_step, async_)


@overload
def share_get_parent_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def share_get_parent_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def share_get_parent_id(
    client: str | PathLike | P115Client, 
    share_code: str, 
    receive_code: str = "", 
    id: int = 0, 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """分享：获取父目录 id

    :param client: 115 客户端或 cookies
    :param share_code: 分享码、分享口令或者分享链接
    :param receive_code: 接收码
    :param id: 文件或目录的 id 或 pickcode
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 父目录 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        if id <= 0:
            return 0
        attr = yield share_get_attr(
            client, 
            share_code, 
            receive_code, 
            id, 
            id_to_dirnode=id_to_dirnode, 
            async_=async_, 
            **request_kwargs, 
        )
        return attr["parent_id"]
    return run_gen_step(gen_step, async_)


@overload
def share_get_receive_code(
    client: str | PathLike | P115Client, 
    share_code: str, 
    app: str = "web", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> str:
    ...
@overload
def share_get_receive_code(
    client: str | PathLike | P115Client, 
    share_code: str, 
    app: str = "web", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, str]:
    ...
def share_get_receive_code(
    client: str | PathLike | P115Client, 
    share_code: str, 
    app: str = "web", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> str | Coroutine[Any, Any, str]:
    """获取自己分享的访问码

    :param client: 115 客户端或 cookies
    :param share_code: 分享码
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 对应的访问码
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    if app in ("", "web", "desktop", "aps"):
        share_info: Callable = client.share_info
    else:
        share_info = client.share_info_app
        request_kwargs["app"] = app
    def gen_step():
        resp = yield share_info(
            share_code, 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        return resp["data"]["receive_code"]
    return run_gen_step(gen_step, async_)


@overload
def get_file_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "web", 
    use_fs_files: bool = True, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_file_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "web", 
    use_fs_files: bool = True, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_file_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "web", 
    use_fs_files: bool = True, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取文件总数

    .. caution::
        如果 ``use_fs_files = True``，但 ``cid`` 不存在、已经被删除或者是文件，那么相当于 ``cid = 0``，这会导致导致长久的等待

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param app: 使用指定 app（设备）的接口
    :param use_fs_files: 使用 `client.fs_files`，否则使用 `client.fs_category_get`
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 目录内的文件总数（不包括目录）
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    cid = to_id(cid)
    def gen_step():
        if use_fs_files:
            if not cid and app not in ("", "web", "desktop", "aps", "open") and isinstance(client, P115Client):
                # NOTE: 这样即使接口被风控，也不影响使用
                resp = yield client.fs_files_app(None, async_=async_, **request_kwargs)
                check_response(resp)
            else:
                from .fs_files import fs_files
                resp = yield fs_files(
                    client, 
                    {"cur": 1, "nf": 1, "hide_data": 1, "show_dir": 0, "cid": cid}, 
                    page_size=1, 
                    app=app, 
                    async_=async_, 
                    **request_kwargs, 
                )
            return int(resp["count"])
        elif not cid:
            resp = yield client.user_space_summury(async_=async_, **request_kwargs)
            check_response(resp)
            return sum(v["count"] for k, v in resp["type_summury"].items() if k.isupper())
        else:
            resp = yield get_info(
                client, 
                cid, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            if resp["sha1"]:
                resp["cid"] = cid
                raise NotADirectoryError(errno.ENOTDIR, resp)
            return int(resp["count"])
    return run_gen_step(gen_step, async_)


# TODO: 给 iterutils 增加 count_if 函数，我记得草稿里有，还有其它各种函数，顺便一起安排上
@overload
def get_dir_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "android", 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_dir_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "android", 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_dir_count(
    client: str | PathLike | P115Client, 
    cid: int | str = 0, 
    app: str = "android", 
    id_to_dirnode: None | EllipsisType | MutableMapping[int | tuple[str, int], tuple[str, int] | int] = None, 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取目录总数

    :param client: 115 客户端或 cookies
    :param cid: 目录 id 或 pickcode
    :param app: 使用指定 app（设备）的接口
    :param id_to_dirnode: 字典，保存 id 到对应文件的 ``(name, parent_id)`` 元组的字典
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 目录内的目录总数（不包括文件）
    """
    from .iter_nodes import iter_download_nodes
    if async_:
        async def count():
            i = 0
            async for _ in iter_download_nodes(
                client, 
                cid, 
                files=False, 
                get_raw=True, 
                id_to_dirnode=id_to_dirnode, 
                max_workers=None, 
                app=app, 
                async_=True, 
                **request_kwargs, 
            ):
                i += 1
            return i
        return count()
    else:
        return sum(1 for _ in iter_download_nodes(
            client, 
            cid, 
            files=False, 
            get_raw=True, 
            id_to_dirnode=id_to_dirnode, 
            max_workers=None, 
            app=app, 
            **request_kwargs, 
        ))


@overload
def get_pickcode_stable_point(
    client: str | PathLike | P115Client, 
    user_id: int, 
    app: str = "android", 
    *, 
    async_: Literal[False] = False, 
    **request_kwargs, 
) -> int:
    ...
@overload
def get_pickcode_stable_point(
    client: str | PathLike | P115Client, 
    user_id: int, 
    app: str = "android", 
    *, 
    async_: Literal[True], 
    **request_kwargs, 
) -> Coroutine[Any, Any, int]:
    ...
def get_pickcode_stable_point(
    client: str | PathLike | P115Client, 
    user_id: int = 0, 
    app: str = "android", 
    *, 
    async_: Literal[False, True] = False, 
    **request_kwargs, 
) -> int | Coroutine[Any, Any, int]:
    """获取提取码 pickcode 的特征值，以此可以用 id 来获得 pickcode

    :param client: 115 客户端或 cookies
    :param user_id: 用户 id，如果 <= 0，则默认是 ``client`` 所对应的用户 id
    :param app: 使用指定 app（设备）的接口
    :param async_: 是否异步
    :param request_kwargs: 其它请求参数

    :return: 目录的 id
    """
    if isinstance(client, (str, PathLike)):
        client = P115Client(client)
    def gen_step():
        if user_id <= 0:
            return client.pickcode_stable_point
        resp = yield client.fs_folder_app(
            {"user_id": user_id, "limit": 1}, 
            app=app, 
            async_=async_, 
            **request_kwargs, 
        )
        check_response(resp)
        if not resp["count"]:
            resp = yield client.fs_mkdir_app(
                {"user_id": user_id, "name": "云下载"}, 
                app=app, 
                async_=async_, 
                **request_kwargs, 
            )
            check_response(resp)
            info = resp["data"]
        else:
            info = resp["data"][0]
        return get_stable_point(info["pick_code"])
    return run_gen_step(gen_step, async_)

