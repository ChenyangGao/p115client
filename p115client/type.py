#!/usr/bin/env python3
# encoding: utf-8

from __future__ import annotations

__all__ = [
    "AncestorDict", "IdToDirnodeProxy", "P115UID", "P115Cookies", "P115DictAttrLikeMixin", 
    "P115DictAttrLike", "P115ID", "P115StrID", "P115URL", "TaskResultTuple", 
]
__doc__ = "各种通用的类型"

from collections.abc import (
    Buffer, Iterable, Iterator, Mapping, MutableMapping, Sequence, 
)
from http.cookiejar import CookieJar, Cookie
from http.cookies import Morsel
from typing import cast, Any, NamedTuple, Self, TypedDict

from cookietools import cookies_to_dict
from dicttools import iter_items
from undefined import undefined

from .const import SSOENT_TO_APP, ID_TO_DIRNODE_CACHE
from .exception import P115BadDownloadUrl


def match_115_domain(domain: None | str, /) -> bool:
    if not domain:
        return True
    return domain == "115.com" or domain.endswith(".115.com")


class AncestorDict(TypedDict):
    id: int
    parent_id: int
    name: str


class IdToDirnodeProxy(MutableMapping[int | tuple[str, int], tuple[str, int] | int]):
    __slots__ = "data",

    def __init__(
        self, 
        data: int | str | MutableMapping[int | tuple[str, int], tuple[str, int] | int], 
        /, 
    ):
        if not isinstance(data, MutableMapping):
            data = ID_TO_DIRNODE_CACHE[data]
        self.data = data

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"{cls.__module__}.{cls.__qualname__}({self.data!r})"

    def __delitem__(self, key: int | tuple[str, int], /):
        pop = self.data.pop
        val = pop(key)
        pop(val, None)

    def __getitem__(self, key: int | tuple[str, int], /) -> tuple[str, int] | int:
        return self.data[key]

    def __setitem__(self, key: int | tuple[str, int], val: tuple[str, int] | int, /):
        data = self.data
        if key in data:
            data.pop(data.get(key, 0), None)
        data[key] = val
        data[val] = key

    def __iter__(self, /) -> Iterator[int | tuple[str, int]]:
        return iter(self.data)

    def __len__(self, /) -> int:
        return len(self.data)

    def get_name(self, id: int, /) -> str:
        return cast(tuple[str, int], self[id])[0]

    def get_parent_id(self, id: int, /) -> int:
        return cast(tuple[str, int], self[id])[1]

    def get_id(self, name_or_patht: str | Sequence[str], /, pid: int = 0) -> int:
        if isinstance(name_or_patht, str):
            name = name_or_patht
            return cast(int, self[(name, pid)])
        else:
            patht = name_or_patht
            if not patht:
                return pid
            elif not patht[0]:
                pid = 0
            for name in patht:
                if not name:
                    continue
                pid = cast(int, self[(name, pid)])
            return pid

    def get_parent(self, id: int = 0, /) -> AncestorDict:
        if not id:
            return {"id": 0, "parent_id": 0, "name": ""}
        name, pid = cast(tuple[str, int], self[id])
        return {"id": id, "parent_id": pid, "name": name}

    def get_ancestors(self, id: int = 0, /) -> list[AncestorDict]:
        ancestors: list[AncestorDict] = []
        add_ancestor = ancestors.append
        while id:
            name, pid = cast(tuple[str, int], self[id])
            add_ancestor(cast(AncestorDict, {"id": id, "parent_id": pid, "name": name}))
            id = pid
        add_ancestor(cast(AncestorDict, {"id": 0, "parent_id": 0, "name": ""}))
        ancestors.reverse()
        return ancestors

    def get_patht(self, id: int = 0, /) -> list[str]:
        if not id:
            return [""]
        patht: list[str] = []
        add_part = patht.append
        while id:
            name, id = cast(tuple[str, int], self[id])
            add_part(name)
        add_part("")
        patht.reverse()
        return patht


class P115UID(str):

    def __init__(self, uid: str, /):
        user_id, ssoent, timestamp = uid.split("_")
        self.user_id = int(user_id)
        self.ssoent = ssoent
        self.timestamp = int(timestamp)
        self.app = SSOENT_TO_APP.get(self.ssoent or "")

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"{cls.__module__}.{cls.__qualname__}({super().__repr__()})"


class P115Cookies(str):
    """115 的 cookies 的封装
    """
    UID: P115UID
    CID: str
    KID: str
    SEID: str

    def __new__(
        cls, 
        cookies: Buffer | str | Mapping[str, str | Morsel | Cookie] | Iterable[tuple[str, str | Morsel | Cookie]] | CookieJar, 
        /, 
    ):
        ns = {}
        if isinstance(cookies, Buffer):
            cookies = str(cookies, "latin-1")
        if isinstance(cookies, str):
            cookies = cookies_to_dict(cookies.strip().rstrip(";"))
        elif isinstance(cookies, CookieJar):
            cookies = ((cookie.name, cookie) for cookie in cookies)
        for name, cookie in iter_items(cookies):
            if not name.endswith("ID"):
                continue
            if isinstance(cookie, Morsel):
                if not match_115_domain(cookie["domain"]):
                    continue
                cookie = cookie.value or ""
            elif isinstance(cookie, Cookie):
                if not match_115_domain(cookie.domain):
                    continue
                cookie = cookie.value or ""
            if name == "UID":
                cookie = P115UID(cookie)
            ns[name] = cookie
        self = super().__new__(cls, "; ".join(f"{k.upper()}={v}" for k, v in ns.items()))
        self.__dict__ = ns
        return self

    def __repr__(self, /) -> str:
        cls = type(self)
        return f"{cls.__module__}.{cls.__qualname__}({super().__repr__()})"


class P115DictAttrLikeMixin:

    def __getattr__(self, attr: str, /):
        try:
            return self.__dict__[attr]
        except KeyError as e:
            raise AttributeError(attr) from e

    def __delitem__(self, key: str, /):
        del self.__dict__[key]

    def __getitem__(self, key, /):
        try:
            if isinstance(key, str):
                return self.__dict__[key]
        except KeyError:
            return super().__getitem__(key) # type: ignore

    def __setitem__(self, key: str, val, /):
        self.__dict__[key] = val

    def __repr__(self, /) -> str:
        cls = type(self)
        if (module := cls.__module__) not in ("__main__", "builtins"):
            name = cls.__qualname__
        else:
            name = f"{module}.{cls.__qualname__}"
        return f"{name}({super().__repr__()}, {self.__dict__!r})"

    @property
    def mapping(self, /) -> dict[str, Any]:
        return self.__dict__

    def get(self, key, /, default=None):
        return self.__dict__.get(key, default)

    def items(self, /):
        return self.__dict__.items()

    def keys(self, /):
        return self.__dict__.keys()

    def values(self, /):
        return self.__dict__.values()


class P115DictAttrLike(P115DictAttrLikeMixin):

    def __new__(cls, val: Any = undefined, /, *args, **kwds):
        if val is undefined:
            return super().__new__(cls)
        else:
            return super().__new__(cls, val) # type: ignore

    def __init__(self, val: Any = undefined, /, *args, **kwds):
        self.__dict__.update(*args, **kwds)

    @classmethod
    def of(cls, val: Any = undefined, /, ns: None | dict = None) -> Self:
        if val is undefined:
            self = cls.__new__(cls)
        else:
            self = cls.__new__(cls, val)
        if ns is not None:
            self.__dict__ = ns
        return self

    @classmethod
    def derive(cls, base: type, name: str = "", /, **ns) -> type[Self]:
        return type(name, (cls, base), ns)

    @classmethod
    def derive_backend(cls, base: type, name: str = "", /, **ns) -> type[Self]:
        return type(name, (base, cls), ns)


class P115ID(P115DictAttrLike, int):
    """整数 id 的封装
    """
    def __str__(self, /) -> str:
        return int.__repr__(self)


class P115StrID(P115DictAttrLike, str):
    """字符串 id 的封装
    """


class P115URL(P115DictAttrLike, str):
    """下载链接的封装
    """
    def __init__(self, /, *args, **kwds):
        super().__init__(*args, **kwds)
        P115BadDownloadUrl.raise_for_bad(self)

    def geturl(self, /) -> str:
        return str(self)

    url = property(geturl)


class TaskResultTuple(NamedTuple):
    """任务的执行结果

    - indeed: 是否实际执行并成功完成了任务

        - 如果为 True，表示成功完成了任务，此时 `error` 必为 None
        - 如果为 False，则分两种情况讨论

            1. `error` 为 None，则表示可能已经成功执行过此任务
            2. `error` 为异常实例，就是发生了错误导致执行失败（但任务的产出未必会被清理，例如中断的下载文件可能不会会被保留以待断点续传）

    - error: 被捕获的异常，如果为 None，则没有发生异常
    """
    indeed: bool = True
    error: None | BaseException = None

    def __bool__(self, /) -> bool:
        return self.indeed

