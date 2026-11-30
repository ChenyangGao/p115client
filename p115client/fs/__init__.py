#!/usr/bin/env python3
# encoding: utf-8

from ..util import _load_all_sub_modules
_load_all_sub_modules()

if False:
    from .fs import *
    from .fs_base import *
    from .fs_share import *
    from .fs_zip import *

# TODO: 各种接口支持 app 参数
# TODO: 实现一下 fsspec 的各种方法，但不需要完全一致
