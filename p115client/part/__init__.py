#!/usr/bin/env python3
# encoding: utf-8

if False:
    from .audio import *
    from .clouddownload import *
    from .label import *
    from .multimedia import *
    from .note import *
    from .recyclebin import *
    from .share import *
    from .usershare import *

from importlib import import_module
from pathlib import Path

ns = globals()
__all__: list[str] = []
module_prefix = __name__ + "."
for path in Path(__path__[0]).glob("*.py"):
    if path.name.startswith(("_", "#")):
        continue
    module = import_module(module_prefix + path.stem)
    __all__.extend(module.__all__)
    for attr in module.__all__:
        ns[attr] = getattr(module, attr)
