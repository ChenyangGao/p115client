#!/usr/bin/env python3
# encoding: utf-8

__author__ = "ChenyangGao <https://chenyanggao.github.io>"
__version__ = (0, 0, 4)
__all__ = ["ecdh_aes_encrypt", "ecdh_aes_decrypt", "make_upload_payload"]

from hashlib import md5, sha1
from urllib.parse import urlencode

from Crypto.Cipher import AES
from lz4.block import decompress # type: ignore

CRC_SALT = b"^j>WD3Kr?J2gLFjD4W2y@"
MD5_SALT = b"Qclm8MGWUv59TnrR0XPg"

AES_PUBKEY_HEAD = b"\x1d\x03\x0e\x80\xa1x\xdc\xee\xce\xcd\xa3w\xde\x12\x8d" + b"\x00s\x00\x00\x00"
AES_PUBKEY_TAIL = b"\x8e\xd9\xdd\xcfU\xaea\xedF\xea\x12\x1a\x1c\xfc\x81" + b"\x00\x01\x00\x00\x00"
AES_KEY = b"\xfb\x1a\x19\xd6R\xf5\xaa\xf7\xbce\x1d\x0fi\xbfB/"
AES_IV = b"i\xbfB/I\x96\x05P\xa0\xadD\xec4F\xcbL"

def ecdh_aes_encrypt(data: bytes) -> bytes:
    pad_size = -len(data) & 15
    data += pad_size.to_bytes(1) * pad_size
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(data)

def lz4_decompress(source) -> bytes:
    src = memoryview(source)
    data = b""
    while len(src) > 2:
        stop = int.from_bytes(src[:2], "little") + 2
        if stop == 2:
            break
        data += decompress(src[2:stop], 0x2000)
        src = src[stop:]
    return data

def ecdh_aes_decrypt(cipher_data: bytes) -> bytes:
    view = memoryview(cipher_data)
    data = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).decrypt(view[:len(view) & -16])
    return lz4_decompress(data)

def make_upload_payload(payload: dict) -> dict:
    payload["t"] = "0"
    sign = sha1("{userid}{fileid}{target}0".format_map(payload).encode("ascii")).hexdigest()
    payload["sig"] = sha1((payload["userkey"] + sign + "000000").encode("ascii")).hexdigest().upper()
    user_hash = md5(b"%d" % int(payload["userid"])).hexdigest()
    text = "{fileid}{filesize}{sign_key}{sign_val}{userid}{t}".format_map(payload)
    text += user_hash + payload.setdefault("appversion", "0")
    payload["token"] = md5(MD5_SALT + text.encode("ascii")).hexdigest()
    return {
        "params": {"k_ec": "HQMOgKF43O7OzaN33hKNAHMAAAAAAAAAjtndz1WuYe1G6hIaHPyBAAEAAAAMfvVI"}, 
        "data": ecdh_aes_encrypt(urlencode(payload).encode("ascii")), 
    }
