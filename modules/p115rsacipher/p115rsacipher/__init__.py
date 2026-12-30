#!/usr/bin/env python3
# encoding: utf-8

__author__ = "ChenyangGao <https://chenyanggao.github.io>"
__version__ = (0, 0, 3)
__all__ = ["encrypt", "decrypt"]

from base64 import b64decode, b64encode

G_kts = b"\xf0}\x9b&*\x8f\xd7\xeb2\xba\xff\\"
RSA_N = 0x8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b8602136477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad6338c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f10a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683
RSA_E = 0x10001
RSA_K = b"\x8d\xa5\xa5\x8d"

from_bytes = int.from_bytes

def xor(src, key) -> bytes:
    head = len(src) % 4
    keyl = len(key)
    if head:
        b = bytes(src[i] ^ key[i] for i in range(head))
    else:
        b = b""
    return b + bytes(c ^ key[i % keyl] for i, c in enumerate(src[head:]))

def encrypt(data) -> bytes:
    data = data.encode() if isinstance(data, str) else bytes(data)
    text = memoryview(bytes(16) + xor(xor(data, RSA_K)[::-1], b"x\x06\xadL3\x86]\x18L\x01?F"))
    out = bytearray()
    while text:
        chunk = text[:117]
        base = from_bytes(b"\x02" * (126 - len(chunk)) + b"\x00" + chunk, "big")
        out += pow(base, RSA_E, RSA_N).to_bytes(128, "big")
        text = text[117:]
    return b64encode(out)

def decrypt(cipher_data) -> bytes:
    raw = memoryview(b64decode(cipher_data))
    data = bytearray()
    while raw:
        p = pow(from_bytes(raw[:128], "big"), RSA_E, RSA_N)
        block = p.to_bytes(-(-p.bit_length()>>3), "big")
        data += block[block.index(0)+1:]
        raw = raw[128:]
    key = bytes(G_kts[11-i] ^ ((data[i] + G_kts[i]) & 0xff) for i in range(12))
    return xor(xor(data[16:], key)[::-1], RSA_K)
