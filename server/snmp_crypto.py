"""SNMPv3 USM 加密原语：口令派生、HMAC 认证、AES-128-CFB 隐私保护。

纯 Python 实现，不引入任何第三方依赖（本程序用 PyInstaller 打包，依赖越少越稳）。
只覆盖设备监控真正用得到的部分：

* RFC 3414 / RFC 3411 口令派生  password -> Ku -> Kul（本地化密钥）
* RFC 3414 消息认证码          HMAC-MD5-96 / HMAC-SHA-96
* RFC 3826 隐私协议            AES-128-CFB128

DES-CBC 隐私协议见 server/snmp_des.py。
"""

from __future__ import annotations

import hashlib
import hmac

__all__ = [
    "HASH_ALGOS",
    "localize_key",
    "auth_key",
    "priv_key",
    "auth_digest",
    "aes_cfb128",
]

HASH_ALGOS = ("md5", "sha")


# ---------------------------------------------------------------------------
# 一、口令 -> 密钥（RFC 3414 附录 A.2）
# ---------------------------------------------------------------------------

# 把口令循环填充到 1MB 再散列；这一步只跟口令有关，可以缓存复用。
_KU_CACHE: "dict[tuple[bytes, str], bytes]" = {}


def _hash_of(digest: str):
    if digest == "md5":
        return hashlib.md5
    if digest == "sha":
        return hashlib.sha1
    raise ValueError("不支持的认证算法：%s" % digest)


def _ku(password: bytes, digest: str) -> bytes:
    key = (password, digest)
    cached = _KU_CACHE.get(key)
    if cached is not None:
        return cached
    if not password:
        raise ValueError("SNMPv3 口令不能为空")
    unit = password * (1048576 // len(password) + 1)
    ku = _hash_of(digest)(unit[:1048576]).digest()
    _KU_CACHE[key] = ku
    return ku


def localize_key(ku: bytes, engine_id: bytes, digest: str = "md5") -> bytes:
    """按 RFC 3414 A.2 把 Ku 本地化为 Kul：Kul = H(Ku || engineID || Ku)。"""
    h = _hash_of(digest)()
    h.update(ku)
    h.update(engine_id)
    h.update(ku)
    return h.digest()


def auth_key(password, engine_id: bytes, digest: str = "md5") -> bytes:
    """认证密钥 Kul（MD5 -> 16 字节，SHA1 -> 20 字节）。"""
    pw = password.encode("utf-8") if isinstance(password, str) else password
    return localize_key(_ku(pw, digest), engine_id, digest)


def priv_key(password, engine_id: bytes, digest: str = "md5") -> bytes:
    """隐私密钥 Kul。

    隐私密钥同样由*口令*派生，散列算法取认证协议约定的那一个
    （用 SHA 认证就用 SHA 派生），与认证口令是两个独立的口令。
    """
    return auth_key(password, engine_id, digest)


def auth_digest(key: bytes, msg: bytes, digest: str = "md5") -> bytes:
    """HMAC-MD5-96 / HMAC-SHA-96，取前 12 字节。"""
    if digest == "md5":
        return hmac.new(key, msg, hashlib.md5).digest()[:12]
    if digest == "sha":
        return hmac.new(key, msg, hashlib.sha1).digest()[:12]
    raise ValueError("不支持的认证算法：%s" % digest)


# ---------------------------------------------------------------------------
# 二、AES-128-CFB128（RFC 3826）
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)

# GF(2^8) 乘以 2 / 3
_MUL2 = tuple((((v << 1) ^ 0x1B) & 0xFF) if v & 0x80 else (v << 1) for v in range(256))
_MUL3 = tuple(_MUL2[v] ^ v for v in range(256))


def _aes_round_keys(key: bytes):
    """AES-128 密钥扩展，返回 11 组轮密钥（每组 16 字节，列优先）。"""
    if len(key) != 16:
        raise ValueError("AES-128 密钥必须为 16 字节")
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_AES_SBOX[b] for b in t]
            t[0] ^= _AES_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r * 4:r * 4 + 4], [])) for r in range(11)]


def _aes_encrypt_block(rks, block: bytes) -> bytes:
    """单块 AES-128 加密（状态按列优先存放：index = 行 + 4*列）。"""
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        # ShiftRows：第 r 行左移 r 位
        s = [s[(i % 4) + 4 * ((i // 4 + i % 4) % 4)] for i in range(16)]
        if rnd != 10:
            # MixColumns
            ns = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                ns[4 * c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
                ns[4 * c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
                ns[4 * c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
                ns[4 * c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
            s = ns
        rk = rks[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def aes_cfb128(key: bytes, iv: bytes, data: bytes, decrypt: bool = False) -> bytes:
    """AES-128-CFB128，无填充（最后一块可以不足 16 字节）。"""
    if len(iv) != 16:
        raise ValueError("AES-IV 必须为 16 字节")
    rks = _aes_round_keys(key)
    out = bytearray()
    feedback = bytes(iv)
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        stream = _aes_encrypt_block(rks, feedback)
        out += bytes(a ^ b for a, b in zip(chunk, stream))
        if len(chunk) == 16:
            feedback = chunk if decrypt else bytes(out[-16:])
    return bytes(out)
