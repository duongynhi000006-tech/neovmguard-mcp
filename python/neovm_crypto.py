"""Pure Python 3.10+ stdlib Neo N3 Cryptography & Binary Protocol Mirror.

Bit-exact companion to lib/neovm_crypto.mjs. Zero third-party dependencies,
zero OpenSSL legacy provider dependency (pure-Python RIPEMD-160), zero assert statements.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from typing import Any

NEO_N3_ADDRESS_VERSION = 0x35
NEO_N3_NEF_MAGIC = 0x3346454E
NEO_N3_ORACLE_CONTRACT_HASH = "0xfe924b7cfe89ddd271abaf7210a80a7e11178758"
NEO_N3_GAS_CONTRACT_HASH = "0xd2a4cff31913016155e38e474a2c06d08be276cf"
NEO_N3_NEO_CONTRACT_HASH = "0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5"

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
_UINT160_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

_RMD_ZL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)

_RMD_ZR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)

_RMD_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)

_RMD_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)


def _to_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return str(data).encode("utf-8")


def hex_to_bytes(hex_str: str) -> bytes:
    if not isinstance(hex_str, str):
        raise ValueError("Expected hex string")
    clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    if len(clean) % 2 != 0 or not _HEX_RE.match(clean):
        raise ValueError("Invalid hex string")
    return bytes.fromhex(clean)


def sha256_bytes(data: bytes | bytearray | str) -> bytes:
    return hashlib.sha256(_to_bytes(data)).digest()


def sha256_hex(data: bytes | bytearray | str) -> str:
    return sha256_bytes(data).hex()


def _rotl32(val: int, n: int) -> int:
    val &= 0xFFFFFFFF
    return ((val << n) | (val >> (32 - n))) & 0xFFFFFFFF


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return (x ^ y ^ z) & 0xFFFFFFFF
    if j < 32:
        return ((x & y) | ((~x & 0xFFFFFFFF) & z)) & 0xFFFFFFFF
    if j < 48:
        return ((x | (~y & 0xFFFFFFFF)) ^ z) & 0xFFFFFFFF
    if j < 64:
        return ((x & z) | (y & (~z & 0xFFFFFFFF))) & 0xFFFFFFFF
    return (x ^ (y | (~z & 0xFFFFFFFF))) & 0xFFFFFFFF


def _rmd_kl(j: int) -> int:
    if j < 16:
        return 0x00000000
    if j < 32:
        return 0x5A827999
    if j < 48:
        return 0x6ED9EBA1
    if j < 64:
        return 0x8F1BBCDC
    return 0xA953FD4E


def _rmd_kr(j: int) -> int:
    if j < 16:
        return 0x50A28BE6
    if j < 32:
        return 0x5C4DD124
    if j < 48:
        return 0x6D703EF3
    if j < 64:
        return 0x7A6D76E9
    return 0x00000000


def ripemd160_bytes(data: bytes | bytearray | str) -> bytes:
    msg = _to_bytes(data)
    bit_len = len(msg) * 8
    pad_len = (64 - ((len(msg) + 9) % 64)) % 64
    padded = msg + b"\x80" + (b"\x00" * pad_len) + struct.pack("<Q", bit_len)

    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0

    for off in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[off : off + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4

        for j in range(80):
            tl = (_rotl32((al + _rmd_f(j, bl, cl, dl) + x[_RMD_ZL[j]] + _rmd_kl(j)) & 0xFFFFFFFF, _RMD_SL[j]) + el) & 0xFFFFFFFF
            al = el
            el = dl
            dl = _rotl32(cl, 10)
            cl = bl
            bl = tl

            tr = (_rotl32((ar + _rmd_f(79 - j, br, cr, dr) + x[_RMD_ZR[j]] + _rmd_kr(j)) & 0xFFFFFFFF, _RMD_SR[j]) + er) & 0xFFFFFFFF
            ar = er
            er = dr
            dr = _rotl32(cr, 10)
            cr = br
            br = tr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return struct.pack("<5I", h0, h1, h2, h3, h4)


def ripemd160_hex(data: bytes | bytearray | str) -> str:
    return ripemd160_bytes(data).hex()


def hash256_bytes(data: bytes | bytearray | str) -> bytes:
    return sha256_bytes(sha256_bytes(data))


def hash256_hex(data: bytes | bytearray | str) -> str:
    return hash256_bytes(data).hex()


def hash160_bytes(data: bytes | bytearray | str) -> bytes:
    return ripemd160_bytes(sha256_bytes(data))


def hash160_hex(data: bytes | bytearray | str) -> str:
    return hash160_bytes(data).hex()


def compute_interop_hash_hex(service_name: str) -> str:
    return sha256_bytes(service_name.encode("utf-8"))[:4].hex()


def build_single_sig_verification_script(compressed_pubkey_hex: str) -> bytes:
    pk = hex_to_bytes(compressed_pubkey_hex)
    if len(pk) != 33 or pk[0] not in (0x02, 0x03):
        raise ValueError("Expected 33-byte compressed EC public key (0x02 or 0x03 prefix)")
    syscall = sha256_bytes(b"System.Crypto.CheckSig")[:4]
    return b"\x0c\x21" + pk + b"\x41" + syscall


def format_uint160_from_script_hash_le(le_bytes: bytes) -> str:
    if not isinstance(le_bytes, (bytes, bytearray)) or len(le_bytes) != 20:
        raise ValueError("Expected 20-byte script hash")
    return "0x" + bytes(reversed(le_bytes)).hex()


def parse_uint160_to_script_hash_le(uint160_hex: str) -> bytes:
    if not isinstance(uint160_hex, str) or not _UINT160_RE.match(uint160_hex):
        raise ValueError("Expected 0x-prefixed 40-hex-char UInt160")
    return bytes(reversed(hex_to_bytes(uint160_hex)))


def base58_encode(raw: bytes) -> str:
    if not raw:
        return ""
    zeros = 0
    while zeros < len(raw) and raw[zeros] == 0:
        zeros += 1
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    chars.extend(["1"] * zeros)
    chars.reverse()
    return "".join(chars)


def base58_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Empty Base58 input")
    zeros = 0
    while zeros < len(text) and text[zeros] == "1":
        zeros += 1
    num = 0
    for idx, ch in enumerate(text):
        val = _BASE58_MAP.get(ch)
        if val is None:
            raise ValueError(f"Invalid Base58 character at index {idx}")
        num = num * 58 + val
    tail: list[int] = []
    while num > 0:
        tail.append(num & 0xFF)
        num >>= 8
    tail.reverse()
    return (b"\x00" * zeros) + bytes(tail)


def script_hash_le_to_neo_address(script_hash_le: bytes, version: int = NEO_N3_ADDRESS_VERSION) -> str:
    if not isinstance(script_hash_le, (bytes, bytearray)) or len(script_hash_le) != 20:
        raise ValueError("Expected 20-byte little-endian script hash")
    payload = bytes([version & 0xFF]) + bytes(script_hash_le)
    checksum = hash256_bytes(payload)[:4]
    return base58_encode(payload + checksum)


def decode_neo_address(address: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "address": str(address or ""),
        "version": None,
        "script_hash_le": None,
        "script_hash_uint160": None,
        "checksum_valid": False,
        "error": None,
    }
    if not isinstance(address, str) or len(address) < 26 or len(address) > 36:
        result["error"] = "INVALID_LENGTH"
        return result
    try:
        raw = base58_decode(address)
    except ValueError as err:
        result["error"] = f"BASE58_ERROR:{err}"
        return result
    if len(raw) != 25:
        result["error"] = f"INVALID_DECODED_BYTES:{len(raw)}"
        return result
    payload = raw[:21]
    got_csum = raw[21:25]
    exp_csum = hash256_bytes(payload)[:4]
    csum_ok = got_csum == exp_csum
    version = payload[0]
    sh_le = payload[1:21]
    result["version"] = version
    result["checksum_valid"] = csum_ok
    result["script_hash_le"] = sh_le.hex()
    result["script_hash_uint160"] = format_uint160_from_script_hash_le(sh_le)
    if not csum_ok:
        result["error"] = "CHECKSUM_MISMATCH"
        return result
    if version != NEO_N3_ADDRESS_VERSION:
        result["error"] = f"UNEXPECTED_VERSION:0x{version:02x}"
        return result
    result["valid"] = True
    return result


def _read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(buf):
        raise ValueError("VARINT_EOF")
    fb = buf[offset]
    if fb < 0xFD:
        return fb, offset + 1
    if fb == 0xFD:
        if offset + 3 > len(buf):
            raise ValueError("VARINT_16_EOF")
        return struct.unpack_from("<H", buf, offset + 1)[0], offset + 3
    if fb == 0xFE:
        if offset + 5 > len(buf):
            raise ValueError("VARINT_32_EOF")
        return struct.unpack_from("<I", buf, offset + 1)[0], offset + 5
    raise ValueError("VARINT_64_UNSUPPORTED_IN_NEF")


def _write_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def build_nef3_container_hex(
    script_hex: str,
    compiler: str = "neovmguard-fixture-1.0.0",
    source: str = "",
    method_tokens: list[dict[str, Any]] | None = None,
) -> str:
    tokens = method_tokens or []
    magic_bytes = struct.pack("<I", NEO_N3_NEF_MAGIC)
    comp_raw = compiler.encode("utf-8")[:64]
    comp_bytes = comp_raw + (b"\x00" * (64 - len(comp_raw)))
    src_raw = source.encode("utf-8")
    tok_parts: list[bytes] = []
    for tok in tokens:
        h = parse_uint160_to_script_hash_le(str(tok["hash"]))
        m_raw = str(tok["method"]).encode("utf-8")
        pc = struct.pack("<H", int(tok.get("parameters_count", 0)))
        hr = bytes([1 if tok.get("has_return_value") else 0])
        cf = bytes([int(tok.get("call_flags", 0)) & 0xFF])
        tok_parts.append(h + _write_varint(len(m_raw)) + m_raw + pc + hr + cf)
    script_bytes = hex_to_bytes(script_hex)
    body = (
        magic_bytes
        + comp_bytes
        + _write_varint(len(src_raw))
        + src_raw
        + b"\x00"
        + _write_varint(len(tokens))
        + b"".join(tok_parts)
        + b"\x00\x00"
        + _write_varint(len(script_bytes))
        + script_bytes
    )
    checksum = hash256_bytes(body)[:4]
    return (body + checksum).hex()


def verify_nef3_container_hex(nef_hex: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "valid": False,
        "magic_hex": None,
        "compiler": None,
        "source": None,
        "method_token_count": 0,
        "script_bytes": 0,
        "script_hash_uint160": None,
        "checksum_valid": False,
        "error": None,
    }
    try:
        raw = hex_to_bytes(nef_hex)
    except ValueError as err:
        out["error"] = f"INVALID_HEX:{err}"
        return out
    if len(raw) < 79:
        out["error"] = f"NEF_TOO_SHORT:{len(raw)}"
        return out
    magic = struct.unpack_from("<I", raw, 0)[0]
    out["magic_hex"] = f"0x{magic:08x}"
    if magic != NEO_N3_NEF_MAGIC:
        out["error"] = f"INVALID_NEF_MAGIC:{out['magic_hex']}"
        return out

    body = raw[:-4]
    got_csum = raw[-4:]
    exp_csum = hash256_bytes(body)[:4]
    csum_ok = got_csum == exp_csum
    out["checksum_valid"] = csum_ok

    comp_end = 68
    while comp_end > 4 and raw[comp_end - 1] == 0:
        comp_end -= 1
    out["compiler"] = raw[4:comp_end].decode("utf-8", errors="replace")

    try:
        off = 68
        src_len, off = _read_varint(body, off)
        if src_len > 256 or off + src_len > len(body):
            out["error"] = "INVALID_SOURCE_LENGTH"
            return out
        out["source"] = body[off : off + src_len].decode("utf-8", errors="replace")
        off += src_len

        if off >= len(body) or body[off] != 0x00:
            out["error"] = "NONZERO_RESERVE_BYTE_1"
            return out
        off += 1

        tok_count, off = _read_varint(body, off)
        if tok_count > 128:
            out["error"] = "EXCESSIVE_METHOD_TOKENS"
            return out
        out["method_token_count"] = tok_count
        for _ in range(tok_count):
            if off + 20 > len(body):
                out["error"] = "TRUNCATED_METHOD_TOKEN_HASH"
                return out
            off += 20
            m_len, off = _read_varint(body, off)
            if m_len > 32 or off + m_len + 4 > len(body):
                out["error"] = "TRUNCATED_METHOD_TOKEN_BODY"
                return out
            off += m_len + 4

        if off + 2 > len(body) or body[off] != 0x00 or body[off + 1] != 0x00:
            out["error"] = "NONZERO_RESERVE_USHORT_2"
            return out
        off += 2

        sc_len, off = _read_varint(body, off)
        if sc_len <= 0 or off + sc_len != len(body):
            out["error"] = "INVALID_OR_EMPTY_SCRIPT_LENGTH"
            return out
        script_bytes = body[off : off + sc_len]
        out["script_bytes"] = len(script_bytes)
        out["script_hash_uint160"] = format_uint160_from_script_hash_le(hash160_bytes(script_bytes))
    except ValueError as err:
        out["error"] = f"PARSE_ERROR:{err}"
        return out

    if not csum_ok:
        out["error"] = "NEF_CHECKSUM_MISMATCH"
        return out
    out["valid"] = True
    return out


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def merkle_root_from_canonical_items(items: list[Any]) -> str:
    if not items:
        return sha256_hex(b"\x00")
    level = [
        sha256_bytes(b"\x00" + (item if isinstance(item, str) else canonical_json(item)).encode("utf-8"))
        for item in items
    ]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256_bytes(b"\x01" + left + right))
        level = nxt
    return level[0].hex()
