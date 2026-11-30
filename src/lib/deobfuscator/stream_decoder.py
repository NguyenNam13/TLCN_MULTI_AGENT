# -*- coding: utf-8 -*-
"""Bộ giải mã Base64 và giải nén luồng Gzip/Deflate cho PowerShell payload."""

import base64
import re
import zlib
from typing import Optional, Tuple

MAX_DECOMPRESSED_BYTES = 5 * 1024 * 1024  # Ngưỡng 5MB chống Decompression Bomb DoS


def decompress_stream(
    raw_bytes: bytes,
    max_size: int = MAX_DECOMPRESSED_BYTES,
) -> Optional[bytes]:
    """Nhận diện và giải nén dữ liệu Gzip, Zlib hoặc Raw Deflate trong giới hạn bộ nhớ."""
    if not raw_bytes or len(raw_bytes) < 4:
        return None

    for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            decomp = zlib.decompress(raw_bytes, wbits)
            if len(decomp) <= max_size:
                return decomp
            return None
        except Exception:
            pass
    return None


def decode_bytes_to_str(raw_bytes: bytes) -> Optional[str]:
    """Giải mã bytes sang chuỗi văn bản theo thứ tự ưu tiên UTF-16LE, UTF-8 và Latin-1."""
    if not raw_bytes:
        return None

    # Ưu tiên UTF-16LE khi có null bytes theo chuẩn -EncodedCommand của PowerShell
    if b"\x00" in raw_bytes:
        try:
            decoded = raw_bytes.decode("utf-16le").strip()
            if decoded and any(c.isalnum() for c in decoded):
                clean = decoded.replace("\x00", "")
                if clean and all(32 <= ord(c) <= 126 or ord(c) > 127 or c in "\r\n\t" for c in clean):
                    return clean
        except UnicodeDecodeError:
            pass

    try:
        decoded = raw_bytes.decode("utf-8").strip()
        if decoded and any(c.isalnum() for c in decoded):
            printable_count = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
            if printable_count / len(decoded) > 0.8:
                return decoded
    except UnicodeDecodeError:
        pass

    try:
        decoded = raw_bytes.decode("utf-16le").strip()
        if decoded and any(c.isalnum() for c in decoded):
            printable_count = sum(1 for c in decoded if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if printable_count / len(decoded) > 0.8:
                return decoded
    except UnicodeDecodeError:
        pass

    try:
        decoded = raw_bytes.decode("latin-1", errors="ignore").strip()
        printable_ratio = sum(1 for c in decoded if 32 <= ord(c) <= 126 or c in "\r\n\t") / max(len(decoded), 1)
        if printable_ratio > 0.7 and any(c.isalnum() for c in decoded):
            return decoded
    except Exception:
        pass

    return None


def decode_base64_string(b64_str: str) -> Tuple[Optional[str], Optional[bytes], str]:
    """Giải mã chuỗi Base64 và tự động giải nén Gzip/Deflate nếu phát hiện stream nén."""
    clean_b64 = re.sub(r"\s+", "", b64_str.strip())
    if not clean_b64 or len(clean_b64) < 4:
        return None, None, "empty"

    missing_padding = (4 - len(clean_b64) % 4) % 4
    clean_b64 += "=" * missing_padding

    try:
        raw_bytes = base64.b64decode(clean_b64, validate=False)
    except Exception:
        return None, None, "invalid_base64"

    decompressed_bytes = decompress_stream(raw_bytes)
    if decompressed_bytes:
        decompressed_text = decode_bytes_to_str(decompressed_bytes)
        if decompressed_text:
            return decompressed_text, decompressed_bytes, "gzip_deflate"

    plain_text = decode_bytes_to_str(raw_bytes)
    if plain_text:
        return plain_text, raw_bytes, "base64"

    return None, raw_bytes, "binary"
