# -*- coding: utf-8 -*-
"""Gói giải mã làm rối PowerShell đa tầng thuộc Tầng 3 src/lib/."""

from .engine import AdvancedPowerShellDeobfuscator, DeobfuscationResult
from .stream_decoder import MAX_DECOMPRESSED_BYTES, decode_base64_string, decode_bytes_to_str, decompress_stream
from .syntax_normalizer import (
    COMMON_ENV_VARS,
    normalize_env_vars,
    remove_backticks,
    resolve_char_casting,
    resolve_format_operator,
    resolve_parentheses_unwrapping,
    resolve_string_concatenation,
    safe_eval_int_expr,
)

__all__ = [
    "AdvancedPowerShellDeobfuscator",
    "DeobfuscationResult",
    "COMMON_ENV_VARS",
    "MAX_DECOMPRESSED_BYTES",
    "safe_eval_int_expr",
    "remove_backticks",
    "resolve_string_concatenation",
    "resolve_format_operator",
    "normalize_env_vars",
    "resolve_char_casting",
    "resolve_parentheses_unwrapping",
    "decompress_stream",
    "decode_bytes_to_str",
    "decode_base64_string",
]
