# -*- coding: utf-8 -*-
"""Bộ chuẩn hóa cú pháp PowerShell và giải mã biểu thức [char] an toàn bằng AST."""

import ast
import operator
import re
from typing import Callable, Dict, List, Optional, Tuple

COMMON_ENV_VARS: Dict[str, str] = {
    "comspec": "cmd.exe",
    "public": r"C:\Users\Public",
    "systemroot": r"C:\Windows",
    "windir": r"C:\Windows",
    "systemdrive": "C:",
    "homedrive": "C:",
    "programdata": r"C:\ProgramData",
    "allusersprofile": r"C:\ProgramData",
    "temp": r"C:\Users\Public\Temp",
    "tmp": r"C:\Users\Public\Temp",
}

_BINARY_OPS: Dict[type, Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_UNARY_OPS: Dict[type, Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_CHAR_PREFIX_RE = re.compile(r"\[(?:System\.)?char(\[\])?\]\s*", re.IGNORECASE)
_JOIN_SUFFIX_RE = re.compile(r"^\s*-join\s*['\"]['\"]", re.IGNORECASE)
_FORMAT_PATTERN = re.compile(
    r'\(\s*["\']((?:\{[0-9]+\})+?)["\']\s+-f\s+((?:[\'"][^"]*?[\'"]\s*,?\s*)+)\)',
    re.IGNORECASE,
)


def _eval_ast_node(node: ast.AST) -> int | float:
    """Đánh giá đệ quy nút AST chỉ gồm hằng số nguyên và phép toán số học cơ bản."""
    if isinstance(node, ast.Expression):
        return _eval_ast_node(node.body)
    if isinstance(node, ast.Constant):
        # Loại trừ bool vì bool là lớp con của int trong Python
        if type(node.value) is not int:
            raise ValueError("Only integer constants are allowed")
        return node.value
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _UNARY_OPS[type(node.op)](_eval_ast_node(node.operand))
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
        left = _eval_ast_node(node.left)
        right = _eval_ast_node(node.right)
        if isinstance(node.op, ast.Pow) and (abs(left) > 1_000_000 or abs(right) > 64):
            raise ValueError("Exponent exceeds safe limit")
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            raise ValueError("Division by zero")
        return _BINARY_OPS[type(node.op)](left, right)
    raise ValueError(f"Disallowed AST node: {type(node).__name__}")


def safe_eval_int_expr(expr: str) -> Optional[int]:
    """Tính biểu thức số học nguyên (+ - * // / % ** ()) an toàn không dùng eval()."""
    cleaned = (expr or "").strip()
    if not cleaned or len(cleaned) > 128:
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
        val = _eval_ast_node(tree)
    except Exception:
        return None
    if isinstance(val, float):
        if not val.is_integer():
            return None
        val = int(val)
    if type(val) is not int or not (0 <= val <= 0x10FFFF):
        return None
    return val


def _extract_balanced_parens(text: str, open_idx: int) -> Optional[Tuple[str, int]]:
    """Tách nội dung trong cặp ngoặc đơn cân bằng bắt đầu tại open_idx."""
    if open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx + 1
    return None


def remove_backticks(text: str) -> Tuple[str, bool]:
    """Khử ký tự backtick (`) và caret (^) chèn rối giữa các từ khóa PowerShell."""
    if not text:
        return text, False

    modified = False
    result = text
    for _ in range(5):
        new_res = re.sub(r"[`\^]([a-zA-Z0-9_\-\$\.\:/\\])", r"\1", result)
        new_res = re.sub(r"[`\^](['\"])", r"\1", new_res)
        if new_res != result:
            result = new_res
            modified = True
        else:
            break
    return result, modified


def resolve_string_concatenation(text: str) -> Tuple[str, bool]:
    """Nối các chuỗi bị tách nhỏ bằng toán tử cộng (+)."""
    if not text or "+" not in text:
        return text, False

    modified = False
    current = text
    for _ in range(10):
        sub = re.sub(r"'([^'\\]*)'\s*\+\s*'([^'\\]*)'", r"'\1\2'", current)
        sub = re.sub(r'"([^"\\]*)"\s*\+\s*"([^"\\]*)"', r'"\1\2"', sub)
        sub = re.sub(r"'([^'\\]*)'\s*\+\s*\"([^\"\\]*)\"", r"'\1\2'", sub)
        sub = re.sub(r"\"([^\"\\]*)\"\s*\+\s*'([^'\\]*)'", r'"\1\2"', sub)
        if sub != current:
            current = sub
            modified = True
        else:
            break
    return current, modified


def resolve_format_operator(text: str) -> Tuple[str, bool]:
    """Giải mã toán tử định dạng chuỗi PowerShell (-f)."""
    if not text or "-f" not in text.lower():
        return text, False

    modified = False

    def _replace_format(match: re.Match) -> str:
        nonlocal modified
        template = match.group(1)
        raw_args = match.group(2)
        arg_matches = re.findall(r'[\'"]([^\'"]*?)[\'"]', raw_args)
        if not arg_matches:
            return match.group(0)
        try:
            rendered = template
            for idx, val in enumerate(arg_matches):
                rendered = rendered.replace(f"{{{idx}}}", val)
            modified = True
            return f"'{rendered}'"
        except Exception:
            return match.group(0)

    new_text = _FORMAT_PATTERN.sub(_replace_format, text)
    return new_text, modified


def normalize_env_vars(text: str) -> Tuple[str, bool]:
    """Chuẩn hóa các biến môi trường phổ biến như $env:ComSpec, %COMSPEC%."""
    if not text:
        return text, False

    modified = False

    def _replace_env(match: re.Match) -> str:
        nonlocal modified
        var_name = match.group(1).lower()
        if var_name in COMMON_ENV_VARS:
            modified = True
            return COMMON_ENV_VARS[var_name]
        return match.group(0)

    result = re.sub(r"\$\{?env:([a-zA-Z0-9_]+)\}?", _replace_env, text, flags=re.IGNORECASE)
    result = re.sub(r"%([a-zA-Z0-9_]+)%", _replace_env, result, flags=re.IGNORECASE)
    return result, modified


def resolve_char_casting(text: str) -> Tuple[str, bool]:
    """Giải mã ép kiểu [char] / [char[]] và biểu thức số học bằng AST evaluator an toàn."""
    if not text or "char" not in text.lower():
        return text, False

    modified = False
    out: List[str] = []
    pos = 0
    n = len(text)

    while pos < n:
        match = _CHAR_PREFIX_RE.search(text, pos)
        if not match:
            out.append(text[pos:])
            break

        out.append(text[pos : match.start()])
        is_array = bool(match.group(1))
        cursor = match.end()

        if is_array:
            if cursor < n and text[cursor] == "(":
                paren_res = _extract_balanced_parens(text, cursor)
                if paren_res is not None:
                    inner, next_pos = paren_res
                    chars: List[str] = []
                    valid_items = True
                    for raw_item in inner.split(","):
                        item = raw_item.strip()
                        if not item:
                            continue
                        val = safe_eval_int_expr(item)
                        if val is None:
                            valid_items = False
                            break
                        chars.append(chr(val))
                    if valid_items and chars:
                        modified = True
                        joined = "".join(chars).replace("'", "''")
                        out.append(f"'{joined}'")
                        join_m = _JOIN_SUFFIX_RE.match(text[next_pos:])
                        pos = next_pos + (join_m.end() if join_m else 0)
                        continue
            out.append(match.group(0))
            pos = cursor
            continue

        # Đơn ký tự: [char](expr) hoặc [char]0x41 / [char]97
        if cursor < n and text[cursor] == "(":
            paren_res = _extract_balanced_parens(text, cursor)
            if paren_res is not None:
                inner, next_pos = paren_res
                val = safe_eval_int_expr(inner)
                if val is not None:
                    modified = True
                    ch = chr(val).replace("'", "''")
                    out.append(f"'{ch}'")
                    pos = next_pos
                    continue
        else:
            lit_match = re.match(r"(0x[0-9a-fA-F]+|\d+)", text[cursor:])
            if lit_match:
                val = safe_eval_int_expr(lit_match.group(1))
                if val is not None:
                    modified = True
                    ch = chr(val).replace("'", "''")
                    out.append(f"'{ch}'")
                    pos = cursor + lit_match.end()
                    continue

        out.append(match.group(0))
        pos = cursor

    return "".join(out), modified


def resolve_parentheses_unwrapping(text: str) -> Tuple[str, bool]:
    """Mở ngoặc đơn bọc ngoài chuỗi đơn lẻ, giữ nguyên lời gọi hàm hoặc phương thức."""
    if not text:
        return text, False

    pattern = r"(?<![a-zA-Z0-9_\.\$])\(\s*(['\"][^'\"\n\r]+?['\"])\s*\)"
    if re.search(pattern, text):
        return re.sub(pattern, r"\1", text), True
    return text, False
