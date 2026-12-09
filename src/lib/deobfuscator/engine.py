# -*- coding: utf-8 -*-
"""Động cơ giải mã đa tầng PowerShell và trích xuất IoC phục vụ điều tra số."""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from .stream_decoder import (
    MAX_DECOMPRESSED_BYTES,
    decode_base64_string,
    decode_bytes_to_str,
    decompress_stream,
)
from .syntax_normalizer import (
    COMMON_ENV_VARS,
    normalize_env_vars,
    remove_backticks,
    resolve_char_casting,
    resolve_format_operator,
    resolve_parentheses_unwrapping,
    resolve_string_concatenation,
)


class DeobfuscationResult(BaseModel):
    """Kết quả phân tích và khử làm rối dòng lệnh PowerShell."""

    original_command: str
    deobfuscated_command: str
    has_obfuscation: bool = False
    layers: List[Dict[str, Any]] = Field(default_factory=list)
    extracted_iocs: Dict[str, List[Dict[str, Any]]] = Field(
        default_factory=lambda: {"ips": [], "urls": [], "domains": [], "hashes": []}
    )

    def to_dict(self) -> Dict[str, Any]:
        """Chuyển đổi kết quả giải mã sang dictionary chuẩn."""
        return self.model_dump()

    def __str__(self) -> str:
        return self.deobfuscated_command


class AdvancedPowerShellDeobfuscator:
    """Bộ giải mã làm rối PowerShell đa tầng cho điều tra số (Forensic Analysis)."""

    EXCLUDED_DOMAIN_EXTENSIONS = {
        "exe", "dll", "ps1", "bat", "vbs", "cmd", "sh", "py", "tmp",
        "json", "xml", "txt", "log", "zip", "tar", "gz", "rar", "csv", "sys", "bin",
    }

    EXCLUDED_DOMAIN_NAMESPACES = {
        "system.management", "system.net", "system.io", "io.compression",
        "net.webclient", "convert.frombase64string", "net.servicepointmanager",
        "security.cryptography", "webclient.downloadstring", "webclient.downloadfile",
        "windows.forms", "microsoft.win32",
    }

    COMMON_ENV_VARS = COMMON_ENV_VARS
    MAX_DECOMPRESSED_BYTES = MAX_DECOMPRESSED_BYTES

    @classmethod
    def remove_backticks(cls, text: str) -> Tuple[str, bool]:
        """Khử ký tự backtick (`) và caret (^) chèn rối giữa các từ khóa."""
        return remove_backticks(text)

    @classmethod
    def resolve_string_concatenation(cls, text: str) -> Tuple[str, bool]:
        """Nối các chuỗi ký tự bị tách nhỏ bằng dấu cộng (+)."""
        return resolve_string_concatenation(text)

    @classmethod
    def resolve_format_operator(cls, text: str) -> Tuple[str, bool]:
        """Giải mã toán tử định dạng chuỗi PowerShell (-f)."""
        return resolve_format_operator(text)

    @classmethod
    def normalize_env_vars(cls, text: str) -> Tuple[str, bool]:
        """Chuẩn hóa biến môi trường phổ biến ($env:ComSpec, %COMSPEC%, ...)."""
        return normalize_env_vars(text)

    @classmethod
    def resolve_char_casting(cls, text: str) -> Tuple[str, bool]:
        """Giải mã ép kiểu [char] / [char[]] thành ký tự chuẩn."""
        return resolve_char_casting(text)

    @classmethod
    def resolve_parentheses_unwrapping(cls, text: str) -> Tuple[str, bool]:
        """Mở ngoặc đơn bọc ngoài chuỗi đơn lẻ sau khi nối hoặc khử rối."""
        return resolve_parentheses_unwrapping(text)

    @classmethod
    def decompress_stream(
        cls,
        raw_bytes: bytes,
        max_size: int = MAX_DECOMPRESSED_BYTES,
    ) -> Optional[bytes]:
        """Giải nén luồng Gzip, Zlib hoặc Raw Deflate trong giới hạn kích thước an toàn."""
        return decompress_stream(raw_bytes, max_size=max_size)

    @classmethod
    def decode_bytes_to_str(cls, raw_bytes: bytes) -> Optional[str]:
        """Giải mã bytes sang chuỗi UTF-16LE / UTF-8 / Latin-1."""
        return decode_bytes_to_str(raw_bytes)

    @classmethod
    def decode_base64_string(cls, b64_str: str) -> Tuple[Optional[str], Optional[bytes], str]:
        """Giải mã chuỗi Base64 và tự động giải nén nếu phát hiện Gzip/Deflate."""
        return decode_base64_string(b64_str)

    @classmethod
    def extract_iocs(cls, text: str) -> Dict[str, List[Dict[str, Any]]]:
        """Trích xuất tự động IP (Public/Private), URL (chuẩn hóa hxxp), Domain và File Hash."""
        iocs: Dict[str, List[Dict[str, Any]]] = {"ips": [], "urls": [], "domains": [], "hashes": []}
        seen_keys: Set[Tuple[str, str]] = set()
        if not text:
            return iocs

        url_pattern = r"(?:https?|ftp|hxxps?):\/\/[a-zA-Z0-9_\-\.:]+(?:\/[^\s'\"`\)\<\>\[\]]*)?"
        for url in re.findall(url_pattern, text, re.IGNORECASE):
            norm_url = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE).rstrip(".,;'\"`")
            key = ("URL", norm_url.lower())
            if key not in seen_keys:
                seen_keys.add(key)
                iocs["urls"].append({"type": "URL", "value": norm_url})
                host_match = re.search(r":\/\/([a-zA-Z0-9_\-\.]+)(?::\d+)?", norm_url)
                if host_match:
                    host = host_match.group(1).strip().lower()
                    try:
                        ip_obj = ipaddress.ip_address(host)
                        is_pub = not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved)
                        ip_key = ("IP", host)
                        if ip_key not in seen_keys:
                            seen_keys.add(ip_key)
                            iocs["ips"].append({"type": "IP", "value": host, "is_public": is_pub})
                    except ValueError:
                        if "." in host and not host.endswith(tuple(cls.EXCLUDED_DOMAIN_EXTENSIONS)):
                            dom_key = ("DOMAIN", host)
                            if dom_key not in seen_keys and host not in cls.EXCLUDED_DOMAIN_NAMESPACES:
                                seen_keys.add(dom_key)
                                iocs["domains"].append({"type": "DOMAIN", "value": host})

        ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        for ip_cand in re.findall(ip_pattern, text):
            try:
                ip_obj = ipaddress.ip_address(ip_cand)
                is_pub = not (
                    ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast
                )
                key = ("IP", ip_cand)
                if key not in seen_keys:
                    seen_keys.add(key)
                    iocs["ips"].append({"type": "IP", "value": ip_cand, "is_public": is_pub})
            except ValueError:
                pass

        domain_pattern = (
            r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
            r"(?:com|net|org|io|biz|info|ru|cn|cc|xyz|top|me|live|club|online|co|us|gov|edu)\b"
        )
        for dom_match in re.finditer(domain_pattern, text, re.IGNORECASE):
            dom = dom_match.group(0).lower().strip()
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", dom):
                continue
            ext = dom.split(".")[-1]
            if ext in cls.EXCLUDED_DOMAIN_EXTENSIONS or dom in cls.EXCLUDED_DOMAIN_NAMESPACES:
                continue
            key = ("DOMAIN", dom)
            if key not in seen_keys:
                seen_keys.add(key)
                iocs["domains"].append({"type": "DOMAIN", "value": dom})

        hash_pattern = r"\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b"
        for h_cand in re.findall(hash_pattern, text):
            h_clean = h_cand.upper()
            h_len = len(h_clean)
            h_type = "MD5" if h_len == 32 else ("SHA1" if h_len == 40 else "SHA256")
            key = (h_type, h_clean)
            if key not in seen_keys:
                seen_keys.add(key)
                iocs["hashes"].append({"type": h_type, "value": h_clean})

        return iocs

    @classmethod
    def deobfuscate(cls, command_line: Optional[str], max_depth: int = 5) -> DeobfuscationResult:
        """Khử làm rối đa tầng đệ quy và tổng hợp IoC qua tất cả các lớp giải mã."""
        if not command_line:
            return DeobfuscationResult(
                original_command="",
                deobfuscated_command="",
                has_obfuscation=False,
                layers=[],
                extracted_iocs={"ips": [], "urls": [], "domains": [], "hashes": []},
            )

        orig_cmd = command_line.strip()
        current_text = orig_cmd
        layers: List[Dict[str, Any]] = []
        overall_obfuscated = False
        all_texts_for_iocs = [orig_cmd]

        normalizers = (
            ("remove_backticks", cls.remove_backticks),
            ("normalize_env_vars", cls.normalize_env_vars),
            ("resolve_char_casting", cls.resolve_char_casting),
            ("resolve_format_operator", cls.resolve_format_operator),
            ("resolve_string_concatenation", cls.resolve_string_concatenation),
            ("resolve_parentheses_unwrapping", cls.resolve_parentheses_unwrapping),
        )

        for depth in range(1, max_depth + 1):
            layer_actions: List[str] = []
            layer_start_text = current_text

            for action_name, fn in normalizers:
                updated_text, modified = fn(current_text)
                if modified:
                    layer_actions.append(action_name)
                    current_text = updated_text
                    overall_obfuscated = True

            decoded_payload: Optional[str] = None
            encoding_type: Optional[str] = None

            enc_cli_match = re.search(
                r"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?",
                current_text,
                re.IGNORECASE,
            )
            if enc_cli_match:
                dec_str, _, enc_tag = cls.decode_base64_string(enc_cli_match.group(1))
                if dec_str:
                    decoded_payload = dec_str
                    encoding_type = f"cli_{enc_tag}"

            if not decoded_payload:
                from_b64_match = re.search(
                    r"(?:\[(?:System\.)?Convert\]::)?FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)",
                    current_text,
                    re.IGNORECASE,
                )
                if from_b64_match:
                    dec_str, _, enc_tag = cls.decode_base64_string(from_b64_match.group(1))
                    if dec_str:
                        decoded_payload = dec_str
                        encoding_type = f"dotnet_{enc_tag}"

            if not decoded_payload:
                h4si_match = re.search(r"\b(H4sI[A-Za-z0-9+/=]{16,})\b", current_text)
                if h4si_match:
                    dec_str, _, enc_tag = cls.decode_base64_string(h4si_match.group(1))
                    if dec_str:
                        decoded_payload = dec_str
                        encoding_type = f"standalone_{enc_tag}"

            if decoded_payload and decoded_payload != current_text:
                layer_actions.append(f"decode_{encoding_type}")
                current_text = decoded_payload
                overall_obfuscated = True

            if layer_actions:
                layers.append(
                    {
                        "depth": depth,
                        "actions": layer_actions,
                        "result_snippet": current_text[:200] + ("..." if len(current_text) > 200 else ""),
                    }
                )
                all_texts_for_iocs.append(current_text)

            if current_text == layer_start_text:
                break

        extracted_iocs = cls.extract_iocs("\n".join(all_texts_for_iocs))
        return DeobfuscationResult(
            original_command=orig_cmd,
            deobfuscated_command=current_text,
            has_obfuscation=overall_obfuscated,
            layers=layers,
            extracted_iocs=extracted_iocs,
        )
