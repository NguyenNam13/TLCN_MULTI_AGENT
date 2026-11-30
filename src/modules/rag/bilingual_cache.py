# -*- coding: utf-8 -*-
"""Bilingual VI<->EN SOC synonym expansion, embedding URL resolvers and persistent atomic embedding cache."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import numpy as np

from src.lib.config import get_rag_embedding_url, get_rag_ollama_url

logger = logging.getLogger(__name__)

# API keys that must never trigger a paid/remote embedding call
DUMMY_API_KEYS = {
    "",
    "none",
    "null",
    "dummy",
    "sk-dummy",
    "sk-dummy-key",
    "sk-soc-copilot-dev-dummy-key",
    "sk-xxx",
    "your_api_key",
    "your-api-key",
    "test",
    "test-key",
    "ollama",
    "local",
    "changeme",
}

# Natural-language SOC glossary only: no MITRE IDs, rule IDs, EventIDs or doc IDs (prevents ground-truth leakage)
BILINGUAL_SOC_SYNONYMS: List[Tuple[str, str]] = [
    ("lừa đảo", "phishing spearphishing credential harvesting lure email link"),
    ("spearphishing", "lừa đảo email liên kết độc hại đánh cắp mật khẩu phishing link"),
    ("lấy mật khẩu", "credential harvesting password stealing phishing login dialog domain accounts"),
    ("đánh cắp mật khẩu", "credential dumping lsass memory mimikatz ntlm kerberos password stealing"),
    ("trích xuất bộ nhớ", "memory dump lsass process access procdump comsvcs dumpert credential dumping"),
    ("lsass", "credential dumping memory dump mimikatz procdump dumpert os credential"),
    ("hộp thoại giả mạo", "gui input capture fake dialog credential prompt promptforcredential credui"),
    ("cửa sổ nhập mật khẩu", "gui input capture promptforcredential fake logon dialog"),
    ("quét cổng", "port scan network service discovery syn scan nmap probing"),
    ("dò quét cổng", "port scan network service discovery syn scan listening ports"),
    ("port scan", "quét cổng mạng dò quét dịch vụ mở network service discovery"),
    ("dò quét máy chủ", "remote system discovery ping sweep icmp arp cache host enumeration"),
    ("ping sweep", "dò quét hệ thống từ xa icmp echo remote system discovery"),
    ("arp cache", "arp discovery remote system discovery network neighbors liệt kê bảng arp"),
    ("dò quét tài khoản", "account discovery domain account enumeration net user get-aduser sharpview"),
    ("liệt kê tài khoản", "account discovery domain admin active directory enumeration whoami"),
    ("tài khoản miền", "domain accounts valid accounts active directory logon"),
    ("thực thi powershell", "powershell execution command scripting interpreter encodedcommand iex downloadstring"),
    ("tải script", "powershell downloadstring invoke-webrequest script execution payload"),
    ("lệnh mã hóa", "encodedcommand base64 obfuscated files information powershell encoded"),
    ("làm rối", "obfuscated encoded files information base64 xor string concatenation"),
    ("tác vụ lên lịch", "scheduled task schtasks persistence task scheduler"),
    ("scheduled task", "tác vụ lên lịch định kỳ schtasks duy trì quyền truy cập persistence"),
    ("kết nối c2", "command and control web protocols http https beaconing outbound connection"),
    ("điều khiển từ xa", "command and control c2 channel remote services http listener"),
    ("di chuyển ngang", "lateral movement smb windows admin shares c$ admin$ ipc$ winrm wsman"),
    ("chia sẻ tệp", "smb windows admin shares network share lateral movement"),
    ("winrm", "windows remote management wsman lateral movement invoke-command"),
    ("tấn công vét cạn", "brute force ssh password spraying failed login authentication failure"),
    ("vét cạn mật khẩu", "brute force password guessing ssh rdp failed login authentication failure"),
    ("brute force", "tấn công vét cạn mật khẩu đăng nhập thất bại liên tiếp ssh password guessing"),
    ("mã độc tống tiền", "ransomware data encrypted for impact shadow copy deletion vssadmin wbadmin"),
    ("ransomware", "mã độc tống tiền mã hóa dữ liệu xóa bản sao lưu vssadmin wbadmin"),
    ("xóa bản sao lưu", "inhibit system recovery volume shadow copy deletion vssadmin delete shadows wbadmin bcdedit"),
    ("shadow copy", "inhibit system recovery vssadmin delete shadows ransomware backup deletion"),
    ("tiêm mã sql", "sql injection web attack exploit public-facing application union select"),
    ("sql injection", "tiêm mã sql tấn công ứng dụng web exploit public-facing application"),
    ("khai thác lỗ hổng web", "exploit public-facing application web attack sql injection rce xss"),
    ("web shell", "server software component web shell persistent backdoor php jsp aspx www-data"),
    ("cài cắm web shell", "web shell upload persistence www-data nginx apache w3wp"),
    ("leo thang đặc quyền", "privilege escalation sudo caching sudoers root service modification run keys"),
    ("quyền root", "sudo privilege escalation linux auth.log pam root transition"),
    ("tải công cụ", "ingress tool transfer certutil urlcache bitsadmin curl wget stage payload"),
    ("certutil", "ingress tool transfer download file urlcache split lolbin"),
    ("bitsadmin", "bits jobs ingress tool transfer download persistence"),
    ("rò rỉ dữ liệu", "exfiltration over c2 channel s3 bucket data theft outbound transfer"),
    ("đánh cắp dữ liệu", "exfiltration data from cloud storage s3 sync c2 channel"),
    ("xóa nhật ký", "indicator removal clear windows event logs wevtutil clear-eventlog security audit"),
    ("clear event log", "xóa nhật ký sự kiện wevtutil clear-eventlog indicator removal"),
    ("ntds.dit", "os credential dumping ntds active directory domain controller ntdsutil vssadmin"),
    ("dcsync", "active directory replication dacl modification add-domainobjectacl ds-replication-get-changes directory service replication"),
    ("registry run", "boot or logon autostart execution registry run keys currentversion\\run userinitmprlogonscript"),
    ("s3 bucket", "aws cloud storage exfiltration instance profile metadata ssrf"),
]

DEFAULT_OPENAI_BASE = "http://localhost:20128/v1"
DEFAULT_OLLAMA_BASE = "http://localhost:11434"


def expand_bilingual_query(text: str) -> str:
    """Append matching VI<->EN SOC terms to `text`, keeping the original text intact."""
    if not text or not text.strip():
        return ""
    lower_text = text.lower()
    expansions: List[str] = [mapped for phrase, mapped in BILINGUAL_SOC_SYNONYMS if phrase in lower_text]
    if not expansions:
        return text
    return f"{text} {' '.join(expansions)}"


def expand_bilingual_tokens(tokens: List[str], raw_text: str = "") -> List[str]:
    """Extend a token list with synonym tokens for every glossary phrase found in the text."""
    if not tokens and not raw_text:
        return []
    combined_lower = (raw_text if raw_text else " ".join(tokens)).lower()
    extra_tokens: List[str] = []
    for phrase, mapped_terms in BILINGUAL_SOC_SYNONYMS:
        if phrase in combined_lower:
            extra_tokens.extend(re.findall(r"[\w\.\-]+", mapped_terms.lower(), re.UNICODE))
    if not extra_tokens:
        return list(tokens)
    return list(tokens) + extra_tokens


def resolve_openai_embeddings_url(explicit_url: Optional[str] = None) -> str:
    """Normalise any OpenAI-compatible base/chat URL into a `.../v1/embeddings` endpoint."""
    candidate = explicit_url or get_rag_embedding_url("", include_llm_fallbacks=True) or DEFAULT_OPENAI_BASE
    cleaned = str(candidate).strip().rstrip("/") or DEFAULT_OPENAI_BASE
    cleaned = re.sub(
        r"/(?:chat/completions|completions|embeddings|models)/?$",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).rstrip("/")

    # Bare scheme://host[:port] without a path gets the default /v1 prefix
    parsed = urlparse(cleaned)
    if parsed.scheme and parsed.netloc and parsed.path in ("", "/"):
        cleaned = f"{cleaned}/v1"
    return f"{cleaned}/embeddings"


def resolve_ollama_embed_urls(ollama_url: Optional[str] = None) -> Tuple[str, str, str]:
    """Return `(/api/embed, /api/embeddings, /api/tags)` URLs derived from any Ollama base/chat URL."""
    candidate = ollama_url or get_rag_ollama_url("", include_ollama_fallback=True) or DEFAULT_OLLAMA_BASE
    cleaned = str(candidate).strip().rstrip("/") or DEFAULT_OLLAMA_BASE
    base = re.sub(
        r"/api/(?:chat|generate|embed|embeddings|tags)/?$",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).rstrip("/") or DEFAULT_OLLAMA_BASE
    return f"{base}/api/embed", f"{base}/api/embeddings", f"{base}/api/tags"


def normalize_l2(vectors: np.ndarray) -> np.ndarray:
    """L2-normalise a float32 1D vector or 2D matrix (zero rows are left unchanged)."""
    arr = np.asarray(vectors, dtype=np.float32)
    if arr.ndim == 1:
        norm = float(np.linalg.norm(arr))
        if norm > 1e-12:
            return (arr / norm).astype(np.float32)
        return arr
    if arr.ndim == 2:
        if arr.shape[0] == 0:
            return arr
        norms = np.linalg.norm(arr, axis=1, keepdims=True)
        safe_norms = np.where(norms > 1e-12, norms, 1.0)
        return (arr / safe_norms).astype(np.float32)
    return arr


class PersistentEmbeddingCache:
    """
    On-disk embedding cache with atomic writes (tmp -> os.replace).
    Files: `embedding_cache_<provider>_<dim>.npz` (matrix) + `.json` (SHA-256 key index).
    Key: sha256(f"{provider}:{model}:{dim}:{text}").
    """

    def __init__(self, cache_dir: str, provider_name: str, model_name: str, dim: int):
        self.cache_dir = cache_dir
        self.provider_name = re.sub(r"[^a-zA-Z0-9_\-]", "_", str(provider_name))
        self.model_name = str(model_name)
        self.dim = int(dim)
        os.makedirs(self.cache_dir, exist_ok=True)

        base_name = f"embedding_cache_{self.provider_name}_{self.dim}"
        self.npz_path = os.path.join(self.cache_dir, f"{base_name}.npz")
        self.index_path = os.path.join(self.cache_dir, f"{base_name}.json")

        self._vectors: Dict[str, np.ndarray] = {}
        self.hits: int = 0
        self.misses: int = 0
        self._dirty: bool = False
        self._load()

    def make_key(self, text: str) -> str:
        raw = f"{self.provider_name}:{self.model_name}:{self.dim}:{text}"
        return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()

    def _load(self) -> None:
        if not os.path.exists(self.npz_path) or not os.path.exists(self.index_path):
            return
        try:
            with open(self.index_path, "r", encoding="utf-8") as f:
                index_data = json.load(f)
            keys = index_data.get("keys", []) if isinstance(index_data, dict) else []
            if not keys:
                return
            with np.load(self.npz_path, allow_pickle=False) as data:
                if "vectors" not in data:
                    return
                matrix = data["vectors"]
            # Reject stale caches whose shape no longer matches the index/dim
            if matrix.ndim == 2 and matrix.shape[0] == len(keys) and matrix.shape[1] == self.dim:
                for idx, k in enumerate(keys):
                    self._vectors[str(k)] = matrix[idx].astype(np.float32, copy=False)
        except Exception as exc:
            logger.debug("Không thể đọc embedding cache từ %s: %s", self.npz_path, exc)
            self._vectors = {}

    def get(self, text: str) -> Optional[np.ndarray]:
        vec = self._vectors.get(self.make_key(text))
        if vec is not None:
            self.hits += 1
            return vec
        self.misses += 1
        return None

    def put_many(self, texts: List[str], vectors: np.ndarray, flush: bool = True) -> None:
        if len(texts) == 0:
            return
        for idx, text in enumerate(texts):
            self._vectors[self.make_key(text)] = np.asarray(vectors[idx], dtype=np.float32)
            self._dirty = True
        if flush and self._dirty:
            self.flush()

    def flush(self) -> None:
        if not self._dirty:
            return
        os.makedirs(self.cache_dir, exist_ok=True)
        keys = list(self._vectors.keys())
        if keys:
            matrix = np.vstack([self._vectors[k] for k in keys]).astype(np.float32)
        else:
            matrix = np.zeros((0, self.dim), dtype=np.float32)

        pid_suffix = f"{os.getpid()}_{int(time.time() * 1000)}"
        tmp_npz = f"{self.npz_path}.{pid_suffix}.tmp"
        tmp_idx = f"{self.index_path}.{pid_suffix}.tmp"
        try:
            with open(tmp_npz, "wb") as f_npz:
                np.savez(f_npz, vectors=matrix)
            os.replace(tmp_npz, self.npz_path)
            with open(tmp_idx, "w", encoding="utf-8") as f_idx:
                json.dump(
                    {
                        "provider": self.provider_name,
                        "model": self.model_name,
                        "dim": self.dim,
                        "count": len(keys),
                        "keys": keys,
                    },
                    f_idx,
                    ensure_ascii=False,
                )
            os.replace(tmp_idx, self.index_path)
            self._dirty = False
        except Exception as exc:
            logger.debug("Không thể ghi embedding cache xuống đĩa: %s", exc)
            for p in (tmp_npz, tmp_idx):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

    def size(self) -> int:
        return len(self._vectors)

    def get_stats(self) -> Dict[str, Any]:
        return {
            "provider": self.provider_name,
            "model": self.model_name,
            "dim": self.dim,
            "cached_entries": len(self._vectors),
            "hits": self.hits,
            "misses": self.misses,
            "npz_path": self.npz_path,
            "index_path": self.index_path,
        }


__all__ = [
    "DUMMY_API_KEYS",
    "BILINGUAL_SOC_SYNONYMS",
    "PersistentEmbeddingCache",
    "expand_bilingual_query",
    "expand_bilingual_tokens",
    "normalize_l2",
    "resolve_ollama_embed_urls",
    "resolve_openai_embeddings_url",
]
