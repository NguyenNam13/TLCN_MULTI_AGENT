# -*- coding: utf-8 -*-
"""Parser for OTRF Security-Datasets YAML/JSON/MD knowledge documents with structured regex fallback."""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from src.lib.mitre_catalog import MITRE_TACTIC_ID_MAP

try:
    import yaml

    YAML_AVAILABLE = True
except ImportError:
    yaml = None  # type: ignore[assignment]
    YAML_AVAILABLE = False

logger = logging.getLogger(__name__)


def _default_platforms_for_doc(doc_id: str) -> List[str]:
    upper = str(doc_id or "").upper()
    if upper.startswith("SDAWS"):
        return ["AWS"]
    if upper.startswith("SDLIN"):
        return ["Linux"]
    return ["Windows"]


def _as_str_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if x is not None and str(x).strip()]
    if isinstance(val, str) and val.strip():
        return [val.strip()]
    return []


def _parse_attack_mappings(raw_mappings: Any) -> tuple[List[str], List[str]]:
    mitre_ids: List[str] = []
    tactics: List[str] = []
    if not isinstance(raw_mappings, list):
        return mitre_ids, tactics

    for entry in raw_mappings:
        if not isinstance(entry, dict):
            continue
        tech = str(entry.get("technique") or "").strip().upper()
        raw_sub = entry.get("sub-technique") or entry.get("sub_technique")
        sub = str(raw_sub).strip() if raw_sub is not None else ""
        if tech:
            if sub and sub.lower() != "none" and "." not in tech:
                sub_norm = sub.zfill(3) if sub.isdigit() else sub.upper()
                tid = f"{tech}.{sub_norm}"
            else:
                tid = tech
            if tid not in mitre_ids:
                mitre_ids.append(tid)

        for raw_tac in _as_str_list(entry.get("tactics")):
            tac_key = raw_tac.upper()
            tac_name = MITRE_TACTIC_ID_MAP.get(tac_key, raw_tac)
            if tac_name and tac_name not in tactics:
                tactics.append(tac_name)

    return mitre_ids, tactics


def build_otrf_document_text(meta: Dict[str, Any]) -> str:
    """Format normalized OTRF metadata into canonical multi-field text for indexing."""
    mitre_list = meta.get("mitre_ids") or meta.get("mitre_techniques") or []
    return "\n".join(
        [
            f"Knowledge Doc ID: {meta.get('doc_id') or meta.get('id', '')}",
            f"Title: {meta.get('title', '')}",
            f"Platform: {meta.get('platform', '')}",
            f"Tags: {', '.join(meta.get('tags') or [])}",
            f"MITRE ATT&CK IDs: {', '.join(mitre_list)}",
            f"Tactics: {', '.join(meta.get('tactics') or [])}",
            f"Tools: {', '.join(meta.get('tools') or [])}",
            f"Description: {meta.get('description', '')}",
            f"Adversary Commands: {meta.get('adversary_commands', '')}",
        ]
    )


def _regex_fallback_parse(content: str, filename: str) -> Optional[Dict[str, Any]]:
    stem = os.path.splitext(os.path.basename(filename))[0] if filename else ""
    title_match = re.search(r"^\s*title:\s*(.+)$", content, re.MULTILINE)
    id_match = re.search(r"^\s*id:\s*(.+)$", content, re.MULTILINE)
    doc_id = (id_match.group(1).strip().strip("'\"") if id_match else stem).strip()
    title = (title_match.group(1).strip().strip("'\"") if title_match else doc_id).strip()
    if not doc_id and not title:
        return None
    if not doc_id:
        doc_id = re.sub(r"[^A-Za-z0-9_-]+", "_", title)[:48]

    platforms: List[str] = []
    plat_match = re.search(r"^platform:\s*\r?\n((?:[ \t]*-\s*.+\r?\n?)+)", content, re.MULTILINE)
    if plat_match:
        for ln in plat_match.group(1).splitlines():
            m = re.match(r"^\s*-\s*(.+)$", ln)
            if m and m.group(1).strip():
                platforms.append(m.group(1).strip().strip("'\""))
    if not platforms:
        plat_inline = re.search(r"^platform:\s*([^\r\n]+)$", content, re.MULTILINE)
        if plat_inline and plat_inline.group(1).strip():
            platforms = [plat_inline.group(1).strip().strip("'\"")]
    if not platforms:
        platforms = _default_platforms_for_doc(doc_id)
    platform_str = ", ".join(platforms)

    tags: List[str] = []
    tags_match = re.search(r"^tags:\s*\r?\n((?:[ \t]*-\s*.+\r?\n?)+)", content, re.MULTILINE)
    if tags_match:
        for ln in tags_match.group(1).splitlines():
            m = re.match(r"^\s*-\s*(.+)$", ln)
            if m and m.group(1).strip():
                tags.append(m.group(1).strip().strip("'\""))

    desc = ""
    desc_block_match = re.search(
        r"^description:\s*\|-?\s*\r?\n((?:[ \t]+.*\r?\n?)+)",
        content,
        re.MULTILINE,
    )
    if desc_block_match:
        lines = [ln.strip() for ln in desc_block_match.group(1).splitlines() if ln.strip()]
        desc = " ".join(lines)
    else:
        desc_inline = re.search(r"^description:\s*([^\r\n]+)$", content, re.MULTILINE)
        if desc_inline:
            desc = desc_inline.group(1).strip().strip("'\"")
    if not desc:
        desc = f"Tài liệu tri thức an ninh OTRF ({title})"

    techniques: List[str] = []
    tactics: List[str] = []
    am_match = re.search(
        r"^attack_mappings:\s*\r?\n((?:[ \t]+.*|\s*-\s+.*\r?\n?)+?)(?=^[a-zA-Z0-9_]+:|\Z)",
        content,
        re.MULTILINE,
    )
    am_block = am_match.group(1) if am_match else content
    entry_chunks = re.split(r"(?m)^\s*-\s*technique:", am_block)
    for idx, chunk in enumerate(entry_chunks):
        if idx == 0 and "technique:" not in chunk:
            continue
        chunk_text = chunk if idx == 0 else f"technique:{chunk}"
        t_match = re.search(r"technique:\s*['\"]?(T\d{4}(?:\.\d{3})?)['\"]?", chunk_text, re.IGNORECASE)
        if t_match:
            base_tech = t_match.group(1).upper()
            sub_match = re.search(r"sub[-_]technique:\s*['\"]?(\d{3})['\"]?", chunk_text, re.IGNORECASE)
            full_tid = f"{base_tech}.{sub_match.group(1)}" if (sub_match and "." not in base_tech) else base_tech
            if full_tid not in techniques:
                techniques.append(full_tid)

        for tac_id in re.findall(r"\b(TA\d{4})\b", chunk_text, re.IGNORECASE):
            tac_upper = tac_id.upper()
            mapped_tac = MITRE_TACTIC_ID_MAP.get(tac_upper, tac_upper)
            if mapped_tac not in tactics:
                tactics.append(mapped_tac)

    if not techniques:
        for tid in re.findall(r"\b(T\d{4}(?:\.\d{3})?)\b", content, re.IGNORECASE):
            tid_up = tid.upper()
            if tid_up not in techniques:
                techniques.append(tid_up)

    tools: List[str] = []
    for t_name_m in re.finditer(r"^\s*name:\s*(.+)$", content, re.MULTILINE):
        val = t_name_m.group(1).strip().strip("'\"")
        if val and val not in tools:
            tools.append(val)

    adversary_commands = ""
    adv_match = re.search(
        r"adversary_view:\s*\|-?\s*\r?\n((?:[ \t]+.*\r?\n?|\r?\n)+)",
        content,
        re.MULTILINE,
    )
    if adv_match:
        adv_lines = [ln.strip() for ln in adv_match.group(1).splitlines() if ln.strip()]
        adversary_commands = "\n".join(adv_lines)[:1200]

    meta: Dict[str, Any] = {
        "doc_id": doc_id,
        "id": doc_id,
        "title": title,
        "platform": platform_str,
        "platforms": platforms,
        "tags": tags,
        "mitre_ids": techniques,
        "mitre_techniques": list(techniques),
        "tactics": tactics or ["Discovery"],
        "description": desc,
        "adversary_commands": adversary_commands,
        "tools": tools,
        "notebooks": [],
        "source_file": os.path.basename(filename) if filename else "",
        "content_hash": "",
    }
    meta["document"] = build_otrf_document_text(meta)
    return meta


def parse_otrf_knowledge_doc(content: str, filename: str = "") -> Optional[Dict[str, Any]]:
    """Parse an OTRF YAML/JSON/MD document into normalized metadata plus formatted document text."""
    if not content or not str(content).strip():
        return None

    clean_content = str(content).lstrip("\ufeff")
    ext = os.path.splitext(filename)[1].lower() if filename else ""
    data: Any = None
    if ext == ".json":
        try:
            obj = json.loads(clean_content)
            if isinstance(obj, dict):
                data = obj
        except Exception:
            data = None
    elif YAML_AVAILABLE and yaml is not None:
        try:
            obj = yaml.safe_load(clean_content)
            if isinstance(obj, dict):
                data = obj
        except Exception as exc:
            logger.debug("YAML parse failed for %s (%s), using regex fallback", filename, exc)
            data = None

    if not isinstance(data, dict):
        return _regex_fallback_parse(clean_content, filename)

    fallback_stem = os.path.splitext(os.path.basename(filename))[0] if filename else ""
    doc_id = str(data.get("id") or data.get("doc_id") or fallback_stem or "").strip()
    title = str(data.get("title") or doc_id).strip()
    if not doc_id and not title:
        return None
    if not doc_id:
        doc_id = re.sub(r"[^A-Za-z0-9_-]+", "_", title)[:48]

    platforms = _as_str_list(data.get("platform")) or _default_platforms_for_doc(doc_id)
    platform_str = ", ".join(platforms) if platforms else "Unknown"
    raw_tags = data.get("tags")
    if isinstance(raw_tags, str) and "," in raw_tags:
        tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
    else:
        tags = _as_str_list(raw_tags)

    description = str(data.get("description") or "").strip() or f"Tài liệu tri thức an ninh OTRF ({title})"
    mitre_ids, tactics = _parse_attack_mappings(data.get("attack_mappings"))

    sim = data.get("simulation") if isinstance(data.get("simulation"), dict) else {}
    tools: List[str] = []
    raw_tools = sim.get("tools") if isinstance(sim, dict) else None
    if isinstance(raw_tools, list):
        for tool in raw_tools:
            if isinstance(tool, dict):
                t_name = str(tool.get("name") or "").strip()
                t_mod = str(tool.get("module") or "").strip()
                if t_name and t_mod and t_mod.lower() != t_name.lower():
                    tools.append(f"{t_name} ({t_mod})")
                elif t_name or t_mod:
                    tools.append(t_name or t_mod)
            elif isinstance(tool, str) and tool.strip():
                tools.append(tool.strip())

    raw_adv = sim.get("adversary_view") if isinstance(sim, dict) else ""
    adversary_commands = ""
    if raw_adv:
        adv_lines = [ln.strip() for ln in str(raw_adv).splitlines() if ln.strip()]
        adversary_commands = "\n".join(adv_lines)[:1200]

    notebooks: List[str] = []
    raw_notebooks = data.get("notebooks")
    if isinstance(raw_notebooks, list):
        for nb in raw_notebooks:
            if isinstance(nb, dict):
                nb_name = str(nb.get("name") or nb.get("project") or "").strip()
                nb_link = str(nb.get("link") or "").strip()
                if nb_name and nb_link:
                    notebooks.append(f"{nb_name} ({nb_link})")
                elif nb_name or nb_link:
                    notebooks.append(nb_name or nb_link)
            elif isinstance(nb, str) and nb.strip():
                notebooks.append(nb.strip())

    source_file = os.path.basename(filename) if filename else ""
    meta: Dict[str, Any] = {
        "doc_id": doc_id,
        "id": doc_id,
        "title": title,
        "platform": platform_str,
        "platforms": platforms,
        "tags": tags,
        "mitre_ids": mitre_ids,
        "mitre_techniques": list(mitre_ids),
        "tactics": tactics or ["Discovery"],
        "description": description,
        "adversary_commands": adversary_commands,
        "tools": tools,
        "notebooks": notebooks,
        "source_file": source_file,
        "content_hash": "",
    }
    meta["document"] = build_otrf_document_text(meta)
    return meta


__all__ = ["YAML_AVAILABLE", "build_otrf_document_text", "parse_otrf_knowledge_doc"]
