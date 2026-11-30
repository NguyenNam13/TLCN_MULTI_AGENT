# -*- coding: utf-8 -*-
"""
src/modules/pi/skill_executor.py
Dynamic Python skill discovery and execution over `.pi/agents/<agent_id>/skills/*.py`.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Optional, Union

from src.lib.config import get_project_root
from src.modules.pi.pi_loader import PILoader

logger = logging.getLogger("PISkillExecutor")

VALID_SKILL_STATUSES = frozenset({"ok", "dropped_empty", "skipped", "error"})


@dataclass
class SkillDescriptor:
    """Metadata descriptor for an executable `.py` skill module."""

    name: str
    agent_id: str
    description: str
    version: str
    triggers: List[str] = field(default_factory=list)
    file_path: Path = field(default_factory=Path)
    module_name: str = ""


class SkillExecutor:
    """Discovers and executes `.pi/agents/<agent_id>/skills/*.py` via importlib."""

    def __init__(self, pi_root: Optional[Union[str, Path]] = None):
        self.pi_root = Path(pi_root) if pi_root is not None else (get_project_root() / ".pi")
        self._loader = PILoader(pi_root=self.pi_root)
        self._lock = threading.RLock()
        self._module_cache: Dict[str, tuple[float, ModuleType]] = {}
        self._descriptor_cache: Dict[str, List[SkillDescriptor]] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._module_cache.clear()
            self._descriptor_cache.clear()
            self._loader.clear_cache()

    def _load_module(self, agent_id: str, py_path: Path) -> ModuleType:
        resolved = py_path.resolve()
        cache_key = str(resolved)
        mtime = resolved.stat().st_mtime if resolved.exists() else 0.0

        with self._lock:
            cached = self._module_cache.get(cache_key)
            if cached is not None and cached[0] == mtime:
                return cached[1]

            mod_name = f"pi_skill_{agent_id}_{py_path.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, str(resolved))
            if spec is None or spec.loader is None:
                raise ImportError(f"Cannot load skill module spec from {resolved}")

            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            spec.loader.exec_module(module)
            self._module_cache[cache_key] = (mtime, module)
            return module

    def _build_descriptor(self, agent_id: str, py_path: Path) -> Optional[SkillDescriptor]:
        try:
            module = self._load_module(agent_id, py_path)
        except Exception as exc:
            logger.warning("Failed importing skill %s: %s", py_path, exc)
            return None

        if not callable(getattr(module, "run_skill", None)):
            return None

        meta = getattr(module, "SKILL_META", None)
        meta_dict = dict(meta) if isinstance(meta, dict) else {}
        return SkillDescriptor(
            name=str(meta_dict.get("name") or py_path.stem),
            agent_id=str(meta_dict.get("agent_id") or agent_id),
            description=str(meta_dict.get("description") or ""),
            version=str(meta_dict.get("version") or "1.0.0"),
            triggers=[str(t) for t in (meta_dict.get("triggers") or [])],
            file_path=py_path,
            module_name=module.__name__,
        )

    def discover_skills(
        self,
        agent_id: Optional[str] = None,
        *,
        force_reload: bool = False,
    ) -> List[SkillDescriptor]:
        """Discover executable Python skills for one `agent_id` or all agents."""
        reg = self._loader.load_registry(force_reload=force_reload)
        target_ids: List[str]
        if agent_id is not None:
            spec = reg.get_agent(agent_id)
            target_ids = [spec.agent_id] if spec is not None else [str(agent_id)]
        else:
            target_ids = reg.list_agent_ids()

        results: List[SkillDescriptor] = []
        for aid in target_ids:
            with self._lock:
                if not force_reload and aid in self._descriptor_cache:
                    results.extend(self._descriptor_cache[aid])
                    continue

            skills_dir = self.pi_root / "agents" / aid / "skills"
            found: List[SkillDescriptor] = []
            if skills_dir.is_dir():
                for py_file in sorted(skills_dir.glob("*.py")):
                    if py_file.name == "__init__.py":
                        continue
                    desc = self._build_descriptor(aid, py_file)
                    if desc is not None:
                        found.append(desc)

            with self._lock:
                self._descriptor_cache[aid] = found
            results.extend(found)
        return results

    def discover_all_skills(self, *, force_reload: bool = False) -> Dict[str, List[SkillDescriptor]]:
        grouped: Dict[str, List[SkillDescriptor]] = {}
        for desc in self.discover_skills(agent_id=None, force_reload=force_reload):
            grouped.setdefault(desc.agent_id, []).append(desc)
        return grouped

    def get_skill(self, agent_id: str, skill_name: Optional[str] = None) -> Optional[SkillDescriptor]:
        reg = self._loader.load_registry()
        spec = reg.get_agent(agent_id)
        resolved_id = spec.agent_id if spec is not None else str(agent_id)

        skills = self.discover_skills(resolved_id)
        if not skills:
            return None

        if skill_name:
            target = str(skill_name).strip().lower()
            for sk in skills:
                if sk.name.lower() == target or sk.file_path.stem.lower() == target:
                    return sk
            return None

        primary = str((spec.routing_meta.get("primary_skill") if spec else "") or "").strip().lower()
        if primary:
            for sk in skills:
                if sk.name.lower() == primary or sk.file_path.stem.lower() == primary:
                    return sk
        return skills[0]

    @staticmethod
    def _normalize_result(
        raw: Any,
        *,
        agent_id: str,
        skill_name: str,
        fallback_state: Any,
    ) -> Dict[str, Any]:
        if not isinstance(raw, dict):
            return {
                "status": "ok" if raw is not None else "skipped",
                "agent_id": agent_id,
                "skill": skill_name,
                "state": fallback_state,
                "data": {"result": raw} if raw is not None else {},
                "findings": [],
                "rag_citations": [],
            }

        status = str(raw.get("status") or "ok").strip().lower()
        if status not in VALID_SKILL_STATUSES:
            status = "ok"

        findings = raw.get("findings")
        if not isinstance(findings, list):
            findings = [findings] if findings else []

        citations = raw.get("rag_citations")
        if not isinstance(citations, list):
            citations = [citations] if citations else []

        data = raw.get("data")
        if not isinstance(data, dict):
            data = {"value": data} if data is not None else {}

        return {
            "status": status,
            "agent_id": str(raw.get("agent_id") or agent_id),
            "skill": str(raw.get("skill") or skill_name),
            "state": raw.get("state", fallback_state),
            "data": data,
            "findings": findings,
            "rag_citations": citations,
        }

    def execute_skill(
        self,
        agent_id: str,
        skill_name: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Execute a discovered Python skill `run_skill(context)` and normalize output contract."""
        ctx = dict(context or {})
        desc = self.get_skill(agent_id, skill_name=skill_name)
        if desc is None:
            return {
                "status": "skipped",
                "agent_id": str(agent_id),
                "skill": str(skill_name or "unknown"),
                "state": ctx.get("state"),
                "data": {"reason": f"Skill not found for agent '{agent_id}'"},
                "findings": [],
                "rag_citations": [],
            }

        ctx.setdefault("agent_id", desc.agent_id)
        ctx.setdefault("skill", desc.name)

        try:
            module = self._load_module(desc.agent_id, desc.file_path)
            raw_out = module.run_skill(ctx)
            return self._normalize_result(
                raw_out,
                agent_id=desc.agent_id,
                skill_name=desc.name,
                fallback_state=ctx.get("state"),
            )
        except Exception as exc:
            logger.warning("Skill %s/%s execution failed: %s", desc.agent_id, desc.name, exc, exc_info=True)
            return {
                "status": "error",
                "agent_id": desc.agent_id,
                "skill": desc.name,
                "state": ctx.get("state"),
                "data": {"error": str(exc)},
                "findings": [f"Skill execution error ({desc.agent_id}/{desc.name}): {exc}"],
                "rag_citations": [],
            }

    run_skill = execute_skill

    def execute_by_trigger(
        self,
        trigger: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Execute all skills whose `SKILL_META['triggers']` contains `trigger`."""
        trig_low = str(trigger or "").strip().lower()
        outputs: List[Dict[str, Any]] = []
        for desc in self.discover_skills():
            if any(t.lower() == trig_low for t in desc.triggers):
                outputs.append(self.execute_skill(desc.agent_id, desc.name, context=context))
        return outputs


__all__ = [
    "VALID_SKILL_STATUSES",
    "SkillDescriptor",
    "SkillExecutor",
]
