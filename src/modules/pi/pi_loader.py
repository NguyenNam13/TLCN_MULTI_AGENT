# -*- coding: utf-8 -*-
"""
src/modules/pi/pi_loader.py
Loader and prompt composer for the .pi/ Process Intelligence hierarchy.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import yaml

from src.lib.config import get_project_root
from src.lib.prompts import SECURITY_GUARDRAIL_SYSTEM_CLAUSE

logger = logging.getLogger("PILoader")

AGENT_ORDER: Tuple[str, ...] = (
    "01_ingestion",
    "02_triage",
    "03_threat_intel",
    "04_rca",
    "05_response",
    "06_reporting",
)

POLICY_FILES: Tuple[str, ...] = (
    "strict_grounding.md",
    "hitl_safety.md",
    "prompt_injection_defense.md",
)


def _safe_read_text(path: Path) -> str:
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8-sig").strip()
    except OSError as exc:
        logger.debug("Failed reading %s: %s", path, exc)
    return ""


def _safe_read_json(path: Path) -> Dict[str, Any]:
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.debug("Failed reading JSON %s: %s", path, exc)
    return {}


def _safe_read_yaml(path: Path) -> Dict[str, Any]:
    try:
        if path.is_file():
            data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.debug("Failed reading YAML %s: %s", path, exc)
    return {}


@dataclass
class PIAgentSpec:
    """Loaded metadata, markdown instructions, skills, chains, LLM refs, and RAG config for one PI sub-agent."""

    agent_id: str
    short_name: str
    stage: str
    folder: Path
    agent_md: str = ""
    skills_md: Dict[str, str] = field(default_factory=dict)
    skill_scripts: Dict[str, Path] = field(default_factory=dict)
    chains_md: Dict[str, str] = field(default_factory=dict)
    rag_config: Dict[str, Any] = field(default_factory=dict)
    knowledge_files: List[Path] = field(default_factory=list)
    routing_meta: Dict[str, Any] = field(default_factory=dict)
    llm_config: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PIRegistry:
    """In-memory registry of `.pi/` controller, routing, policies, knowledge, and 6 sub-agents."""

    pi_root: Path
    controller_md: str = ""
    routing: Dict[str, Any] = field(default_factory=dict)
    policies: Dict[str, str] = field(default_factory=dict)
    knowledge: Dict[str, str] = field(default_factory=dict)
    agents: Dict[str, PIAgentSpec] = field(default_factory=dict)

    def get_agent(self, agent_id_or_alias: str) -> Optional[PIAgentSpec]:
        key = str(agent_id_or_alias or "").strip()
        if not key:
            return None
        if key in self.agents:
            return self.agents[key]
        low = key.lower()
        for spec in self.agents.values():
            if spec.short_name.lower() == low or spec.stage.lower() == low:
                return spec
            aliases = [str(a).lower() for a in (spec.routing_meta.get("aliases") or [])]
            if low in aliases:
                return spec
        return None

    def list_agent_ids(self) -> List[str]:
        return list(self.agents.keys())


class PILoader:
    """Thread-safe cached loader for `.pi/` manifests, policies, agents, and composed prompts."""

    def __init__(self, pi_root: Optional[Union[str, Path]] = None):
        self.pi_root = Path(pi_root) if pi_root is not None else (get_project_root() / ".pi")
        self._lock = threading.RLock()
        self._registry_cache: Optional[PIRegistry] = None
        self._prompt_cache: Dict[Tuple[str, Optional[str], bool, bool, bool, bool], str] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._registry_cache = None
            self._prompt_cache.clear()

    def _load_routing(self) -> Dict[str, Any]:
        routing_path = self.pi_root / "routing.yaml"
        if not routing_path.is_file():
            return {}
        try:
            loaded = yaml.safe_load(routing_path.read_text(encoding="utf-8-sig"))
            return loaded if isinstance(loaded, dict) else {}
        except Exception as exc:
            logger.warning("Failed parsing routing.yaml: %s", exc)
            return {}

    def _load_agent_spec(self, agent_id: str, routing_entry: Dict[str, Any]) -> PIAgentSpec:
        folder_rel = routing_entry.get("folder")
        agent_dir = (
            (self.pi_root.parent / str(folder_rel))
            if folder_rel and str(folder_rel).startswith(".pi")
            else (self.pi_root / "agents" / agent_id)
        )
        if not agent_dir.is_dir():
            agent_dir = self.pi_root / "agents" / agent_id

        short_name = str(
            routing_entry.get("short_name")
            or (agent_id.split("_", 1)[1] if "_" in agent_id else agent_id)
        )
        stage = str(routing_entry.get("stage") or short_name)

        skills_md: Dict[str, str] = {}
        skill_scripts: Dict[str, Path] = {}
        skills_dir = agent_dir / "skills"
        if skills_dir.is_dir():
            for md_file in sorted(skills_dir.glob("*.md")):
                txt = _safe_read_text(md_file)
                if txt:
                    skills_md[md_file.stem] = txt
            for py_file in sorted(skills_dir.glob("*.py")):
                if py_file.name != "__init__.py":
                    skill_scripts[py_file.stem] = py_file

        chains_md: Dict[str, str] = {}
        chains_dir = agent_dir / "chains"
        if chains_dir.is_dir():
            for md_file in sorted(chains_dir.glob("*.md")):
                txt = _safe_read_text(md_file)
                if txt:
                    chains_md[md_file.stem] = txt

        rag_dir = agent_dir / "rag"
        rag_config = _safe_read_json(rag_dir / "rag_config.json")
        knowledge_subdir = str(rag_config.get("knowledge_dir") or "knowledge")
        knowledge_dir = rag_dir / knowledge_subdir
        knowledge_files: List[Path] = []
        if knowledge_dir.is_dir():
            knowledge_files = sorted(
                [p for p in knowledge_dir.iterdir() if p.is_file() and p.suffix.lower() in (".json", ".md")]
            )

        routing_llm = routing_entry.get("llm") if isinstance(routing_entry.get("llm"), dict) else {}
        llm_filename = str(routing_llm.get("llm_config_file") or "llm.yaml").strip() or "llm.yaml"
        file_llm = _safe_read_yaml(agent_dir / llm_filename)
        llm_config: Dict[str, Any] = dict(routing_llm)
        llm_config.update(file_llm)

        return PIAgentSpec(
            agent_id=agent_id,
            short_name=short_name,
            stage=stage,
            folder=agent_dir,
            agent_md=_safe_read_text(agent_dir / "AGENT.md"),
            skills_md=skills_md,
            skill_scripts=skill_scripts,
            chains_md=chains_md,
            rag_config=rag_config,
            knowledge_files=knowledge_files,
            routing_meta=dict(routing_entry),
            llm_config=llm_config,
        )

    @property
    def pi_llm_config(self) -> Dict[str, Any]:
        """Return the controller/Copilot LLM reference block declared in `.pi/routing.yaml`."""
        reg = self.load_registry()
        pi_block = reg.routing.get("pi") if isinstance(reg.routing, dict) else {}
        llm_block = pi_block.get("llm") if isinstance(pi_block, dict) else {}
        return dict(llm_block) if isinstance(llm_block, dict) else {}

    def load_registry(self, force_reload: bool = False) -> PIRegistry:
        with self._lock:
            if self._registry_cache is not None and not force_reload:
                return self._registry_cache

            routing = self._load_routing()
            controller_md = _safe_read_text(self.pi_root / "AGENT.md")

            policies: Dict[str, str] = {}
            policies_dir = self.pi_root / "policies"
            if policies_dir.is_dir():
                for pname in POLICY_FILES:
                    txt = _safe_read_text(policies_dir / pname)
                    if txt:
                        policies[pname] = txt
                for extra_md in sorted(policies_dir.glob("*.md")):
                    if extra_md.name not in policies:
                        txt = _safe_read_text(extra_md)
                        if txt:
                            policies[extra_md.name] = txt

            knowledge: Dict[str, str] = {}
            knowledge_dir = self.pi_root / "knowledge"
            if knowledge_dir.is_dir():
                for kfile in sorted(knowledge_dir.glob("*.md")):
                    txt = _safe_read_text(kfile)
                    if txt:
                        knowledge[kfile.name] = txt

            routing_agents: Dict[str, Dict[str, Any]] = {}
            for entry in routing.get("agents") or []:
                if isinstance(entry, dict) and entry.get("agent_id"):
                    routing_agents[str(entry["agent_id"])] = entry

            ordered_ids: List[str] = list(AGENT_ORDER)
            for rid in routing_agents:
                if rid not in ordered_ids:
                    ordered_ids.append(rid)
            agents_dir = self.pi_root / "agents"
            if agents_dir.is_dir():
                for sub in sorted(agents_dir.iterdir()):
                    if sub.is_dir() and sub.name not in ordered_ids:
                        ordered_ids.append(sub.name)

            agents: Dict[str, PIAgentSpec] = {}
            for aid in ordered_ids:
                spec = self._load_agent_spec(aid, routing_agents.get(aid, {}))
                if aid in AGENT_ORDER or spec.folder.is_dir() or aid in routing_agents:
                    agents[aid] = spec

            reg = PIRegistry(
                pi_root=self.pi_root,
                controller_md=controller_md,
                routing=routing,
                policies=policies,
                knowledge=knowledge,
                agents=agents,
            )
            self._registry_cache = reg
            return reg

    def compose_agent_system_prompt(
        self,
        agent_id: str,
        fallback_prompt: Optional[str] = None,
        *,
        include_policies: bool = True,
        include_skills: bool = True,
        include_chains: bool = True,
        include_guardrail: bool = True,
    ) -> str:
        """Compose full agent system prompt from policies, AGENT.md, skills/*.md, chains/*.md, and security guardrails."""
        cache_key = (
            str(agent_id),
            fallback_prompt,
            bool(include_policies),
            bool(include_skills),
            bool(include_chains),
            bool(include_guardrail),
        )
        with self._lock:
            if cache_key in self._prompt_cache:
                return self._prompt_cache[cache_key]

        reg = self.load_registry()
        spec = reg.get_agent(agent_id)
        sections: List[str] = []

        if include_policies and reg.policies:
            policy_blocks = [f"### Policy: {name}\n{body}" for name, body in reg.policies.items() if body]
            if policy_blocks:
                sections.append("=== PI GLOBAL POLICIES ===\n" + "\n\n".join(policy_blocks))

        if spec is not None and spec.agent_md:
            sections.append(f"=== AGENT SPECIFICATION ({spec.agent_id}) ===\n{spec.agent_md}")
        elif fallback_prompt:
            sections.append(str(fallback_prompt).strip())

        if spec is not None and include_skills and spec.skills_md:
            skill_blocks = [f"### Skill: {name}\n{body}" for name, body in spec.skills_md.items() if body]
            if skill_blocks:
                sections.append("=== AGENT SKILLS ===\n" + "\n\n".join(skill_blocks))

        if spec is not None and include_chains and spec.chains_md:
            chain_blocks = [f"### Chain: {name}\n{body}" for name, body in spec.chains_md.items() if body]
            if chain_blocks:
                sections.append("=== EXECUTION CHAINS ===\n" + "\n\n".join(chain_blocks))

        if not sections and fallback_prompt:
            sections.append(str(fallback_prompt).strip())

        if include_guardrail:
            guardrail = SECURITY_GUARDRAIL_SYSTEM_CLAUSE.strip()
            joined_preview = "\n\n".join(sections)
            if guardrail and guardrail not in joined_preview:
                sections.append(guardrail)

        composed = "\n\n".join(part for part in sections if part).strip()
        if not composed:
            composed = (fallback_prompt or SECURITY_GUARDRAIL_SYSTEM_CLAUSE).strip()

        with self._lock:
            self._prompt_cache[cache_key] = composed
        return composed


_DEFAULT_LOADER: Optional[PILoader] = None
_LOADER_LOCK = threading.Lock()


def _get_default_loader(pi_root: Optional[Union[str, Path]] = None) -> PILoader:
    if pi_root is not None:
        return PILoader(pi_root=pi_root)
    global _DEFAULT_LOADER
    with _LOADER_LOCK:
        if _DEFAULT_LOADER is None:
            _DEFAULT_LOADER = PILoader()
        return _DEFAULT_LOADER


def load_pi_registry(
    pi_root: Optional[Union[str, Path]] = None,
    force_reload: bool = False,
) -> PIRegistry:
    """Load and return the cached `PIRegistry`."""
    return _get_default_loader(pi_root).load_registry(force_reload=force_reload)


def compose_agent_system_prompt(
    agent_id: str,
    fallback_prompt: Optional[str] = None,
    *,
    pi_root: Optional[Union[str, Path]] = None,
    include_policies: bool = True,
    include_skills: bool = True,
    include_chains: bool = True,
    include_guardrail: bool = True,
) -> str:
    """Compose and cache an agent's PI system prompt with graceful fallback."""
    return _get_default_loader(pi_root).compose_agent_system_prompt(
        agent_id,
        fallback_prompt=fallback_prompt,
        include_policies=include_policies,
        include_skills=include_skills,
        include_chains=include_chains,
        include_guardrail=include_guardrail,
    )


__all__ = [
    "AGENT_ORDER",
    "POLICY_FILES",
    "PIAgentSpec",
    "PIRegistry",
    "PILoader",
    "load_pi_registry",
    "compose_agent_system_prompt",
]
