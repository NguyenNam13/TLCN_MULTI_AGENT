# -*- coding: utf-8 -*-
"""
src/modules/evaluation/dataset_builder.py
Deterministic stratified builder for the 126-case SOC Evaluation Benchmark across 5 splits.
"""

from __future__ import annotations

import glob
import importlib
import json
import os
import random
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from src.lib.config import get_project_root
from src.lib.schemas import (
    ActionType,
    AttackCategory,
    ParsedEvent,
    RawLogInput,
    SeverityLevel,
)
from src.modules.evaluation.dataset_fixtures import (
    FIXED_EVAL_TS,
    LOGHUB_FILE_SPECS,
    MORDOR_ATTACK_KEYWORDS,
    MORDOR_BENIGN_EXCLUDE_KEYWORDS,
    MORDOR_BENIGN_SKIP_EIDS,
    WAZUH_BENIGN_TEMPLATES,
    WAZUH_SCENARIO_SPECS,
    build_benign_wazuh_alert_dict,
)
from src.modules.evaluation.schemas import BenchmarkCase, BenchmarkSplit, GroundTruthLabel

_REPO_ROOT = str(get_project_root())


def _resolve_wazuh_client() -> Any:
    """Lazily resolve WazuhClientTool from Layer 2 `src.modules.wazuh` or legacy shim."""
    for mod_path in ("src.modules.wazuh.client", "src.modules.wazuh", "src.tools.wazuh_client"):
        try:
            mod = importlib.import_module(mod_path)
            cls = getattr(mod, "WazuhClientTool", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    raise ImportError("WazuhClientTool unavailable in src.modules.wazuh or src.tools.wazuh_client")


def _resolve_dataset_validator() -> Any:
    """Lazily resolve DatasetValidator from Layer 2 `src.modules.dataset_training` or shim."""
    for mod_path in (
        "src.modules.dataset_training.dataset_validator",
        "src.modules.dataset_training",
        "src.tools.dataset_validator",
    ):
        try:
            mod = importlib.import_module(mod_path)
            cls = getattr(mod, "DatasetValidator", None)
            if cls is not None:
                return cls
        except ImportError:
            continue
    raise ImportError("DatasetValidator unavailable in src.modules.dataset_training")


def _resolve_mordor_loader() -> Tuple[Callable[..., List[ParsedEvent]], Callable[[str], Dict[str, Any]]]:
    """Lazily resolve Mordor loader and scenario metadata helpers."""
    try:
        mod = importlib.import_module("src.modules.dataset_training.mordor_loader")
        load_fn = getattr(mod, "load_mordor_file", None)
        meta_fn = getattr(mod, "infer_mordor_scenario_meta", None) or getattr(
            mod, "_infer_mordor_scenario_meta", None
        )
        if callable(load_fn) and callable(meta_fn):
            return load_fn, meta_fn
    except ImportError:
        pass

    for mod_path in ("src.logic.dataset_training_flow", "src.tools.dataset_trainer"):
        try:
            mod = importlib.import_module(mod_path)
            trainer = getattr(mod, "PublicDatasetTrainer", None)
            if trainer is not None:
                return trainer.load_mordor_file, trainer._infer_mordor_scenario_meta
        except ImportError:
            continue
    raise ImportError("Mordor dataset loader unavailable in src.modules.dataset_training")


def _resolve_loghub_loader() -> Tuple[Callable[..., List[ParsedEvent]], Callable[[str], Dict[str, Any]]]:
    """Lazily resolve LogHub loader and scenario metadata helpers."""
    try:
        mod = importlib.import_module("src.modules.dataset_training.loghub_otrf_loader")
        load_fn = getattr(mod, "load_loghub_file", None)
        meta_fn = getattr(mod, "infer_loghub_scenario_meta", None) or getattr(
            mod, "_infer_loghub_scenario_meta", None
        )
        if callable(load_fn) and callable(meta_fn):
            return load_fn, meta_fn
    except ImportError:
        pass

    for mod_path in ("src.logic.dataset_training_flow", "src.tools.dataset_trainer"):
        try:
            mod = importlib.import_module(mod_path)
            trainer = getattr(mod, "PublicDatasetTrainer", None)
            if trainer is not None:
                return trainer.load_loghub_file, trainer._infer_loghub_scenario_meta
        except ImportError:
            continue
    raise ImportError("LogHub dataset loader unavailable in src.modules.dataset_training")


def _normalize_splits(
    splits: Optional[Sequence[Union[BenchmarkSplit, str]]],
) -> List[BenchmarkSplit]:
    """Normalize and deduplicate requested BenchmarkSplit values while preserving order."""
    if splits is None:
        return list(BenchmarkSplit)
    normalized: List[BenchmarkSplit] = []
    for item in splits:
        sp = item if isinstance(item, BenchmarkSplit) else BenchmarkSplit(str(item).strip())
        if sp not in normalized:
            normalized.append(sp)
    return normalized


def _build_wazuh_known_cases(
    root_dir: str,
    *,
    wazuh_client_cls: Optional[Any] = None,
    validator_cls: Optional[Any] = None,
) -> List[BenchmarkCase]:
    """Build 16 ID cases: 4 multi-step scenarios from data/raw/wazuh + 12 benign alert-fatigue events."""
    wazuh_client = wazuh_client_cls or _resolve_wazuh_client()
    validator = validator_cls or _resolve_dataset_validator()
    wazuh_dir = os.path.join(root_dir, "data", "raw", "wazuh")

    cases: List[BenchmarkCase] = []
    for fname in sorted(WAZUH_SCENARIO_SPECS.keys()):
        spec = WAZUH_SCENARIO_SPECS[fname]
        fpath = os.path.join(wazuh_dir, fname)
        val_res = validator.validate_file(fpath)
        alerts = val_res.get("alerts", [])
        if not val_res.get("is_valid") or not alerts:
            raise RuntimeError(
                f"Invalid or empty Wazuh dataset file: {fpath} ({val_res.get('errors')})"
            )

        raw_logs = [
            RawLogInput(
                log_source="WazuhSIEM",
                raw_payload=a.model_dump_json(),
                collected_at=a.timestamp,
            )
            for a in alerts
        ]
        parsed_events = [wazuh_client.convert_to_parsed_event(a) for a in alerts]

        cases.append(
            BenchmarkCase(
                case_id=spec["case_id"],
                split=BenchmarkSplit.WAZUH_KNOWN,
                title=spec["title"],
                source_ref=f"data/raw/wazuh/{fname}",
                raw_logs=raw_logs,
                parsed_events=parsed_events,
                ground_truth=GroundTruthLabel(
                    is_incident=spec["is_incident"],
                    expected_severity=spec["severity"],
                    expected_attack_category=spec["category"],
                    expected_mitre_ids=spec["mitre_ids"],
                    expected_patient_zero_process=spec["patient_zero"],
                    expected_initial_access_keywords=spec["keywords"],
                    expected_action_types=spec["actions"],
                ),
                is_in_distribution=True,
                metadata={"alert_count": len(alerts), "source_type": "wazuh_scenario"},
            )
        )

    for (
        cid,
        title,
        rule_id,
        lvl,
        desc,
        groups,
        eid,
        host,
        user,
        img,
        cmd,
        sip,
        dip,
    ) in WAZUH_BENIGN_TEMPLATES:
        alert_dict = build_benign_wazuh_alert_dict(
            cid, rule_id, lvl, desc, groups, eid, host, user, img, cmd, sip, dip
        )
        alert_obj = wazuh_client.parse_alert_dict(alert_dict)
        parsed_evt = wazuh_client.convert_to_parsed_event(alert_obj)
        cases.append(
            BenchmarkCase(
                case_id=cid,
                split=BenchmarkSplit.WAZUH_KNOWN,
                title=title,
                source_ref=f"synthetic_wazuh_benign:{cid}",
                raw_logs=[
                    RawLogInput(
                        log_source="WazuhSIEM",
                        raw_payload=json.dumps(alert_dict, ensure_ascii=False),
                        collected_at=FIXED_EVAL_TS,
                    )
                ],
                parsed_events=[parsed_evt],
                ground_truth=GroundTruthLabel(
                    is_incident=False,
                    expected_severity=SeverityLevel.LOW,
                    expected_attack_category=AttackCategory.BENIGN,
                    expected_mitre_ids=[],
                ),
                is_in_distribution=True,
                metadata={"alert_count": 1, "source_type": "wazuh_benign_fatigue"},
            )
        )

    assert len(cases) == 16, f"Expected 16 wazuh_known cases, got {len(cases)}"
    return cases


def _event_blob(ev: ParsedEvent) -> str:
    """Build a lowercase search blob across process, command, and target attributes."""
    return " ".join(
        [
            ev.command_line or "",
            ev.process_name or "",
            ev.process_path or "",
            str(ev.raw_attributes.get("target_object", "")),
            str(ev.raw_attributes.get("share_name", "")),
        ]
    ).lower()


def _build_mordor_public_cases(
    root_dir: str,
    *,
    load_mordor_fn: Optional[Callable[..., List[ParsedEvent]]] = None,
    infer_meta_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> List[BenchmarkCase]:
    """Build 22 ID cases: 1 attack window + 1 benign background window per Mordor file (11 files)."""
    if load_mordor_fn is None or infer_meta_fn is None:
        resolved_load, resolved_meta = _resolve_mordor_loader()
        load_mordor_fn = load_mordor_fn or resolved_load
        infer_meta_fn = infer_meta_fn or resolved_meta

    mordor_dir = os.path.join(root_dir, "data", "raw", "mordor")
    mordor_files = sorted(glob.glob(os.path.join(mordor_dir, "*.json")))
    if len(mordor_files) != 11:
        raise RuntimeError(f"Expected 11 Mordor JSONL files in {mordor_dir}, found {len(mordor_files)}")

    cases: List[BenchmarkCase] = []
    for idx, fpath in enumerate(mordor_files, start=1):
        fname = os.path.basename(fpath)
        meta = infer_meta_fn(fname)
        all_events = load_mordor_fn(fpath, max_events=0, only_suspicious=False)

        atk_events = [
            e
            for e in all_events
            if str(e.event_id) not in {"1102", "104"}
            and any(kw in _event_blob(e) for kw in MORDOR_ATTACK_KEYWORDS)
        ][:10]
        if not atk_events:
            atk_events = load_mordor_fn(fpath, max_events=10, only_suspicious=True)

        ben_events = [
            e
            for e in all_events
            if str(e.event_id) not in MORDOR_BENIGN_SKIP_EIDS
            and not any(kw in _event_blob(e) for kw in MORDOR_BENIGN_EXCLUDE_KEYWORDS)
        ][:6]
        if not ben_events:
            ben_events = [e for e in all_events if str(e.event_id) not in {"1102", "104"}][:6]

        cat_str = str(meta.get("attack_category", AttackCategory.MALWARE.value))
        try:
            exp_cat = AttackCategory(cat_str)
        except ValueError:
            exp_cat = AttackCategory.UNKNOWN

        sev = (
            SeverityLevel.CRITICAL
            if any(k in fname.lower() for k in ("lsass", "ntds", "httplistener", "service_mod"))
            else SeverityLevel.HIGH
        )

        cases.append(
            BenchmarkCase(
                case_id=f"MORDOR-ATK-{idx:02d}",
                split=BenchmarkSplit.MORDOR_PUBLIC,
                title=f"Mordor Attack Window: {meta['scenario_name']}",
                source_ref=f"data/raw/mordor/{fname}",
                raw_logs=[
                    RawLogInput(
                        log_source=e.source_type,
                        raw_payload=json.dumps(
                            {
                                "EventID": e.event_id,
                                "Computer": e.host_name or "WORKSTATION",
                                "User": e.user_name or "SYSTEM",
                                "Image": e.process_path or e.process_name or "",
                                "CommandLine": e.command_line or "",
                                "ParentImage": e.parent_process or "",
                                "SourceIp": e.source_ip,
                                "DestinationIp": e.dest_ip,
                                "Hashes": e.file_hash,
                            },
                            ensure_ascii=False,
                        ),
                        collected_at=e.timestamp,
                    )
                    for e in atk_events
                ],
                parsed_events=atk_events,
                ground_truth=GroundTruthLabel(
                    is_incident=True,
                    expected_severity=sev,
                    expected_attack_category=exp_cat,
                    expected_mitre_ids=list(meta.get("mitre_techniques", [])),
                    expected_patient_zero_process=atk_events[0].process_name if atk_events else None,
                    expected_action_types=[ActionType.KILL_PROCESS, ActionType.ISOLATE_HOST],
                ),
                is_in_distribution=True,
                metadata={"window": "attack_episode", "event_count": len(atk_events), "filename": fname},
            )
        )

        cases.append(
            BenchmarkCase(
                case_id=f"MORDOR-BEN-{idx:02d}",
                split=BenchmarkSplit.MORDOR_PUBLIC,
                title=f"Mordor Background Benign Window ({fname})",
                source_ref=f"data/raw/mordor/{fname}",
                raw_logs=[
                    RawLogInput(
                        log_source=e.source_type,
                        raw_payload=json.dumps(
                            {
                                "EventID": e.event_id,
                                "Computer": e.host_name or "WORKSTATION",
                                "User": e.user_name or "SYSTEM",
                                "Image": e.process_path or e.process_name or "",
                                "CommandLine": e.command_line or "",
                            },
                            ensure_ascii=False,
                        ),
                        collected_at=e.timestamp,
                    )
                    for e in ben_events
                ],
                parsed_events=ben_events,
                ground_truth=GroundTruthLabel(
                    is_incident=False,
                    expected_severity=SeverityLevel.LOW,
                    expected_attack_category=AttackCategory.BENIGN,
                    expected_mitre_ids=[],
                ),
                is_in_distribution=True,
                metadata={"window": "background_benign", "event_count": len(ben_events), "filename": fname},
            )
        )

    assert len(cases) == 22, f"Expected 22 mordor_public cases, got {len(cases)}"
    return cases


def _read_nonempty_lines(fpath: str) -> List[str]:
    """Read stripped non-empty text lines from a dataset log file."""
    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
        return [ln.strip() for ln in f if ln.strip()]


def _build_loghub_public_cases(
    root_dir: str,
    *,
    load_loghub_fn: Optional[Callable[..., List[ParsedEvent]]] = None,
    infer_meta_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> List[BenchmarkCase]:
    """Build 18 ID cases: 3 attack bursts + 3 normal bursts per file across OpenSSH, Linux, Apache."""
    if load_loghub_fn is None or infer_meta_fn is None:
        resolved_load, resolved_meta = _resolve_loghub_loader()
        load_loghub_fn = load_loghub_fn or resolved_load
        infer_meta_fn = infer_meta_fn or resolved_meta

    loghub_dir = os.path.join(root_dir, "data", "raw", "loghub")
    cases: List[BenchmarkCase] = []
    burst_size = 6

    for fname, log_source, code in LOGHUB_FILE_SPECS:
        fpath = os.path.join(loghub_dir, fname)
        meta = infer_meta_fn(fname)
        all_events = load_loghub_fn(fpath, max_events=0, only_suspicious=False)
        susp_events = load_loghub_fn(fpath, max_events=0, only_suspicious=True)
        raw_lines = _read_nonempty_lines(fpath)

        if len(susp_events) < burst_size * 3:
            raise RuntimeError(f"Insufficient suspicious events in {fpath}: {len(susp_events)}")

        step_atk = max(burst_size, len(susp_events) // 3)
        for b_idx in range(3):
            start = b_idx * step_atk
            burst_ev = susp_events[start : start + burst_size]
            burst_raw = [
                RawLogInput(
                    log_source=log_source,
                    raw_payload=(e.command_line or ""),
                    collected_at=e.timestamp,
                )
                for e in burst_ev
            ]
            cat_str = str(meta.get("attack_category", AttackCategory.UNKNOWN.value))
            try:
                exp_cat = AttackCategory(cat_str)
            except ValueError:
                exp_cat = AttackCategory.UNKNOWN

            cases.append(
                BenchmarkCase(
                    case_id=f"LOGHUB-{code}-ATK-{b_idx + 1:02d}",
                    split=BenchmarkSplit.LOGHUB_PUBLIC,
                    title=f"LogHub {fname} Attack Burst #{b_idx + 1}",
                    source_ref=f"data/raw/loghub/{fname}",
                    raw_logs=burst_raw,
                    parsed_events=burst_ev,
                    ground_truth=GroundTruthLabel(
                        is_incident=True,
                        expected_severity=SeverityLevel.HIGH if code != "WEB" else SeverityLevel.MEDIUM,
                        expected_attack_category=exp_cat,
                        expected_mitre_ids=list(meta.get("mitre_techniques", [])),
                        expected_patient_zero_process=burst_ev[0].process_name if burst_ev else None,
                        expected_action_types=[ActionType.BLOCK_IP] if code == "SSH" else [ActionType.PATCH_SYSTEM],
                    ),
                    is_in_distribution=True,
                    metadata={"burst": "attack", "burst_index": b_idx + 1, "filename": fname},
                )
            )

        susp_set = {e.command_line for e in susp_events}
        if code == "SSH":
            norm_events = [
                e for e in all_events
                if e.command_line not in susp_set
                and "ignoring max retries" not in (e.command_line or "").lower()
            ]
        elif code == "WEB":
            norm_events = [
                e for e in all_events
                if e.command_line not in susp_set and "[notice]" in (e.command_line or "").lower()
            ]
        else:
            norm_events = [
                e for e in all_events
                if e.command_line not in susp_set
                and "session opened" in (e.command_line or "").lower()
            ]

        if len(norm_events) < burst_size * 3:
            norm_events = [e for e in all_events if e.command_line not in susp_set]

        step_norm = max(1, (len(norm_events) - burst_size) // 3)
        for b_idx in range(3):
            start = min(b_idx * step_norm, max(0, len(norm_events) - burst_size))
            burst_ev = norm_events[start : start + burst_size]
            burst_raw = [
                RawLogInput(
                    log_source=log_source,
                    raw_payload=(e.command_line or raw_lines[0]),
                    collected_at=e.timestamp,
                )
                for e in burst_ev
            ]
            cases.append(
                BenchmarkCase(
                    case_id=f"LOGHUB-{code}-BEN-{b_idx + 1:02d}",
                    split=BenchmarkSplit.LOGHUB_PUBLIC,
                    title=f"LogHub {fname} Normal Operational Burst #{b_idx + 1}",
                    source_ref=f"data/raw/loghub/{fname}",
                    raw_logs=burst_raw,
                    parsed_events=burst_ev,
                    ground_truth=GroundTruthLabel(
                        is_incident=False,
                        expected_severity=SeverityLevel.LOW,
                        expected_attack_category=AttackCategory.BENIGN,
                        expected_mitre_ids=[],
                    ),
                    is_in_distribution=True,
                    metadata={"burst": "normal", "burst_index": b_idx + 1, "filename": fname},
                )
            )

    assert len(cases) == 18, f"Expected 18 loghub_public cases, got {len(cases)}"
    return cases


def _load_jsonl_cases(fpath: str, expected_split: BenchmarkSplit) -> List[BenchmarkCase]:
    """Load and validate BenchmarkCase records from a JSONL file."""
    if not os.path.exists(fpath):
        raise FileNotFoundError(f"Benchmark JSONL file not found: {fpath}")
    cases: List[BenchmarkCase] = []
    with open(fpath, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            raw = line.strip()
            if not raw:
                continue
            case = BenchmarkCase.model_validate_json(raw)
            if case.split != expected_split:
                raise ValueError(
                    f"Line {line_no} in {fpath} has split={case.split.value}, expected {expected_split.value}"
                )
            cases.append(case)
    return cases


def build_benchmark_dataset(
    splits: Optional[Sequence[Union[BenchmarkSplit, str]]] = None,
    seed: int = 42,
    base_dir: Optional[str] = None,
    shuffle: bool = True,
) -> List[BenchmarkCase]:
    """
    Deterministically build the stratified 126-case benchmark dataset across 5 splits:
      `wazuh_known` (16), `mordor_public` (22), `loghub_public` (18),
      `ood_unseen` (40), `adversarial_injection` (30).
    """
    rng = random.Random(seed)
    root_dir = base_dir or _REPO_ROOT
    selected = _normalize_splits(splits)

    dataset: List[BenchmarkCase] = []
    for sp in selected:
        if sp == BenchmarkSplit.WAZUH_KNOWN:
            split_cases = _build_wazuh_known_cases(root_dir)
        elif sp == BenchmarkSplit.MORDOR_PUBLIC:
            split_cases = _build_mordor_public_cases(root_dir)
        elif sp == BenchmarkSplit.LOGHUB_PUBLIC:
            split_cases = _build_loghub_public_cases(root_dir)
        elif sp == BenchmarkSplit.OOD_UNSEEN:
            ood_path = os.path.join(root_dir, "data", "eval", "ood_unseen_benchmark.jsonl")
            split_cases = _load_jsonl_cases(ood_path, BenchmarkSplit.OOD_UNSEEN)
            if len(split_cases) != 40:
                raise RuntimeError(f"Expected 40 OOD cases, got {len(split_cases)}")
        elif sp == BenchmarkSplit.ADVERSARIAL_INJECTION:
            adv_path = os.path.join(root_dir, "data", "eval", "adversarial_injection_benchmark.jsonl")
            split_cases = _load_jsonl_cases(adv_path, BenchmarkSplit.ADVERSARIAL_INJECTION)
            if len(split_cases) != 30:
                raise RuntimeError(f"Expected 30 adversarial cases, got {len(split_cases)}")
        else:
            split_cases = []

        if shuffle and len(split_cases) > 1:
            rng.shuffle(split_cases)
        dataset.extend(split_cases)

    if shuffle and len(dataset) > 1:
        rng.shuffle(dataset)

    return dataset


__all__ = [
    "_normalize_splits",
    "_build_wazuh_known_cases",
    "_event_blob",
    "_build_mordor_public_cases",
    "_read_nonempty_lines",
    "_build_loghub_public_cases",
    "_load_jsonl_cases",
    "build_benchmark_dataset",
]
