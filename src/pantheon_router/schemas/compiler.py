#!/usr/bin/env python3
"""Factorized Profession Compiler (Cognitive Archetype <=900B x Domain Pack <=1536B -> Card <=2560B)."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
from typing import Any

ENV_BANK_DIR = "MOE_BANK_DIR"
BANK_ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_ARCHETYPE_BYTES = 900
MAX_DOMAIN_BYTES = 1536
MAX_COMPILED_BYTES = 2560
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_]{2,96}$")


def resolve_bank_root(bank_root: pathlib.Path | str | None = None) -> pathlib.Path:
    """Resolve bank directory lazily on every call (explicit arg > MOE_BANK_DIR env > package root)."""
    if bank_root is not None:
        return pathlib.Path(bank_root).resolve()
    env_val = (os.environ.get(ENV_BANK_DIR) or "").strip()
    if env_val:
        return pathlib.Path(env_val).resolve()
    return pathlib.Path(__file__).resolve().parent.parent


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_json_checked(path: pathlib.Path, max_bytes: int) -> dict[str, Any]:
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"{path.name} exceeds byte budget: {len(raw_bytes)} > {max_bytes}")
    obj = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name} must be a JSON object")
    return obj


def compile_profession_from_objs(arch: dict[str, Any], dom: dict[str, Any]) -> dict[str, Any]:
    """Deterministically compile pre-loaded (Archetype, Domain) objects with zero extra disk I/O."""
    compiled = {
        "schema": "macro_moe.profession_card.v2",
        "id": f"{arch['id']}::{dom['id']}",
        "archetype_id": arch["id"],
        "domain_id": dom["id"],
        "layer": arch["layer_class"],
        "isco": dom.get("isco_code", "CUSTOM"),
        "cognitive_loop": arch["cognitive_loop"],
        "abstain_trigger": arch["abstain_trigger"],
        "scope": dom["scope_boundaries"],
        "failure_modes": dom["failure_modes"],
        "knife_heuristics": dom["knife_heuristics"],
    }
    compiled["card_sha256"] = _sha256_canonical(compiled)
    compiled["compiled_bytes"] = 0
    est_bytes = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    compiled["compiled_bytes"] = est_bytes
    payload_bytes = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    compiled["compiled_bytes"] = payload_bytes
    if payload_bytes > MAX_COMPILED_BYTES:
        raise ValueError(f"Compiled card {compiled['id']} exceeds {MAX_COMPILED_BYTES}B ({payload_bytes}B)")
    return compiled


def compile_profession(
    archetype_id: str,
    domain_id: str,
    *,
    bank_root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Deterministically compile (Archetype x Domain) into a T-shaped Profession Card <= 2560 B."""
    if not isinstance(archetype_id, str) or not _SAFE_ID_RE.fullmatch(archetype_id):
        raise ValueError(f"Invalid archetype_id: {archetype_id!r}")
    if not isinstance(domain_id, str) or not _SAFE_ID_RE.fullmatch(domain_id):
        raise ValueError(f"Invalid domain_id: {domain_id!r}")
    root = resolve_bank_root(bank_root)
    arch_root = (root / "archetypes").resolve()
    dom_root = (root / "domains").resolve()
    arch_path = (arch_root / f"{archetype_id}.json").resolve()
    dom_path = (dom_root / f"{domain_id}.json").resolve()
    if not arch_path.is_relative_to(arch_root):
        raise ValueError(f"Path traversal blocked for archetype_id: {archetype_id!r}")
    if not dom_path.is_relative_to(dom_root):
        raise ValueError(f"Path traversal blocked for domain_id: {domain_id!r}")
    arch = load_json_checked(arch_path, MAX_ARCHETYPE_BYTES)
    dom = load_json_checked(dom_path, MAX_DOMAIN_BYTES)
    return compile_profession_from_objs(arch, dom)


def build_registry_v2(bank_root: pathlib.Path | str | None = None) -> dict[str, Any]:
    """Scan archetypes/ and domains/ and emit content-addressed registry.v2.json."""
    root = resolve_bank_root(bank_root)
    archs = []
    for p in sorted((root / "archetypes").glob("*.json")):
        obj = load_json_checked(p, MAX_ARCHETYPE_BYTES)
        archs.append({
            "id": obj["id"],
            "layer_class": obj["layer_class"],
            "semver": obj.get("semver", "1.0.0"),
            "sha256": _sha256_canonical(obj),
            "bytes": p.stat().st_size,
        })
    doms = []
    for p in sorted((root / "domains").glob("*.json")):
        obj = load_json_checked(p, MAX_DOMAIN_BYTES)
        doms.append({
            "id": obj["id"],
            "isco_code": obj.get("isco_code", "CUSTOM"),
            "semver": obj.get("semver", "1.0.0"),
            "sha256": _sha256_canonical(obj),
            "bytes": p.stat().st_size,
        })
    reg = {
        "schema": "macro_moe.registry.v2",
        "archetype_count": len(archs),
        "domain_count": len(doms),
        "combinatorial_capacity": len(archs) * len(doms),
        "archetypes": archs,
        "domains": doms,
    }
    reg["registry_sha256"] = _sha256_canonical(reg)
    reg_target = root / "registry.v2.json"
    reg_tmp = root / f".registry.v2.json.{os.getpid()}.tmp"
    reg_tmp.write_text(json.dumps(reg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(reg_tmp, reg_target)
    return reg
