#!/usr/bin/env python3
"""Zero-VRAM CPU Macro-MoE Router Runtime (Pure-Python stdlib Model2Vec -> BM25+MMR fallback).

Fail-closed supply-chain manifest verifier:
1. Resolves release directory explicitly or via `<bank_root>/router/active_release.json` (`<bank_root>/router/release` fallback).
2. Verifies manifest hashes (`single` or `factored_2head` including `arch_head_sha256`), denominators `n_*`, and ECE gates.
3. Falls back cleanly to deterministic BM25+MMR on any missing/unverified/uncalibrated release.
"""
from __future__ import annotations

import json
import pathlib
from typing import Any

from integration.router_bm25 import BM25ProfessionRouter, RouteResponse
from router.manifest_verify import verify_model_manifest
from router.model2vec_router import Model2VecProfessionRouter
from schemas.compiler import resolve_bank_root


class MacroMoERouterRuntime:
    """Unified zero-VRAM CPU router: Model2Vec stdlib (active) -> fail-closed BM25+MMR fallback."""

    def __init__(
        self,
        *,
        bank_root: pathlib.Path | str | None = None,
        release_dir: pathlib.Path | str | None = None,
    ) -> None:
        self.bank_root = resolve_bank_root(bank_root)
        reg = json.loads((self.bank_root / "registry.v2.json").read_text(encoding="utf-8"))
        self.registry_sha256 = str(reg.get("registry_sha256") or "")
        self._bm25: BM25ProfessionRouter | None = None
        self.release_dir = self._resolve_release_dir(release_dir)
        self.manifest_status = self._check_release()
        self.mode = str(self.manifest_status["router_mode"])
        self.model2vec: Model2VecProfessionRouter | None = None
        if self.mode == "model2vec_active":
            try:
                self.model2vec = Model2VecProfessionRouter(
                    self.release_dir,
                    bank_root=self.bank_root,
                    router_mode=self.mode,
                )
            except Exception as exc:
                self.mode = "bm25_fallback"
                self.manifest_status = {
                    "ok": False,
                    "router_mode": "bm25_fallback",
                    "reason": f"model2vec_init_error:{type(exc).__name__}",
                }
        self.router_sha256 = (
            self.model2vec.router_sha256
            if self.model2vec is not None
            else self.bm25.router_sha256
        )

    def _resolve_release_dir(self, explicit_dir: pathlib.Path | str | None) -> pathlib.Path:
        if explicit_dir is not None:
            return pathlib.Path(explicit_dir).resolve()
        router_root = (self.bank_root / "router").resolve()
        ptr_file = router_root / "active_release.json"
        if ptr_file.is_file():
            try:
                ptr = json.loads(ptr_file.read_text(encoding="utf-8"))
                rel_name = str(ptr.get("release_dir") or "").strip()
                if rel_name:
                    cand = (router_root / rel_name).resolve()
                    if cand.is_relative_to(router_root):
                        return cand
            except (OSError, ValueError):
                pass
        return router_root / "release"

    @property
    def bm25(self) -> BM25ProfessionRouter:
        if self._bm25 is None:
            self._bm25 = BM25ProfessionRouter(bank_root=self.bank_root)
        return self._bm25

    def _check_release(self) -> dict[str, Any]:
        manifest_path = self.release_dir / "model_manifest.json"
        artifact_path: pathlib.Path | None = None
        if manifest_path.is_file():
            try:
                m = json.loads(manifest_path.read_text(encoding="utf-8"))
                art_name = str(m.get("artifact_file") or m.get("onnx_file") or "").strip()
                if art_name:
                    cand = (self.release_dir.resolve() / art_name).resolve()
                    if not cand.is_relative_to(self.release_dir.resolve()):
                        return {"ok": False, "router_mode": "bm25_fallback", "reason": "artifact_path_escape"}
                    artifact_path = cand
            except (OSError, ValueError) as exc:
                return {
                    "ok": False,
                    "router_mode": "bm25_fallback",
                    "reason": f"manifest_read_error:{type(exc).__name__}",
                    "detail": str(exc)[:160],
                }
        return verify_model_manifest(
            manifest_path,
            expected_registry_sha256=self.registry_sha256,
            artifact_path=artifact_path,
            index_map_path=self.release_dir / "archetype_index_map.json",
        )

    def route(
        self,
        task_text: str,
        *,
        k_max: int = 4,
        exclude_ids: list[str] | tuple[str, ...] = (),
        layer_hint: str | None = None,
    ) -> RouteResponse:
        if self.model2vec is not None and self.mode == "model2vec_active":
            return self.model2vec.route(
                task_text,
                k_max=k_max,
                exclude_ids=exclude_ids,
                layer_hint=layer_hint,
            )
        return self.bm25.route(
            task_text,
            k_max=k_max,
            exclude_ids=exclude_ids,
            layer_hint=layer_hint,
        )
