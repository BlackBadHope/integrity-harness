#!/usr/bin/env python3
"""Stage 4 (RSI): Zero-Dependency Pure-Python Stdlib Model2Vec Router (<2 ms CPU, 0 MiB VRAM).

Loads Colab-distilled `model2vec_router_v1.bin` (`M2V1` INT8 static embeddings + Platt calibration)
using ONLY Python stdlib (`struct`, `math.sumprod`, `re`, `json`, `hashlib`).
ZERO onnxruntime, ZERO numpy, ZERO sentencepiece, ZERO C/Rust toolchain required.
Identical deterministic execution on Linux, macOS, and Windows CPUs.
"""
from __future__ import annotations

import array
import collections
import hashlib
import itertools
import json
import math
import operator
import pathlib
import re
import struct
import threading
import time
from typing import Any

from integration.router_bm25 import RouteCandidate, RouteResponse
from router.domain_anchors import compute_domain_anchor_adjustments
from schemas.compiler import MAX_ARCHETYPE_BYTES, MAX_DOMAIN_BYTES, compile_profession, load_json_checked, resolve_bank_root

_TOKEN_RE = re.compile(r"[a-z0-9_./:-]{2,}")
_SPLIT_RE = re.compile(r"[_./:-]+")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "not", "all", "can", "when", "only",
})
_HAS_SUMPROD = hasattr(math, "sumprod")
_VADD = operator.add


def extract_features(text: str, max_words: int = 96, *, max_ngram: int = 4) -> list[str]:
    """Exact deterministic word + char_wb 3..5-gram feature extractor matching Colab distillation."""
    words: list[str] = []
    for m in _TOKEN_RE.finditer((text or "").lower()):
        tok = m.group(0)
        parts = [p for p in _SPLIT_RE.split(tok) if len(p) >= 2]
        seq = ([tok] + parts) if len(parts) > 1 else [tok]
        for p in seq:
            if p not in _STOPWORDS and len(p) >= 2:
                words.append(p)
                if len(words) >= max_words:
                    break
        if len(words) >= max_words:
            break
    ngrams = (3, 4, 5) if max_ngram >= 5 else (3, 4)
    feats: list[str] = []
    for w in words:
        feats.append("w:" + w)
        if len(w) >= 3:
            bw = "<" + w + ">"
            for n in ngrams:
                if len(bw) >= n:
                    for i in range(len(bw) - n + 1):
                        feats.append(f"g{n}:" + bw[i : i + n])
    return feats


def _sigmoid(x: float) -> float:
    if x >= 0.0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def _dot(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    if _HAS_SUMPROD:
        return math.sumprod(a, b)
    return sum(x * y for x, y in zip(a, b))


class Model2VecProfessionRouter:
    """Zero-dependency stdlib Model2Vec static embedding + semantic MMR profession router."""

    def __init__(
        self,
        release_dir: pathlib.Path,
        *,
        bank_root: pathlib.Path | str | None = None,
        router_mode: str = "model2vec_active",
    ) -> None:
        self.release_dir = pathlib.Path(release_dir)
        self.bank_root = resolve_bank_root(bank_root)
        self.router_mode = router_mode
        rel_resolved = self.release_dir.resolve()
        mp_path = (rel_resolved / "model_manifest.json").resolve()
        if mp_path.parent != rel_resolved or not mp_path.is_file():
            raise ValueError("Invalid or escaped model_manifest.json")
        self.manifest = json.loads(mp_path.read_text(encoding="utf-8"))
        if not isinstance(self.manifest, dict):
            raise ValueError("model_manifest.json must be a JSON object")
        art_name = str(self.manifest.get("artifact_file") or "").strip()
        if not art_name or "\x00" in art_name or ":" in art_name:
            raise ValueError(f"Invalid or escaped artifact_file: {art_name!r}")
        art_resolved = (rel_resolved / art_name).resolve()
        if not art_resolved.is_relative_to(rel_resolved) or not art_resolved.is_file():
            raise ValueError(f"Invalid or escaped artifact_file: {art_name!r}")
        self.artifact_path = art_resolved
        imap_resolved = (rel_resolved / "archetype_index_map.json").resolve()
        if imap_resolved.parent != rel_resolved or not imap_resolved.is_file():
            raise ValueError("Invalid or escaped archetype_index_map.json")
        imap_bytes = imap_resolved.read_bytes()
        exp_imap_sha = str(self.manifest.get("archetype_index_map_sha256") or "").strip().lower()
        if not (len(exp_imap_sha) == 64 and all(c in "0123456789abcdef" for c in exp_imap_sha)):
            raise ValueError("Missing or invalid archetype_index_map_sha256 in manifest")
        if exp_imap_sha != hashlib.sha256(imap_bytes).hexdigest():
            raise ValueError("Model2Vec archetype_index_map_sha256 mismatch")
        raw_imap = json.loads(imap_bytes.decode("utf-8"))
        self.index_map: list[str] = self._parse_index_map(raw_imap)
        self._cache_lock = threading.RLock()
        self._query_vec_cache: collections.OrderedDict[str, tuple[tuple[float, ...], int]] = collections.OrderedDict()

        raw = self.artifact_path.read_bytes()
        self.router_sha256 = hashlib.sha256(raw).hexdigest()
        exp_art_sha = str(self.manifest.get("artifact_sha256") or "").strip().lower()
        if not (len(exp_art_sha) == 64 and all(c in "0123456789abcdef" for c in exp_art_sha)):
            raise ValueError("Missing or invalid artifact_sha256 in manifest")
        if exp_art_sha != self.router_sha256:
            raise ValueError(f"Model2Vec artifact_sha256 mismatch: {self.router_sha256} != {exp_art_sha}")
        self._arch_head: dict[str, Any] | None = None
        self._arch_blend_weight: float = 0.0
        self._arch_query_cache: collections.OrderedDict[str, dict[str, float]] = collections.OrderedDict()
        self._load_binary(raw)
        self._load_arch_head()
        self._load_cards()

    @staticmethod
    def _parse_index_map(raw_imap: Any) -> list[str]:
        def _valid_cid(cid: Any) -> bool:
            if not isinstance(cid, str) or cid.count("::") != 1:
                return False
            arch, dom = cid.split("::", 1)
            return bool(arch and dom and arch == arch.strip() and dom == dom.strip())

        if isinstance(raw_imap, list):
            if not all(_valid_cid(x) for x in raw_imap):
                raise ValueError("Invalid archetype_index_map list entries")
            if len(set(raw_imap)) != len(raw_imap):
                raise ValueError("Duplicate card_id in archetype_index_map list")
            return list(raw_imap)
        if isinstance(raw_imap, dict):
            n = len(raw_imap)
            ordered: list[str | None] = [None] * n
            for cid, idx in raw_imap.items():
                if not _valid_cid(cid):
                    raise ValueError(f"Invalid card_id in archetype_index_map: {cid!r}")
                if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx >= n:
                    raise ValueError(f"Invalid index for {cid!r} in archetype_index_map: {idx!r}")
                if ordered[idx] is not None:
                    raise ValueError(f"Duplicate index {idx} in archetype_index_map")
                ordered[idx] = cid
            return [x for x in ordered if x is not None]
        raise ValueError(f"Unsupported archetype_index_map type: {type(raw_imap).__name__}")

    @staticmethod
    def _parse_m2v_binary(raw: bytes, expected_n_cards: int) -> dict[str, Any]:
        if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8:
            raise ValueError("Truncated Model2Vec binary header")
        magic, version = struct.unpack_from("<4sI", raw, 0)
        if magic != b"M2V1" or version not in (1, 2):
            raise ValueError(f"Unsupported Model2Vec binary header: magic={magic!r} version={version}")
        if version == 2:
            hdr_fmt = "<4sIIIIfffI"
            hdr_sz = struct.calcsize(hdr_fmt)
            if len(raw) < hdr_sz:
                raise ValueError(f"Truncated Model2Vec v2 header: {len(raw)} < {hdr_sz}")
            _, _, dim, n_vocab, n_cards, platt_a, platt_b, damp_lambda, vocab_len = struct.unpack_from(hdr_fmt, raw, 0)
        else:
            hdr_fmt = "<4sIIIIffI"
            hdr_sz = struct.calcsize(hdr_fmt)
            if len(raw) < hdr_sz:
                raise ValueError(f"Truncated Model2Vec v1 header: {len(raw)} < {hdr_sz}")
            _, _, dim, n_vocab, n_cards, platt_a, platt_b, vocab_len = struct.unpack_from(hdr_fmt, raw, 0)
            damp_lambda = 0.0
        for nm, fv in (("platt_a", platt_a), ("platt_b", platt_b), ("damp_lambda", damp_lambda)):
            if not math.isfinite(float(fv)):
                raise ValueError(f"Non-finite Model2Vec header float {nm}={fv!r}")
        if float(platt_a) <= 0.0:
            raise ValueError(f"Non-positive platt_a: {platt_a!r}")
        if float(damp_lambda) < 0.0:
            raise ValueError(f"Negative damp_lambda: {damp_lambda!r}")
        if dim <= 0 or dim > 4096 or n_vocab <= 0 or n_cards <= 0:
            raise ValueError(f"Invalid Model2Vec header dimensions: dim={dim} n_vocab={n_vocab} n_cards={n_cards}")
        if n_cards != expected_n_cards:
            raise ValueError(f"Card count mismatch: bin={n_cards} index_map={expected_n_cards}")
        expected_len = hdr_sz + vocab_len + n_vocab * (4 + dim) + n_cards * (4 + dim)
        if len(raw) != expected_len:
            raise ValueError(f"Truncated or corrupt Model2Vec binary: len={len(raw)} expected={expected_len}")

        off = hdr_sz
        vocab_list = raw[off : off + vocab_len].decode("utf-8").split("\n")
        if len(vocab_list) != n_vocab:
            raise ValueError(f"Vocab size mismatch: parsed={len(vocab_list)} header={n_vocab}")
        vocab_map: dict[str, int] = {tok: i for i, tok in enumerate(vocab_list)}
        if len(vocab_map) != n_vocab:
            raise ValueError(f"Duplicate vocab tokens: unique={len(vocab_map)} n_vocab={n_vocab}")
        max_ngram = 5 if any(tok.startswith("g5:") for tok in vocab_map) else 4
        off += vocab_len

        tok_scales = array.array("f")
        tok_scales.frombytes(raw[off : off + n_vocab * 4])
        off += n_vocab * 4

        tok_q = array.array("b")
        tok_q.frombytes(raw[off : off + n_vocab * dim])
        off += n_vocab * dim

        card_scales = array.array("f")
        card_scales.frombytes(raw[off : off + n_cards * 4])
        off += n_cards * 4

        card_q = array.array("b")
        card_q.frombytes(raw[off : off + n_cards * dim])
        off += n_cards * dim

        if not all(math.isfinite(x) and x >= 0.0 for x in tok_scales) or not all(math.isfinite(x) and x >= 0.0 for x in card_scales):
            raise ValueError("Non-finite or negative scale in Model2Vec binary")
        inv127 = 1.0 / 127.0
        cards_normed: list[tuple[float, ...]] = []
        for i in range(n_cards):
            s = card_scales[i] * inv127
            vec = [card_q[i * dim + j] * s for j in range(dim)]
            nrm = math.sqrt(sum(v * v for v in vec))
            if not math.isfinite(nrm) or nrm <= 0.0:
                raise ValueError(f"Zero or non-finite card vector norm at card index {i}")
            cards_normed.append(tuple(v / nrm for v in vec))
        return {
            "dim": int(dim),
            "n_vocab": int(n_vocab),
            "n_cards": int(n_cards),
            "platt_a": float(platt_a),
            "platt_b": float(platt_b),
            "damp_lambda": float(damp_lambda),
            "vocab_map": vocab_map,
            "max_ngram": max_ngram,
            "tok_q": tok_q,
            "tok_scales": tok_scales,
            "card_vecs": cards_normed,
        }

    def _load_binary(self, raw: bytes) -> None:
        parsed = self._parse_m2v_binary(raw, len(self.index_map))
        self.dim = parsed["dim"]
        self.n_vocab = parsed["n_vocab"]
        self.n_cards = parsed["n_cards"]
        self.platt_a = parsed["platt_a"]
        self.platt_b = parsed["platt_b"]
        self.damp_lambda = parsed["damp_lambda"]
        self.vocab_map: dict[str, int] = parsed["vocab_map"]
        self._max_ngram: int = parsed["max_ngram"]
        self._tok_q: array.array = parsed["tok_q"]
        self._tok_scales: array.array = parsed["tok_scales"]
        self._tok_vecs_override: list[tuple[float, ...]] | None = None
        self._card_vecs: list[tuple[float, ...]] = parsed["card_vecs"]

    @property
    def _tok_vecs(self) -> list[tuple[float, ...]]:
        """Backward-compatible lazy view; production keeps compact INT8 array('b') + array('f')."""
        override = getattr(self, "_tok_vecs_override", None)
        if override is not None:
            return override
        tok_q = self._tok_q
        tok_scales = self._tok_scales
        dim = self.dim
        inv127 = 1.0 / 127.0
        return [
            tuple(tok_q[i * dim + j] * (tok_scales[i] * inv127) for j in range(dim))
            for i in range(self.n_vocab)
        ]

    @_tok_vecs.setter
    def _tok_vecs(self, value: list[tuple[float, ...]] | None) -> None:
        self._tok_vecs_override = value

    def _load_arch_head(self) -> None:
        """Fail-closed loader for optional v7 2-head 40-way Archetype M2V1 binary (backward-compatible)."""
        head_file = str(self.manifest.get("arch_head_file") or "").strip()
        if not head_file or "\x00" in head_file or ":" in head_file:
            if head_file:
                raise ValueError(f"Invalid arch_head_file: {head_file!r}")
            return
        rel_resolved = self.release_dir.resolve()
        hp = (rel_resolved / head_file).resolve()
        if not hp.is_relative_to(rel_resolved) or not hp.is_file():
            raise ValueError(f"Invalid or missing arch_head_file: {head_file!r}")
        expected_sha = str(self.manifest.get("arch_head_sha256") or "").strip().lower()
        if not expected_sha or len(expected_sha) != 64:
            raise ValueError("Missing or invalid arch_head_sha256 in manifest")
        raw_head = hp.read_bytes()
        actual_sha = hashlib.sha256(raw_head).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(f"arch_head_sha256 mismatch: expected={expected_sha[:12]} actual={actual_sha[:12]}")

        imap_file = str(self.manifest.get("arch_index_map_file") or "").strip()
        if not imap_file or "\x00" in imap_file or ":" in imap_file:
            raise ValueError("Missing or invalid arch_index_map_file in manifest for arch_head_file")
        ip = (rel_resolved / imap_file).resolve()
        if not ip.is_relative_to(rel_resolved) or not ip.is_file():
            raise ValueError(f"Invalid or missing arch_index_map_file: {imap_file!r}")
        imap_raw = ip.read_bytes()
        exp_ahim_sha = str(self.manifest.get("archetype_head_index_map_sha256") or "").strip().lower()
        if not (len(exp_ahim_sha) == 64 and all(c in "0123456789abcdef" for c in exp_ahim_sha)):
            raise ValueError("Missing or invalid archetype_head_index_map_sha256 in manifest")
        if hashlib.sha256(imap_raw).hexdigest() != exp_ahim_sha:
            raise ValueError("archetype_head_index_map_sha256 mismatch")
        arch_ids = json.loads(imap_raw.decode("utf-8"))
        if not isinstance(arch_ids, list) or not arch_ids or not all(isinstance(x, str) and x.strip() for x in arch_ids):
            raise ValueError("Invalid archetype_head_index_map entries")
        if len(set(arch_ids)) != len(arch_ids):
            raise ValueError("Duplicate archetype_id in archetype_head_index_map")

        parsed = self._parse_m2v_binary(raw_head, len(arch_ids))
        raw_w = self.manifest.get("arch_blend_weight", self.manifest.get("arch_head_weight", 0.45))
        if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)) or not math.isfinite(float(raw_w)) or float(raw_w) < 0.0:
            raise ValueError(f"Invalid arch_blend_weight: {raw_w!r}")
        self._arch_blend_weight = min(2.0, float(raw_w))
        parsed["arch_ids"] = list(arch_ids)
        parsed["sha256"] = actual_sha
        self._arch_head = parsed

    def _score_arch_head_cached(self, text: str) -> dict[str, float]:
        head = self._arch_head
        if head is None:
            return {}
        key = hashlib.sha256(str(text or "").encode("utf-8", errors="replace")).hexdigest()
        with self._cache_lock:
            cached = self._arch_query_cache.get(key)
            if cached is not None:
                self._arch_query_cache.move_to_end(key)
                return cached
        vmap = head["vocab_map"]
        ids = [vmap[f] for f in extract_features(text, max_ngram=head["max_ngram"]) if f in vmap]
        if not ids:
            out: dict[str, float] = {}
        else:
            dim = head["dim"]
            tok_q = head["tok_q"]
            tok_scales = head["tok_scales"]
            inv127 = 1.0 / 127.0
            counts = collections.Counter(ids)
            acc = [0.0] * dim
            for tid, cnt in counts.items():
                base = tid * dim
                s = tok_scales[tid] * inv127
                if cnt == 1:
                    for j in range(dim):
                        acc[j] += tok_q[base + j] * s
                else:
                    fc = float(cnt)
                    for j in range(dim):
                        acc[j] += (tok_q[base + j] * s) * fc
            dl = head["damp_lambda"]
            nrm = math.sqrt(sum(v * v for v in acc) + dl * dl) or 1.0
            inv = 1.0 / nrm
            q_vec = tuple(v * inv for v in acc)
            out = {
                aid: float(_dot(q_vec, av))
                for aid, av in zip(head["arch_ids"], head["card_vecs"])
            }
        with self._cache_lock:
            self._arch_query_cache[key] = out
            self._arch_query_cache.move_to_end(key)
            while len(self._arch_query_cache) > 512:
                self._arch_query_cache.popitem(last=False)
        return out

    def _load_cards(self) -> None:
        reg_path = self.bank_root / "registry.v2.json"
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        self.registry_sha256 = str(reg.get("registry_sha256") or "")

        arch_layers: dict[str, str] = {}
        self._arch_objs: dict[str, dict[str, Any]] = {}
        arch_base = (self.bank_root / "archetypes").resolve()
        for entry in reg.get("archetypes", []):
            aid = entry["id"] if isinstance(entry, dict) else str(entry)
            if not aid or "\x00" in aid or ":" in aid or "/" in aid or "\\" in aid or ".." in aid:
                raise ValueError(f"Unsafe archetype id: {aid!r}")
            ap = (arch_base / f"{aid}.json").resolve()
            if ap.parent != arch_base:
                raise ValueError(f"Escaped archetype path: {aid!r}")
            obj = load_json_checked(ap, MAX_ARCHETYPE_BYTES)
            arch_layers[aid] = str(obj.get("layer_class", "L3_EXECUTION"))
            self._arch_objs[aid] = obj

        self._dom_objs: dict[str, dict[str, Any]] = {}
        dom_base = (self.bank_root / "domains").resolve()
        for entry in reg.get("domains", []):
            did = entry["id"] if isinstance(entry, dict) else str(entry)
            if not did or "\x00" in did or ":" in did or "/" in did or "\\" in did or ".." in did:
                raise ValueError(f"Unsafe domain id: {did!r}")
            dp = (dom_base / f"{did}.json").resolve()
            if dp.parent != dom_base:
                raise ValueError(f"Escaped domain path: {did!r}")
            if dp.is_file():
                self._dom_objs[did] = load_json_checked(dp, MAX_DOMAIN_BYTES)

        self._compiled_cache: dict[str, tuple[dict[str, Any], str, int]] = {}
        self._cards: list[dict[str, Any]] = []
        card_ids: list[str] = []
        card_aids: list[str] = []
        card_dids: list[str] = []
        card_layers: list[str] = []
        for pid in self.index_map:
            aid, did = pid.split("::", 1)
            lyr = arch_layers.get(aid, "L3_EXECUTION")
            self._cards.append({
                "id": pid,
                "archetype_id": aid,
                "domain_id": did,
                "layer": lyr,
            })
            card_ids.append(pid)
            card_aids.append(aid)
            card_dids.append(did)
            card_layers.append(lyr)
        self._card_ids = tuple(card_ids)
        self._card_aids = tuple(card_aids)
        self._card_dids = tuple(card_dids)
        self._card_layers = tuple(card_layers)
        self._n_domains = len(set(card_dids))

    def _get_compiled(self, aid: str, did: str) -> tuple[dict[str, Any], str, int]:
        pid = f"{aid}::{did}"
        with self._cache_lock:
            cached = self._compiled_cache.get(pid)
            if cached is not None:
                return cached
        arch = self._arch_objs.get(aid)
        dom = self._dom_objs.get(did)
        if arch is not None and dom is not None:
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
            canon = json.dumps(compiled, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            compiled["card_sha256"] = hashlib.sha256(canon).hexdigest()
            compiled["compiled_bytes"] = 0
            est_bytes = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            compiled["compiled_bytes"] = est_bytes
            payload_bytes = len(json.dumps(compiled, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            compiled["compiled_bytes"] = payload_bytes
            if payload_bytes > 2560:
                compiled = compile_profession(aid, did, bank_root=self.bank_root)
        else:
            compiled = compile_profession(aid, did, bank_root=self.bank_root)
        raw_bytes = json.dumps(compiled, ensure_ascii=False, sort_keys=True).encode("utf-8")
        res = (compiled, hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes))
        with self._cache_lock:
            self._compiled_cache[pid] = res
        return res

    def encode_query(self, text: str) -> tuple[tuple[float, ...], int]:
        vmap = self.vocab_map
        ids = [vmap[f] for f in extract_features(text, max_ngram=self._max_ngram) if f in vmap]
        matched = len(ids)
        if not ids:
            return tuple(0.0 for _ in range(self.dim)), 0
        dim = self.dim
        counts = collections.Counter(ids)
        acc = [0.0] * dim
        override = getattr(self, "_tok_vecs_override", None)
        if override is not None:
            vadd = _VADD
            for tid, cnt in counts.items():
                tv = override[tid]
                if cnt == 1:
                    acc = list(map(vadd, acc, tv))
                else:
                    fc = float(cnt)
                    acc = [a + v * fc for a, v in zip(acc, tv)]
        else:
            tok_q = self._tok_q
            tok_scales = self._tok_scales
            inv127 = 1.0 / 127.0
            for tid, cnt in counts.items():
                base = tid * dim
                s = tok_scales[tid] * inv127
                if cnt == 1:
                    for j in range(dim):
                        acc[j] += tok_q[base + j] * s
                else:
                    fc = float(cnt)
                    for j in range(dim):
                        acc[j] += (tok_q[base + j] * s) * fc
        nrm = math.sqrt(sum(v * v for v in acc) + self.damp_lambda * self.damp_lambda) or 1.0
        inv = 1.0 / nrm
        return tuple(v * inv for v in acc), matched

    def _encode_query_cached(self, text: str) -> tuple[tuple[float, ...], int]:
        key = hashlib.sha256(str(text or "").encode("utf-8", errors="replace")).hexdigest()
        with self._cache_lock:
            cached = self._query_vec_cache.get(key)
            if cached is not None:
                self._query_vec_cache.move_to_end(key)
                return cached
        vec, matched = self.encode_query(text)
        with self._cache_lock:
            self._query_vec_cache[key] = (vec, matched)
            self._query_vec_cache.move_to_end(key)
            while len(self._query_vec_cache) > 512:
                self._query_vec_cache.popitem(last=False)
        return vec, matched

    def score_pair_similarity(self, text_a: str, text_b: str) -> dict[str, Any]:
        """Compute zero-dep Model2Vec cosine similarity + Platt score between two texts (0 MiB VRAM)."""
        t0 = time.perf_counter()
        va, ma = self._encode_query_cached(text_a)
        vb, mb = self._encode_query_cached(text_b)
        if ma == 0 or mb == 0:
            cos = 0.0
            prob = 0.0
        else:
            na = math.sqrt(float(_dot(va, va))) or 1.0
            nb = math.sqrt(float(_dot(vb, vb))) or 1.0
            cos = max(-1.0, min(1.0, float(_dot(va, vb)) / (na * nb)))
            prob = _sigmoid(self.platt_a * cos + self.platt_b)
        return {
            "cos": round(cos, 4),
            "prob": round(prob, 4),
            "matched_a": ma,
            "matched_b": mb,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    def route(
        self,
        task_text: str,
        *,
        k_max: int = 4,
        exclude_ids: list[str] | tuple[str, ...] = (),
        layer_hint: str | None = None,
        mmr_lambda: float = 0.65,
    ) -> RouteResponse:
        t0 = time.perf_counter()
        if isinstance(exclude_ids, str):
            excl = {exclude_ids}
        else:
            try:
                excl = {str(x) for x in (exclude_ids or ())}
            except TypeError:
                excl = set()
        if isinstance(mmr_lambda, bool) or not isinstance(mmr_lambda, (int, float)) or not math.isfinite(float(mmr_lambda)):
            mmr_lambda = 0.65
        else:
            mmr_lambda = max(0.0, min(1.0, float(mmr_lambda)))
        if isinstance(k_max, bool) or not isinstance(k_max, (int, float)) or not math.isfinite(float(k_max)):
            k_max = 1
        k_max = max(1, min(int(k_max), 8))

        q_vec, matched = self._encode_query_cached(task_text)
        q_norm_sq = _dot(q_vec, q_vec) if matched else 0.0
        if matched == 0 or not math.isfinite(q_norm_sq) or q_norm_sq <= 1e-12:
            return RouteResponse(
                ok=True,
                router_mode=self.router_mode,
                router_sha256=self.router_sha256,
                registry_sha256=self.registry_sha256,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                ood_fallback=True,
                max_prob=0.0,
                candidates=(),
            )

        card_vecs = self._card_vecs
        if _HAS_SUMPROD:
            cos_scores = list(map(math.sumprod, itertools.repeat(q_vec), card_vecs))
        else:
            cos_scores = [sum(a * b for a, b in zip(q_vec, cv)) for cv in card_vecs]

        pa, pb = self.platt_a, self.platt_b
        anchor_adjustments = compute_domain_anchor_adjustments(task_text, bank_root=self.bank_root)
        arch_w = self._arch_blend_weight if self._arch_head is not None else 0.0
        arch_scores = self._score_arch_head_cached(task_text) if arch_w > 0.0 else {}
        arch_bonuses = {aid: arch_w * sc for aid, sc in arch_scores.items()} if arch_scores else {}

        # Single-pass O(N) domain top-2 & max_prob (exact parity with full 1640-card sort, ~5x faster).
        c_ids = getattr(self, "_card_ids", None)
        if c_ids is None:
            c_ids = tuple(c["id"] for c in self._cards)
            c_dids = tuple(c["domain_id"] for c in self._cards)
            c_aids = tuple(c["archetype_id"] for c in self._cards)
            c_layers = tuple(c["layer"] for c in self._cards)
        else:
            c_dids = self._card_dids
            c_aids = self._card_aids
            c_layers = self._card_layers
        has_excl = bool(excl)
        has_lh = bool(layer_hint)
        has_anc = bool(anchor_adjustments)
        has_ab = bool(arch_bonuses)

        dom_top1: dict[str, tuple[float, str, float, int]] = {}
        dom_top2: dict[str, tuple[float, str, float, int]] = {}
        max_elig_logit = -1e18
        has_elig = False

        for idx, cos in enumerate(cos_scores):
            pid = c_ids[idx]
            if has_excl and pid in excl:
                continue
            did = c_dids[idx]
            dom_adj = anchor_adjustments.get(did, 0.0) if has_anc else 0.0
            if dom_adj >= 0.0:
                logit = pa * cos + pb
                if logit > max_elig_logit:
                    max_elig_logit = logit
                    has_elig = True
            adj = cos + dom_adj
            if has_ab:
                adj += arch_bonuses.get(c_aids[idx], 0.0)
            if has_lh and c_layers[idx] == layer_hint:
                adj += 0.04
            b1 = dom_top1.get(did)
            if b1 is None:
                dom_top1[did] = (adj, pid, cos, idx)
            elif adj > b1[0] or (adj == b1[0] and pid < b1[1]):
                dom_top2[did] = b1
                dom_top1[did] = (adj, pid, cos, idx)
            elif k_max >= 2:
                b2 = dom_top2.get(did)
                if b2 is None or adj > b2[0] or (adj == b2[0] and pid < b2[1]):
                    dom_top2[did] = (adj, pid, cos, idx)

        max_prob = _sigmoid(max_elig_logit) if has_elig else 0.0
        ood_fallback = max_prob < 0.35

        ranked_d1 = sorted(dom_top1.values(), key=lambda x: (-x[0], x[1]))
        if ood_fallback and ranked_d1:
            top_idx = ranked_d1[0][3]
            top_dom_adj = anchor_adjustments.get(c_dids[top_idx], 0.0)
            top_raw_cos = ranked_d1[0][2]
            # Multi-anchor OOV rescue: bounded cosine floor on both branches (prevents anti-correlated bypasses
            # while rescuing genuine technical multi-anchor OOV queries with strong domain evidence).
            if (top_dom_adj >= 0.16 and top_raw_cos >= -0.02 and top_raw_cos != 0.0) or (top_dom_adj >= 0.22 and top_raw_cos >= -0.08 and top_raw_cos != 0.0):
                ood_fallback = False
        if not ood_fallback and ranked_d1:
            # Never let a negatively-adjusted niche domain lacking domain evidence win rank #1 or leak on rescued paths
            elig_ranked = [x for x in ranked_d1 if anchor_adjustments.get(c_dids[x[3]], 0.0) >= 0.0]
            if elig_ranked:
                ranked_d1 = elig_ranked

        # Cross-domain pool: top-1 archetype per domain, plus allow 2nd archetype in winning domain
        # when k_max >= 2 and archetype ranking gap is tight (<= 0.04).
        pool: list[tuple[float, float, int]] = []
        top_dom = c_dids[ranked_d1[0][3]] if ranked_d1 else ""
        top_dom_first_adj = ranked_d1[0][0] if ranked_d1 else 0.0
        top_dom_second_eligible = False
        best_other_dom_adj = ranked_d1[1][0] if len(ranked_d1) > 1 else -1e9
        for adj, _, cos, idx in ranked_d1:
            pool.append((adj, _sigmoid(pa * cos + pb), idx))
        if k_max >= 2 and top_dom:
            b2 = dom_top2.get(top_dom)
            if b2 is not None and (top_dom_first_adj - b2[0]) <= 0.04:
                pool.append((b2[0], _sigmoid(pa * b2[2] + pb), b2[3]))
                top_dom_second_eligible = True

        selected: list[RouteCandidate] = []
        selected_indices: list[int] = []
        selected_domains: set[str] = set()
        remaining = list(pool)

        while remaining and len(selected) < k_max:
            best_i = 0
            best_mmr = -1e9
            best_gain = 1.0
            for i, (adj, prob, idx) in enumerate(remaining):
                if not selected_indices:
                    mmr = adj
                    gain = 1.0
                else:
                    cv = card_vecs[idx]
                    max_sim = max(0.0, max(_dot(cv, card_vecs[s_idx]) for s_idx in selected_indices))
                    did = self._cards[idx]["domain_id"]
                    if did in selected_domains:
                        # Allow 2nd archetype within winning domain when gap is tight & no other domain is competitive
                        if (
                            top_dom_second_eligible
                            and did == top_dom
                            and (adj - best_other_dom_adj) >= 0.06
                        ):
                            same_dom_pen = 0.04
                        else:
                            same_dom_pen = 0.25
                    else:
                        same_dom_pen = 0.0
                    redundancy = max(0.0, max_sim - 0.25)
                    mmr = mmr_lambda * adj - (1.0 - mmr_lambda) * redundancy - same_dom_pen
                    gain = max(0.0, 1.0 - max_sim - (0.04 if (same_dom_pen == 0.04 and self._arch_head is not None) else (0.15 if did in selected_domains else 0.0)))
                if mmr > best_mmr:
                    best_mmr = mmr
                    best_i = i
                    best_gain = gain
            adj, prob, idx = remaining.pop(best_i)
            meta = self._cards[idx]
            selected_indices.append(idx)
            selected_domains.add(meta["domain_id"])
            compiled, card_sha, card_bytes = self._get_compiled(meta["archetype_id"], meta["domain_id"])
            selected.append(
                RouteCandidate(
                    id=meta["id"],
                    archetype_id=meta["archetype_id"],
                    domain_id=meta["domain_id"],
                    layer=str(compiled.get("layer", meta["layer"])),
                    score=adj,
                    prob=prob,
                    mmr_gain=best_gain,
                    card_sha256=card_sha,
                    compiled_bytes=card_bytes,
                    card=compiled,
                )
            )

        return RouteResponse(
            ok=True,
            router_mode=self.router_mode,
            router_sha256=self.router_sha256,
            registry_sha256=self.registry_sha256,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            ood_fallback=ood_fallback,
            max_prob=max_prob,
            candidates=tuple(selected),
        )
