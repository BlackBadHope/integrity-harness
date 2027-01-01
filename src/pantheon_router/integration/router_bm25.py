#!/usr/bin/env python3
"""M04/M08: Deterministic BM25 + Archetype + MMR Diversity Router (<2 ms CPU, 0 MiB VRAM).

Exact API contract drop-in fallback for Stage 3 Colab-trained ONNX INT8 Dual-Tower Bi-Encoder.
"""
from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import math
import pathlib
import re
import time
from typing import Any

from schemas.compiler import MAX_ARCHETYPE_BYTES, MAX_DOMAIN_BYTES, compile_profession_from_objs, load_json_checked, resolve_bank_root

_BM25_INDEX_CACHE: dict[tuple[str, str], tuple[list[dict[str, Any]], float, dict[str, float], str]] = {}

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_./:-]{2,}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "not", "all", "can", "when", "only",
})


def _tokenize(text: str) -> list[str]:
    raw = _TOKEN_RE.findall((text or "").lower())
    out: list[str] = []
    for tok in raw:
        parts = [p for p in re.split(r"[_./:-]+", tok) if len(p) >= 2]
        for p in ([tok] + parts if len(parts) > 1 else [tok]):
            if p not in _STOPWORDS and len(p) >= 2:
                out.append(p)
    return out


def _tf_vec(tokens: list[str]) -> dict[str, float]:
    c = collections.Counter(tokens)
    norm = math.sqrt(sum(v * v for v in c.values())) or 1.0
    return {k: v / norm for k, v in c.items()}


def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b.get(k, 0.0) for k, v in a.items())


@dataclasses.dataclass(frozen=True)
class RouteCandidate:
    id: str
    archetype_id: str
    domain_id: str
    layer: str
    score: float
    prob: float
    mmr_gain: float
    card_sha256: str
    compiled_bytes: int
    card: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class RouteResponse:
    ok: bool
    router_mode: str
    router_sha256: str
    registry_sha256: str
    latency_ms: float
    ood_fallback: bool
    max_prob: float
    candidates: tuple[RouteCandidate, ...]

    def to_http_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "fail_open": False,
            "router_mode": self.router_mode,
            "router_sha256": self.router_sha256,
            "registry_sha256": self.registry_sha256,
            "latency_ms": round(self.latency_ms, 3),
            "ood_fallback": self.ood_fallback,
            "max_prob": round(self.max_prob, 4),
            "cards": [
                {
                    "id": c.id,
                    "archetype_id": c.archetype_id,
                    "domain_id": c.domain_id,
                    "layer": c.layer,
                    "score": round(c.score, 4),
                    "prob": round(c.prob, 4),
                    "mmr_gain": round(c.mmr_gain, 4),
                    "card_sha256": c.card_sha256,
                    "compiled_bytes": c.compiled_bytes,
                }
                for c in self.candidates
            ],
        }


class BM25ProfessionRouter:
    """In-memory BM25 + Greedy MMR Orthogonal Selector over compiled v2 (Archetype x Domain) bank."""

    def __init__(self, bank_root: pathlib.Path | str | None = None, k1: float = 1.5, b: float = 0.75) -> None:
        self.bank_root = resolve_bank_root(bank_root)
        self.k1 = k1
        self.b = b
        self.registry_sha256 = ""
        self.router_sha256 = ""
        self._docs: list[dict[str, Any]] = []
        self._idf: dict[str, float] = {}
        self._avgdl: float = 1.0
        self._load_index()

    def _load_index(self) -> None:
        reg_path = self.bank_root / "registry.v2.json"
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        self.registry_sha256 = str(reg.get("registry_sha256") or "")
        cache_key = (str(self.bank_root), self.registry_sha256)
        cached = _BM25_INDEX_CACHE.get(cache_key)
        if cached is not None:
            self._docs, self._avgdl, self._idf, self.router_sha256 = cached
            return
        archs = {
            a["id"]: load_json_checked(self.bank_root / "archetypes" / f"{a['id']}.json", MAX_ARCHETYPE_BYTES)
            for a in reg.get("archetypes", [])
        }
        doms = {
            d["id"]: load_json_checked(self.bank_root / "domains" / f"{d['id']}.json", MAX_DOMAIN_BYTES)
            for d in reg.get("domains", [])
        }
        arch_toks_map: dict[str, list[str]] = {}
        for aid, aobj in sorted(archs.items()):
            arch_text = " ".join([
                aid,
                str(aobj.get("layer_class", "")),
                " ".join(aobj.get("cognitive_loop", [])),
                str(aobj.get("abstain_trigger", "")),
            ])
            arch_toks_map[aid] = _tokenize(arch_text)
        dom_toks_map: dict[str, list[str]] = {}
        for did, dobj in sorted(doms.items()):
            sb = dobj.get("scope_boundaries")
            if isinstance(sb, dict):
                sb_terms = [str(x) for x in sb.get("in_scope", [])]
            elif isinstance(sb, list):
                sb_terms = [str(x) for x in sb]
            else:
                sb_terms = []
            dom_text = " ".join([
                did,
                str(dobj.get("isco_code", "")),
                " ".join(sb_terms),
                " ".join(dobj.get("knife_heuristics", [])),
                " ".join(
                    f"{fm.get('symptom', '')} {fm.get('root_cause', '')} {fm.get('probe', '')}"
                    for fm in dobj.get("failure_modes", [])
                ),
            ])
            dom_toks_map[did] = _tokenize(dom_text) * 2
        df: collections.Counter[str] = collections.Counter()
        docs: list[dict[str, Any]] = []
        for aid, aobj in sorted(archs.items()):
            a_toks = arch_toks_map[aid]
            for did, dobj in sorted(doms.items()):
                card = compile_profession_from_objs(aobj, dobj)
                toks = dom_toks_map[did] + a_toks
                tf = collections.Counter(toks)
                for term in tf:
                    df[term] += 1
                docs.append({
                    "id": card["id"],
                    "archetype_id": aid,
                    "domain_id": did,
                    "layer": card["layer"],
                    "card": card,
                    "tf": tf,
                    "dl": len(toks) or 1,
                    "vec": _tf_vec(toks),
                })
        n_docs = max(1, len(docs))
        self._docs = docs
        self._avgdl = sum(d["dl"] for d in docs) / n_docs
        self._idf = {t: math.log((n_docs - freq + 0.5) / (freq + 0.5) + 1.0) for t, freq in df.items()}
        sig = f"bm25-mmr-v1:{self.registry_sha256}:{len(docs)}"
        self.router_sha256 = hashlib.sha256(sig.encode("utf-8")).hexdigest()
        _BM25_INDEX_CACHE[cache_key] = (self._docs, self._avgdl, self._idf, self.router_sha256)

    def _bm25_score(self, q_toks: list[str], doc: dict[str, Any]) -> float:
        score = 0.0
        tf = doc["tf"]
        dl = doc["dl"]
        denom_base = self.k1 * (1.0 - self.b + self.b * (dl / self._avgdl))
        for qt in set(q_toks):
            f = tf.get(qt, 0)
            if f <= 0:
                continue
            idf = self._idf.get(qt, 0.0)
            score += idf * (f * (self.k1 + 1.0)) / (f + denom_base)
        return score

    def route(
        self,
        task_text: str,
        *,
        k_max: int = 4,
        exclude_ids: list[str] | tuple[str, ...] = (),
        layer_hint: str | None = None,
        lambda_mmr: float = 0.72,
        ood_threshold: float = 0.12,
    ) -> RouteResponse:
        t0 = time.perf_counter()
        k_max = max(1, min(int(k_max), 16))
        if isinstance(exclude_ids, str):
            excluded = {exclude_ids}
        else:
            excluded = {str(x) for x in (exclude_ids or ())}
        if isinstance(lambda_mmr, bool) or not isinstance(lambda_mmr, (int, float)) or not math.isfinite(float(lambda_mmr)):
            lambda_mmr = 0.72
        else:
            lambda_mmr = max(0.0, min(1.0, float(lambda_mmr)))
        if isinstance(ood_threshold, bool) or not isinstance(ood_threshold, (int, float)) or not math.isfinite(float(ood_threshold)):
            ood_threshold = 0.12
        else:
            ood_threshold = max(0.01, min(0.99, float(ood_threshold)))
        q_toks = _tokenize(task_text)
        hint_low = layer_hint.strip().lower() if isinstance(layer_hint, str) else ""

        scored: list[tuple[dict[str, Any], float]] = []
        for d in self._docs:
            if d["id"] in excluded:
                continue
            s = self._bm25_score(q_toks, d)
            if s > 0.0 and hint_low and (hint_low in d["layer"].lower() or hint_low in d["domain_id"].lower() or hint_low in d["archetype_id"].lower()):
                s *= 1.35
            scored.append((d, s))

        if not scored:
            return RouteResponse(True, "bm25_fallback", self.router_sha256, self.registry_sha256, (time.perf_counter() - t0) * 1000.0, True, 0.0, ())

        max_raw = max(s for _, s in scored)
        if max_raw <= 1e-9:
            return RouteResponse(True, "bm25_fallback", self.router_sha256, self.registry_sha256, (time.perf_counter() - t0) * 1000.0, True, 0.0, ())

        # Calibrated sigmoid-like probability over raw BM25 relevance + relative rank
        normed: list[tuple[dict[str, Any], float, float]] = []
        for d, s in scored:
            rel = s / max_raw
            conf = 1.0 - math.exp(-s / 6.0)
            prob = max(0.0, min(0.99, rel * conf))
            normed.append((d, s, prob))
        normed.sort(key=lambda x: (-x[2], -x[1], x[0]["id"]))
        top_prob = normed[0][2]
        ood_fallback = top_prob < ood_threshold
        if ood_fallback:
            return RouteResponse(True, "bm25_fallback", self.router_sha256, self.registry_sha256, (time.perf_counter() - t0) * 1000.0, True, top_prob, ())

        # Build cross-domain MMR pool: keep top-2 archetypes per domain so 40 archetypes of 1 domain cannot crowd out other domains
        per_dom_counts: dict[str, int] = collections.defaultdict(int)
        pool: list[tuple[dict[str, Any], float, float]] = []
        for item in normed:
            if item[1] <= 0.0:
                continue
            did = item[0]["domain_id"]
            if per_dom_counts[did] < 2:
                per_dom_counts[did] += 1
                pool.append(item)
            if len(pool) >= max(k_max * 10, 64):
                break
        chosen: list[RouteCandidate] = []
        chosen_docs: list[dict[str, Any]] = []
        remaining = list(pool)

        while remaining and len(chosen) < k_max:
            seen_domains = {cd["domain_id"] for cd in chosen_docs}
            unseen_dom_idxs = [
                idx for idx, (doc, raw_s, _prob) in enumerate(remaining)
                if doc["domain_id"] not in seen_domains and raw_s > 0.0
            ]
            candidate_idxs = unseen_dom_idxs if unseen_dom_idxs else list(range(len(remaining)))
            best_idx = candidate_idxs[0]
            best_mmr = -1e9
            for idx in candidate_idxs:
                doc, raw_s, prob = remaining[idx]
                if not chosen_docs:
                    sim_pen = 0.0
                else:
                    max_cos = max(_cosine(doc["vec"], cd["vec"]) for cd in chosen_docs)
                    same_dom = doc["domain_id"] in seen_domains
                    same_arch = any(doc["archetype_id"] == cd["archetype_id"] for cd in chosen_docs)
                    sim_pen = max_cos + (0.60 if same_dom else 0.0) + (0.25 if same_arch else 0.0)
                mmr_val = lambda_mmr * prob - (1.0 - lambda_mmr) * sim_pen
                if mmr_val > best_mmr:
                    best_mmr = mmr_val
                    best_idx = idx
            doc, raw_s, prob = remaining.pop(best_idx)
            chosen_docs.append(doc)
            chosen.append(
                RouteCandidate(
                    id=doc["id"],
                    archetype_id=doc["archetype_id"],
                    domain_id=doc["domain_id"],
                    layer=doc["layer"],
                    score=raw_s,
                    prob=prob,
                    mmr_gain=max(0.0, best_mmr),
                    card_sha256=doc["card"]["card_sha256"],
                    compiled_bytes=int(doc["card"]["compiled_bytes"]),
                    card=doc["card"],
                )
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return RouteResponse(
            ok=True,
            router_mode="bm25_fallback",
            router_sha256=self.router_sha256,
            registry_sha256=self.registry_sha256,
            latency_ms=elapsed_ms,
            ood_fallback=ood_fallback,
            max_prob=top_prob,
            candidates=tuple(chosen),
        )
