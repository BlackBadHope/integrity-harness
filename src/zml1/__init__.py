#!/usr/bin/env python3
"""Universal Zero-Dependency Pure-Python Stdlib ONNX-DAG Runtime (`ZML1`, 0 MiB VRAM).

Executes exported `.zml` MLP/DAG graphs (`Gemm`, `LayerNormalization`, `Erf`, `Add`, `Sub`,
`Mul`, `Div`, `Sigmoid`, `Softmax`, `Clip`, `Slice`, `Concat`, `Squeeze`, `Constant`) using
100% stock Python 3.12 stdlib (`array`, `json`, `math.sumprod`, `math.erf`, `struct`).
ZERO onnxruntime, ZERO numpy, ZERO torch — identical on Windows, macOS, and CPU-only Linux.
"""
from __future__ import annotations

import array
import hashlib
import json
import math
import pathlib
import struct
from typing import Any

_HAS_SUMPROD = hasattr(math, "sumprod")


def _dot(a: list[float] | tuple[float, ...], b: list[float] | tuple[float, ...]) -> float:
    if _HAS_SUMPROD:
        return math.sumprod(a, b)
    return sum(x * y for x, y in zip(a, b))


def _broadcast_bin(a: list[float], b: list[float], op: str) -> list[float]:
    la, lb = len(a), len(b)
    if la == lb:
        if op == "Add": return [x + y for x, y in zip(a, b)]
        if op == "Sub": return [x - y for x, y in zip(a, b)]
        if op == "Mul": return [x * y for x, y in zip(a, b)]
        return [x / y for x, y in zip(a, b)]
    if lb == 1:
        y = b[0]
        if op == "Add": return [x + y for x in a]
        if op == "Sub": return [x - y for x in a]
        if op == "Mul": return [x * y for x in a]
        return [x / y for x in a]
    if la == 1:
        x = a[0]
        if op == "Add": return [x + y for y in b]
        if op == "Sub": return [x - y for y in b]
        if op == "Mul": return [x * y for y in b]
        return [x / y for y in b]
    raise ValueError(f"Incompatible broadcast lengths {la} vs {lb} for {op}")


class ZmlModel:
    """Pure-Python stdlib evaluator for 1D-batch (`batch=1`) ZML1 neural graphs."""

    def __init__(self, path: pathlib.Path | str) -> None:
        self.path = pathlib.Path(path)
        raw = self.path.read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        magic, ver, meta_len = struct.unpack_from("<4sII", raw, 0)
        if magic != b"ZML1" or ver != 1:
            raise ValueError(f"Unsupported ZML1 header: {magic!r} v{ver}")
        off = 12
        self.meta: dict[str, Any] = json.loads(raw[off : off + meta_len].decode("utf-8"))
        off += meta_len

        self.tensors: dict[str, tuple[list[int], list[float]]] = {}
        for t in self.meta["tensors"]:
            dtype = t["dtype"]
            count = int(t["count"])
            nbytes = count * (4 if dtype == "f32" else 8)
            if dtype == "f32":
                arr = array.array("f")
                arr.frombytes(raw[off : off + nbytes])
                vals = list(arr)
            else:
                arr = array.array("q")
                arr.frombytes(raw[off : off + nbytes])
                vals = [float(v) for v in arr]
            off += nbytes
            self.tensors[t["name"]] = (list(t["shape"]), vals)

        # Pre-slice Gemm weight rows into tuples for C-speed math.sumprod
        self._gemm_rows: dict[str, tuple[int, int, tuple[tuple[float, ...], ...]]] = {}
        for node in self.meta["nodes"]:
            if node["op"] == "Gemm":
                w_name = node["inputs"][1]
                trans_b = int(node.get("attrs", {}).get("transB", 0))
                shape, flat = self.tensors[w_name]
                r, c = shape[0], shape[1]
                if trans_b:
                    rows = tuple(tuple(flat[i * c : (i + 1) * c]) for i in range(r))
                    self._gemm_rows[node["outputs"][0]] = (r, c, rows)
                else:
                    rows = tuple(tuple(flat[k * c + j] for k in range(r)) for j in range(c))
                    self._gemm_rows[node["outputs"][0]] = (c, r, rows)

    def run(self, input_vec: list[float] | tuple[float, ...]) -> dict[str, list[float]]:
        env: dict[str, list[float]] = {k: v for k, (_, v) in self.tensors.items()}
        env[self.meta["input_name"]] = list(input_vec)

        erf = math.erf
        exp = math.exp
        sqrt = math.sqrt

        for node in self.meta["nodes"]:
            op = node["op"]
            ins = node["inputs"]
            out = node["outputs"][0]
            attrs = node.get("attrs", {})

            if op == "Gemm":
                x = env[ins[0]]
                alpha = float(attrs.get("alpha", 1.0))
                beta = float(attrs.get("beta", 1.0))
                _, _, rows = self._gemm_rows[out]
                b = env[ins[2]] if len(ins) > 2 and ins[2] else None
                if alpha == 1.0 and beta == 1.0 and b is not None:
                    env[out] = [_dot(x, row) + b[i] for i, row in enumerate(rows)]
                elif b is not None:
                    env[out] = [alpha * _dot(x, row) + beta * b[i] for i, row in enumerate(rows)]
                else:
                    env[out] = [alpha * _dot(x, row) for row in rows]
            elif op == "LayerNormalization":
                x = env[ins[0]]
                g = env[ins[1]]
                b = env[ins[2]] if len(ins) > 2 and ins[2] else None
                eps = float(attrs.get("epsilon", 1e-5))
                n = len(x)
                mean = sum(x) / n
                var = sum((v - mean) * (v - mean) for v in x) / n
                inv_std = 1.0 / sqrt(var + eps)
                if b is not None:
                    env[out] = [(x[i] - mean) * inv_std * g[i] + b[i] for i in range(n)]
                else:
                    env[out] = [(x[i] - mean) * inv_std * g[i] for i in range(n)]
            elif op == "Erf":
                env[out] = [erf(v) for v in env[ins[0]]]
            elif op == "Sigmoid":
                env[out] = [(1.0 / (1.0 + exp(-min(v, 60.0)))) if v >= 0.0 else (exp(max(v, -60.0)) / (1.0 + exp(max(v, -60.0)))) for v in env[ins[0]]]
            elif op == "Softmax":
                x = env[ins[0]]
                m = max(x)
                ex = [exp(v - m) for v in x]
                s = sum(ex) or 1.0
                env[out] = [v / s for v in ex]
            elif op in ("Add", "Sub", "Mul", "Div"):
                env[out] = _broadcast_bin(env[ins[0]], env[ins[1]], op)
            elif op == "Clip":
                x = env[ins[0]]
                lo = env[ins[1]][0] if len(ins) > 1 and ins[1] else -1e38
                hi = env[ins[2]][0] if len(ins) > 2 and ins[2] else 1e38
                env[out] = [lo if v < lo else (hi if v > hi else v) for v in x]
            elif op == "Slice":
                x = env[ins[0]]
                starts = int(env[ins[1]][0])
                ends = int(env[ins[2]][0])
                step = int(env[ins[4]][0]) if len(ins) > 4 and ins[4] else 1
                env[out] = x[starts:ends:step]
            elif op == "Concat":
                res: list[float] = []
                for name in ins:
                    res.extend(env[name])
                env[out] = res
            elif op == "Squeeze":
                env[out] = list(env[ins[0]])
            elif op == "Constant":
                pass  # already stored in self.tensors
            else:
                raise NotImplementedError(f"Unsupported ZML1 op: {op}")

        return {name: env[name] for name in self.meta["output_names"]}


StdlibGraphModel = ZmlModel
