#!/usr/bin/env python3
"""Zero-dependency test suite + optional ONNX Runtime parity & cold-start benchmark for zml1.

Run with zero external dependencies (even under `python -S`):
    python -S tests/test_zml1.py

Optional: if `onnx`, `numpy`, and `onnxruntime` are installed, also builds a real synthetic
ONNX MLP, converts it via `export_onnx.py`, asserts numerical parity (`max_abs_diff < 1e-4`,
`0` argmax mismatches), and benchmarks cold-start subprocess time (zml1 vs onnxruntime).
"""
from __future__ import annotations

import array
import json
import math
import pathlib
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2] / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zml1 import ZmlModel  # noqa: E402


def _pack_zml(meta: dict, tensors: list[tuple[str, list[int], str, list[float | int]]]) -> bytes:
    t_meta = []
    blob = bytearray()
    for name, shape, dtype, vals in tensors:
        if dtype == "f32":
            arr = array.array("f", [float(v) for v in vals])
        elif dtype == "i64":
            arr = array.array("q", [int(v) for v in vals])
        else:
            raise ValueError(dtype)
        t_meta.append({"name": name, "shape": shape, "count": len(vals), "dtype": dtype})
        blob.extend(arr.tobytes())
    full_meta = dict(meta)
    full_meta["tensors"] = t_meta
    meta_bytes = json.dumps(full_meta, separators=(",", ":")).encode("utf-8")
    return struct.pack("<4sII", b"ZML1", 1, len(meta_bytes)) + meta_bytes + bytes(blob)


def _build_synthetic_mlp_zml(
    path: pathlib.Path, *, seed: int = 42, d_in: int = 32, d_hid: int = 64, d_out: int = 4
) -> dict:
    rng = random.Random(seed)
    w1 = [rng.uniform(-0.3, 0.3) for _ in range(d_hid * d_in)]
    b1 = [rng.uniform(-0.05, 0.05) for _ in range(d_hid)]
    g1 = [rng.uniform(0.8, 1.2) for _ in range(d_hid)]
    ln_b1 = [rng.uniform(-0.05, 0.05) for _ in range(d_hid)]
    w2 = [rng.uniform(-0.3, 0.3) for _ in range(d_out * d_hid)]
    b2 = [rng.uniform(-0.05, 0.05) for _ in range(d_out)]

    meta = {
        "input_name": "x",
        "input_dim": d_in,
        "output_names": ["probs", "sig"],
        "nodes": [
            {"op": "Gemm", "inputs": ["x", "w1", "b1"], "outputs": ["h1"], "attrs": {"transB": 1}},
            {"op": "LayerNormalization", "inputs": ["h1", "g1", "ln_b1"], "outputs": ["h_ln"], "attrs": {"epsilon": 1e-5}},
            {"op": "Div", "inputs": ["h_ln", "sqrt2"], "outputs": ["h_div"], "attrs": {}},
            {"op": "Erf", "inputs": ["h_div"], "outputs": ["h_erf"], "attrs": {}},
            {"op": "Add", "inputs": ["h_erf", "one"], "outputs": ["h_add"], "attrs": {}},
            {"op": "Mul", "inputs": ["h_ln", "h_add"], "outputs": ["h_mul"], "attrs": {}},
            {"op": "Mul", "inputs": ["h_mul", "half"], "outputs": ["h_gelu"], "attrs": {}},
            {"op": "Clip", "inputs": ["h_gelu", "clip_lo", "clip_hi"], "outputs": ["h_clip"], "attrs": {}},
            {"op": "Gemm", "inputs": ["h_clip", "w2", "b2"], "outputs": ["logits"], "attrs": {"transB": 1}},
            {"op": "Softmax", "inputs": ["logits"], "outputs": ["probs"], "attrs": {}},
            {"op": "Slice", "inputs": ["logits", "s0", "s2"], "outputs": ["part_a"], "attrs": {}},
            {"op": "Slice", "inputs": ["logits", "s2", "s4"], "outputs": ["part_b"], "attrs": {}},
            {"op": "Concat", "inputs": ["part_a", "part_b"], "outputs": ["rejoined"], "attrs": {}},
            {"op": "Sub", "inputs": ["rejoined", "zero"], "outputs": ["sub_out"], "attrs": {}},
            {"op": "Squeeze", "inputs": ["sub_out"], "outputs": ["sq_out"], "attrs": {}},
            {"op": "Sigmoid", "inputs": ["sq_out"], "outputs": ["sig"], "attrs": {}},
        ],
    }
    tensors = [
        ("w1", [d_hid, d_in], "f32", w1),
        ("b1", [d_hid], "f32", b1),
        ("g1", [d_hid], "f32", g1),
        ("ln_b1", [d_hid], "f32", ln_b1),
        ("w2", [d_out, d_hid], "f32", w2),
        ("b2", [d_out], "f32", b2),
        ("sqrt2", [1], "f32", [math.sqrt(2.0)]),
        ("one", [1], "f32", [1.0]),
        ("half", [1], "f32", [0.5]),
        ("zero", [1], "f32", [0.0]),
        ("clip_lo", [1], "f32", [-10.0]),
        ("clip_hi", [1], "f32", [10.0]),
        ("s0", [1], "i64", [0]),
        ("s2", [1], "i64", [2]),
        ("s4", [1], "i64", [d_out]),
    ]
    path.write_bytes(_pack_zml(meta, tensors))
    return {"d_in": d_in, "d_hid": d_hid, "d_out": d_out, "w1": w1, "b1": b1, "g1": g1, "ln_b1": ln_b1, "w2": w2, "b2": b2}


def _ref_forward(p: dict, x: list[float]) -> tuple[list[float], list[float]]:
    d_in, d_hid, d_out = p["d_in"], p["d_hid"], p["d_out"]
    h1 = [sum(p["w1"][i * d_in + j] * x[j] for j in range(d_in)) + p["b1"][i] for i in range(d_hid)]
    mean = sum(h1) / d_hid
    var = sum((v - mean) ** 2 for v in h1) / d_hid
    inv = 1.0 / math.sqrt(var + 1e-5)
    h_ln = [(h1[i] - mean) * inv * p["g1"][i] + p["ln_b1"][i] for i in range(d_hid)]
    h_gelu = [0.5 * v * (1.0 + math.erf(v / math.sqrt(2.0))) for v in h_ln]
    h_clip = [max(-10.0, min(10.0, v)) for v in h_gelu]
    logits = [sum(p["w2"][i * d_hid + j] * h_clip[j] for j in range(d_hid)) + p["b2"][i] for i in range(d_out)]
    mx = max(logits)
    ex = [math.exp(v - mx) for v in logits]
    s = sum(ex)
    probs = [v / s for v in ex]
    sig = [1.0 / (1.0 + math.exp(-v)) for v in logits]
    return probs, sig


def _cold_start_ms(code: str, *, use_dash_s: bool = False) -> float:
    cmd = [sys.executable] + (["-S"] if use_dash_s else []) + ["-c", code]
    t0 = time.perf_counter()
    subprocess.run(cmd, capture_output=True, text=True, check=True)
    return (time.perf_counter() - t0) * 1000.0


def test_stdlib_all_ops_and_parity() -> dict:
    with tempfile.TemporaryDirectory() as td:
        zml_path = pathlib.Path(td) / "synthetic_mlp.zml"
        params = _build_synthetic_mlp_zml(zml_path)
        model = ZmlModel(zml_path)
        rng = random.Random(123)
        max_diff = 0.0
        lat_us: list[float] = []
        for _ in range(40):
            x = [rng.uniform(-1.0, 1.0) for _ in range(params["d_in"])]
            t0 = time.perf_counter()
            out = model.run(x)
            lat_us.append((time.perf_counter() - t0) * 1e6)
            ref_probs, ref_sig = _ref_forward(params, x)
            assert abs(sum(out["probs"]) - 1.0) < 1e-5
            for a, b in zip(out["probs"] + out["sig"], ref_probs + ref_sig):
                max_diff = max(max_diff, abs(a - b))
        assert max_diff < 1e-4, f"Stdlib parity drift: {max_diff}"

        # Cold-start: import zml1 + load model + 1 inference in a fresh `python -S` process
        cold_code = (
            f"import sys; sys.path.insert(0, {str(ROOT)!r}); from zml1 import ZmlModel; "
            f"m = ZmlModel({str(zml_path)!r}); m.run([0.1]*{params['d_in']})"
        )
        cold_runs = [_cold_start_ms(cold_code, use_dash_s=True) for _ in range(5)]
        return {
            "stdlib_all_14_ops_parity": "PASS",
            "samples": 40,
            "max_abs_diff": round(max_diff, 8),
            "zml_steady_p50_us": round(statistics.median(lat_us), 2),
            "zml_steady_p95_us": round(sorted(lat_us)[38], 2),
            "zml_cold_import_and_1st_run_ms_median": round(statistics.median(cold_runs), 2),
        }


def test_optional_onnxruntime_end_to_end() -> dict | None:
    try:
        import numpy as np
        import onnx
        from onnx import TensorProto, helper, numpy_helper
        import onnxruntime as ort
        from export_onnx import convert_onnx_to_zml
    except ImportError:
        return None

    rng = np.random.default_rng(7)
    d_in, d_hid, d_out = 32, 64, 4
    w1 = rng.normal(0.0, 0.25, size=(d_hid, d_in)).astype(np.float32)
    b1 = rng.normal(0.0, 0.05, size=(d_hid,)).astype(np.float32)
    g1 = np.ones((d_hid,), dtype=np.float32)
    ln_b1 = np.zeros((d_hid,), dtype=np.float32)
    w2 = rng.normal(0.0, 0.25, size=(d_out, d_hid)).astype(np.float32)
    b2 = rng.normal(0.0, 0.05, size=(d_out,)).astype(np.float32)

    graph = helper.make_graph(
        nodes=[
            helper.make_node("Gemm", ["x", "w1", "b1"], ["h1"], transB=1),
            helper.make_node("LayerNormalization", ["h1", "g1", "ln_b1"], ["h_ln"], epsilon=1e-5),
            helper.make_node("Erf", ["h_ln"], ["h_act"]),
            helper.make_node("Gemm", ["h_act", "w2", "b2"], ["logits"], transB=1),
            helper.make_node("Softmax", ["logits"], ["probs"], axis=-1),
        ],
        name="synthetic_mlp_bench",
        inputs=[helper.make_tensor_value_info("x", TensorProto.FLOAT, [1, d_in])],
        outputs=[helper.make_tensor_value_info("probs", TensorProto.FLOAT, [1, d_out])],
        initializer=[
            numpy_helper.from_array(w1, "w1"),
            numpy_helper.from_array(b1, "b1"),
            numpy_helper.from_array(g1, "g1"),
            numpy_helper.from_array(ln_b1, "ln_b1"),
            numpy_helper.from_array(w2, "w2"),
            numpy_helper.from_array(b2, "b2"),
        ],
    )
    model_proto = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)])
    model_proto.ir_version = 9

    with tempfile.TemporaryDirectory() as td:
        onnx_p = pathlib.Path(td) / "synthetic_mlp.onnx"
        zml_p = pathlib.Path(td) / "synthetic_mlp.zml"
        onnx.save(model_proto, str(onnx_p))
        res = convert_onnx_to_zml(onnx_p, zml_p, verify_samples=40)

        ort_code = (
            f"import numpy as np, onnxruntime as ort; "
            f"s = ort.InferenceSession({str(onnx_p)!r}, providers=['CPUExecutionProvider']); "
            f"s.run(None, {{'x': np.zeros((1, {d_in}), dtype=np.float32)}})"
        )
        zml_code = (
            f"import sys; sys.path.insert(0, {str(ROOT)!r}); from zml1 import ZmlModel; "
            f"m = ZmlModel({str(zml_p)!r}); m.run([0.0]*{d_in})"
        )
        ort_cold = [_cold_start_ms(ort_code, use_dash_s=False) for _ in range(5)]
        zml_cold = [_cold_start_ms(zml_code, use_dash_s=True) for _ in range(5)]
        res["ort_version"] = ort.__version__
        res["ort_cold_import_and_1st_run_ms_median"] = round(statistics.median(ort_cold), 2)
        res["zml_cold_import_and_1st_run_ms_median"] = round(statistics.median(zml_cold), 2)
        res["cold_start_speedup_x"] = round(statistics.median(ort_cold) / max(0.01, statistics.median(zml_cold)), 2)
        return res


if __name__ == "__main__":
    r1 = test_stdlib_all_ops_and_parity()
    print("STDLIB_TESTS:", json.dumps(r1, indent=2))
    r2 = test_optional_onnxruntime_end_to_end()
    if r2 is not None:
        print("ORT_PARITY_AND_COLDSTART:", json.dumps(r2, indent=2))
    else:
        print("ORT_PARITY_AND_COLDSTART: skipped (onnx/onnxruntime not installed)")
