import json

import numpy as np

from generate_test_mesh import generate_sphere
from benchmarks import run_research_candidates as benchmark
from benchmarks.run_research_candidates import (
    METHODS,
    THRESHOLD,
    _cluster_decimate,
    _transform_cases,
    _write_outputs,
)


def test_research_candidate_benchmark_transform_suite_is_deterministic():
    vertices, faces = generate_sphere(radius=1.0, segments=12, rings=7)
    first = list(_transform_cases(vertices, faces, seed=1234, noise_repeats=1))
    second = list(_transform_cases(vertices, faces, seed=1234, noise_repeats=1))

    assert [item[0] for item in first] == [item[0] for item in second]
    assert len(first) == 9
    for (name_a, va, fa, category_a), (name_b, vb, fb, category_b) in zip(first, second):
        assert name_a == name_b
        assert category_a == category_b
        assert va.shape == vb.shape
        assert fa.shape == fb.shape
        assert np.array_equal(va, vb)
        assert np.array_equal(fa, fb)


def test_research_candidate_benchmark_cluster_decimation_produces_valid_mesh():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    reduced_v, reduced_f = _cluster_decimate(vertices, faces, 0.50)

    assert len(reduced_v) < len(vertices)
    assert len(reduced_f) > 0
    assert reduced_f.min() >= 0
    assert reduced_f.max() < len(reduced_v)
    assert np.isfinite(reduced_v).all()


def test_research_candidate_benchmark_writes_machine_readable_summary(tmp_path):
    rows = [{
        "object_id": 3,
        "candidate": "A",
        "case": "exact_marked",
        "category": "positive",
        "verdict": "MATCH",
        "correlation": 0.99,
    }]
    summaries = [{
        "object_id": 3,
        "source": "object_03.obj",
        "status": "completed",
        "cases": 1,
        "errors": 0,
    }]
    _write_outputs(tmp_path, rows, summaries)

    payload = json.loads((tmp_path / "candidate-benchmark.json").read_text())
    assert payload["threshold"] == THRESHOLD
    assert payload["methods"] == list(METHODS)
    assert payload["rows"] == 1
    assert payload["counts_by_candidate"]["A"]["MATCH"] == 1
    assert payload["evaluation_metrics"]["A"]["exact_positive_cases"] == 1
    assert payload["evaluation_metrics"]["A"]["exact_positive_false_rejects"] == 0
    assert payload["evaluation_metrics"]["A"]["negative_control_false_accepts"] == 0
    assert (tmp_path / "candidate-benchmark.csv").exists()



def test_research_candidate_benchmark_handles_platforms_without_resource(monkeypatch):
    monkeypatch.setattr(benchmark, "resource", None)
    assert benchmark._rss_high_water_mib() is None




def test_candidate_benchmark_forwards_safety_divisor_to_each_embedding(monkeypatch):
    captured = {}

    def fake_embed(vertices, faces, key, safety_divisor=1000.0):
        captured["safety_divisor"] = safety_divisor
        return np.asarray(vertices).copy(), {"ok": True}

    monkeypatch.setattr(benchmark, "embed_intrinsic_field", fake_embed)
    monkeypatch.setattr(benchmark, "embed_local_patch_signature", fake_embed)
    monkeypatch.setattr(benchmark, "embed_hybrid_watermark", fake_embed)
    vertices, faces = generate_sphere(radius=1.0, segments=8, rings=5)

    for method in METHODS:
        _, metadata, _ = benchmark._embed(
            method, vertices, faces, "test-key", safety_divisor=250.0
        )
        assert metadata == {"ok": True}
        assert captured["safety_divisor"] == 250.0


def test_candidate_benchmark_reports_embedding_and_surface_fidelity():
    vertices, faces = generate_sphere(radius=1.0, segments=12, rings=7)
    marked = vertices * 1.001
    metrics = benchmark._combined_distortion(
        vertices, faces, marked, marked, faces, sample_count=1200, seed=31
    )

    assert metrics["embedding_rms_normal_displacement"] is not None
    assert metrics["embedding_symmetric_surface_distance_rms"] > 0.0
    assert metrics["embedding_surface_area_relative_change"] > 0.0
    assert metrics["symmetric_surface_distance_rms"] < 1e-12
    assert metrics["rms_vertex_displacement"] == 0.0
    assert metrics["embedding_reference_mesh_validity"]["watertight"] is True
