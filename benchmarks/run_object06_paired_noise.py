"""Paired Object 06 noise experiment using the complete run_audit path.

Each amplitude uses independently initialized RNGs with the requested seed
range, enabling seed-matched comparison with the lumped-mass benchmark.
"""
from __future__ import annotations

import argparse
import csv
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dna_keyfile import save_dna_keyfile
from forensic_audit import run_audit, CORRELATION_THRESHOLD
from mesh_io import load_mesh, save_mesh
from spectral_engine import embed_watermark


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mesh", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--amplitude", type=float, required=True)
    parser.add_argument("--seed-start", type=int, default=20261228)
    parser.add_argument("--seed-count", type=int, default=20)
    parser.add_argument("--threshold", type=float, default=CORRELATION_THRESHOLD)
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cases = out / "cases"
    cases.mkdir(exist_ok=True)
    vertices, faces = load_mesh(args.mesh)
    marked, metadata = embed_watermark(
        vertices, faces, "real-mesh-owner-20261228-object-06",
        num_coefficients=10, safety_divisor=1000.0, mass_scheme="consistent"
    )
    keyfile = out / "object_06_consistent_v3.dna.npz"
    save_dna_keyfile(str(keyfile), metadata, args.password)

    rows = []
    for seed in range(args.seed_start, args.seed_start + args.seed_count):
        rng = np.random.default_rng(seed)
        suspect = marked + rng.normal(
            0.0, args.amplitude * metadata["displacement_scale"], marked.shape
        )
        mesh_path = cases / f"object_06_noise_{args.amplitude:g}x_seed_{seed}.obj"
        save_mesh(str(mesh_path), suspect, faces)
        started = time.perf_counter()
        result = run_audit(
            str(mesh_path), str(keyfile), args.password,
            correlation_threshold=args.threshold
        )
        row = {
            "amplitude": args.amplitude,
            "seed": seed,
            "verdict": result.verdict,
            "correlation": result.correlation,
            "accepted": result.verdict == "WATERMARK MATCH",
            "icp_error": result.icp_error,
            "correspondence_p95": result.correspondence_p95,
            "unique_coverage": result.unique_coverage,
            "seconds": time.perf_counter() - started,
        }
        rows.append(row)
        with (out / "paired-noise-results.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        print(f"seed {seed}: {result.verdict} r={result.correlation:.5f}", flush=True)

    false_rejects = sum(not row["accepted"] for row in rows)
    print({
        "amplitude": args.amplitude,
        "trials": len(rows),
        "false_rejects": false_rejects,
        "min_correlation": min(row["correlation"] for row in rows),
        "median_correlation": float(np.median([row["correlation"] for row in rows])),
        "max_correlation": max(row["correlation"] for row in rows),
    })


if __name__ == "__main__":
    main()
