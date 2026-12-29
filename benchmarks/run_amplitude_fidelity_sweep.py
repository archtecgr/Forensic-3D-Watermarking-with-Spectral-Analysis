"""Run the six-process A/B/C watermark-amplitude fidelity sweep.

The same meshes, random seed, and transformation suite are used at each
amplitude divisor. Each candidate/divisor pair runs in a fresh Python process
to limit native allocator accumulation.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from statistics import median


def _median(values):
    clean = [float(value) for value in values if isinstance(value, (int, float))
             and math.isfinite(float(value))]
    return median(clean) if clean else None


def _summarize_rows(rows):
    summary = {}
    for method in ("A", "B", "C"):
        method_rows = [row for row in rows if row.get("candidate") == method]
        exact = [row for row in method_rows if row.get("case") == "exact_marked"]
        embedding = [row for row in exact]
        noise = {}
        for row in method_rows:
            match = re.match(r"gaussian_noise_([0-9.]+)_edge_trial_", str(row.get("case", "")))
            if not match:
                continue
            sigma = match.group(1)
            noise.setdefault(sigma, []).append(row)
        noise_summary = {}
        for sigma, cases in sorted(noise.items(), key=lambda item: float(item[0])):
            noise_summary[sigma] = {
                "cases": len(cases),
                "matches": sum(row.get("verdict") == "MATCH" for row in cases),
                "no_matches": sum(row.get("verdict") == "NO MATCH" for row in cases),
                "inconclusive": sum(row.get("verdict") == "INCONCLUSIVE" for row in cases),
                "errors": sum(row.get("verdict") == "ERROR" for row in cases),
                "median_correlation": _median(row.get("correlation") for row in cases),
                "median_surface_distance_p95_over_mean_edge": _median(
                    row.get("symmetric_surface_distance_p95_over_mean_edge")
                    for row in cases
                ),
            }
        summary[method] = {
            "exact_marked_cases": len(exact),
            "exact_marked_matches": sum(row.get("verdict") == "MATCH" for row in exact),
            "exact_marked_nonmatches": sum(row.get("verdict") == "NO MATCH" for row in exact),
            "exact_marked_errors": sum(row.get("verdict") == "ERROR" for row in exact),
            "median_embedding_rms_over_mean_edge": _median(
                row.get("embedding_rms_over_mean_edge") for row in embedding
            ),
            "median_embedding_peak_over_mean_edge": _median(
                row.get("embedding_peak_over_mean_edge") for row in embedding
            ),
            "median_embedding_surface_distance_p95_over_mean_edge": _median(
                row.get("embedding_symmetric_surface_distance_p95_over_mean_edge")
                for row in embedding
            ),
            "median_embedding_surface_area_relative_change": _median(
                row.get("embedding_surface_area_relative_change") for row in embedding
            ),
            "noise_by_sigma": noise_summary,
            "taubin_5_matches": sum(
                row.get("verdict") == "MATCH" and row.get("case") == "taubin_smoothing_5"
                for row in method_rows
            ),
            "decimation_matches": sum(
                row.get("verdict") == "MATCH"
                and str(row.get("case", "")).startswith("cluster_decimation_")
                for row in method_rows
            ),
        }
    return summary


def run_sweep(input_dir, output_dir, objects, noise_repeats, seed, methods, divisors):
    input_dir = Path(input_dir).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    missing = [input_dir / ("object_%02d.obj" % object_id) for object_id in objects
               if not (input_dir / ("object_%02d.obj" % object_id)).is_file()]
    if missing:
        raise FileNotFoundError("Missing input meshes: " + ", ".join(map(str, missing)))

    runner = Path(__file__).with_name("run_research_candidates.py")
    all_rows = []
    runs = []
    for divisor in divisors:
        for method in methods:
            run_name = "%s-divisor-%g" % (method, divisor)
            run_dir = output_dir / run_name
            command = [
                sys.executable, str(runner),
                "--input-dir", str(input_dir),
                "--out", str(run_dir),
                "--objects", ",".join(map(str, objects)),
                "--noise-repeats", str(noise_repeats),
                "--seed", str(seed),
                "--methods", method,
                "--safety-divisor", str(divisor),
            ]
            completed = subprocess.run(command, capture_output=True, text=True)
            (run_dir / "runner.stdout.log").write_text(completed.stdout, encoding="utf-8")
            (run_dir / "runner.stderr.log").write_text(completed.stderr, encoding="utf-8")
            result_path = run_dir / "candidate-benchmark.json"
            if not result_path.is_file():
                raise RuntimeError(
                    "%s produced no candidate-benchmark.json (exit %d). See %s"
                    % (run_name, completed.returncode, run_dir)
                )
            payload = json.loads(result_path.read_text(encoding="utf-8"))
            rows = payload.get("rows_data", [])
            for row in rows:
                row["sweep_run"] = run_name
            all_rows.extend(rows)
            run_record = {
                "run": run_name,
                "method": method,
                "safety_divisor": divisor,
                "return_code": completed.returncode,
                "rows": len(rows),
                "completed_objects": payload.get("completed_objects"),
                "failed_objects": payload.get("failed_objects"),
                "output_dir": str(run_dir),
            }
            runs.append(run_record)
            print(
                "%s: %d rows; %s completed objects; exit %d"
                % (run_name, len(rows), payload.get("completed_objects"), completed.returncode),
                flush=True,
            )
            if completed.returncode != 0 or payload.get("failed_objects", 0):
                raise RuntimeError(
                    "%s failed; inspect %s/runner.stderr.log" % (run_name, run_dir)
                )

    if all_rows:
        fields = list(dict.fromkeys(key for row in all_rows for key in row))
        with (output_dir / "amplitude-fidelity-sweep.csv").open(
            "w", newline="", encoding="utf-8"
        ) as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(all_rows)

    report = {
        "benchmark": "research_candidate_amplitude_geometric_fidelity_sweep",
        "objects": objects,
        "methods": methods,
        "safety_divisors": divisors,
        "noise_repeats_per_sigma": noise_repeats,
        "seed": seed,
        "threshold": 0.70,
        "threshold_note": (
            "Exploratory comparator only; not calibrated for Candidates B or C."
        ),
        "run_count": len(runs),
        "total_rows": len(all_rows),
        "runs": runs,
        "summary_by_divisor_and_candidate": {
            "%g" % divisor: _summarize_rows([
                row for row in all_rows
                if row.get("sweep_run", "").endswith("divisor-%g" % divisor)
            ])
            for divisor in divisors
        },
        "rows_data": all_rows,
    }
    (output_dir / "amplitude-fidelity-sweep.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--objects", default="3,5,10")
    parser.add_argument("--noise-repeats", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261229)
    parser.add_argument("--methods", default="A,B,C")
    parser.add_argument("--divisors", default="1000,250")
    args = parser.parse_args()
    objects = [int(value) for value in args.objects.split(",") if value.strip()]
    methods = [value.strip().upper() for value in args.methods.split(",") if value.strip()]
    divisors = [float(value) for value in args.divisors.split(",") if value.strip()]
    if not objects or any(value < 1 or value > 11 for value in objects):
        parser.error("--objects must contain IDs between 1 and 11")
    if not methods or any(value not in ("A", "B", "C") for value in methods):
        parser.error("--methods must contain values from A,B,C")
    if len(set(methods)) != len(methods):
        parser.error("--methods cannot contain duplicates")
    if not divisors or any(not math.isfinite(value) or value < 1 for value in divisors):
        parser.error("--divisors must be finite values of at least 1")
    if len(set(divisors)) != len(divisors):
        parser.error("--divisors cannot contain duplicates")
    if not 1 <= args.noise_repeats <= 100:
        parser.error("--noise-repeats must be between 1 and 100")
    report = run_sweep(
        args.input_dir, args.out, objects, args.noise_repeats, args.seed, methods, divisors
    )
    print(json.dumps({
        "run_count": report["run_count"],
        "total_rows": report["total_rows"],
        "output": str(Path(args.out).resolve()),
    }, indent=2))


if __name__ == "__main__":
    main()
