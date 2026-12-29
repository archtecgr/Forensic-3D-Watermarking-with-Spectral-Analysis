from benchmarks.run_amplitude_fidelity_sweep import _summarize_rows


def test_amplitude_sweep_summary_separates_noise_verdicts_and_fidelity():
    rows = [
        {
            "candidate": "A", "case": "exact_marked", "verdict": "MATCH",
            "embedding_rms_over_mean_edge": 0.001,
            "embedding_peak_over_mean_edge": 0.004,
            "embedding_symmetric_surface_distance_p95_over_mean_edge": 0.0008,
            "embedding_surface_area_relative_change": 0.0002,
        },
        {
            "candidate": "A", "case": "gaussian_noise_0.001_edge_trial_01",
            "verdict": "MATCH", "correlation": 0.82,
            "symmetric_surface_distance_p95_over_mean_edge": 0.001,
        },
        {
            "candidate": "A", "case": "gaussian_noise_0.001_edge_trial_02",
            "verdict": "NO MATCH", "correlation": 0.61,
            "symmetric_surface_distance_p95_over_mean_edge": 0.002,
        },
        {
            "candidate": "B", "case": "taubin_smoothing_5", "verdict": "NO MATCH",
        },
    ]

    summary = _summarize_rows(rows)

    assert summary["A"]["exact_marked_matches"] == 1
    assert summary["A"]["median_embedding_rms_over_mean_edge"] == 0.001
    assert summary["A"]["noise_by_sigma"]["0.001"]["cases"] == 2
    assert summary["A"]["noise_by_sigma"]["0.001"]["matches"] == 1
    assert summary["A"]["noise_by_sigma"]["0.001"]["no_matches"] == 1
    assert summary["A"]["noise_by_sigma"]["0.001"]["median_correlation"] == 0.715
    assert summary["B"]["taubin_5_matches"] == 0
