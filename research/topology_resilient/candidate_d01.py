"""D0.1 operator and registration extensions kept separate from D0 baseline."""
from __future__ import annotations

import numpy as np

from research.topology_resilient.heat_descriptor import (
    _surface_mass_and_centroid,
    compare_heat_descriptors,
    pca_extremal_source_weights,
)
from research.topology_resilient.heat_method import compute_heat_distance


def compute_heat_descriptor_d01(vertices, faces, *, bandwidth_fraction=0.04,
                                 time_scale=1.0, operator="cotangent"):
    """Compute D0 descriptor with either cotangent or intrinsic-Delaunay FEM."""
    V = np.asarray(vertices, dtype=np.float64)
    F = np.asarray(faces, dtype=np.int64)
    weights = pca_extremal_source_weights(V, F, bandwidth_fraction=bandwidth_fraction)
    if operator == "cotangent":
        distance = compute_heat_distance(V, F, source_weights=weights, time_scale=time_scale)
    elif operator == "intrinsic_delaunay":
        from research.topology_resilient.intrinsic_delaunay import (
            compute_heat_distance_intrinsic_delaunay,
        )
        distance = compute_heat_distance_intrinsic_delaunay(
            V, F, source_weights=weights, time_scale=time_scale
        )
    else:
        raise ValueError("operator must be 'cotangent' or 'intrinsic_delaunay'.")
    mass, _, area = _surface_mass_and_centroid(V, F)
    field = distance / np.sqrt(area)
    centered = field - float(np.sum(mass * field) / mass.sum())
    rms = float(np.sqrt(np.sum(mass * centered**2) / mass.sum()))
    if rms <= np.finfo(float).eps:
        raise RuntimeError("heat descriptor has negligible variance.")
    return centered / rms


def compare_heat_descriptors_registered_d01(
    reference_vertices, reference_faces, reference_field,
    candidate_vertices, candidate_faces, candidate_field, *,
    sample_count=3000, seed=20261229,
    max_projection_distance_over_mean_edge=0.10,
    max_icp_iterations=12, trim_fraction=0.70, max_registration_samples=800,
    registration_method="surface_icp", retain_all_hypotheses=True,
):
    """Register candidate to reference, then compare fields independently.

    PCA returns proper-rotation sign hypotheses and ranks them using a trimmed
    symmetric nearest-vertex residual on deterministic samples. Surface ICP
    uses triangle-surface refinement. Descriptor scores never choose the pose.
    """
    from surface_correspondence import normalize_mesh_surface, surface_icp_candidates
    RV = np.asarray(reference_vertices, dtype=np.float64)
    RF = np.asarray(reference_faces, dtype=np.int64)
    CV = np.asarray(candidate_vertices, dtype=np.float64)
    CF = np.asarray(candidate_faces, dtype=np.int64)
    rnorm, _, _ = normalize_mesh_surface(RV, RF)
    cnorm, _, _ = normalize_mesh_surface(CV, CF)

    if registration_method == "surface_icp":
        hypotheses = surface_icp_candidates(
            cnorm, CF, rnorm, RF, max_iterations=max_icp_iterations,
            trim_fraction=trim_fraction, max_sample_points=max_registration_samples,
        )
    elif registration_method == "pca":
        from scipy.spatial import cKDTree
        from surface_correspondence import _area_weighted_principal_frame
        source_frame, source_gaps = _area_weighted_principal_frame(cnorm, CF)
        target_frame, target_gaps = _area_weighted_principal_frame(rnorm, RF)
        if min(float(np.min(source_gaps)), float(np.min(target_gaps))) < 1e-3:
            raise ValueError("PCA registration frame is ambiguous; no arbitrary pose tie-break is allowed.")
        source_order = np.lexsort((cnorm[:, 2], cnorm[:, 1], cnorm[:, 0]))
        target_order = np.lexsort((rnorm[:, 2], rnorm[:, 1], rnorm[:, 0]))
        source_ids = source_order[np.linspace(0, len(source_order)-1,
            min(len(source_order), max_registration_samples), dtype=np.int64)]
        target_ids = target_order[np.linspace(0, len(target_order)-1,
            min(len(target_order), max_registration_samples), dtype=np.int64)]
        target_sample = rnorm[target_ids]
        target_tree = cKDTree(target_sample)
        hypotheses = []
        for signs in ((1.,1.,1.), (1.,-1.,-1.), (-1.,1.,-1.), (-1.,-1.,1.)):
            rotation = target_frame @ np.diag(signs) @ source_frame.T
            if np.linalg.det(rotation) <= 0.0:
                continue
            aligned = cnorm @ rotation.T
            aligned_sample = aligned[source_ids]
            aligned_tree = cKDTree(aligned_sample)
            forward, _ = target_tree.query(aligned_sample, k=1)
            reverse, _ = aligned_tree.query(target_sample, k=1)
            forward = np.sort(forward)[:max(3, int(len(forward)*trim_fraction))]
            reverse = np.sort(reverse)[:max(3, int(len(reverse)*trim_fraction))]
            residual = float(0.5 * (np.mean(forward) + np.mean(reverse)))
            hypotheses.append((aligned, rotation, residual))
        hypotheses.sort(key=lambda item: item[2])
        if not hypotheses:
            raise ValueError("PCA registration produced no proper-rotation hypotheses.")
    else:
        raise ValueError("registration_method must be 'surface_icp' or 'pca'.")

    total_hypotheses = len(hypotheses)
    if not retain_all_hypotheses:
        hypotheses = hypotheses[:1]
    results = []
    for index, (aligned, rotation, residual) in enumerate(hypotheses):
        metrics = compare_heat_descriptors(
            rnorm, RF, reference_field, aligned, CF, candidate_field,
            sample_count=sample_count, seed=seed,
            max_projection_distance_over_mean_edge=max_projection_distance_over_mean_edge,
        )
        results.append({
            "hypothesis": int(index),
            "registration_residual_normalized": float(residual),
            "rotation_candidate_to_reference": np.asarray(rotation).tolist(),
            **metrics,
        })
    return {
        "registration_hypothesis_count": total_hypotheses,
        "scored_hypothesis_count": len(results),
        "registration_residual_best": min(x["registration_residual_normalized"] for x in results),
        "hypotheses": results,
        "registration_method": registration_method,
        "registration_residual_definition": (
            "trimmed symmetric nearest-vertex residual on deterministic samples"
            if registration_method == "pca" else
            "trimmed point-to-triangle residual from surface ICP"
        ),
        "selection_policy": (
            "all geometric registration hypotheses returned; no descriptor-based pose selection"
            if retain_all_hypotheses else
            "single lowest-residual geometric hypothesis scored; no descriptor-based pose selection"
        ),
    }
