"""Forensic watermark audit pipeline.

A positive result is evidence of a matching embedded signal, not a legal
determination or mathematical proof of ownership. Operating thresholds require
validation on representative positive and negative control datasets.
"""
from __future__ import annotations

import numpy as np
from scipy.spatial import cKDTree

from spectral_engine import extract_watermark_payload, compute_vertex_normals
from icp_alignment import icp_align_candidates, compute_correlation, normalize_mesh
from mesh_io import load_mesh
from dna_keyfile import load_dna_keyfile
from surface_correspondence import (bidirectional_surface_correspondence, normalize_mesh_surface, surface_icp_candidates)

CORRELATION_THRESHOLD = 0.70
ICP_SHAPE_THRESHOLD = 0.035
MAX_P95_CORRESPONDENCE_DISTANCE = 0.04
MIN_UNIQUE_COVERAGE = 0.50
MIN_SURFACE_OVERLAP = 0.60
MIN_REVERSE_SURFACE_COVERAGE = 0.80
SURFACE_CONFIDENCE_SCALE = 0.01


class AuditResult:
    def __init__(self):
        self.suspect_path = ""
        self.keyfile_path = ""
        self.correlation = 0.0
        self.threshold = CORRELATION_THRESHOLD
        self.verdict = "INCONCLUSIVE"
        self.icp_error = 0.0
        self.suspect_verts = 0
        self.suspect_faces = 0
        self.original_verts = 0
        self.original_faces = 0
        self.num_coefficients = 0
        self.details = ""
        self.correspondence_p95 = 0.0
        self.unique_coverage = 0.0
        self.rms_displacement = 0.0
        self.reference_surface_coverage = 0.0
        self.candidate_surface_coverage = 0.0
        self.correspondence_method = "vertex"
        self.correspondence_approximate = False


def _surface_weighted_projection(displacement, confidence, keydata):
    """Project confidence-weighted displacement with the keyfile's mass scheme."""
    if keydata.get("mass_projected_basis") is not None:
        projected_basis = np.asarray(keydata["mass_projected_basis"], dtype=np.float64)
        return projected_basis.T @ (confidence * displacement)
    mass = np.asarray(keydata["vertex_mass"], dtype=np.float64)
    eigenvectors = np.asarray(keydata["eigenvectors"], dtype=np.float64)
    return eigenvectors.T @ (mass * confidence * displacement)


def run_audit(suspect_path, keyfile_path, keyfile_password, num_coefficients=None,
              correlation_threshold=CORRELATION_THRESHOLD,
              correspondence_method="vertex"):
    if not 0.0 < float(correlation_threshold) <= 1.0:
        raise ValueError("Correlation threshold must be between 0 and 1.")
    if correspondence_method not in {"vertex", "surface"}:
        raise ValueError("correspondence_method must be 'vertex' or 'surface'.")

    result = AuditResult()
    result.suspect_path, result.keyfile_path = suspect_path, keyfile_path
    result.threshold = float(correlation_threshold)
    result.correspondence_method = correspondence_method

    suspect_vertices, suspect_faces = load_mesh(suspect_path)
    keydata = load_dna_keyfile(keyfile_path, keyfile_password)
    original_vertices, original_faces = keydata["original_vertices"], keydata["faces"]
    result.suspect_verts, result.suspect_faces = len(suspect_vertices), len(suspect_faces)
    result.original_verts, result.original_faces = len(original_vertices), len(original_faces)
    result.num_coefficients = keydata["num_coefficients"]

    if correspondence_method == "surface":
        suspect_norm, _, suspect_scale = normalize_mesh_surface(suspect_vertices, suspect_faces)
        original_norm, _, _ = normalize_mesh_surface(original_vertices, original_faces)
    else:
        suspect_norm, _, suspect_scale = normalize_mesh(suspect_vertices)
        original_norm, _, _ = normalize_mesh(original_vertices)
    same_index_topology = (
        len(suspect_vertices) == len(original_vertices)
        and suspect_faces.shape == original_faces.shape
        and np.array_equal(suspect_faces, original_faces)
    )

    if same_index_topology:
        source_center = np.mean(original_norm, axis=0)
        target_center = np.mean(suspect_norm, axis=0)
        u, _, vt = np.linalg.svd(
            (original_norm - source_center).T @ (suspect_norm - target_center)
        )
        rotation = vt.T @ u.T
        if np.linalg.det(rotation) < 0:
            vt[-1, :] *= -1
            rotation = vt.T @ u.T
        translation = target_center - rotation @ source_center
        aligned = original_norm @ rotation.T + translation
        fit_error = float(np.mean(np.linalg.norm(suspect_norm - aligned, axis=1)))
        candidates = [(aligned, rotation, fit_error)]
    else:
        if correspondence_method == "surface":
            candidates = surface_icp_candidates(
                original_norm, original_faces, suspect_norm, suspect_faces
            )
            best_surface_error = float(candidates[0][2])
            candidates = [
                candidate for candidate in candidates
                if float(candidate[2]) <= best_surface_error + 0.001
            ]
        else:
            candidates = icp_align_candidates(original_norm, suspect_norm)

    result.icp_error = float(candidates[0][2])
    scored = []
    correspondence_failed = False
    signal_missing = False
    shape_candidates = 0
    valid_correspondences = 0
    tree = cKDTree(suspect_norm)

    for aligned_original, _, icp_error in candidates:
        if icp_error > ICP_SHAPE_THRESHOLD:
            continue
        shape_candidates += 1

        if correspondence_method == "surface":
            try:
                surface = bidirectional_surface_correspondence(
                    aligned_original, original_faces, suspect_norm, suspect_faces
                )
            except (ImportError, RuntimeError, ValueError) as exc:
                result.verdict = "INCONCLUSIVE"
                result.details = f"Surface correspondence could not be computed: {exc}"
                return result

            distances = surface["reference_distances"]
            reverse_distances = surface["reverse_distances"]
            result.correspondence_approximate = (
                result.correspondence_approximate or bool(surface["approximate"])
            )
            reference_mask = distances <= MAX_P95_CORRESPONDENCE_DISTANCE
            reference_coverage = float(np.mean(reference_mask))
            candidate_coverage = float(np.mean(
                reverse_distances <= MAX_P95_CORRESPONDENCE_DISTANCE
            ))
            result.reference_surface_coverage = max(
                result.reference_surface_coverage, reference_coverage
            )
            result.candidate_surface_coverage = max(
                result.candidate_surface_coverage, candidate_coverage
            )
            if (reference_coverage < MIN_SURFACE_OVERLAP
                    or candidate_coverage < MIN_REVERSE_SURFACE_COVERAGE):
                correspondence_failed = True
                continue

            valid_distances = distances[reference_mask]
            p95 = float(np.quantile(valid_distances, 0.95))
            confidence = np.exp(
                -np.square(distances / SURFACE_CONFIDENCE_SCALE)
            ) * reference_mask.astype(np.float64)
            projected = surface["projected_reference"]
            normals = compute_vertex_normals(aligned_original, original_faces)
            displacement = np.sum((projected - aligned_original) * normals, axis=1)
            confidence_sum = float(np.sum(confidence))
            if confidence_sum <= np.finfo(float).tiny:
                correspondence_failed = True
                continue
            rms_displacement = float(np.sqrt(
                np.sum(confidence * displacement ** 2) / confidence_sum
            ))
            coverage = min(reference_coverage, candidate_coverage)
            suspect_reindexed = None
        else:
            if same_index_topology:
                suspect_indices = np.arange(len(aligned_original), dtype=np.int64)
                distances = np.linalg.norm(suspect_norm - aligned_original, axis=1)
            else:
                distances, suspect_indices = tree.query(aligned_original, k=1)
            p95 = float(np.quantile(distances, 0.95))
            coverage = float(len(np.unique(suspect_indices)) / max(1, len(suspect_norm)))
            if p95 > MAX_P95_CORRESPONDENCE_DISTANCE:
                correspondence_failed = True
                continue
            if coverage < MIN_UNIQUE_COVERAGE and len(suspect_norm) >= len(original_norm) * 0.5:
                correspondence_failed = True
                continue
            suspect_reindexed = suspect_norm[suspect_indices]
            normals = compute_vertex_normals(aligned_original, original_faces)
            displacement = np.sum((suspect_reindexed - aligned_original) * normals, axis=1)
            rms_displacement = float(np.sqrt(np.mean(displacement ** 2)))

        valid_correspondences += 1
        expected_scale = keydata["displacement_scale"] / max(
            suspect_scale, np.finfo(float).tiny
        )
        expected_profile = keydata["eigenvectors"] @ keydata["payload"]
        expected_peak = float(np.max(np.abs(expected_profile)))
        expected_rms = float(
            np.sqrt(np.mean((expected_profile / max(expected_peak, np.finfo(float).tiny)) ** 2))
            * expected_scale
        )
        if expected_rms <= 0 or rms_displacement < 0.10 * expected_rms:
            signal_missing = True
            continue

        if correspondence_method == "surface":
            recovered = _surface_weighted_projection(displacement, confidence, keydata)
        else:
            recovered = extract_watermark_payload(
                suspect_reindexed, aligned_original, original_faces,
                keydata["eigenvectors"], vertex_mass=keydata["vertex_mass"],
                mass_projected_basis=keydata.get("mass_projected_basis")
            )
        correlation = compute_correlation(recovered, keydata["payload"])
        scored.append({
            "correlation": correlation,
            "icp_error": float(icp_error),
            "p95": p95,
            "coverage": coverage,
            "rms_displacement": rms_displacement,
            "reference_coverage": result.reference_surface_coverage,
            "candidate_coverage": result.candidate_surface_coverage,
        })

    if not scored:
        if shape_candidates == 0:
            result.verdict = "INCONCLUSIVE"
            result.details = (
                "The candidate could not be reliably registered within the current shape gate. "
                "This may reflect a different object, remeshing, decimation, or substantial "
                "processing; the result is insufficient to declare that the watermark is absent."
            )
        elif signal_missing and valid_correspondences > 0:
            result.verdict = "NO MATCH"
            result.details = "No measurable normal-displacement watermark signal was found."
        elif correspondence_failed:
            result.verdict = "INCONCLUSIVE"
            if correspondence_method == "surface":
                result.details = (
                    "Bidirectional surface overlap or correspondence confidence was below the "
                    "predefined quality gates. The candidate is inconclusive, not a negative match."
                )
            else:
                result.details = (
                    "Vertex correspondence is too uncertain for the current nearest-neighbour "
                    "transfer method. Remeshed or heavily decimated assets require a different "
                    "surface correspondence algorithm."
                )
        return result

    best = max(scored, key=lambda item: item["correlation"])
    result.correlation = best["correlation"]
    result.icp_error = best["icp_error"]
    result.correspondence_p95 = best["p95"]
    result.unique_coverage = best["coverage"]
    result.rms_displacement = best["rms_displacement"]
    if result.correlation >= result.threshold:
        result.verdict = "WATERMARK MATCH"
        result.details = (
            "The extracted signal exceeds the configured correlation threshold and is consistent "
            "with the payload in this keyfile. Treat this as technical evidence only, not proof "
            "of legal ownership or an independently validated forensic conclusion."
        )
        if result.correspondence_method == "surface" and result.correspondence_approximate:
            result.details += (
                " Large-mesh correspondence used a bounded 64-triangle local search; "
                "the result remains an experimental engineering observation."
            )
    else:
        result.verdict = "NO MATCH"
        result.details = (
            "The extracted signal did not meet the configured threshold. The watermark may be "
            "absent, damaged, or outside the method's validated operating range."
        )
    return result
