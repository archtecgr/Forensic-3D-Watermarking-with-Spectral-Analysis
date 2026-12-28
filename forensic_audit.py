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

CORRELATION_THRESHOLD = 0.70
ICP_SHAPE_THRESHOLD = 0.035
MAX_P95_CORRESPONDENCE_DISTANCE = 0.04
MIN_UNIQUE_COVERAGE = 0.50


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

    @property
    def match_percentage(self):
        return self.correlation * 100.0


def run_audit(suspect_path, keyfile_path, keyfile_password, num_coefficients=None,
              correlation_threshold=CORRELATION_THRESHOLD):
    if not 0.0 < float(correlation_threshold) <= 1.0:
        raise ValueError("Correlation threshold must be between 0 and 1.")

    result = AuditResult()
    result.suspect_path, result.keyfile_path = suspect_path, keyfile_path
    result.threshold = float(correlation_threshold)

    suspect_vertices, suspect_faces = load_mesh(suspect_path)
    keydata = load_dna_keyfile(keyfile_path, keyfile_password)
    original_vertices, original_faces = keydata["original_vertices"], keydata["faces"]
    result.suspect_verts, result.suspect_faces = len(suspect_vertices), len(suspect_faces)
    result.original_verts, result.original_faces = len(original_vertices), len(original_faces)
    result.num_coefficients = keydata["num_coefficients"]

    suspect_norm, _, suspect_scale = normalize_mesh(suspect_vertices)
    original_norm, _, _ = normalize_mesh(original_vertices)
    same_index_topology = (
        len(suspect_vertices) == len(original_vertices)
        and suspect_faces.shape == original_faces.shape
        and np.array_equal(suspect_faces, original_faces)
    )

    if same_index_topology:
        # Identical indexed topology gives known one-to-one correspondences.
        # Estimate the rigid transform directly; nearest-neighbour ties on
        # coincident disconnected vertices can otherwise collapse vertices.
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

        valid_correspondences += 1
        suspect_reindexed = suspect_norm[suspect_indices]
        normals = compute_vertex_normals(aligned_original, original_faces)
        displacement = np.sum((suspect_reindexed - aligned_original) * normals, axis=1)
        rms_displacement = float(np.sqrt(np.mean(displacement ** 2)))

        # Compare against the expected RMS profile, not the peak displacement.
        # The latter incorrectly rejected valid low-amplitude signals on some
        # fragmented meshes whose payload profile has a low RMS/peak ratio.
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
            result.details = (
                "Vertex correspondence is too uncertain for the current nearest-neighbour "
                "transfer method. Remeshed or heavily decimated assets require a different "
                "surface correspondence algorithm."
            )
        return result

    # Geometrically equivalent PCA orientations can permute symmetric surfaces.
    # Score the keyed signal across the candidate set to disambiguate them.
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
    else:
        result.verdict = "NO MATCH"
        result.details = (
            "The extracted signal did not meet the configured threshold. The watermark may be "
            "absent, damaged, or outside the method's validated operating range."
        )
    return result
