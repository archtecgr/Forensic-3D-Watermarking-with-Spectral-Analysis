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
    candidates = icp_align_candidates(original_norm, suspect_norm)
    result.icp_error = float(candidates[0][2])

    scored = []
    correspondence_failed = False
    signal_missing = False
    shape_candidates = 0
    tree = cKDTree(suspect_norm)

    for aligned_original, _, icp_error in candidates:
        if icp_error > ICP_SHAPE_THRESHOLD:
            continue
        shape_candidates += 1
        distances, original_to_suspect = tree.query(aligned_original, k=1)
        p95 = float(np.quantile(distances, 0.95))
        coverage = float(len(np.unique(original_to_suspect)) / max(1, len(suspect_norm)))
        if p95 > MAX_P95_CORRESPONDENCE_DISTANCE:
            correspondence_failed = True
            continue
        if coverage < MIN_UNIQUE_COVERAGE and len(suspect_norm) >= len(original_norm) * 0.5:
            correspondence_failed = True
            continue

        suspect_reindexed = suspect_norm[original_to_suspect]
        normals = compute_vertex_normals(aligned_original, original_faces)
        displacement = np.sum((suspect_reindexed - aligned_original) * normals, axis=1)
        rms_displacement = float(np.sqrt(np.mean(displacement ** 2)))
        expected = keydata["displacement_scale"] / max(suspect_scale, np.finfo(float).tiny)
        if expected <= 0 or rms_displacement < 0.15 * expected:
            signal_missing = True
            continue

        recovered = extract_watermark_payload(
            suspect_reindexed, aligned_original, original_faces, keydata["eigenvectors"],
            vertex_mass=keydata["vertex_mass"]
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
            result.details = ("The candidate could not be reliably registered within the current shape gate. "
                              "This may reflect a different object, remeshing, decimation, or substantial "
                              "processing; the result is insufficient to declare that the watermark is absent.")
        elif correspondence_failed:
            result.verdict = "INCONCLUSIVE"
            result.details = ("Vertex correspondence is too uncertain for the current nearest-neighbour "
                              "transfer method. Remeshed or heavily decimated assets require a different "
                              "surface correspondence algorithm.")
        elif signal_missing:
            result.verdict = "NO MATCH"
            result.details = "No measurable normal-displacement watermark signal was found."
        return result

    # Geometrically equivalent PCA orientations can permute symmetric surfaces.
    # Score the keyed signal across the small candidate set to disambiguate them.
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
