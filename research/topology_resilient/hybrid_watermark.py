"""Research-only hybrid spectral + spatial watermark prototype.

Candidate C combines a low-frequency FEM spectral component with a spatial
local-patch component. The patch field is projected out of the selected
spectral eigenspace in the lumped-mass inner product, providing explicit
domain separation so each channel can be measured independently.

This module is experimental, aligned/indexed-topology only, and is not part of
the production API, GUI, keyfile format, or forensic audit path.
"""
from __future__ import annotations

import hashlib
import numpy as np

from spectral_engine import (
    _validate_mesh,
    compute_average_edge_length,
    compute_spectral_basis,
    compute_vertex_mass,
    compute_vertex_normals,
    generate_watermark_payload,
)
from research.topology_resilient.local_patch import generate_local_patch_field


def _weighted_correlation(a, b, weights) -> float:
    a = np.asarray(a, dtype=np.float64).ravel()
    b = np.asarray(b, dtype=np.float64).ravel()
    w = np.asarray(weights, dtype=np.float64).ravel()
    if a.shape != b.shape or a.shape != w.shape or len(a) < 3:
        raise ValueError("Weighted correlation requires equal-length vectors.")
    total = float(np.sum(w))
    if total <= np.finfo(float).tiny:
        return 0.0
    ac = a - float(np.sum(w * a) / total)
    bc = b - float(np.sum(w * b) / total)
    denominator = float(np.sqrt(np.sum(w * ac * ac) * np.sum(w * bc * bc)))
    return float(np.sum(w * ac * bc) / denominator) if denominator > np.finfo(float).tiny else 0.0


def embed_hybrid_watermark(
    vertices,
    faces,
    secret_key: str,
    num_coefficients: int = 12,
    safety_divisor: float = 1000.0,
    anchor_count: int = 8,
) -> tuple[np.ndarray, dict]:
    """Embed orthogonal spectral and local-patch components from one key."""
    vertices, faces = _validate_mesh(vertices, faces)
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if not np.isfinite(safety_divisor) or safety_divisor < 1.0:
        raise ValueError("safety_divisor must be finite and at least 1.")

    eigenvalues, eigenvectors = compute_spectral_basis(
        vertices, faces, k=int(num_coefficients)
    )
    mass = compute_vertex_mass(vertices, faces)
    payload = generate_watermark_payload(secret_key, eigenvectors.shape[1])

    spectral_field = eigenvectors @ payload
    spectral_peak = float(np.max(np.abs(spectral_field)))
    if spectral_peak <= np.finfo(float).tiny:
        raise RuntimeError("The spectral channel has no usable displacement.")
    spectral_field = spectral_field / spectral_peak

    patch_field, patch_info = generate_local_patch_field(
        vertices, faces, secret_key, anchor_count=anchor_count
    )
    patch_field = patch_field - float(np.sum(mass * patch_field) / np.sum(mass))
    # Domain separation: remove the component of the spatial field lying in
    # the selected FEM spectral subspace, using the same mass inner product.
    patch_projection = eigenvectors.T @ (mass * patch_field)
    patch_field = patch_field - eigenvectors @ patch_projection
    patch_field = patch_field - float(np.sum(mass * patch_field) / np.sum(mass))
    patch_peak = float(np.max(np.abs(patch_field)))
    if patch_peak <= np.finfo(float).tiny:
        raise RuntimeError("The orthogonalized spatial channel has no usable variation.")
    patch_field = patch_field / patch_peak

    # Equalize the two channels' area-weighted RMS energy before combining.
    # This keeps the local channel from becoming a weak passenger signal.
    spectral_rms = float(np.sqrt(np.sum(mass * spectral_field ** 2) / np.sum(mass)))
    patch_rms = float(np.sqrt(np.sum(mass * patch_field ** 2) / np.sum(mass)))
    if spectral_rms <= np.finfo(float).tiny or patch_rms <= np.finfo(float).tiny:
        raise RuntimeError("A hybrid channel has no measurable weighted energy.")
    patch_balance = spectral_rms / patch_rms
    patch_field = patch_field * patch_balance

    combined_field = spectral_field + patch_field
    combined_peak = float(np.max(np.abs(combined_field)))
    if combined_peak <= np.finfo(float).tiny:
        raise RuntimeError("The hybrid field has no usable variation.")
    combined_field = combined_field / combined_peak

    normals = compute_vertex_normals(vertices, faces)
    average_edge = compute_average_edge_length(vertices, faces)
    amplitude = average_edge / float(safety_divisor)
    marked = vertices + normals * (combined_field * amplitude)[:, None]

    displacement = (marked - vertices)
    normal_displacement = np.einsum("ij,ij->i", displacement, normals)
    metadata = {
        "method": "hybrid_spectral_local_patch_v1",
        "secret_key_hash": hashlib.sha256(secret_key.encode("utf-8")).hexdigest(),
        "num_coefficients": int(eigenvectors.shape[1]),
        "safety_divisor": float(safety_divisor),
        "average_edge_length": average_edge,
        "amplitude": amplitude,
        "eigenvalues": eigenvalues.copy(),
        "eigenvectors": eigenvectors.copy(),
        "payload": payload.copy(),
        "vertex_mass": mass.copy(),
        "spectral_field": spectral_field.copy(),
        "patch_field": patch_field.copy(),
        "patch_balance": float(patch_balance),
        "spectral_weighted_rms": spectral_rms,
        "patch_weighted_rms_before_balance": patch_rms,
        "combined_field": combined_field.copy(),
        "patch_info": patch_info,
        "spectral_patch_inner_product": float(
            np.linalg.norm(eigenvectors.T @ (mass * patch_field))
        ),
        "original_vertices": vertices.copy(),
        "faces": faces.copy(),
        "reference_normals": normals.copy(),
        "rms_displacement": float(np.sqrt(np.mean(normal_displacement ** 2))),
        "max_displacement": float(np.max(np.abs(normal_displacement))),
    }
    return marked, metadata


def detect_hybrid_watermark(
    candidate_vertices,
    candidate_faces,
    metadata: dict,
    secret_key: str,
    correlation_threshold: float = 0.70,
) -> dict:
    """Score both channels independently and report their joint evidence.

    The first hybrid detector requires the original indexed topology and an
    aligned candidate. Different topology or pose is INCONCLUSIVE rather than
    silently forced through a nearest-neighbour mapping.
    """
    candidate_vertices, candidate_faces = _validate_mesh(candidate_vertices, candidate_faces)
    if metadata.get("method") != "hybrid_spectral_local_patch_v1":
        raise ValueError("Unsupported hybrid watermark metadata.")
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if not 0.0 < float(correlation_threshold) <= 1.0:
        raise ValueError("correlation_threshold must be in (0, 1].")

    reference_vertices = np.asarray(metadata["original_vertices"], dtype=np.float64)
    reference_faces = np.asarray(metadata["faces"], dtype=np.int64)
    if (candidate_vertices.shape != reference_vertices.shape
            or candidate_faces.shape != reference_faces.shape
            or not np.array_equal(candidate_faces, reference_faces)):
        return {
            "verdict": "INCONCLUSIVE",
            "registration_performed": False,
            "reason": "The first hybrid detector requires unchanged indexed topology and alignment.",
        }

    normals = np.asarray(metadata["reference_normals"], dtype=np.float64)
    mass = np.asarray(metadata["vertex_mass"], dtype=np.float64)
    eigenvectors = np.asarray(metadata["eigenvectors"], dtype=np.float64)
    supplied_hash = hashlib.sha256(secret_key.encode("utf-8")).hexdigest()
    payload = generate_watermark_payload(secret_key, int(metadata["num_coefficients"]))
    spectral_field = eigenvectors @ payload
    spectral_peak = float(np.max(np.abs(spectral_field)))
    spectral_field = spectral_field / max(spectral_peak, np.finfo(float).tiny)

    patch_field, _ = generate_local_patch_field(
        reference_vertices,
        reference_faces,
        secret_key,
        anchor_count=int(metadata["patch_info"]["anchor_count"]),
    )
    patch_field -= float(np.sum(mass * patch_field) / np.sum(mass))
    patch_field -= eigenvectors @ (eigenvectors.T @ (mass * patch_field))
    patch_field -= float(np.sum(mass * patch_field) / np.sum(mass))
    patch_peak = float(np.max(np.abs(patch_field)))
    patch_field /= max(patch_peak, np.finfo(float).tiny)
    spectral_rms = float(np.sqrt(np.sum(mass * spectral_field ** 2) / np.sum(mass)))
    patch_rms = float(np.sqrt(np.sum(mass * patch_field ** 2) / np.sum(mass)))
    patch_field *= spectral_rms / max(patch_rms, np.finfo(float).tiny)
    combined_field = spectral_field + patch_field
    combined_field /= max(float(np.max(np.abs(combined_field))), np.finfo(float).tiny)

    displacement = np.einsum(
        "ij,ij->i", candidate_vertices - reference_vertices, normals
    )
    recovered_spectral = eigenvectors.T @ (mass * displacement)
    spectral_score = _weighted_correlation(recovered_spectral, payload, np.ones_like(payload))
    patch_score = _weighted_correlation(displacement, patch_field, mass)
    combined_score = _weighted_correlation(displacement, combined_field, mass)
    key_matches = supplied_hash == metadata["secret_key_hash"]

    spectral_pass = spectral_score >= float(correlation_threshold)
    patch_pass = patch_score >= float(correlation_threshold)
    combined_pass = combined_score >= float(correlation_threshold)
    if not key_matches:
        verdict = "NO MATCH"
    elif combined_pass and (spectral_pass or patch_pass):
        verdict = "MATCH"
    elif spectral_pass or patch_pass or combined_pass:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "NO MATCH"

    return {
        "verdict": verdict,
        "spectral_correlation": float(spectral_score),
        "patch_correlation": float(patch_score),
        "combined_correlation": float(combined_score),
        "spectral_pass": bool(spectral_pass),
        "patch_pass": bool(patch_pass),
        "combined_pass": bool(combined_pass),
        "key_hash_matches": bool(key_matches),
        "rms_displacement": float(np.sqrt(np.mean(displacement ** 2))),
        "max_displacement": float(np.max(np.abs(displacement))),
        "registration_performed": False,
        "threshold_comparable": False,
        "threshold_note": (
            "0.70 is shown as an exploratory comparator only; the hybrid "
            "combined score has not been calibrated against the production detector."
        ),
        "reason": (
            "Research-only hybrid result. Spectral and spatial channels are "
            "reported separately; a MATCH requires the combined score and at "
            "least one component score to meet the exploratory comparator. "
            "No topology or pose registration is performed."
        ),
    }
