"""Diagnose component-localized modes and projected vertex-noise sensitivity.

This is a read-only diagnostic. It does not modify meshes, keyfiles, or the
watermarking algorithm. The variance proxy assumes independent, equal-variance
normal displacement noise at each vertex.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

import numpy as np
from scipy.sparse.csgraph import connected_components

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dna_keyfile import load_dna_keyfile
from mesh_io import load_mesh
from spectral_engine import build_cotangent_laplacian, compute_vertex_mass


def diagnose(mesh_path: str, keyfile_path: str, password: str) -> dict:
    vertices, faces = load_mesh(mesh_path)
    keydata = load_dna_keyfile(keyfile_path, password)
    if vertices.shape != keydata["original_vertices"].shape:
        raise ValueError("Mesh vertex array does not match the keyfile baseline.")
    if not np.allclose(vertices, keydata["original_vertices"], rtol=0.0, atol=1e-10):
        raise ValueError("Mesh coordinates do not match the keyfile baseline.")
    if faces.shape != keydata["faces"].shape or not np.array_equal(faces, keydata["faces"]):
        raise ValueError("Mesh indexed topology does not match the keyfile baseline.")

    vertices = keydata["original_vertices"]
    mass = keydata["vertex_mass"]
    recomputed_mass = compute_vertex_mass(vertices, faces)
    if not np.allclose(mass, recomputed_mass, rtol=1e-8, atol=1e-12):
        raise ValueError("Stored vertex masses do not match the source geometry.")
    stiffness = build_cotangent_laplacian(vertices, faces)
    component_count, labels = connected_components(
        stiffness, directed=False, return_labels=True
    )
    component_sizes = np.bincount(labels, minlength=component_count)
    component_masses = np.bincount(labels, weights=mass, minlength=component_count)

    eigenvectors = keydata["eigenvectors"]
    mode_variance = np.sum((mass[:, None] * eigenvectors) ** 2, axis=0)
    median_variance = float(np.median(mode_variance))
    mode_rows = []
    for index in range(eigenvectors.shape[1]):
        component_energy = np.bincount(
            labels,
            weights=mass * eigenvectors[:, index] ** 2,
            minlength=component_count,
        )
        dominant = int(np.argmax(component_energy))
        mode_rows.append({
            "mode": index,
            "eigenvalue": float(keydata["eigenvalues"][index]),
            "dominant_component": dominant,
            "component_vertices": int(component_sizes[dominant]),
            "component_mass": float(component_masses[dominant]),
            "dominant_component_energy_fraction": float(component_energy[dominant]),
            "projected_noise_variance_factor": float(mode_variance[index]),
            "projected_noise_sd_ratio_to_median": float(
                np.sqrt(mode_variance[index] / median_variance)
            ) if median_variance > 0 else None,
        })

    max_mass_vertex = int(np.argmax(mass))
    incident_faces = np.flatnonzero(np.any(faces == max_mass_vertex, axis=1))
    component = int(labels[max_mass_vertex])
    return {
        "diagnostic": "lumped-mass projected-noise sensitivity",
        "warning": (
            "Variance factors assume independent, equal-variance per-vertex normal noise. "
            "They are diagnostic proxies, not calibrated false-reject probabilities."
        ),
        "mesh": str(Path(mesh_path)),
        "keyfile": str(Path(keyfile_path)),
        "vertices": int(len(vertices)),
        "faces": int(len(faces)),
        "components": int(component_count),
        "max_mass_vertex": {
            "vertex_index": max_mass_vertex,
            "lumped_mass": float(mass[max_mass_vertex]),
            "component": component,
            "component_vertices": int(component_sizes[component]),
            "component_mass": float(component_masses[component]),
            "incident_face_count": int(len(incident_faces)),
        },
        "mode_noise_diagnostics": mode_rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mesh", help="Unmodified baseline OBJ mesh")
    parser.add_argument("keyfile", help="Authenticated .dna.npz keyfile")
    parser.add_argument(
        "--password-env", default="FORENSIC_KEYFILE_PASSWORD",
        help="Environment variable containing the keyfile password",
    )
    args = parser.parse_args()
    password = os.environ.get(args.password_env) or getpass.getpass("Keyfile password: ")
    print(json.dumps(diagnose(args.mesh, args.keyfile, password), indent=2))


if __name__ == "__main__":
    main()
