"""Authenticated, versioned encryption for .dna.npz forensic keyfiles.

Version 2 replaces the legacy unauthenticated XOR construction. All contents,
including the source geometry, are encrypted together with AES-256-GCM.
"""
from __future__ import annotations

import io
import os
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

FORMAT_VERSION = 2
KDF_ITERATIONS = 600_000
SALT_BYTES = 16
NONCE_BYTES = 12
AAD = b"Forensic3D-DNA-Keyfile-v2"


def _derive_key(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Use a keyfile password of at least 8 characters.")
    if len(salt) != SALT_BYTES:
        raise ValueError("Invalid keyfile salt.")
    if not 100_000 <= int(iterations) <= 2_000_000:
        raise ValueError("Unsupported key derivation work factor.")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=int(iterations))
    return kdf.derive(password.encode("utf-8"))


def _required_array(metadata, name, ndim):
    value = np.asarray(metadata[name])
    if value.ndim != ndim or value.dtype.hasobject or not np.isfinite(value).all():
        raise ValueError(f"Invalid {name} array in keyfile metadata.")
    return value


def save_dna_keyfile(filepath: str, metadata: dict, password: str) -> None:
    salt, nonce = os.urandom(SALT_BYTES), os.urandom(NONCE_BYTES)
    key = _derive_key(password, salt)
    vertices = _required_array(metadata, "original_vertices", 2).astype(np.float64, copy=False)
    faces = _required_array(metadata, "faces", 2).astype(np.int64, copy=False)
    eigenvectors = _required_array(metadata, "eigenvectors", 2).astype(np.float64, copy=False)
    eigenvalues = _required_array(metadata, "eigenvalues", 1).astype(np.float64, copy=False)
    payload = _required_array(metadata, "payload", 1).astype(np.float64, copy=False)
    if vertices.shape[1] != 3 or faces.shape[1] != 3 or eigenvectors.shape != (len(vertices), len(payload)):
        raise ValueError("Keyfile metadata arrays have inconsistent dimensions.")
    if len(eigenvalues) != len(payload) or faces.size == 0:
        raise ValueError("Keyfile metadata is incomplete.")
    config = {
        "format_version": FORMAT_VERSION,
        "secret_key_hash": str(metadata["secret_key_hash"]),
        "num_coefficients": int(metadata["num_coefficients"]),
        "safety_divisor": float(metadata["safety_divisor"]),
        "avg_edge_length": float(metadata["avg_edge_length"]),
        "displacement_scale": float(metadata["displacement_scale"]),
    }
    buffer = io.BytesIO()
    np.savez_compressed(
        buffer, config=np.frombuffer(__import__("json").dumps(config).encode("utf-8"), dtype=np.uint8),
        original_vertices=vertices, faces=faces, eigenvectors=eigenvectors,
        eigenvalues=eigenvalues, vertex_mass=_required_array(metadata, "vertex_mass", 1).astype(np.float64, copy=False), payload=payload
    )
    ciphertext = AESGCM(key).encrypt(nonce, buffer.getvalue(), AAD)
    np.savez_compressed(
        filepath, format_version=np.array([FORMAT_VERSION], dtype=np.int16),
        kdf_iterations=np.array([KDF_ITERATIONS], dtype=np.int32),
        salt=np.frombuffer(salt, dtype=np.uint8), nonce=np.frombuffer(nonce, dtype=np.uint8),
        ciphertext=np.frombuffer(ciphertext, dtype=np.uint8)
    )


def load_dna_keyfile(filepath: str, password: str) -> dict:
    try:
        with np.load(filepath, allow_pickle=False) as outer:
            version = int(outer["format_version"][0])
            if version != FORMAT_VERSION:
                raise ValueError(
                    "Unsupported or legacy keyfile format. Version 1 keyfiles used unauthenticated "
                    "encryption and must be re-created from the original unwatermarked mesh."
                )
            iterations = int(outer["kdf_iterations"][0])
            salt = outer["salt"].astype(np.uint8, copy=False).tobytes()
            nonce = outer["nonce"].astype(np.uint8, copy=False).tobytes()
            ciphertext = outer["ciphertext"].astype(np.uint8, copy=False).tobytes()
        key = _derive_key(password, salt, iterations)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD)
        with np.load(io.BytesIO(plaintext), allow_pickle=False) as inner:
            import json
            config = json.loads(inner["config"].tobytes().decode("utf-8"))
            if config.get("format_version") != FORMAT_VERSION:
                raise ValueError("Invalid keyfile metadata version.")
            result = {
                "secret_key_hash": str(config["secret_key_hash"]),
                "num_coefficients": int(config["num_coefficients"]),
                "safety_divisor": float(config["safety_divisor"]),
                "avg_edge_length": float(config["avg_edge_length"]),
                "displacement_scale": float(config["displacement_scale"]),
                "original_vertices": inner["original_vertices"].astype(np.float64, copy=True),
                "faces": inner["faces"].astype(np.int64, copy=True),
                "eigenvectors": inner["eigenvectors"].astype(np.float64, copy=True),
                "eigenvalues": inner["eigenvalues"].astype(np.float64, copy=True),
                "vertex_mass": inner["vertex_mass"].astype(np.float64, copy=True),
                "payload": inner["payload"].astype(np.float64, copy=True),
            }
        v, f = result["original_vertices"], result["faces"]
        ev, el, p = result["eigenvectors"], result["eigenvalues"], result["payload"]
        if v.ndim != 2 or v.shape[1] != 3 or f.ndim != 2 or f.shape[1] != 3:
            raise ValueError("Invalid geometry dimensions in keyfile.")
        if len(v) > 20_000_000 or len(f) > 40_000_000:
            raise ValueError("Keyfile geometry exceeds safe processing limits.")
        if f.size and (f.min() < 0 or f.max() >= len(v)):
            raise ValueError("Keyfile contains out-of-range face indices.")
        if ev.shape != (len(v), len(p)) or el.shape != p.shape or result["vertex_mass"].shape != (len(v),) or len(p) != result["num_coefficients"]:
            raise ValueError("Keyfile spectral arrays have inconsistent dimensions.")
        for name in ("original_vertices", "eigenvectors", "eigenvalues", "payload"):
            if not np.isfinite(result[name]).all():
                raise ValueError(f"Keyfile {name} contains non-finite values.")
        return result
    except ValueError:
        raise
    except Exception as exc:
        # AES-GCM raises InvalidTag for a wrong password or modified ciphertext.
        raise ValueError("Keyfile authentication failed: incorrect password or file tampering.") from exc
