"""Per-run certificate authority (the proxy layer).

A fresh CA per run, signed leaf certificates per hostname, generated through the
``openssl`` command line. No system trust-store changes; the observing client trusts
the run CA via its own mechanism.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

__all__ = ["PerRunCa", "generate_ca", "issue_leaf"]


@dataclass(frozen=True)
class PerRunCa:
    """Paths to one run's certificate authority (``ca.pem`` + ``ca.key``)."""

    directory: Path
    ca_cert: Path
    ca_key: Path


def _run_openssl(args: list[str], cwd: Path) -> None:
    """Run ``openssl`` with the given args; raise ``RuntimeError`` on failure."""
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("openssl is required for runtime observation")
    try:
        subprocess.run(
            [openssl, *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"openssl failed: {exc.stderr or ''}") from exc


def generate_ca(directory: Path) -> PerRunCa:
    """Create a per-run CA (2-day self-signed cert, key mode 0600) in ``directory``."""
    _run_openssl(
        [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-keyout", "ca.key", "-out", "ca.pem",
            "-subj", "/CN=rhyax-observe-local/O=Rhyax",
        ],
        directory,
    )
    key_path = directory / "ca.key"
    key_path.chmod(0o600)
    return PerRunCa(
        directory=directory,
        ca_cert=directory / "ca.pem",
        ca_key=key_path,
    )


def issue_leaf(ca: PerRunCa, hostname: str, directory: Path) -> tuple[Path, Path]:
    """Sign a 2-day leaf certificate for ``hostname``; return ``(cert, key)`` paths."""
    _run_openssl(
        [
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "leaf.key", "-out", "leaf.csr",
            "-subj", f"/CN={hostname}",
        ],
        directory,
    )
    with tempfile.NamedTemporaryFile(
        mode="w", dir=directory, prefix="san-", suffix=".conf", delete=False
    ) as san_file:
        san_file.write(f"subjectAltName=DNS:{hostname}\n")
        san_path = Path(san_file.name)
    try:
        _run_openssl(
            [
                "x509", "-req", "-in", "leaf.csr",
                "-CA", str(ca.ca_cert), "-CAkey", str(ca.ca_key),
                "-CAcreateserial", "-days", "2", "-sha256",
                "-extfile", str(san_path), "-out", "leaf.pem",
            ],
            directory,
        )
    finally:
        san_path.unlink()
    key_path = directory / "leaf.key"
    key_path.chmod(0o600)
    return directory / "leaf.pem", key_path
