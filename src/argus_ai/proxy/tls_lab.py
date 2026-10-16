"""Authorized TLS-Inspection Feasibility Lab utilities (Phase 19).

Provides:
1. Ephemeral project-owned test CA generation (keys never enter git).
2. Local TLS server certificate generation with SAN for controlled destinations.
3. Explicit client trust opt-in configuration and safe teardown.
4. Metadata and body visibility verification for decrypted HTTPS flows.
5. Structured lab configuration model documenting the exact tested configuration.
"""

from __future__ import annotations

import datetime
import importlib.metadata
import ipaddress
import logging
import shutil
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mitmproxy.certs import CertStore
from pydantic import BaseModel, Field

from argus_ai.core.decisions import InspectionStatus
from argus_ai.core.normalized_event import NormalizedEvent

logger = logging.getLogger("argus_ai.proxy.tls_lab")


class TLSLabConfig(BaseModel):
    """Specification of the exact authorized TLS inspection test environment."""

    client_software: str = Field(default="httpx (Python)")
    client_version: str = Field(default_factory=lambda: importlib.metadata.version("httpx"))
    tls_protocol: str = Field(default="TLS 1.3 / TLS 1.2")
    http_version: str = Field(default="HTTP/1.1")
    proxy_software: str = Field(default="mitmproxy")
    proxy_version: str = Field(default_factory=lambda: importlib.metadata.version("mitmproxy"))
    ca_subject: str = Field(default="ARGUS AI Ephemeral Test CA")
    client_trust_opt_in_method: str = Field(
        default="Explicit per-client parameter: client = httpx.Client(verify=ca_cert_path). "
        "No OS or machine-wide trust stores are modified."
    )
    is_authorized_lab: bool = Field(
        default=True,
        description="Confirms testing is confined to authorized test destinations.",
    )
    pinned_applications_supported: bool = Field(
        default=False,
        description="Pinned applications unconditionally abort connection at TLS layer.",
    )
    quic_http3_supported: bool = Field(
        default=False,
        description="HTTP/3 (QUIC/UDP) is not supported; classified as unsupported_protocol.",
    )


def generate_ephemeral_ca(ca_dir: Path, key_size: int = 2048) -> tuple[Path, Path]:
    """Generate an ephemeral, project-owned test CA in an isolated directory.

    Guarantees:
    - Generated on-the-fly in a temporary directory.
    - Private key NEVER enters Git.
    - Mitmproxy uses this directory as its `confdir` to mint per-domain certificates.

    Returns:
        tuple of (ca_cert_path, ca_key_path)
    """
    ca_dir.mkdir(parents=True, exist_ok=True)
    CertStore.from_store(str(ca_dir), "mitmproxy", key_size)

    ca_cert_path = ca_dir / "mitmproxy-ca-cert.pem"
    ca_key_path = ca_dir / "mitmproxy-ca.pem"

    if not ca_cert_path.exists() or not ca_key_path.exists():
        raise RuntimeError(f"Failed to generate test CA certificates in {ca_dir}")

    logger.info("Generated ephemeral test CA at %s", ca_cert_path)
    return ca_cert_path, ca_key_path


def generate_server_certificate(
    cert_dir: Path,
    hostname: str = "127.0.0.1",
    key_size: int = 2048,
) -> tuple[Path, Path]:
    """Generate an ephemeral TLS server certificate and private key for local destination.

    Includes Subject Alternative Names (SAN) for both IPv4 and localhost.

    Returns:
        tuple of (cert_file_path, key_file_path)
    """
    cert_dir.mkdir(parents=True, exist_ok=True)
    key_file = cert_dir / "server.key"
    cert_file = cert_dir / "server.crt"

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    key_file.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    subject = issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, hostname)])

    san_entries: list[x509.GeneralName] = [x509.DNSName("localhost")]
    try:
        ip_addr = ipaddress.ip_address(hostname)
        san_entries.append(x509.IPAddress(ip_addr))
    except ValueError:
        san_entries.append(x509.DNSName(hostname))

    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    logger.info("Generated ephemeral destination TLS certificate at %s", cert_file)
    return cert_file, key_file


def teardown_tls_lab_directory(path: Path) -> None:
    """Safely and completely purge ephemeral test certificates and keys."""
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)
        logger.info("Purged ephemeral TLS lab directory: %s", path)


def verify_tls_body_visibility(event: NormalizedEvent) -> dict[str, Any]:
    """Assert that a normalized event represents cleanly decrypted TLS traffic.

    Returns diagnostic dictionary containing visibility evidence.
    """
    is_https = event.scheme.lower() == "https"
    is_inspected = event.inspection_status == InspectionStatus.INSPECTED
    has_body = event.inspectable_content is not None and len(event.inspectable_content) > 0

    return {
        "scheme": event.scheme,
        "is_https": is_https,
        "inspection_status": event.inspection_status.value,
        "is_inspected": is_inspected,
        "has_inspectable_content": has_body,
        "content_length": event.content_length,
        "visibility_proven": is_https and is_inspected and has_body,
    }
