"""Passive SSL/TLS handshake and X.509 certificate inspector with SSRF guard."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ssl
from typing import Any

import certifi
import dns.asyncresolver
import dns.exception
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from app.collectors.models import TLSResult
from app.security import SSRFBlockedError, assert_safe_ip, normalize_and_validate_domain

PUBLIC_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]
TLS_TIMEOUT_SECONDS = 4.0


def _format_exc(exc: BaseException) -> str:
    """Format an exception including its class name when str(exc) is empty."""
    detail = str(exc).strip()
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


def _get_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    """Extract the first string value for a given X.509 Name OID."""
    attrs = name.get_attributes_for_oid(oid)
    if not attrs:
        return None
    value = str(attrs[0].value).strip()
    return value or None


def parse_der_certificate(der_bytes: bytes) -> dict[str, Any]:
    """Parse a DER-encoded X.509 certificate into normalized metadata fields."""
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(timezone.utc)

    valid_from = cert.not_valid_before_utc
    valid_to = cert.not_valid_after_utc
    days_until_expiry = (valid_to - now).days

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_domains = list(dict.fromkeys(san_ext.value.get_values_for_type(x509.DNSName)))
    except x509.ExtensionNotFound:
        san_domains = []

    return {
        "subject_cn": _get_name_attr(cert.subject, NameOID.COMMON_NAME),
        "issuer_cn": _get_name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _get_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "serial_number": format(cert.serial_number, "x"),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "valid_from": valid_from,
        "valid_to": valid_to,
        "days_until_expiry": days_until_expiry,
        "is_expired": now > valid_to,
        "is_self_signed": cert.issuer == cert.subject,
        "san_domains": san_domains,
    }


async def _resolve_first_ip(hostname: str) -> tuple[str | None, list[str]]:
    """Resolve the first A or AAAA IP for hostname using public resolvers."""
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_NAMESERVERS)
    resolver.timeout = 3.0
    resolver.lifetime = 4.0

    warnings: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(hostname, rdtype)
            for rdata in answer:
                ip_str = str(getattr(rdata, "address", rdata)).strip()
                if ip_str:
                    return ip_str, warnings
        except dns.exception.DNSException as exc:
            warnings.append(f"TLS pre-resolution {rdtype} lookup failed: {exc}")

    return None, warnings


async def _open_tls_and_read_cert(
    target_ip: str,
    port: int,
    server_hostname: str,
    ssl_ctx: ssl.SSLContext,
) -> tuple[bytes | None, str | None, str | None]:
    """Connect directly to target_ip over TLS and capture DER cert and cipher metadata."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            host=target_ip,
            port=port,
            ssl=ssl_ctx,
            server_hostname=server_hostname,
        ),
        timeout=TLS_TIMEOUT_SECONDS,
    )
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            return None, None, None
        der_bytes = ssl_obj.getpeercert(binary_form=True)
        protocol_version = ssl_obj.version()
        cipher_info = ssl_obj.cipher()
        cipher_suite = cipher_info[0] if isinstance(cipher_info, tuple) and cipher_info else None
        return der_bytes, protocol_version, cipher_suite
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def collect_tls(
    hostname: str,
    resolved_ip: str | None = None,
    port: int = 443,
) -> TLSResult:
    """Perform a passive TLS handshake on port 443 and inspect the leaf certificate."""
    normalized = normalize_and_validate_domain(hostname)
    warnings: list[str] = []

    if resolved_ip is not None:
        target_ip = assert_safe_ip(resolved_ip)
    else:
        candidate_ip, resolve_warnings = await _resolve_first_ip(normalized)
        warnings.extend(resolve_warnings)
        if candidate_ip is None:
            warnings.append(f"No IP address resolved for TLS inspection of {normalized}.")
            return TLSResult(
                hostname=normalized,
                port=port,
                available=False,
                warnings=warnings,
            )
        target_ip = assert_safe_ip(candidate_ip)

    is_trusted = False
    verification_error: str | None = None
    der_bytes: bytes | None = None
    protocol_version: str | None = None
    cipher_suite: str | None = None

    try:
        verified_ctx = ssl.create_default_context(cafile=certifi.where())
        der_bytes, protocol_version, cipher_suite = await _open_tls_and_read_cert(
            target_ip, port, normalized, verified_ctx
        )
        is_trusted = True
    except ssl.SSLCertVerificationError as exc:
        is_trusted = False
        verification_error = str(exc)
        warnings.append(f"TLS certificate verification failed: {verification_error}")

        # Read-only fallback handshake solely to retrieve DER bytes for inspection.
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            der_bytes, protocol_version, cipher_suite = await _open_tls_and_read_cert(
                target_ip, port, normalized, unverified_ctx
            )
        except (TimeoutError, OSError, ssl.SSLError) as fallback_exc:
            warnings.append(f"TLS fallback certificate fetch failed: {_format_exc(fallback_exc)}")
            return TLSResult(
                hostname=normalized,
                port=port,
                resolved_ip=target_ip,
                available=False,
                is_trusted=False,
                verification_error=verification_error,
                warnings=warnings,
            )
    except SSRFBlockedError:
        raise
    except (TimeoutError, OSError, ssl.SSLError) as exc:
        warnings.append(f"TLS handshake to {target_ip}:{port} unavailable: {_format_exc(exc)}")
        return TLSResult(
            hostname=normalized,
            port=port,
            resolved_ip=target_ip,
            available=False,
            warnings=warnings,
        )

    if not der_bytes:
        warnings.append("Peer did not present a binary X.509 certificate.")
        return TLSResult(
            hostname=normalized,
            port=port,
            resolved_ip=target_ip,
            available=False,
            is_trusted=is_trusted,
            verification_error=verification_error,
            protocol_version=protocol_version,
            cipher_suite=cipher_suite,
            warnings=warnings,
        )

    parsed = parse_der_certificate(der_bytes)
    return TLSResult(
        hostname=normalized,
        port=port,
        resolved_ip=target_ip,
        available=True,
        is_trusted=is_trusted,
        verification_error=verification_error,
        protocol_version=protocol_version,
        cipher_suite=cipher_suite,
        warnings=warnings,
        **parsed,
    )
