"""Domain registration collector using RDAP over HTTPS with WHOIS fallback."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

import httpx
import whois

from app.collectors.models import RDAPResult
from app.security import normalize_and_validate_domain

RDAP_BASE_URL = "https://rdap.org/domain"
RDAP_TIMEOUT_SECONDS = 5.0
WHOIS_TIMEOUT_SECONDS = 4.0
USER_AGENT = "CyberTrace-OSINT/1.0"


def _extract_vcard_fn(vcard_array: Any) -> str | None:
    """Extract the formatted name ('fn') from an RDAP jCard structure."""
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    properties = vcard_array[1]
    if not isinstance(properties, list):
        return None
    for prop in properties:
        if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
            val = str(prop[3]).strip()
            if val:
                return val
    return None


def _extract_registrar_from_entities(entities: Any) -> str | None:
    """Recursively locate the registrar entity and return its name or handle."""
    if not isinstance(entities, list):
        return None

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in entity.get("roles", []) if r]
        if "registrar" in roles:
            fn = _extract_vcard_fn(entity.get("vcardArray"))
            if fn:
                return fn
            handle = entity.get("handle")
            if handle:
                return str(handle).strip()

        nested = _extract_registrar_from_entities(entity.get("entities"))
        if nested:
            return nested

    return None


def _parse_rdap_payload(domain: str, data: dict[str, Any]) -> RDAPResult:
    """Map an RDAP JSON payload into RDAPResult."""
    registrar = _extract_registrar_from_entities(data.get("entities"))

    created_date: str | None = None
    updated_date: str | None = None
    expires_date: str | None = None

    for event in data.get("events", []):
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        event_date = event.get("eventDate")
        if not event_date:
            continue
        date_str = str(event_date).strip()
        if action == "registration" and created_date is None:
            created_date = date_str
        elif action == "last changed" and updated_date is None:
            updated_date = date_str
        elif action == "expiration" and expires_date is None:
            expires_date = date_str

    nameservers: list[str] = []
    for ns in data.get("nameservers", []):
        if isinstance(ns, dict) and ns.get("ldhName"):
            name = str(ns["ldhName"]).strip().rstrip(".").lower()
            if name and name not in nameservers:
                nameservers.append(name)

    status = [str(s).strip() for s in data.get("status", []) if s]

    secure_dns = data.get("secureDNS")
    dnssec: bool | None = None
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        delegation = secure_dns["delegationSigned"]
        if isinstance(delegation, bool):
            dnssec = delegation

    return RDAPResult(
        domain=domain,
        source="rdap",
        registrar=registrar,
        created_date=created_date,
        updated_date=updated_date,
        expires_date=expires_date,
        nameservers=nameservers,
        status=status,
        dnssec=dnssec,
    )


def _normalize_whois_date(value: Any) -> str | None:
    """Convert scalar or list WHOIS date values to an ISO-8601 string."""
    if value is None:
        return None
    if isinstance(value, list):
        value = next((item for item in value if item is not None), None)
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    text = str(value).strip()
    return text or None


def _normalize_whois_list(value: Any, *, lowercase: bool = False) -> list[str]:
    """Normalize WHOIS string/list/set fields into a deduplicated list."""
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple, set)) else [value]
    result: list[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip().rstrip(".")
        if lowercase:
            text = text.lower()
        if text and text not in result:
            result.append(text)
    return result


def _parse_whois_object(domain: str, raw: Any, warnings: list[str]) -> RDAPResult | None:
    """Map python-whois output into RDAPResult, or return None if empty."""
    if raw is None:
        return None

    registrar_raw = getattr(raw, "registrar", None)
    if isinstance(registrar_raw, list):
        registrar_raw = next((item for item in registrar_raw if item), None)
    registrar = str(registrar_raw).strip() if registrar_raw else None

    created_date = _normalize_whois_date(getattr(raw, "creation_date", None))
    updated_date = _normalize_whois_date(getattr(raw, "updated_date", None))
    expires_date = _normalize_whois_date(getattr(raw, "expiration_date", None))
    nameservers = _normalize_whois_list(getattr(raw, "name_servers", None), lowercase=True)
    status = _normalize_whois_list(getattr(raw, "status", None))

    dnssec_raw = getattr(raw, "dnssec", None)
    dnssec: bool | None = None
    if isinstance(dnssec_raw, bool):
        dnssec = dnssec_raw
    elif isinstance(dnssec_raw, str):
        lowered = dnssec_raw.strip().lower()
        if lowered in ("signeddelegation", "signed", "true", "yes"):
            dnssec = True
        elif lowered in ("unsigned", "false", "no"):
            dnssec = False

    has_any_data = any(
        [registrar, created_date, updated_date, expires_date, nameservers, status]
    )
    if not has_any_data:
        return None

    return RDAPResult(
        domain=domain,
        source="whois_fallback",
        registrar=registrar,
        created_date=created_date,
        updated_date=updated_date,
        expires_date=expires_date,
        nameservers=nameservers,
        status=status,
        dnssec=dnssec,
        warnings=warnings,
    )


async def collect_rdap(domain: str) -> RDAPResult:
    """Fetch registration metadata via RDAP, falling back to port-43 WHOIS."""
    normalized = normalize_and_validate_domain(domain)
    warnings: list[str] = []

    url = f"{RDAP_BASE_URL}/{normalized}"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json",
    }

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=RDAP_TIMEOUT_SECONDS,
        ) as client:
            response = await client.get(url, headers=headers)
            if response.status_code == 200:
                payload = response.json()
                if isinstance(payload, dict):
                    return _parse_rdap_payload(normalized, payload)
                warnings.append("RDAP returned unexpected non-object JSON; trying WHOIS fallback.")
            else:
                warnings.append(
                    f"RDAP lookup returned HTTP {response.status_code}; trying WHOIS fallback."
                )
    except (httpx.HTTPError, ValueError) as exc:
        warnings.append(f"RDAP lookup failed ({exc}); trying WHOIS fallback.")

    try:
        whois_raw = await asyncio.wait_for(
            asyncio.to_thread(whois.whois, normalized),
            timeout=WHOIS_TIMEOUT_SECONDS,
        )
        fallback_result = _parse_whois_object(normalized, whois_raw, warnings)
        if fallback_result is not None:
            return fallback_result
        warnings.append("WHOIS fallback returned no registration metadata.")
    except TimeoutError:
        warnings.append("WHOIS fallback timed out after 4 seconds.")
    except Exception as exc:
        warnings.append(f"WHOIS fallback failed ({exc}).")

    return RDAPResult(
        domain=normalized,
        source="unavailable",
        warnings=warnings,
    )
