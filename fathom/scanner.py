"""
FATHOM — certificate scanner.

Harvests the certificate presented on every responsive TLS port of a host,
not just 443. Speaks direct TLS for implicit-TLS ports and STARTTLS for SMTP
and IMAP, because the certs that bite you live on mail servers, directories,
and databases — the ports no host control panel ever touches.

Pure standard library + `cryptography`. No external services contacted beyond
the hosts you point it at.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

DEFAULT_PORTS = [443, 8443, 465, 587, 993, 995, 25, 636, 990, 3389]
STARTTLS_SMTP = {25, 587}
STARTTLS_IMAP = {143}


def _name(name: x509.Name, oid) -> str:
    try:
        attrs = name.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else ""
    except Exception:
        return ""


def _readable_issuer(cert: x509.Certificate) -> str:
    org = _name(cert.issuer, NameOID.ORGANIZATION_NAME)
    cn = _name(cert.issuer, NameOID.COMMON_NAME)
    if org and cn:
        return f"{org} — {cn}"
    return org or cn or "Unknown issuer"


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return ext.value.get_values_for_type(x509.DNSName)
    except Exception:
        return []


def _starttls_smtp(sock: socket.socket) -> None:
    sock.recv(1024)
    sock.sendall(b"EHLO fathom.local\r\n")
    sock.recv(2048)
    sock.sendall(b"STARTTLS\r\n")
    sock.recv(1024)


def _starttls_imap(sock: socket.socket) -> None:
    sock.recv(1024)
    sock.sendall(b"a1 STARTTLS\r\n")
    sock.recv(1024)


def probe_one(host: str, port: int, timeout: float = 6.0) -> dict | None:
    """Blocking probe of a single host:port. Returns a cert record or None."""
    result = {"host": host, "port": port}
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return None  # port closed / filtered — nothing listening, skip silently

    try:
        raw.settimeout(timeout)
        if port in STARTTLS_SMTP:
            _starttls_smtp(raw)
        elif port in STARTTLS_IMAP:
            _starttls_imap(raw)

        # Always grab the cert, even if untrusted/expired.
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            tls = unverified.wrap_socket(raw, server_hostname=host)
        except Exception:
            tls = unverified.wrap_socket(raw)  # IP literal / no SNI
        der = tls.getpeercert(binary_form=True)
        try:
            negotiated = tls.version()
        except Exception:
            negotiated = None
        tls.close()

        if not der:
            return None

        cert = x509.load_der_x509_certificate(der)
        nb = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") \
            else cert.not_valid_before.replace(tzinfo=timezone.utc)
        na = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") \
            else cert.not_valid_after.replace(tzinfo=timezone.utc)
        fp = cert.fingerprint(hashes.SHA256()).hex()
        self_signed = cert.issuer == cert.subject

        result.update({
            "subject_cn": _name(cert.subject, NameOID.COMMON_NAME),
            "issuer": _readable_issuer(cert),
            "not_before": nb.isoformat(),
            "not_after": na.isoformat(),
            "sans": _sans(cert)[:12],
            "self_signed": self_signed,
            "serial": format(cert.serial_number, "x"),
            "fingerprint_sha256": fp,
            "tls_version": negotiated,
            "chain_trusted": _verify_chain(host, port, timeout),
            "error": None,
        })
        return result
    except Exception as e:
        result.update({"error": f"{type(e).__name__}: {e}", "self_signed": None})
        return result
    finally:
        try:
            raw.close()
        except Exception:
            pass


def _verify_chain(host: str, port: int, timeout: float) -> bool | None:
    """Second pass: does this cert verify against the system trust store?"""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in STARTTLS_SMTP:
                _starttls_smtp(s)
            elif port in STARTTLS_IMAP:
                _starttls_imap(s)
            with ctx.wrap_socket(s, server_hostname=host) as t:
                t.getpeercert()
        return True
    except ssl.SSLCertVerificationError:
        return False
    except Exception:
        return None  # couldn't determine (timeout, reset after STARTTLS, etc.)


def expand_targets(targets: list[str]) -> list[str]:
    """Expand CIDR blocks; pass through hostnames and bare IPs."""
    out: list[str] = []
    for t in targets:
        t = t.strip()
        if not t or t.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses > 1:
                out.extend(str(ip) for ip in net.hosts())
                continue
        except ValueError:
            pass
        out.append(t)
    return out


async def scan(targets: list[str], ports: list[int] | None = None,
               timeout: float = 6.0, concurrency: int = 100,
               progress=None) -> list[dict]:
    ports = ports or DEFAULT_PORTS
    hosts = expand_targets(targets)
    pairs = [(h, p) for h in hosts for p in ports]

    loop = asyncio.get_event_loop()
    sem = asyncio.Semaphore(concurrency)
    found: list[dict] = []
    done = 0

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        async def worker(host, port):
            nonlocal done
            async with sem:
                rec = await loop.run_in_executor(pool, probe_one, host, port, timeout)
            done += 1
            if progress:
                progress(done, len(pairs), host, port)
            if rec:
                found.append(rec)

        await asyncio.gather(*(worker(h, p) for h, p in pairs))

    return found
