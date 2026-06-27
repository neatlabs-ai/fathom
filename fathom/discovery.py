"""
FATHOM — discovery.

Answers the question a domain owner can't answer from memory: *what hosts do I
actually have?* Three passive-to-active layers:

  1. Certificate Transparency (crt.sh) — every publicly trusted cert ever issued
     is logged in public. One query for %.domain returns every subdomain anyone
     ever got a cert for, including the dev box stood up in 2022 and forgotten.
     Passive. Highest value, lowest noise.
  2. SAN pivot — names listed inside the certs we harvest become new targets,
     bounded to the seed domains so we never wander off into unrelated space.
  3. DNS brute (opt-in) — a small wordlist of common prefixes, for internal
     names that never earned a public cert.

Discovered candidates are filtered through DNS resolution so dead CT entries
don't pad the fleet. Pure standard library.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import scanner

CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CT_TIMEOUT = 30
CT_MAX_NAMES = 5000          # guard against domains with enormous CT histories
USER_AGENT = "FATHOM/0.1 (+https://github.com/neatlabs-ai)"

# only plausible DNS hostnames are ever scanned or queried. Permissive on the
# label set (real CT data includes digits and IDNs / xn-- TLDs) but still
# requires a dotted name with no whitespace or junk.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)

# common prefixes for the opt-in DNS brute pass
WORDLIST = [
    "www", "mail", "smtp", "imap", "pop", "webmail", "mx", "mx1", "mx2",
    "autodiscover", "owa", "exchange", "vpn", "remote", "gateway", "portal",
    "api", "app", "apps", "dev", "staging", "stage", "test", "qa", "uat",
    "admin", "cpanel", "whm", "git", "gitlab", "jenkins", "ci", "ns1", "ns2",
    "dns", "ftp", "sftp", "files", "db", "database", "sql", "ldap", "ad",
    "dc", "dc1", "intranet", "internal", "secure", "login", "sso", "auth",
    "status", "monitor", "grafana", "kibana", "proxy",
]

SOURCE_LABEL = {"seed": "given", "ct": "CT logs", "san": "cert SANs",
                "dns-brute": "DNS brute"}


def _is_ip_or_cidr(s: str) -> bool:
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def _registrable(s: str) -> bool:
    return ("." in s) and not _is_ip_or_cidr(s) and not s.startswith("#")


def ct_lookup(domain: str, timeout: int = CT_TIMEOUT) -> set[str]:
    """Query crt.sh for every name ever certified under `domain`."""
    url = CT_URL.format(domain=urllib.parse.quote(domain, safe=""))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        # crt.sh occasionally returns concatenated objects or empty body
        rows = json.loads("[" + raw.replace("}{", "},{") + "]") if raw.strip() else []
    names: set[str] = set()
    suffix = domain.lower()
    for row in rows:
        for field in (row.get("name_value", ""), row.get("common_name", "")):
            for nm in str(field).split("\n"):
                nm = nm.strip().lower().lstrip("*.")
                if nm and nm.endswith(suffix) and _HOSTNAME_RE.match(nm):
                    names.add(nm)
                    if len(names) >= CT_MAX_NAMES:
                        return names
    return names


def dns_resolvable(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except (socket.gaierror, socket.herror, OSError):
        return False


async def _filter_resolvable(hosts: list[str], concurrency: int = 64) -> set[str]:
    loop = asyncio.get_event_loop()
    out: set[str] = set()
    sem = asyncio.Semaphore(concurrency)
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        async def check(h):
            async with sem:
                if await loop.run_in_executor(pool, dns_resolvable, h):
                    out.add(h)
        await asyncio.gather(*(check(h) for h in hosts))
    return out


def san_candidates(records: list[dict], seed_domains: list[str],
                   known: set[str]) -> set[str]:
    """SAN names within the seed domains' scope that we haven't scanned yet."""
    out: set[str] = set()
    suffixes = [d.lower() for d in seed_domains]
    for rec in records:
        for nm in rec.get("sans", []) or []:
            nm = str(nm).strip().lower().lstrip("*.")
            if not nm or nm in known or not _HOSTNAME_RE.match(nm):
                continue
            if any(nm == d or nm.endswith("." + d) for d in suffixes):
                out.add(nm)
    return out


def _dedupe(records: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in records:
        key = (r.get("host"), r.get("port"), r.get("fingerprint_sha256"))
        if key in seen:
            continue
        seen.add(key); out.append(r)
    return out


async def discover(seeds: list[str], use_ct=True, use_brute=False, resolve=True,
                   concurrency=64, say=None) -> tuple[list[str], dict]:
    """Expand seeds into a deduped target list with per-host provenance."""
    def note(m):
        if say:
            say(m)
    loop = asyncio.get_event_loop()

    provenance: dict[str, str] = {}
    passthrough, hostnames, domains = [], [], []
    for s in (x.strip() for x in seeds):
        if not s or s.startswith("#"):
            continue
        if _is_ip_or_cidr(s):
            passthrough.append(s); provenance[s] = "seed"
        else:
            hostnames.append(s); provenance[s] = "seed"
            if _registrable(s):
                domains.append(s)

    cand: dict[str, str] = {}

    if use_ct:
        for d in domains:
            note(f"querying Certificate Transparency logs for *.{d}")
            try:
                names = await loop.run_in_executor(None, ct_lookup, d)
                note(f"CT logs: {len(names)} names known for {d}")
            except Exception as e:
                note(f"CT lookup unavailable for {d} ({type(e).__name__})")
                names = set()
            for nm in names:
                if nm in provenance or nm in cand:
                    continue
                if _HOSTNAME_RE.match(nm):
                    cand[nm] = "ct"

    if use_brute:
        for d in domains:
            for p in WORDLIST:
                h = f"{p}.{d}"
                if h not in provenance and h not in cand:
                    cand[h] = "dns-brute"
        note(f"DNS brute: {sum(1 for v in cand.values() if v=='dns-brute')} candidates queued")

    if resolve and cand:
        note(f"resolving {len(cand)} discovered candidates")
        live = await _filter_resolvable(list(cand), concurrency)
        dropped = len(cand) - len(live)
        cand = {h: s for h, s in cand.items() if h in live}
        if dropped:
            note(f"dropped {dropped} non-resolving names")

    provenance.update(cand)
    targets = list(dict.fromkeys(hostnames + list(cand) + passthrough))
    return targets, provenance


async def sound(seeds, ports=None, timeout=6.0, concurrency=100,
                use_ct=True, use_brute=False, resolve=True,
                progress=None, say=None):
    """Discover, scan, SAN-pivot, scan again — return (records, provenance)."""
    targets, provenance = await discover(
        seeds, use_ct=use_ct, use_brute=use_brute, resolve=resolve,
        concurrency=min(concurrency, 64), say=say)

    if say:
        say(f"sounding {len(targets)} hosts")
    records = await scanner.scan(targets, ports=ports, timeout=timeout,
                                 concurrency=concurrency, progress=progress)

    seed_domains = [s for s in seeds if _registrable(s)]
    known = set(targets)
    pivot = san_candidates(records, seed_domains, known)
    if pivot and resolve:
        if say:
            say(f"pivoting on {len(pivot)} names found in certificate SANs")
        pivot = await _filter_resolvable(list(pivot), min(concurrency, 64))
    if pivot:
        if say:
            say(f"sounding {len(pivot)} additional hosts from SANs")
        more = await scanner.scan(list(pivot), ports=ports, timeout=timeout,
                                  concurrency=concurrency, progress=progress)
        for h in pivot:
            provenance[h] = "san"
        records = _dedupe(records + more)

    return records, provenance


def provenance_summary(provenance: dict) -> dict:
    counts: dict[str, int] = {}
    for src in provenance.values():
        counts[src] = counts.get(src, 0) + 1
    return {"total_hosts": len(provenance), "by_source": counts}
