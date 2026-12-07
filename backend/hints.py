"""Pivot hints — context-aware suggestions injected into tool responses.

The agent reads tool responses and adapts. By embedding short, specific
"PIVOT_HINT:" lines in the response, we nudge the agent toward the next
high-value pivot AT THE MOMENT it has the data, instead of relying on its
recall of "which tools exist".

This is the "system 1" path: data triggers reaction. No hard-coded sequence;
each hint is conditional on what the source actually returned.

Each hint function:
  - Takes the source's response dict + the queried value (for context).
  - Returns a list[str] of "PIVOT_HINT:" lines.
  - Returns [] if nothing useful was found.
  - Never raises (best-effort; missing fields are silently skipped).
"""
from __future__ import annotations

import re
from typing import Any

# ── helpers ────────────────────────────────────────────────────────────

_PRIVACY_EMAIL_PATTERNS = (
    "privacy", "redacted", "whoisproxy", "whoisguard", "domainsbyproxy",
    "perfectprivacy", "withheldforprivacy", "anonymize", "registrar.contact",
)

# Generic local-parts that indicate an institutional / registrar mailbox,
# never an actual registrant. Match the LEFT side of the @ exactly.
_INSTITUTIONAL_LOCAL_PARTS = frozenset((
    "abuse", "noreply", "no-reply", "support", "admin", "info",
    "hostmaster", "postmaster", "webmaster", "billing", "contact",
    "domains", "domain", "registrar", "whois", "tech", "compliance",
    "security", "dns", "service", "help",
))

# Domain endings that strongly suggest the email belongs to a registrar /
# registry / WHOIS-management service (not to an actual customer registrant).
_REGISTRAR_EMAIL_ENDINGS = (
    "namesilo.com", "namecheap.com", "godaddy.com", "google.com",
    "googledomains.com", "dynadot.com", "porkbun.com", "tucows.com",
    "enom.com", "hover.com", "gandi.net", "ovh.com", "ovh.net",
    "ionos.com", "1and1.com", "dreamhost.com", "bluehost.com",
    "hostinger.com", "register.com", "name.com", "internet.bs",
    "inwx.com", "csc.com", "markmonitor.com", "safenames.net",
    "easydns.com", "dnimble.com", "openprovider.com",
)

_WELL_KNOWN_CDN_JARMS = {
    # Common Cloudflare JARMs (truncated, not exhaustive — used to skip noise)
    "27d40d40d00040d0",  # generic CF prefix
}


def _is_private_email(email: str) -> bool:
    """Return True if the email is privacy-masked, an institutional/abuse
    inbox, or belongs to a known registrar service. We use this to suppress
    pivot hints that would point the agent at a non-registrant email
    (false-positive whoxy_reverse calls)."""
    if not email or "@" not in email:
        return True
    el = email.lower().strip()
    # Substring match on common privacy-mask vocabulary
    if any(p in el for p in _PRIVACY_EMAIL_PATTERNS):
        return True
    # Split local@domain
    try:
        local, domain = el.split("@", 1)
    except ValueError:
        return True
    # Generic institutional local-part
    if local in _INSTITUTIONAL_LOCAL_PARTS:
        return True
    # Domain belongs to a known registrar service
    if any(domain == d or domain.endswith("." + d) for d in _REGISTRAR_EMAIL_ENDINGS):
        return True
    return False


def _flatten_strings(obj: Any, out: list[str], max_depth: int = 5) -> None:
    if max_depth < 0 or not obj:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for x in obj:
            _flatten_strings(x, out, max_depth - 1)
    elif isinstance(obj, dict):
        for v in obj.values():
            _flatten_strings(v, out, max_depth - 1)


# ── per-source hint functions ──────────────────────────────────────────

def hint_for_rdap_domain(response: dict, domain: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    hints: list[str] = []

    # Registrant email pivot (whoxy)
    entities = response.get("entities") or []
    if isinstance(entities, list):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            vc = ent.get("vcardArray")
            items = vc[1] if isinstance(vc, list) and len(vc) >= 2 and isinstance(vc[1], list) else []
            for it in items:
                if isinstance(it, list) and len(it) >= 4 and it[0] == "email":
                    email = it[3] if isinstance(it[3], str) else ""
                    if email and not _is_private_email(email):
                        hints.append(
                            f"PIVOT_HINT: registrant email '{email}' is NOT privacy-protected — "
                            f"call whoxy_reverse(email='{email}') to enumerate sibling domains by same registrant. "
                            "This is the canonical reverse-WHOIS pivot (Salt-Typhoon-class clusters)."
                        )
                        break
            if hints:
                break

    # Creation date → CT-burst pivot via CertSpotter
    events = response.get("events") or []
    if isinstance(events, list):
        for ev in events:
            if isinstance(ev, dict) and ev.get("eventAction") == "registration":
                date = ev.get("eventDate", "?")
                hints.append(
                    f"PIVOT_HINT: domain registered {date} — for richer CT history than crt.sh, "
                    f"call certspotter_issuances(domain='{domain}', include_subdomains=True). "
                    "Especially useful when crt.sh times out or the domain is too young."
                )
                break
    return hints


def hint_for_rdap_ip(response: dict, ip: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    hints: list[str] = []

    # Always offer abuseipdb + criminalip on a real IP node
    hints.append(
        f"PIVOT_HINT: cheap IP-reputation pivots for {ip}: "
        f"abuseipdb_check('{ip}') (1000/day free) and criminalip_ip('{ip}'). "
        "Both cross-corroborate a vt_ip score with independent telemetry."
    )
    return hints


def hint_for_virustotal_domain(response: dict, domain: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    data = response.get("data") if isinstance(response.get("data"), dict) else response
    attrs = (data or {}).get("attributes") or {}
    hints: list[str] = []

    # JARM pivot
    jarm = attrs.get("jarm") or attrs.get("jarm_fingerprint")
    if jarm and len(jarm) > 16:
        hints.append(
            f"PIVOT_HINT: JARM '{jarm}' present — call netlas_jarm('{jarm}') AND "
            f"zoomeye_jarm('{jarm}') in addition to shodan_search('ssl.jarm:{jarm}'). "
            "Multi-source coverage catches origins one scanner misses."
        )

    # Cert serial pivot
    cert = attrs.get("last_https_certificate") or {}
    serial = cert.get("serial_number") if isinstance(cert, dict) else None
    if serial:
        hints.append(
            f"PIVOT_HINT: TLS cert serial '{serial[:24]}...' present — "
            f"call certspotter_serial('{serial}') for cluster of every host that presented this serial. "
            "Strong cluster signal for reused / Cobalt Strike default certs."
        )

    # Page title for dom_fingerprints
    last_dns = attrs.get("last_https_certificate") or {}
    if attrs.get("last_analysis_stats", {}).get("malicious", 0) >= 1:
        hints.append(
            f"PIVOT_HINT: VT flags this domain malicious — call dom_fingerprints(url='https://{domain}/') "
            "to extract favicon mmh3 / page title hash / tracking IDs / form actions for cluster pivots."
        )
    return hints


def hint_for_virustotal_file(response: dict, file_hash: str) -> list[str]:
    """vt_file is the entry point for hash investigations. The agent often
    stops at "VT says malicious", graphs the hash, and never extracts the
    contacted IPs/domains in the response — so no shodan/JARM pivot fires.
    Fix: explicitly point to contacted infra fields when present.
    """
    if not isinstance(response, dict):
        return []
    data = response.get("data") if isinstance(response.get("data"), dict) else response
    attrs = (data or {}).get("attributes") or {}
    rels = (data or {}).get("relationships") or {}
    hints: list[str] = []

    # Detection ratio + family suggest commodity_malware hypothesis
    stats = attrs.get("last_analysis_stats") or {}
    mal = stats.get("malicious", 0) if isinstance(stats, dict) else 0
    threat_label = attrs.get("popular_threat_classification") or {}
    family = threat_label.get("suggested_threat_label") if isinstance(threat_label, dict) else None
    if mal >= 1:
        if family:
            hints.append(
                f"PIVOT_HINT: VT family label '{family}' ({mal} engines flag malicious). "
                f"Consider malwarebazaar_signature('{family.split('.')[0]}') AND "
                f"threatfox_search('{file_hash}') to enumerate the campaign cluster."
            )
        else:
            hints.append(
                f"PIVOT_HINT: VT flags this hash malicious ({mal} engines) but no family "
                "label — call malwarebazaar_hash() and otx_file() for family attribution."
            )

    # Contacted infrastructure — usually under relationships.contacted_*
    contacted = []
    for kind in ("contacted_ips", "contacted_domains", "contacted_urls"):
        block = rels.get(kind) if isinstance(rels, dict) else None
        items = (block or {}).get("data") if isinstance(block, dict) else None
        if isinstance(items, list):
            for it in items[:3]:  # cap to top 3
                if isinstance(it, dict) and it.get("id"):
                    contacted.append((kind.replace("contacted_", "").rstrip("s"), it["id"]))
    if contacted:
        bits = ", ".join(f"{kind}={val}" for kind, val in contacted)
        hints.append(
            f"PIVOT_HINT: VT-contacted infra: {bits}. For each: "
            "add_node + run the per-type playbook (rdap_ip + reverse_dns + "
            "shodan_host on IPs; rdap_domain + virustotal_domain on domains). "
            "Hash investigations that stop at 'VT verdict' miss the C2 cluster."
        )
    return hints


def hint_for_virustotal_resolutions_ip(response: dict, ip: str) -> list[str]:
    """vt_resolutions_ip returns co-resident domains. Empirically, the agent
    sometimes graphs only the malicious-flagged ones and skips the rest, even
    when they're part of a TDS cluster (Case 7 SocGholish failure mode).
    Hint: enumerate the top co-resolvers explicitly.
    """
    if not isinstance(response, dict):
        return []
    data = response.get("data") if isinstance(response.get("data"), list) else None
    if not data or not isinstance(data, list):
        return []
    # VT pDNS items have attributes.host_name
    co_resolvers: list[str] = []
    for item in data[:15]:  # peek deeper than the surface 5
        attrs = item.get("attributes") if isinstance(item, dict) else None
        host = (attrs or {}).get("host_name") if isinstance(attrs, dict) else None
        if host and host not in co_resolvers:
            co_resolvers.append(host)
    if not co_resolvers:
        return []
    examples = ", ".join(co_resolvers[:8])  # bumped from 5 to 8 (Case 7 fix)
    return [
        f"PIVOT_HINT: VT pDNS shows {len(co_resolvers)}+ co-resolvers on {ip} "
        f"(top 8: {examples}). For shared-hosting IPs (>80 co-residents), "
        "tag 'shared_hosting' and graph 3 representatives only. For small clusters "
        "(< 30 co-residents — likely intentional, e.g. TDS / Keitaro / phishing-kit "
        "infra), graph EACH listed co-resolver as a domain node with a co_resolves "
        "edge from the IP. The cap is generous on purpose — prefer over-graphing here."
    ]


def hint_for_virustotal_ip(response: dict, ip: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    data = response.get("data") if isinstance(response.get("data"), dict) else response
    attrs = (data or {}).get("attributes") or {}
    hints: list[str] = []

    jarm = attrs.get("jarm") or attrs.get("jarm_fingerprint")
    if jarm and len(jarm) > 16:
        hints.append(
            f"PIVOT_HINT: JARM '{jarm}' on this IP — call netlas_jarm('{jarm}') AND "
            f"zoomeye_jarm('{jarm}') to find sibling IPs sharing the same TLS fingerprint."
        )

    # IP reputation cross-source
    hints.append(
        f"PIVOT_HINT: cheap IP-reputation cross-checks: abuseipdb_check('{ip}') and "
        f"criminalip_ip('{ip}'). Use BOTH alongside virustotal_ip — different telemetry sources."
    )
    return hints


def hint_for_urlscan_result(response: dict, uuid_or_url: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    hints: list[str] = []

    # Try to find a uuid for dom_fingerprints
    task = response.get("task") or {}
    uuid = task.get("uuid") if isinstance(task, dict) else None
    if not uuid and isinstance(response.get("uuid"), str):
        uuid = response["uuid"]
    if uuid:
        hints.append(
            f"PIVOT_HINT: urlscan UUID '{uuid}' available — call dom_fingerprints(urlscan_uuid='{uuid}') "
            "to extract favicon mmh3 hash, page title SHA1, marketing tracking IDs (GA/GTM/FB Pixel/Yandex/"
            "Hotjar/Clarity/TikTok), form actions, and crypto wallet addresses (drainer kits). "
            "Each tracking ID and favicon hash becomes a new graph node + auto-pivot."
        )
    return hints


def hint_for_urlscan_search(response: dict, query: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    results = response.get("results") or []
    if not isinstance(results, list) or not results:
        return []
    # Only surface hint if at least one scan looks relevant
    first = results[0] if results else {}
    task = first.get("task") if isinstance(first, dict) else None
    uuid = task.get("uuid") if isinstance(task, dict) else None
    if not uuid:
        return []
    return [
        f"PIVOT_HINT: top urlscan UUID is '{uuid}' — feed it to dom_fingerprints(urlscan_uuid='{uuid}') "
        "to extract DOM markers (favicon mmh3, title, tracking IDs, form actions, wallets)."
    ]


def hint_for_reverse_dns(response: dict, ip: str) -> list[str]:
    """reverse_dns surfaces PTR hostnames. The Contagious-Interview pivot is
    "reverse_dns(ip) -> hostname X -> dns_resolve(X, 'TXT'/'MX') -> uncovers
    a sibling apex via SPF include or shared MX". The agent often graphs the
    PTR result and stops; force the next step explicitly.
    """
    if not isinstance(response, dict):
        return []
    hosts = response.get("hostnames") or []
    if not isinstance(hosts, list) or not hosts:
        return []
    # Filter out CDN-style PTR records (cloudflare/google/aws default PTRs)
    interesting: list[str] = []
    skip_substrings = ("cloudfront", "amazonaws", "googleusercontent",
                       "fastly", "akamai", "azure-edge", "googleapis",
                       "cloudflare", "1e100.net", "akamaitechnologies")
    for h in hosts:
        if not isinstance(h, str):
            continue
        hl = h.lower().rstrip(".")
        if any(s in hl for s in skip_substrings):
            continue
        interesting.append(hl)
    if not interesting:
        return []
    examples = ", ".join(interesting[:3])
    return [
        f"PIVOT_HINT: reverse_dns surfaced {len(interesting)} non-CDN hostname(s) "
        f"on {ip} (top 3: {examples}). For EACH non-CDN hostname (cap 3): "
        f"(a) add_node(domain, <hostname>) + add_edge(seed_ip→domain, ptr_record); "
        f"(b) call dns_resolve(<hostname>) — its TXT records often expose unique "
        f"SPF/Google-site-verification IDs that cross-reference siblings, and "
        f"its MX records reveal mail providers shared across an actor's front "
        f"companies (canonical Contagious-Interview / DPRK-front pivot — "
        f"lianxinxiao.com → blocknovas.com via TXT cross-ref). "
        f"(c) rdap_domain(<hostname>) for registrar/registrant context."
    ]


def hint_for_dns_resolve(response: dict, domain: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    hints: list[str] = []

    # MX or TXT cross-reference (Contagious-Interview-class pivot)
    mx = response.get("MX") or response.get("mx") or []
    if isinstance(mx, list) and mx:
        # Look for MX hostnames pointing to a different apex
        for entry in mx:
            host = entry if isinstance(entry, str) else (entry.get("exchange") if isinstance(entry, dict) else None)
            if host and isinstance(host, str):
                host_clean = host.rstrip(".").lower()
                if host_clean and not host_clean.endswith(domain.lower()):
                    hints.append(
                        f"PIVOT_HINT: MX '{host_clean}' points to a DIFFERENT apex than '{domain}' — "
                        f"call dns_resolve('{host_clean}') and rdap_domain('{host_clean}') to map operator "
                        "infrastructure (TXT/MX cross-reference is the canonical Contagious-Interview pivot)."
                    )
                    break

    # TXT for cross-reference
    txts: list[str] = []
    raw_txt = response.get("TXT") or response.get("txt") or []
    if isinstance(raw_txt, list):
        for r in raw_txt:
            if isinstance(r, str):
                txts.append(r)
    for txt in txts:
        # SPF include
        m = re.search(r"include:([\w\.\-]+)", txt)
        if m:
            ref = m.group(1).lower()
            if ref and not ref.endswith(domain.lower()) and not ref.endswith(("googleapis.com", "amazonses.com", "outlook.com", "google.com", "_spf.salesforce.com")):
                hints.append(
                    f"PIVOT_HINT: SPF include='{ref}' references a non-generic domain — "
                    f"add_node(domain, '{ref}', source='spf_include') and call dns_resolve + rdap_domain on it."
                )
                break
    return hints


def hint_for_circl_hash_lookup(response: dict, value: str) -> list[str]:
    """When CIRCL returns an NSRL hit, the hash is a known-good OS file.
    Tell the agent to tag the hash with ``nsrl_known`` and STOP further
    pivots — saves quota on legitimate files mis-classified as IOCs."""
    if not isinstance(response, dict) or not response.get("found"):
        return []
    src = (response.get("source") or "").lower()
    db = (response.get("db") or "").lower()
    if "nsrl" in src or "nsrl" in db:
        name = response.get("FileName") or response.get("file_name") or "<unknown>"
        return [
            f"PIVOT_HINT: hash {value} is a KNOWN-GOOD file in NSRL ('{name}'). "
            "Call tag_node(type='hash', value=..., tag='nsrl_known') and STOP "
            "further pivots on this hash — it is a legitimate OS/vendor artefact."
        ]
    return [
        f"PIVOT_HINT: hash {value} is in the CIRCL known-good corpus "
        f"(source={response.get('source','?')}). Verify before continuing."
    ]


def hint_for_tor_exit_check(response: dict, ip: str) -> list[str]:
    if isinstance(response, dict) and response.get("exit_node"):
        return [
            f"PIVOT_HINT: IP {ip} is a Tor exit relay. Tag it with "
            f"'tor_exit' and treat any passive DNS at this IP as noise "
            f"(thousands of unrelated victims share Tor exits)."
        ]
    return []


def hint_for_dnstwist_permutations(response: dict, domain: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    results = response.get("results") or []
    if not results:
        return []
    live = [r for r in results if isinstance(r, dict) and (r.get("dns_a") or r.get("dns_aaaa"))]
    if not live:
        return []
    sample = ", ".join(sorted({r.get("domain", "") for r in live[:5] if r.get("domain")}))
    return [
        f"PIVOT_HINT: dnstwist found {len(live)} live typosquat/permutation(s) "
        f"of {domain} (e.g. {sample}). For each one that scores high (long "
        "edit-distance match, recently registered, or already serving HTTP), "
        "add_node(type='domain', value=...) so the standard domain workflow "
        "fans out — these are prime phishing/fraud infrastructure candidates."
    ]


def hint_for_leakix_host(response: dict, value: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    services = response.get("Services") or response.get("services") or []
    leaks = response.get("Leaks") or response.get("leaks") or []
    hints: list[str] = []
    if leaks:
        hints.append(
            f"PIVOT_HINT: LeakIX reports {len(leaks)} leak event(s) on {value} — "
            "review for exposed credentials / databases / secrets that "
            "confirm operator identity or breach scope."
        )
    if services:
        hints.append(
            f"PIVOT_HINT: LeakIX cataloged {len(services)} exposed service(s) on "
            f"{value}. Cross-check banners against shodan_host / censys_host for "
            "JARM/cert pivots."
        )
    return hints


def hint_for_internetdb_ip(response: dict, ip: str) -> list[str]:
    """InternetDB is the free first look at an IP. Its value is that it is
    zero-cost, so the hint pushes the agent to *use what it found* rather than
    immediately reaching for a metered scanner."""
    if not isinstance(response, dict) or not response.get("found"):
        return []
    hints: list[str] = []
    vulns = response.get("vulns") or []
    ports = response.get("ports") or []
    hostnames = response.get("hostnames") or []

    if vulns:
        sample = ", ".join(str(v) for v in vulns[:6])
        hints.append(
            f"PIVOT_HINT: InternetDB reports {len(vulns)} CVE(s) on {ip} (e.g. {sample}). "
            "These are INFERRED from version banners, not verified exploitation — record "
            "them on the ip node's metadata as exposure context, and only call it a "
            "compromise if a separate source shows abuse."
        )
    if ports:
        listed = ", ".join(str(p) for p in ports[:10])
        hints.append(
            f"PIVOT_HINT: InternetDB shows {len(ports)} open port(s) on {ip}: {listed}. "
            "For banner-level detail (product, version, TLS cert, JARM) call "
            "shodan_host('" + ip + "') — also 0 query credits. Non-standard ports "
            "(anything outside 80/443) are the discriminating ones for clustering."
        )
    if hostnames:
        sample = ", ".join(str(h) for h in hostnames[:5])
        hints.append(
            f"PIVOT_HINT: InternetDB resolved {len(hostnames)} hostname(s) on {ip} "
            f"(e.g. {sample}). add_node(domain, ...) for each non-CDN name and edge it "
            "back to the IP — free co-residency signal."
        )
    return hints


def hint_for_shodan_host(response: dict, ip: str) -> list[str]:
    """shodan_host is free but its JARM / cert / favicon fields are exactly the
    values that would tempt a credit-metered search. Point at the free pivots."""
    if not isinstance(response, dict) or response.get("error"):
        return []
    hints: list[str] = []
    data = response.get("data") if isinstance(response.get("data"), list) else []

    jarm = ""
    favicon = ""
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        if not jarm and isinstance(entry.get("ssl"), dict):
            jarm = entry["ssl"].get("jarm") or ""
        http = entry.get("http")
        if not favicon and isinstance(http, dict):
            fav = http.get("favicon")
            if isinstance(fav, dict) and fav.get("hash") is not None:
                favicon = str(fav["hash"])

    if jarm:
        hints.append(
            f"PIVOT_HINT: JARM '{jarm}' on {ip}. Size the cluster for FREE first: "
            f"shodan_host_count('ssl.jarm:{jarm}', facets='asn,org,country,port'). "
            f"Then graph members via netlas_jarm('{jarm}') / zoomeye_jarm('{jarm}') / "
            f"urlscan_search('hash:{jarm}') — all free. shodan_search would cost a "
            "query credit and is gated."
        )
    if favicon:
        hints.append(
            f"PIVOT_HINT: favicon mmh3 hash {favicon} on {ip}. Free cluster sizing: "
            f"shodan_host_count('http.favicon.hash:{favicon}', facets='asn,org,country'). "
            f"Free members: netlas_favicon({favicon}) / zoomeye_favicon({favicon})."
        )
    return hints


def hint_for_shodan_host_count(response: dict, query: str) -> list[str]:
    """host/count returns totals + facets for 0 credits. Its facets are the
    analytic payload — tell the agent how to read them, and how to graph actual
    members without paying for shodan_search."""
    if not isinstance(response, dict) or response.get("error"):
        return []
    total = response.get("total")
    if not isinstance(total, int):
        return []
    if total == 0:
        return [
            f"PIVOT_HINT: shodan_host_count('{query}') returned 0 hosts — this "
            "fingerprint is not a live cluster. Record the negative result and do "
            "NOT spend a query credit re-running it through shodan_search."
        ]

    hints = []
    facets = response.get("facets") if isinstance(response.get("facets"), dict) else {}
    facet_bits = []
    for name, entries in list(facets.items())[:4]:
        if isinstance(entries, list) and entries:
            top = ", ".join(
                f"{e.get('value')}({e.get('count')})"
                for e in entries[:3] if isinstance(e, dict)
            )
            if top:
                facet_bits.append(f"{name}: {top}")
    if facet_bits:
        hints.append(
            f"PIVOT_HINT: {total} host(s) match '{query}'. Facets — "
            + " | ".join(facet_bits)
            + ". A cluster concentrated in ONE small ASN/org is operator "
              "infrastructure (high signal); one spread across many cloud ASNs is "
              "shared/commodity tech (low signal). Record the count + top facets on "
              "the fingerprint node's metadata as evidence — this cost 0 credits."
        )
    else:
        hints.append(
            f"PIVOT_HINT: {total} host(s) match '{query}' (0 credits). Re-run with "
            "facets='asn,org,country,port' to characterise the cluster for free."
        )
    hints.append(
        "PIVOT_HINT: to graph individual cluster MEMBERS without spending a query "
        "credit, use the free scanners: netlas_jarm / netlas_favicon / netlas_search, "
        "zoomeye_jarm / zoomeye_favicon, urlscan_search, crtsh_serial / crtsh_query. "
        "shodan_search returns the records themselves but bills 1 credit per 100."
    )
    return hints


def hint_for_pulsedive_indicator(response: dict, value: str) -> list[str]:
    if not isinstance(response, dict):
        return []
    risk = (response.get("risk") or "").lower()
    threats = response.get("threats") or []
    if risk in ("high", "critical") or threats:
        names = ", ".join(t.get("name", "?") for t in threats[:5] if isinstance(t, dict))
        return [
            f"PIVOT_HINT: Pulsedive scores {value} as risk={risk!r}"
            + (f", linked threats: {names}" if names else "")
            + ". Call pulsedive_threat(name=<threat>) to expand the cluster "
              "and corroborate against threatfox_search / opencti_lookup_indicator."
        ]
    return []


# OTX pulses are community-authored: anyone can publish one, so every string in
# them is third-party text. A name is repeated in a PIVOT_HINT line only when it
# fits, as written, a conservative charset, a short length and a few words. A name that does
# not fit is *withheld* (counted, and the agent is pointed at the raw field) —
# never rewritten or truncated, because a rewritten name is a value that exists
# neither in the pulse nor in any other source.
_OTX_NAME_OK = re.compile(r"[A-Za-z0-9 ._+\-/#:!()&,@]+")
_OTX_NAME_MAX = 48
_OTX_NAME_MAX_WORDS = 4      # a name, not a sentence
_OTX_MAX_FAMILIES = 5
_OTX_MAX_ADVERSARIES = 3
# Filler an author may type in a free field; it names nothing.
_OTX_PLACEHOLDERS = frozenset({
    "none", "null", "nil", "unknown", "unk", "n/a", "na", "tbd", "undefined",
    "unattributed", "not attributed", "-", "--", "?", ".",
})


def _otx_name(raw: Any) -> tuple[str, bool]:
    """-> (name, present). `present` says the field carries a real value;
    `name` is that value when it is safe to repeat verbatim, else ''."""
    if not isinstance(raw, str):
        return "", False
    name = raw.strip()
    if not name or name.lower() in _OTX_PLACEHOLDERS:
        return "", False
    if (len(name) > _OTX_NAME_MAX or not _OTX_NAME_OK.fullmatch(name)
            or len(name.split(" ")) > _OTX_NAME_MAX_WORDS):
        return "", True
    return name, True


def _otx_family_values(raw: Any) -> list[Any]:
    """`malware_families` is a list of {id, display_name, target} objects on the
    live API and a list of plain strings in older exports. Accept both."""
    if not isinstance(raw, list):
        return []
    return [(i.get("display_name") or i.get("id") or "") if isinstance(i, dict) else i
            for i in raw]


def _otx_collect(values: list[Any], shown: dict[str, str]) -> tuple[int, bool]:
    """Fill `shown` (lowercased -> as written); -> (withheld count, any present)."""
    withheld, any_present = 0, False
    for raw in values:
        name, present = _otx_name(raw)
        any_present = any_present or present
        if name:
            shown.setdefault(name.lower(), name)
        elif present:
            withheld += 1
    return withheld, any_present


def _otx_named(kind: str, plural: str, field: str, names: list[str], cap: int,
               withheld: int) -> str:
    """'malware family 'X', 'Y' (+2 more in `f`; 1 further name not repeated ...)'"""
    parts = []
    more = len(names) - cap
    if more > 0:
        parts.append(f"+{more} more in `{field}`")
    if withheld:
        parts.append(
            f"{withheld} further value(s) not repeated here (not a short plain "
            f"name): read them in `{field}`, copy them exactly")
    label = kind if len(names) == 1 else plural
    shown = ", ".join(f"'{n}'" for n in names[:cap])
    return f"{label} {shown}" + (f" ({'; '.join(parts)})" if parts else "")


def hint_for_otx_indicator(response: dict, value: str) -> list[str]:
    """OTX general report (otx_domain / otx_ip / otx_file).

    Motivation: the OTX tools returned pulses without any pivot hint, so a
    family or adversary named in a pulse's structured fields (`malware_families`,
    `adversary`) reached the agent only as data buried in the pulse list. Those
    two fields — and only those — are surfaced by name. A pulse *title* is free
    text: it is never parsed or quoted here; pulses with no structured
    attribution only get a generic reminder to read their titles.

    Not established: that this fixes any specific evaluation miss. In particular
    the family of evaluation case 2 appears in a report *title*; whether OTX also
    carried it in `malware_families` on that run was not checked against the raw
    response. No evaluation run has measured the effect of this hint.

    The family is recorded the way the agent prompt already records a ThreatFox
    family: a `report` node carrying `metadata.malware_family` (a type listed in
    add_node's contract), not a new node type.
    """
    if not isinstance(response, dict):
        return []
    pulses = response.get("pulses")
    if not isinstance(pulses, list) or not pulses:
        return []

    families: dict[str, str] = {}     # lowercased name -> name as written
    adversaries: dict[str, str] = {}
    fam_withheld = adv_withheld = unstructured = 0
    for pulse in pulses:              # the source already caps the list (_slim_otx)
        if not isinstance(pulse, dict):
            continue
        fw, fam_present = _otx_collect(_otx_family_values(pulse.get("malware_families")),
                                       families)
        aw, adv_present = _otx_collect([pulse.get("adversary")], adversaries)
        fam_withheld += fw
        adv_withheld += aw
        if not fam_present and not adv_present:
            unstructured += 1

    # The source returns only the first pulses; say so rather than let the agent
    # read "no family" as a statement about all of them.
    total = response.get("total_pulses")
    if not isinstance(total, int) or isinstance(total, bool):
        total = response.get("pulse_count")
    partial = ""
    if response.get("pulses_truncated") or (
            isinstance(total, int) and not isinstance(total, bool) and total > len(pulses)):
        of = f" of {total}" if isinstance(total, int) and total > len(pulses) else ""
        partial = (f" Only the first {len(pulses)}{of} pulses were returned and "
                   "examined; the others may name something else.")

    hints: list[str] = []
    if families or fam_withheld:
        names = list(families.values())
        if names:
            head = (f"PIVOT_HINT: OTX pulse(s) listing {value} name "
                    + _otx_named("malware family", "malware families",
                                 "pulses[].malware_families", names,
                                 _OTX_MAX_FAMILIES, fam_withheld))
        else:
            head = (f"PIVOT_HINT: OTX pulse(s) listing {value} carry {fam_withheld} "
                    "malware family value(s) not repeated here (not a short plain "
                    "name): read them in "
                    "`pulses[].malware_families` and copy them exactly")
        hints.append(
            head
            + ". Put it in the graph now, as for a ThreatFox family: "
            "add_node('report', <family>, source='otx', metadata={'malware_family': "
            "<family>, 'otx_pulse': <pulse name>}) and add_edge from this indicator "
            "with the pulse as evidence. A pulse is a community claim, and popular or "
            "benign infrastructure is listed in many pulses — keep confidence moderate "
            "and corroborate with threatfox_search / malwarebazaar_signature before "
            "writing it up as attribution." + partial
        )
    if adversaries or adv_withheld:
        names = list(adversaries.values())
        if names:
            head = (f"PIVOT_HINT: OTX pulse(s) listing {value} name "
                    + _otx_named("adversary", "adversaries", "pulses[].adversary",
                                 names, _OTX_MAX_ADVERSARIES, adv_withheld))
        else:
            head = (f"PIVOT_HINT: OTX pulse(s) listing {value} carry {adv_withheld} "
                    "adversary value(s) not repeated here (not a short plain "
                    "name): read them in `pulses[].adversary` and "
                    "copy them exactly")
        hints.append(
            head
            + ". Do not lose it: record it on this indicator's node "
            "(metadata={'otx_adversary': <name>, 'otx_pulse': <pulse name>}, "
            "source='otx'). One pulse is a single uncorroborated claim — create the "
            "threat_actor node only once a second independent source agrees." + partial
        )
    if unstructured and not hints:
        hints.append(
            f"PIVOT_HINT: {unstructured} OTX pulse(s) list {value} without a structured "
            "malware family or adversary. Their titles (`pulses[].name`) are free text "
            "written by the pulse author: read them, and if one names a family or actor "
            "relevant to this investigation, record the pulse as "
            "add_node('report', <pulse name>, source='otx') linked to this indicator. "
            "Do not record a malware family or a threat_actor node from a title alone."
            + partial
        )
    return hints


# Dispatch table for cti_mcp wrappers to call.
HINT_DISPATCH = {
    "otx_domain": hint_for_otx_indicator,
    "otx_ip": hint_for_otx_indicator,
    "otx_file": hint_for_otx_indicator,
    "rdap_domain": hint_for_rdap_domain,
    "rdap_ip": hint_for_rdap_ip,
    "virustotal_domain": hint_for_virustotal_domain,
    "virustotal_ip": hint_for_virustotal_ip,
    "virustotal_file": hint_for_virustotal_file,
    "virustotal_resolutions_ip": hint_for_virustotal_resolutions_ip,
    "urlscan_result": hint_for_urlscan_result,
    "urlscan_search": hint_for_urlscan_search,
    "dns_resolve": hint_for_dns_resolve,
    "reverse_dns": hint_for_reverse_dns,
    "circl_hash_lookup": hint_for_circl_hash_lookup,
    "tor_exit_check": hint_for_tor_exit_check,
    "dnstwist_permutations": hint_for_dnstwist_permutations,
    "leakix_host": hint_for_leakix_host,
    "pulsedive_indicator": hint_for_pulsedive_indicator,
    "internetdb_ip": hint_for_internetdb_ip,
    "shodan_host": hint_for_shodan_host,
    "shodan_host_count": hint_for_shodan_host_count,
}


def with_hints(tool_name: str, response: Any, primary_arg: str) -> Any:
    """Wrap a source response with `_pivot_hints` if the dispatch knows the tool.
    Returns the response unchanged if the tool isn't registered or response
    isn't a dict (best-effort, never raises)."""
    fn = HINT_DISPATCH.get(tool_name)
    if not fn or not isinstance(response, dict):
        return response
    try:
        hints = fn(response, primary_arg)
    except Exception:
        return response
    if hints:
        # Avoid clobbering existing keys; merge into a list.
        existing = response.get("_pivot_hints")
        if isinstance(existing, list):
            response["_pivot_hints"] = existing + hints
        else:
            response["_pivot_hints"] = hints
    return response
