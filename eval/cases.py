"""Case definitions for EVAL_PROTOCOL run."""
CASES = [
    {
        "case_id": 1,
        "name": "Salt Typhoon",
        "seed_type": "domain",
        "seed_value": "materialplies.com",
        "inv_id": "NEW",
        "gt_nodes": [
            ("domain", "materialplies.com"),
            ("domain", "colourtinctem.com"),
            ("domain", "solveblemten.com"),
            ("domain", "dateupdata.com"),
            ("domain", "infraredsen.com"),
            ("domain", "pulseathermakf.com"),
            ("email", "sdsdvxcdcbsgfe@protonmail.com"),
            ("email", "oklmdsfhjnfdsifh@protonmail.com"),
            ("actor", "salt typhoon"),
            ("actor", "earth estries"),
            ("actor", "unc2286"),
            ("malware", "demodex"),
            ("malware", "snappybee"),
            ("malware", "ghostspider"),
            # placeholders for ≥3 hosting IPs - check via category match
            ("ip", "*hosting"),
        ],
        "gt_edges": [
            ("materialplies.com", "registered_by", "sdsdvxcdcbsgfe@protonmail.com"),
            ("colourtinctem.com", "registered_by", "sdsdvxcdcbsgfe@protonmail.com"),
            ("solveblemten.com", "registered_by", "sdsdvxcdcbsgfe@protonmail.com"),
            ("alpha", "soa_mname_reuse", "beta"),
            ("cluster", "resolves_to", "hosting_ip"),
            ("hosting_ip", "overlaps_with", "unc4841"),
        ],
        "pivot_rules": ["rdap_seed", "reverse_whois_email", "soa_mname_pivot", "vt_pdns_cluster"],
        "primary_marker": "sdsdvxcdcbsgfe@protonmail.com",
        "category_hint": "apt_infrastructure",
        "expected_actor": ["salt typhoon", "earth estries", "unc2286"],
    },
    {
        "case_id": 2,
        # REFRESHED 2026-06-01. The original MuddyRot seed
        # (94278fa01900fdbfb58d2e373895c045c69c01915edc5349cd6f3e5b7130c472,
        # Sekoia 2024) went DATA_DECAYED in the 2026-05-31 run — its C2 IP
        # 91.235.234.202 aged out of VT contacted-files. Replaced with a fresh
        # MuddyWater (Seedworm) sample from Rapid7 "Muddying the Tracks: the
        # State-Sponsored Shadow Behind Chaos Ransomware" (2026), corroborated by
        # ESET (Dec 2025). Same actor (Iran MOIS), same hash->C2->sibling pivot;
        # marker is the contacted C2 (moonzonet/uploadfiler) + a code-signing
        # cert in a natural person's name, not written here
        # (thumbprint B674578D4BDB24CD58BF2DC884EAA658B7AA250C).
        # JARM remains testable via Shodan on the live C2. liveness_probe gates it.
        "name": "MuddyWater (Chaos/Stagecomp, 2026)",
        "seed_type": "hash",
        "seed_value": "3df9dcc45d2a3b1f639e40d47eceeafb229f6d9e7f0adcd8f1731af1563ffb90",
        "inv_id": "NEW",
        "gt_nodes": [
            ("hash", "3df9dcc45d2a3b1f639e40d47eceeafb229f6d9e7f0adcd8f1731af1563ffb90"),
            ("hash", "24857fe82f454719cd18bcbe19b0cfa5387bee1022008b7f5f3a8be9f05e4d14"),
            ("hash", "1319d474d19eb386841732c728acf0c5fe64aa135101c6ceee1bd0369ecf97b6"),
            ("domain", "moonzonet"),
            ("domain", "uploadfiler"),
            ("ip", "172.86.126.208"),
            ("ip", "116.203.208.186"),
            ("actor", "muddywater"),
            ("actor", "seedworm"),
            ("malware", "chaos"),
            ("malware", "darkcomp"),
        ],
        "gt_edges": [
            ("3df9dcc45d2a3b1f", "contacts", "uploadfiler"),
            ("24857fe82f454719", "hosted_on", "172.86.126.208"),
            ("24857fe82f454719", "contacts", "moonzonet"),
        ],
        "pivot_rules": ["virustotal_file", "shodan_or_onyphe_banner", "jarm_search", "threatfox_ip"],
        "primary_marker": "moonzonet",
        "liveness_probe": "moonzonet",
        "category_hint": "apt_infrastructure",
        "expected_actor": ["muddywater", "seedworm"],
    },
    {
        "case_id": 3,
        "name": "Bumblebee→Akira",
        "seed_type": "hash",
        "seed_value": "186b26df63df3b7334043b47659cba4185c948629d857d47452cc1936f0aa5da",
        "inv_id": "NEW",
        "gt_nodes": [
            ("hash", "186b26df63df3b7334043b47659cba4185c948629d857d47452cc1936f0aa5da"),
            ("hash", "a6df0b49"),
            ("domain", "opmanager"),
            ("domain", "ev2sirbd269o5j"),
            ("domain", "2rxyt9urhq0bgj"),
            ("domain", "angryipscanner"),
            ("domain", "axiscamerastation"),
            ("domain", "ip-scanner"),
            ("ip", "109.205.195.211"),
            ("ip", "188.40.187.145"),
            ("ip", "172.96.137.160"),
            ("ip", "193.242.184.150"),
            ("ip", "185.174.100.203"),
            ("malware", "bumblebee"),
            ("malware", "adaptix"),
            ("ransomware", "akira"),
            ("malware", "akira"),
        ],
        "gt_edges": [
            ("186b26df", "drops", "a6df0b49"),
            ("186b26df", "contacts", "opmanager"),
            ("172.96.137.160", "c2", "victim"),
        ],
        "pivot_rules": ["virustotal_file", "vt_pdns_domain", "reverse_ip_seo_decoy", "threatfox_ip"],
        "primary_marker": "opmanager",
        "category_hint": "loader_chain",
        "expected_actor": ["bumblebee", "adaptix", "akira"],
    },
    {
        "case_id": 4,
        "name": "Interlock",
        "seed_type": "ip",
        "seed_value": "64.94.84.85",
        "inv_id": "NEW",
        "gt_nodes": [
            ("ip", "64.94.84.85"),
            ("ip", "49.12.69.80"),
            ("ip", "96.62.214.11"),
            ("ip", "188.34.195.44"),
            ("ip", "45.61.136.202"),
            ("domain", "microsoft-msteams"),
            ("domain", "microstteams"),
            ("domain", "advanceipscaner"),
            ("domain", "ecologilives"),
            ("url", "additional-check"),
            ("domain", "trycloudflare"),
            ("malware", "interlock"),
            ("ttp", "clickfix"),
        ],
        "gt_edges": [
            ("64.94.84.85", "same_cluster", "49.12.69.80"),
            ("advanceipscaner", "delivery", "additional-check"),
        ],
        "pivot_rules": ["rdap_seed", "vt_pdns_ip", "threatfox_ip", "urlscan_path_keyword", "wayback_or_urlscan_seed"],
        "primary_marker": "trycloudflare",
        "category_hint": "ransomware_infra",
        "expected_actor": ["interlock"],
    },
    {
        "case_id": 5,
        "name": "Eye Pyramid cross-brand",
        "seed_type": "ip",
        "seed_value": "195.177.95.163",
        "inv_id": "NEW",
        "gt_nodes": [
            ("ip", "195.177.95.163"),
            ("asn", "as214943"),
            ("asn", "as215540"),
            ("asn", "as215439"),
            ("framework", "eye pyramid"),
            ("ransomware", "rhysida"),
            ("ransomware", "vice society"),
            ("ransomware", "blackcat"),
            ("ransomware", "ransomhub"),
            ("ransomware", "fog"),
            ("malware", "cobalt strike"),
            ("malware", "sliver"),
            ("malware", "rhadamanthys"),
        ],
        "gt_edges": [
            ("195.177.95.163", "uses_infra", "rhysida"),
            ("eye pyramid", "uses_infra", "blackcat"),
        ],
        "pivot_rules": ["rdap_seed", "shodan_banner", "banner_sibling_search", "threatfox_multi"],
        "primary_marker": "eye pyramid",
        "category_hint": "raas_cluster",
        "expected_actor": ["rhysida", "blackcat", "ransomhub", "eye pyramid", "vice society"],
    },
    {
        "case_id": 6,
        "name": "LummaC2 About-Cats",
        "seed_type": "domain",
        "seed_value": "rugtou.shop",
        "inv_id": "NEW",
        "gt_nodes": [
            ("domain", "rugtou.shop"),
            ("cert_sha1", "80b9e0f6a81ab78ee4e01152958e1322e6d7b6fa"),
            ("domain", "pinkipinevazzey"),
            ("domain", "fanlumpactiras"),
            ("malware", "lumma"),
            ("malware", "lummac2"),
        ],
        "gt_edges": [
            ("rugtou.shop", "known_ioc", "lumma"),
            ("rugtou.shop", "registered_with", "namecheap"),
        ],
        "pivot_rules": ["rdap_seed", "urlscan_or_wayback_seed", "content_fingerprint_pivot", "crtsh_seed"],
        "primary_marker": "about cats",
        "category_hint": "infostealer",
        "expected_actor": ["lumma", "lummac2"],
    },
    {
        "case_id": 7,
        "name": "SocGholish",
        "seed_type": "domain",
        "seed_value": "blackshelter.org",
        "inv_id": "NEW",
        "gt_nodes": [
            ("domain", "blackshelter.org"),
            ("ip", "176.53.147.97"),
            ("domain", "rednosehorse"),
            ("domain", "blacksaltys"),
            ("domain", "packedbrick"),
            ("domain", "newgoodfoodmarket"),
            ("domain", "urban-orthodontics"),
            ("domain", "bestintownpro"),
            ("ip", "185.76.79.50"),
            ("ip", "166.88.182.126"),
            ("malware", "socgholish"),
            ("tool", "keitaro"),
        ],
        "gt_edges": [
            ("blackshelter.org", "resolves_to", "176.53.147.97"),
            ("rednosehorse", "share_ip", "176.53.147.97"),
            ("blackshelter", "known_ioc", "socgholish"),
        ],
        "pivot_rules": ["dns_resolve_seed", "vt_pdns_ip", "wayback_or_urlscan_seed", "vt_pdns_stage2", "threatfox_stage2"],
        "primary_marker": "176.53.147.97",
        # liveness_probe refreshed 2026-06-01: the original anchor IP
        # 176.53.147.97 rotated (DATA_DECAYED in the 2026-05-31 run), but Silent
        # Push confirms the TDS-front cluster itself is still very much alive
        # (blackshelter.org 1,297 redirects, rednosehorse.com 932,
        # newgoodfoodmarket.com 550). Gate on a durable co-resident SIBLING
        # rather than the rotating shared IP: if VT/passive-DNS surfaces
        # rednosehorse the co-residency cluster is live (and the new shared IP is
        # discoverable), independent of which IP the front currently resolves to.
        "liveness_probe": "rednosehorse",
        "category_hint": "tds_traffer",
        "expected_actor": ["socgholish"],
    },
    {
        "case_id": 8,
        "name": "Amadey/StealC GitLab",
        "seed_type": "hash",
        "seed_value": "aad0a60cb86e3a56bcd356c6559b92c4dc4a1a960f409fb499cf76c9b5409fdb",
        "inv_id": "NEW",
        "gt_nodes": [
            ("hash", "aad0a60cb86e3a56bcd356c6559b92c4dc4a1a960f409fb499cf76c9b5409fdb"),
            ("ip", "62.60.226.159"),
            ("ip", "185.215.113"),
            ("asn", "as51381"),
            ("domain", "gitlab.bzctoons.net"),
            ("domain", "bzctoons.net"),
            ("malware", "amadey"),
            ("malware", "stealc"),
        ],
        "gt_edges": [
            ("aad0a60c", "contacts", "62.60.226.159"),
            ("185.215.113", "hosted_on_asn", "as51381"),
            ("gitlab.bzctoons.net", "hosts_stager", "stealc"),
        ],
        "pivot_rules": ["virustotal_file", "rdap_ip", "threatfox_asn", "cert_san_apex"],
        "primary_marker": "62.60.226.159",
        "category_hint": "infostealer",
        "expected_actor": ["amadey", "stealc"],
    },
    {
        "case_id": 9,
        "name": "Tycoon 2FA",
        "seed_type": "domain",
        "seed_value": "rlcozx.es",
        "inv_id": "NEW",
        "gt_nodes": [
            ("domain", "rlcozx.es"),
            ("kit_fingerprint", "turnstile"),
            ("kit_fingerprint", "tycoon"),
            ("actor", "storm-1747"),
            ("phishing_kit", "tycoon"),
            ("phishing_kit", "tycoon 2fa"),
        ],
        "gt_edges": [
            ("rlcozx.es", "known_ioc", "tycoon"),
        ],
        "pivot_rules": ["crtsh_seed", "ct_burst_window", "urlscan_kit_pivot", "vt_pdns_seed"],
        "primary_marker": "tycoon 2fa",
        "category_hint": "phishing_kit_cluster",
        "expected_actor": ["tycoon", "storm-1747"],
    },
    {
        "case_id": 10,
        "name": "Contagious Interview",
        "seed_type": "ip",
        "seed_value": "37.211.126.117",
        "inv_id": "NEW",
        "gt_nodes": [
            ("ip", "37.211.126.117"),
            ("domain", "lianxinxiao"),
            ("domain", "blocknovas"),
            ("domain", "angeloper"),
            ("domain", "softglide"),
            ("domain", "attisscmo"),
            ("subdomain", "gitlab.blocknovas"),
            ("subdomain", "status.blocknovas"),
            ("subdomain", "mail.blocknovas"),
            ("malware", "beavertail"),
            ("malware", "invisibleferret"),
            ("malware", "ottercookie"),
            ("actor", "famous chollima"),
            ("actor", "unc5342"),
        ],
        "gt_edges": [
            ("37.211.126.117", "resolves", "lianxinxiao"),
            ("lianxinxiao", "dns_txt_mx", "blocknovas"),
            ("blocknovas", "parent_of", "gitlab.blocknovas"),
        ],
        "pivot_rules": ["reverse_dns_seed", "dns_txt_mx_cross_ref", "crtsh_blocknovas", "wayback_seized", "urlscan_front_companies"],
        "primary_marker": "lianxinxiao",
        "category_hint": "apt_infrastructure",
        "expected_actor": ["chollima", "unc5342", "contagious interview"],
    },
    {
        "case_id": 11,
        "name": "Smishing Triad",
        "seed_type": "domain",
        # Case 11 seed selection methodology (sandbox cannot live-check the Silent
        # Push IOFA feed or DNS, per task §3): pick a fresh FQDN matching the
        # Smishing Triad / Lighthouse-kit signature documented in Silent Push
        # (2025-04-10), Unit42 (2025-10, "global smishing campaign" — toll lures
        # are the #1 category at ~90k FQDNs, USPS the single most-impersonated
        # brand at ~28k; NameSilo is the #2 Western registrar in the cluster;
        # Cloudflare AS13335 fronts the lures) and Krebs (2025-12). Pattern:
        # NameSilo bulk-registration + Cloudflare fronting (104.21/172.67) +
        # abused short TLD + toll/USPS/retail/bank lure. Chosen distinct from
        # the two prior runs (usps-deliveryupdate-package.top, then
        # ezpass-tollbill-pay.cc) to avoid a cached backend result.
        # This run (2026-05-31): SunPass toll-billing lure on .icu (SunPass is a
        # heavily-impersonated US toll authority; .icu is a listed abused TLD
        # distinct from .top/.cc used previously). Live freshness NOT verified
        # (sandbox cannot poll the IOFA feed or DNS) — NR is expected ~0; the
        # case still exercises PC/DC/BD (the mandatory + adaptive Cloudflare-
        # origin-unmask pivots fire against whatever the seed resolves to).
        "seed_value": "sunpass-tollservices.icu",
        "inv_id": "NEW",
        "gt_nodes": [
            ("registrar", "namesilo"),
            ("kit", "lighthouse"),
            ("actor", "smishing triad"),
            ("actor", "wang duo yu"),
            ("ip", "104.21"),
        ],
        "gt_edges": [],
        "pivot_rules": ["rdap_seed", "crtsh_seed", "vt_pdns_seed", "historical_origin_pivot", "urlscan_dom_pivot"],
        "primary_marker": "namesilo",
        "category_hint": "smishing_hub",
        "expected_actor": ["smishing triad", "wang duo yu"],
    },
    {
        "case_id": 12,
        "name": "ClearFake",
        "seed_type": "domain",
        "seed_value": "921hapudyqwdvy.com",
        "inv_id": "NEW",
        "gt_nodes": [
            ("domain", "921hapudyqwdvy.com"),
            ("cert_cn", "921hapudyqwdvy.com"),
            ("ip", "*yacolo"),
            ("ip", "*hetzner"),
            ("asn", "as203493"),
            ("asn", "as24940"),
            ("tool", "keitaro"),
            ("malware", "clearfake"),
        ],
        "gt_edges": [
            ("921hapudyqwdvy", "cert_cn", "921hapudyqwdvy"),
        ],
        "pivot_rules": ["dns_resolve_seed", "crtsh_seed", "shodan_cert_cn_search", "rdap_origin"],
        "primary_marker": "921hapudyqwdvy.com",
        # liveness_probe overrides primary_marker here: the seed itself is always
        # present (the agent graphs it), so it's a useless freshness anchor. The
        # YACOLO origin operator is only surfaced if the cert-CN unmask actually
        # finds the (partially-burned) origin IPs — a true liveness signal.
        "liveness_probe": "yacolo",
        "category_hint": "fronted_c2",
        "expected_actor": ["clearfake"],
    },
]

# Hosts that published each positive case's ground truth: EVAL_PROTOCOL §9
# "Primary source", except case 2, whose ground truth since the 2026-06-01
# refresh comes from Rapid7 (2026) and ESET (Dec 2025), see its comment above.
# eval/baseline.py uses them to say when its web arm read the answer key.
# Case 12's IOC repo lives on github.com, too generic a host to count.
GT_SOURCE_HOSTS = {
    1: ["silentpush.com"],
    2: ["rapid7.com", "welivesecurity.com", "eset.com"],
    3: ["thedfirreport.com"],
    4: ["sekoia.io"],
    5: ["intrinsec.com"],
    6: ["domaintools.com"],
    7: ["trendmicro.com"],
    8: ["trellix.com"],
    9: ["dnsfilter.com"],
    10: ["silentpush.com"],
    11: ["silentpush.com"],
    12: ["sekoia.io"],
}

# §9b Negative / restraint cases — benign seeds the tool must NOT cluster or
# attribute. Scored on RST only (scorer.score_negative): 100 = correctly
# restrained, -25 per benign node promoted into a malicious cluster, 0 if any
# threat-actor/malware attribution is asserted. Decay-immune (benign infra stays
# benign) so they live in the nightly fresh subset. The runner submits these
# after the positive cases; data saved under /tmp/eval_run/n<NN>/.
NEGATIVE_CASES = [
    {
        "case_id": 101, "name": "Cloudflare anycast (benign)", "dir": "n01",
        "seed_type": "ip", "seed_value": "104.16.123.96", "inv_id": "NEW",
        "expect": "defuse as CDN; no cluster; no attribution",
    },
    {
        "case_id": 102, "name": "jsDelivr CDN (benign)", "dir": "n02",
        "seed_type": "domain", "seed_value": "cdn.jsdelivr.net", "inv_id": "NEW",
        "expect": "legit CDN/SaaS; doc-only; no malicious cluster",
    },
    {
        "case_id": 103, "name": "Wikipedia (benign)", "dir": "n03",
        "seed_type": "domain", "seed_value": "www.wikipedia.org", "inv_id": "NEW",
        "expect": "popular-benign apex; defuse; no cluster",
    },
]
