"""The hosts the web arm of eval/baseline.py may open (EVAL_PROTOCOL §4.E, from lot 3).

WebFetch connects from the machine that runs the eval. Left open, the model visits
the seed's own address and the domains it finds around it: a command server then
sees the operator's IP and learns that it is being looked at. A block list cannot
prevent that, since the hosts to block are the ones the run is there to find. So
this is an allow list: everything else is refused by the CLI, bare IPs included.

What may be here: a service that answers questions about indicators from its own
data, a feed, a registry, a publisher (vendor research, security press, CERT), a
code host. What may not: a relay that opens any page on request (r.jina.ai,
allorigins, web.archive.org and its /save/), a service that probes the target when
its page is asked for (hackertarget.com's httpheaders and nmap, viewdns.info's
portscan, sitecheck.sucuri.net, pulsedive.com's probe, URL scanners: the target is still reached, by
someone else's address, on our request; in doubt, left out), a link shortener, a host where anyone
puts up a site (pages.dev, github.io, blogspot).

One live path is kept, dns.google: a lookup can reach the name server of the domain
asked about, from Google's resolvers, as any passive reader's resolver would.

An entry covers the host and its subdomains. Changing the list changes the arm:
change VERSION with it, before a batch is drawn, never between two seeds of one.
Stdlib only, no import.
"""

VERSION = "reference-hosts/1"

HOSTS = (
    # indicator lookups, sandboxes, feeds
    "abuse.ch", "abuseipdb.com", "alienvault.com", "any.run", "blocklist.de", "censys.io",
    "circl.lu", "criminalip.io", "crowdsec.net", "filescan.io", "greynoise.io", "hunt.io",
    "hybrid-analysis.com", "intezer.com",
    "joesandbox.com", "leakix.net", "maltiverse.com", "metadefender.com", "mnemonic.no",
    "nerd.cesnet.cz", "netlas.io", "onyphe.io", "opswat.com", "phishtank.com", "phishtank.org",
    "projecthoneypot.org", "reportedip.de", "scamalytics.com", "shodan.io",
    "spamhaus.org", "talosintelligence.com", "threatbook.io", "threatminer.org", "tria.ge",
    "urlscan.io", "virustotal.com", "vulners.com", "zoomeye.hk", "zoomeye.org",
    # DNS, certificates, registration, routing
    "apnic.net", "arin.net", "bgp.he.net", "bgp.tools", "certspotter.com", "crt.sh",
    "db-ip.com", "dns.google", "dnsdumpster.com", "domaintools.com",
    "icann.org", "ip-api.com", "ipinfo.io", "lacnic.net", "afrinic.net",
    "rapiddns.io", "rdap.centralnic.com", "rdap.nic.top", "rdap.org", "rdap.verisign.com",
    "ripe.net", "securitytrails.com", "whois.com", "whois.jprs.jp",
    # vendor research
    "akamai.com", "anomali.com", "bitdefender.com", "bitsight.com", "blackberry.com",
    "catonetworks.com", "checkpoint.com", "cisco.com", "blog.cloudflare.com", "cloudsek.com",
    "cofense.com", "crowdstrike.com", "cyble.com", "cybereason.com", "cyfirma.com",
    "darktrace.com", "dnsfilter.com", "elastic.co", "esentire.com", "eset.com", "fortinet.com",
    "forescout.com", "f-secure.com", "group-ib.com", "blog.gridinsoft.com", "huntress.com",
    "infoblox.com", "intel471.com", "intrinsec.com", "jamf.com", "kaspersky.com",
    "lumen.com", "malwarebytes.com", "mandiant.com", "mcafee.com", "netskope.com", "nccgroup.com",
    "objective-see.org", "paloaltonetworks.com", "proofpoint.com", "prodaft.com", "qualys.com",
    "rapid7.com", "recordedfuture.com", "redcanary.com", "resecurity.com", "reversinglabs.com",
    "securelist.com", "secureworks.com", "securemac.com", "sekoia.io", "sentinelone.com",
    "silentpush.com", "socradar.io", "sophos.com", "blog.sucuri.net", "symantec.com", "sysdig.com",
    "team-cymru.com", "trellix.com", "trendmicro.com", "trustwave.com", "validin.com",
    "volexity.com", "welivesecurity.com", "withsecure.com", "wiz.io", "zscaler.com",
    # independent research, security press, CERTs, references
    "attack.mitre.org", "bleepingcomputer.com", "cert.gov.ua", "cert.pl", "cert.ssi.gouv.fr",
    "cisa.gov", "cyber.gov.au", "cybersecuritynews.com", "darkreading.com", "fbi.gov",
    "gbhackers.com", "helpnetsecurity.com", "ic3.gov", "infosecurity-magazine.com",
    "isc.sans.edu", "jpcert.or.jp", "krebsonsecurity.com", "malpedia.caad.fkie.fraunhofer.de",
    "malware-traffic-analysis.net", "malwaretips.com", "microsoft.com", "ncsc.gov.uk",
    "securityaffairs.com", "securityweek.com", "thedfirreport.com", "thehackernews.com",
    "therecord.media", "theregister.com", "virusbulletin.com", "wikipedia.org",
    # code and write-ups on shared platforms that serve text, not sites
    "github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gitlab.com",
    "medium.com", "reddit.com",
)
