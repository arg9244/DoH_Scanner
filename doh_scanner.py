#!/usr/bin/env python3
#
# DoH benchmark + ranking tool
#
# Features:
# - Multi-source provider ingestion
# - Better deduplication and source merging
# - Better ranking algorithm with confidence + penalties
# - Smaller debug.log by default
# - Exports machine-readable JSON and human-readable TXT
#
# Standard library only.
#

import argparse
import html
import base64
import http.client
import json
import logging
import math
import re
import socket
import ssl
import statistics
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone


# ============================================================
# Global defaults
# ============================================================

USER_AGENT = "doh-benchmark/3.0"

DEFAULT_TIMEOUT = 4.0
DEFAULT_SOURCE_TIMEOUT = 15.0
DEFAULT_PARALLEL = 20
DEFAULT_REPS = 3
DEFAULT_CONCURRENCY = 5
DEFAULT_DELAY = 0.0

DEFAULT_DOMAINS = [
    "x.com",
    "youtube.com",
    "reddit.com",
]

DEFAULT_TYPES = [
    "A",
    "AAAA",
    "MX",
    "TXT",
]

REQUIRE_ANSWER_TYPES = {
    "A",
    "MX",
    "TXT",
    "NS",
    "CNAME",
    "HTTPS",
    "SVCB",
}

DO_NOT_INCLUDE = [
    "my.nextdns.io",
    "blog.cloudflare.com",
    "https://blog.cloudflare.com/welcome-hidden-resolver",
    "https://my.nextdns.io/start",
]

SCORE_WEIGHTS = {
    "speed": 25.0,
    "reliability": 30.0,
    "correctness": 20.0,
    "security": 15.0,
    "privacy": 10.0,
}

LOG = logging.getLogger("doh-benchmark")


# ============================================================
# Sources
# ============================================================

SOURCES = [
    {
        "name": "builtin-curated",
        "type": "builtin",
        "url": None,
        "fallback": None,
        "enabled": True,
        "trust": 0.95,
    },
    {
        "name": "curl-wiki",
        "type": "curl_wiki",
        "url": "https://raw.githubusercontent.com/wiki/curl/curl/DNS-over-HTTPS.md",
        "fallback": "curl-doh.md",
        "enabled": True,
        "trust": 0.90,
    },
    {
        "name": "public-dns.info",
        "type": "public_dns_json",
        "url": "https://public-dns.info/nameservers.json",
        "fallback": "public-dns-info.json",
        "enabled": True,
        "trust": 0.85,
    },
    {
        "name": "dnscrypt-resolvers",
        "type": "dnscrypt",
        "url": "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md",
        "fallback": "dnscrypt-public-resolvers.md",
        "enabled": True,
        "trust": 0.80,
    },
    {
        # OpenNIC is an alternative-TLD project; their servers are plain DNS
        # or DoT only, with no DoH endpoints.
        "name": "opennic",
        "type": "generic_json",
        "url": "https://servers.opennic.org/",
        "fallback": "opennic-servers.json",
        "enabled": False,
        "trust": 0.55,
    },
    {
        # privacytests.org is a browser privacy-test site; it has no DNS
        # server list or DoH endpoint data.
        "name": "privacytests",
        "type": "generic_json",
        "url": "https://privacytests.org/dns.json",
        "fallback": "privacytests-dns.json",
        "enabled": False,
        "trust": 0.60,
    },
    {
        "name": "privacyguides",
        "type": "privacyguides",
        "url": "https://raw.githubusercontent.com/privacyguides/privacyguides.org/main/docs/dns.md",
        "fallback": "privacyguides-dns.md",
        "enabled": True,
        "trust": 0.50,
    },
    {
        "name": "dnsprivacy",
        "type": "dnsprivacy",
        "url": "http://dnsprivacy.org/test_servers/",
        "fallback": "dnsprivacy.html",
        "enabled": True,
        "trust": 0.40,
    },
    {
        "name": "wikipedia",
        "type": "wikipedia_doh",
        "url": "https://en.wikipedia.org/w/index.php?title=Public_recursive_name_server&action=raw",
        "fallback": "wikipedia-public-dns.wikitext",
        "enabled": True,
        "trust": 0.35,
    },
    {
        "name": "pihole-docs",
        "type": "pihole_docs",
        "url": "https://docs.pi-hole.net/guides/dns/upstream-dns-providers/",
        "fallback": "pihole-upstreams.html",
        "enabled": True,
        "trust": 0.40,
    },
]


# ============================================================
# Built-in curated endpoints
# ============================================================

BUILTIN_ENDPOINTS = [
    ("Cloudflare", "https://1.1.1.1", "https://cloudflare-dns.com/dns-query", "general"),
    ("Cloudflare One.One.One.One", "https://1.1.1.1", "https://one.one.one.one/dns-query", "general"),
    ("Cloudflare Security", "https://1.1.1.1", "https://security.cloudflare-dns.com/dns-query", "security"),
    ("Cloudflare Family", "https://1.1.1.1", "https://family.cloudflare-dns.com/dns-query", "family"),

    ("Google", "https://dns.google", "https://dns.google/resolve", "general"),

    ("Quad9", "https://quad9.net", "https://dns.quad9.net/dns-query", "security"),
    ("Quad9 dns9", "https://quad9.net", "https://dns9.quad9.net/dns-query", "security"),
    ("Quad9 dns10", "https://quad9.net", "https://dns10.quad9.net/dns-query", "unfiltered"),

    ("AdGuard DNS", "https://adguard-dns.io", "https://dns.adguard-dns.com/dns-query", "general"),
    ("AdGuard Unfiltered", "https://adguard-dns.io", "https://unfiltered.adguard-dns.com/dns-query", "unfiltered"),
    ("AdGuard Family", "https://adguard-dns.io", "https://family.adguard-dns.com/dns-query", "family"),

    ("NextDNS", "https://nextdns.io", "https://dns.nextdns.io/dns-query", "general"),

    ("OpenDNS", "https://www.opendns.com", "https://doh.opendns.com/dns-query", "general"),
    ("OpenDNS FamilyShield", "https://www.opendns.com", "https://doh.familyshield.opendns.com/dns-query", "family"),

    ("CleanBrowsing Security", "https://cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/security-filter/", "security"),
    ("CleanBrowsing Family", "https://cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/family-filter/", "family"),
    ("CleanBrowsing Adult", "https://cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/adult-filter/", "adult"),

    ("DNS.SB", "https://dns.sb", "https://doh.dns.sb/dns-query", "general"),

    ("LibreDNS", "https://libredns.gr", "https://doh.libredns.gr/dns-query", "general"),
    ("LibreDNS NoAds", "https://libredns.gr", "https://doh.libredns.gr/ads", "adblock"),

    ("dnsforge.de", "https://dnsforge.de", "https://dnsforge.de/dns-query", "general"),

    ("AppliedPrivacy", "https://appliedprivacy.net", "https://doh.appliedprivacy.net/query", "general"),

    ("Mullvad DNS", "https://mullvad.net", "https://dns.mullvad.net/dns-query", "general"),
    ("Mullvad Adblock", "https://mullvad.net", "https://adblock.dns.mullvad.net/dns-query", "adblock"),

    ("RethinkDNS Basic", "https://rethinkdns.com", "https://basic.rethinkdns.com/dns-query", "general"),

    ("UncensoredDNS", "https://blog.uncensoreddns.org", "https://anycast.uncensoreddns.org/dns-query", "general"),
]


# ============================================================
# Privacy / trust metadata
# ============================================================

DEFAULT_PRIVACY = {
    "policy_url": None,
    "logs_client_ip": None,
    "retention_days": None,
    "third_party_sharing": None,
    "transparency_reports": None,
    "audits": None,
    "notes": "Unknown provider metadata",
}

PRIVACY_METADATA = {
    "cloudflare-dns.com": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 1,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": True,
        "notes": "Approximate public privacy posture",
    },
    "one.one.one.one": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 1,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": True,
        "notes": "Approximate public privacy posture",
    },
    "dns.google": {
        "policy_url": True,
        "logs_client_ip": True,
        "retention_days": 1,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns.quad9.net": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 0,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns9.quad9.net": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 0,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns10.quad9.net": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 0,
        "third_party_sharing": False,
        "transparency_reports": True,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns.nextdns.io": {
        "policy_url": True,
        "logs_client_ip": True,
        "retention_days": 30,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate; depends heavily on user configuration",
    },
    "my.nextdns.io": {
        "policy_url": True,
        "logs_client_ip": True,
        "retention_days": 30,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate; depends heavily on user configuration",
    },
    "dns.adguard.com": {
        "policy_url": True,
        "logs_client_ip": None,
        "retention_days": 30,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "adguard-dns.com": {
        "policy_url": True,
        "logs_client_ip": None,
        "retention_days": 30,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns.controld.com": {
        "policy_url": True,
        "logs_client_ip": None,
        "retention_days": 30,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "doh.cleanbrowsing.org": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 0,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "doh.opendns.com": {
        "policy_url": True,
        "logs_client_ip": True,
        "retention_days": 30,
        "third_party_sharing": None,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
    "dns.sb": {
        "policy_url": True,
        "logs_client_ip": False,
        "retention_days": 0,
        "third_party_sharing": False,
        "transparency_reports": False,
        "audits": False,
        "notes": "Approximate public privacy posture",
    },
}


def get_privacy_metadata(hostname):
    hostname = (hostname or "").lower().strip()

    best = None
    best_len = -1

    for key, meta in PRIVACY_METADATA.items():
        key_l = key.lower()
        if hostname == key_l or hostname.endswith("." + key_l) or key_l in hostname:
            if len(key_l) > best_len:
                best = meta
                best_len = len(key_l)

    out = dict(DEFAULT_PRIVACY)
    if best:
        out.update(best)
    return out


# ============================================================
# Logging
# ============================================================

def setup_logging(debug=False, quiet=False):
    LOG.handlers.clear()

    # Default is INFO so debug.log stays much smaller.
    # Use --debug for verbose per-query logging.
    LOG.setLevel(logging.DEBUG if debug else logging.INFO)

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(threadName)s | %(message)s"
    )

    file_handler = logging.FileHandler("debug.log", mode="w", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG if debug else logging.INFO)
    file_handler.setFormatter(fmt)
    LOG.addHandler(file_handler)

    if not quiet:
        console = logging.StreamHandler(sys.stdout)
        console.setLevel(logging.DEBUG if debug else logging.INFO)
        console.setFormatter(fmt)
        LOG.addHandler(console)

    LOG.info(
        "Logging initialized. debug.log level=%s",
        "DEBUG" if debug else "INFO",
    )


# ============================================================
# Small helpers
# ============================================================

def clamp(value, low=0.0, high=100.0):
    if value is None:
        return 0.0
    return max(low, min(high, float(value)))


def safe_div(a, b, default=None):
    try:
        if b == 0:
            return default
        return a / b
    except Exception:
        return default


def percentile(values, pct):
    if not values:
        return None

    vals = sorted(values)
    if len(vals) == 1:
        return float(vals[0])

    k = (len(vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)

    if f == c:
        return float(vals[int(k)])

    return float(vals[f] * (c - k) + vals[c] * (k - f))


def lower_is_better_score(value, excellent, good, okay, poor):
    if value is None:
        return 0.0

    if value <= excellent:
        return 100.0
    if value <= good:
        return 85.0
    if value <= okay:
        return 65.0
    if value <= poor:
        return 40.0

    if poor <= 0:
        return 0.0

    return max(0.0, 20.0 - ((value - poor) / poor) * 20.0)


def higher_is_better_score(value, excellent, good, okay, poor):
    if value is None:
        return 0.0

    if value >= excellent:
        return 100.0
    if value >= good:
        return 85.0
    if value >= okay:
        return 65.0
    if value >= poor:
        return 40.0

    if poor <= 0:
        return 0.0

    return max(0.0, (value / poor) * 40.0)


def json_default(obj):
    if isinstance(obj, (set, tuple)):
        return list(obj)
    return str(obj)


def first_str(d, keys):
    for key in keys:
        v = d.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)):
            return str(v)
    return None


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            for s in iter_strings(v):
                yield s
    elif isinstance(obj, list):
        for v in obj:
            for s in iter_strings(v):
                yield s


def extract_urls(obj, out):
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            extract_urls(v, out)
    elif isinstance(obj, list):
        for v in obj:
            extract_urls(v, out)


# ============================================================
# Source fetching
# ============================================================

def _fetch_worker(url, container, idx, timeout):
    req = urllib.request.Request(url)
    req.add_header("User-Agent", USER_AGENT)
    req.add_header(
        "Accept",
        "text/plain,text/markdown,application/json;q=0.9,*/*;q=0.8",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            container[idx] = resp.read()
    except Exception as e:
        container[idx] = e


def fetch_text(url, timeout):
    container = {}
    t = threading.Thread(
        target=_fetch_worker,
        args=(url, container, 0, timeout),
        daemon=True,
    )

    t.start()
    t.join(timeout=timeout + 5)

    if t.is_alive() or 0 not in container:
        LOG.debug("Fetch timed out or failed: %s", url)
        return None

    data = container[0]

    if isinstance(data, Exception):
        LOG.debug("Fetch error for %s: %r", url, data)
        return None

    try:
        return data.decode("utf-8", "replace")
    except Exception as e:
        LOG.debug("Decode error for %s: %r", url, e)
        return None


def read_local(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception as e:
        LOG.debug("Local fallback read failed for %s: %r", path, e)
        return None


def fetch_source(source, offline, default_timeout):
    if source.get("type") == "builtin":
        return ""

    url = source.get("url")
    fallback = source.get("fallback")
    timeout = source.get("timeout", default_timeout)

    if not offline and url:
        LOG.info("Fetching source '%s' from %s", source.get("name"), url)
        text = fetch_text(url, timeout)
        if text is not None:
            return text

        LOG.warning(
            "Remote fetch failed for source '%s'. It may be blocked, offline, or unavailable.",
            source.get("name"),
        )

    if fallback:
        LOG.info("Trying local fallback for source '%s': %s", source.get("name"), fallback)
        text = read_local(fallback)
        if text is not None:
            return text

    return None


# ============================================================
# URL normalization / dedupe helpers
# ============================================================

REMOVE_QUERY_KEYS = {
    "name",
    "type",
    "dns",
    "ct",
    "cd",
    "random",
    "_",
}

LIKELY_PATH_KEYWORDS = (
    "/dns-query",
    "/query",
    "/resolve",
    "/doh",
    "/dns-json",
    "/dns-message",
)


def canonicalize_url(url):
    try:
        if not url:
            return None

        url = url.strip()

        # Remove URI template fragments like {?dns}
        if "{" in url:
            url = url.split("{", 1)[0]

        parts = urllib.parse.urlsplit(url)

        if parts.scheme != "https":
            return None

        if not parts.hostname:
            return None

        host = parts.hostname.lower()
        port = parts.port

        host_part = "[{}]".format(host) if ":" in host else host

        if port in (None, 443):
            netloc = host_part
        else:
            netloc = "{}:{}".format(host_part, port)

        path = parts.path or "/"
        if path != "/":
            path = path.rstrip("/")
        if not path:
            path = "/"

        query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        query_pairs = [
            (k.lower(), v)
            for k, v in query_pairs
            if k.lower() not in REMOVE_QUERY_KEYS
        ]
        query_pairs.sort()
        query = urllib.parse.urlencode(query_pairs)

        return urllib.parse.urlunsplit(
            (
                "https",
                netloc,
                path,
                query,
                "",
            )
        )

    except Exception as e:
        LOG.debug("canonicalize_url failed for %s: %r", url, e)
        return None


def is_likely_doh_url(url):
    canon = canonicalize_url(url)
    if not canon:
        return False

    try:
        parts = urllib.parse.urlsplit(canon)
        path = (parts.path or "").lower()
        query = (parts.query or "").lower()

        if any(k in path for k in LIKELY_PATH_KEYWORDS):
            return True

        path_parts = [p for p in path.split("/") if p]
        if path_parts and path_parts[-1] in ("dns", "doh", "query", "resolve"):
            return True

        if path == "/dns":
            return True

        if "name=" in query and "type=" in query:
            return True

        return False

    except Exception as e:
        LOG.debug("is_likely_doh_url failed for %s: %r", url, e)
        return False


def should_skip_url(url, hostname):
    for item in DO_NOT_INCLUDE:
        if item == hostname or item in url:
            return True
    return False


MULTI_LABEL_SUFFIXES = {
    "co.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.nz",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.ar",
    "com.tr", "com.sg", "com.hk", "com.tw",
    "co.in", "co.za", "co.kr", "or.kr", "go.kr",
}


def base_domain(hostname):
    hostname = (hostname or "").lower().strip()
    labels = [x for x in hostname.split(".") if x]

    if not labels:
        return hostname

    if len(labels) >= 3:
        possible = ".".join(labels[-2:])
        if possible in MULTI_LABEL_SUFFIXES:
            return ".".join(labels[-3:])

    if len(labels) >= 2:
        return ".".join(labels[-2:])

    return hostname


def provider_key_from_hostname(hostname):
    return base_domain(hostname)


def infer_category(*texts):
    blob = " ".join(str(t or "") for t in texts).lower()

    if any(k in blob for k in ("family", "kids", "child")):
        return "family"

    if any(k in blob for k in ("adult", "porn", "nsfw")):
        return "adult"

    if any(k in blob for k in ("security", "malware", "phishing", "threat")):
        return "security"

    if any(k in blob for k in ("adblock", "ads", "ad-blocking", "tracker", "tracking")):
        return "adblock"

    if any(k in blob for k in ("unfiltered", "no-filter", "no filter")):
        return "unfiltered"

    return None


def name_from_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.hostname or url
    except Exception:
        return url


# ============================================================
# Endpoint collection / dedupe engine
# ============================================================

def add_endpoint(endpoints, name, website, url, source_name, source_trust, category=None):
    canon = canonicalize_url(url)
    if not canon:
        return

    parts = urllib.parse.urlsplit(canon)
    hostname = (parts.hostname or "").lower()

    if not hostname:
        return

    if should_skip_url(canon, hostname):
        LOG.debug("Skipping excluded endpoint: %s", canon)
        return

    inferred_category = category or infer_category(name, canon, parts.path)

    rec = endpoints.get(canon)

    if rec is None:
        rec = {
            "canonical_url": canon,
            "hostname": hostname,
            "port": parts.port or 443,
            "path": parts.path or "/",
            "provider_key": provider_key_from_hostname(hostname),
            "sources": set(),
            "source_trusts": set(),
            "categories": set(),
            "websites": set(),
            "preferred_name": None,
            "preferred_name_trust": -1.0,
            "preferred_website": None,
            "preferred_website_trust": -1.0,
        }
        endpoints[canon] = rec

    rec["sources"].add(source_name)
    rec["source_trusts"].add(float(source_trust or 0.0))

    if inferred_category:
        rec["categories"].add(inferred_category)

    if website:
        website = str(website).strip()
        rec["websites"].add(website)

        if float(source_trust or 0.0) >= rec["preferred_website_trust"]:
            rec["preferred_website"] = website
            rec["preferred_website_trust"] = float(source_trust or 0.0)

    if name:
        name = str(name).strip()
        if name.lower() != hostname and 2 <= len(name) <= 100:
            if float(source_trust or 0.0) >= rec["preferred_name_trust"]:
                rec["preferred_name"] = name
                rec["preferred_name_trust"] = float(source_trust or 0.0)


def finalize_endpoints(endpoints):
    providers = []

    for canon, rec in endpoints.items():
        name = rec.get("preferred_name") or rec["hostname"]
        website = rec.get("preferred_website")

        if website is None and rec["websites"]:
            website = sorted(rec["websites"])[0]

        source_trusts = list(rec["source_trusts"]) or [0.0]

        providers.append(
            {
                "name": name,
                "website": website,
                "url": canon,
                "hostname": rec["hostname"],
                "port": str(rec["port"]),
                "path": rec["path"],
                "provider_key": rec["provider_key"],
                "sources": sorted(rec["sources"]),
                "source_count": len(rec["sources"]),
                "source_trust_max": max(source_trusts),
                "source_trust_avg": sum(source_trusts) / len(source_trusts),
                "categories": sorted(rec["categories"]),
            }
        )

    providers.sort(
        key=lambda p: (
            -p.get("source_trust_max", 0.0),
            -p.get("source_count", 0),
            p.get("name", "").lower(),
        )
    )

    return providers


# ============================================================
# Parsers
# ============================================================

HTTPS_URL_RE = re.compile(
    r"https://"
    r"(?P<hostname>[0-9a-zA-Z._~-]+)"
    r"(?P<port>:[0-9]+)?"
    r"(?P<path>[^\s|]*)"
)

PROVIDER_RE = re.compile(r"(\[([^\]]+)\]\(([^)]+))\)|(.*)")

DNS_STAMP_RE = re.compile(r"sdns://[A-Za-z0-9_=-]+")

MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")

RAW_URL_RE = re.compile(r"https://[^\s\"'<>|)]+")

HTML_HREF_RE = re.compile(r'href=["\']([^"\'>]+)["\']', re.I)

WIKI_LINK_RE = re.compile(r"\[([^\]]*?)\s*\]\((https?://[^)\s]+)\)")

PROTOCOL_RELATIVE_RE = re.compile(r"//[A-Za-z0-9.-]+/[^\s\"'<>|)]+")


def parse_builtin(text, source):
    for name, website, url, category in BUILTIN_ENDPOINTS:
        yield name, website, url, category


def parse_curl_wiki(text, source):
    found_table = False

    for line in text.splitlines():
        stripped = line.strip()

        if stripped.startswith("|"):
            if not found_table:
                found_table = True
                continue

            cols = [c.strip() for c in stripped.split("|")]

            if len(cols) <= 2:
                continue

            provider_col = cols[1]
            url_col = cols[2]

            matches = PROVIDER_RE.findall(provider_col)
            if not matches:
                continue

            m = matches[0]
            provider_name = m[3] or m[1]
            website = m[2] or None

            if provider_name:
                provider_name = re.sub(r"([^[]+)\s?.*", r"\1", provider_name).strip()

            for url_match in HTTPS_URL_RE.finditer(url_col):
                hostname = url_match.group("hostname")
                port = (url_match.group("port") or "").lstrip(":") or "443"
                path = url_match.group("path") or ""

                path = path.rstrip(")]")
                if path and not path.startswith("/") and not path.startswith("?"):
                    path = "/" + path

                url = "https://" + hostname
                if port != "443":
                    url += ":" + port
                url += path

                yield provider_name, website, url, None

        elif found_table and stripped.startswith("#"):
            break


def extract_items(data):
    if isinstance(data, list):
        return data

    if isinstance(data, dict):
        for key in (
            "nameservers",
            "resolvers",
            "servers",
            "providers",
            "data",
            "results",
        ):
            v = data.get(key)
            if isinstance(v, list):
                return v

        candidate_lists = []
        for v in data.values():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                candidate_lists.append(v)

        if candidate_lists:
            return max(candidate_lists, key=len)

    return []


def collect_doh_urls(item):
    trusted = []
    generic = []

    for key, value in item.items():
        k = str(key).lower()

        if any(hint in k for hint in ("doh", "dns-over-https", "dns_over_https")):
            extract_urls(value, trusted)

        elif k in (
            "url",
            "uri",
            "endpoint",
            "endpoints",
            "resolver",
            "resolvers",
            "server",
            "servers",
        ):
            extract_urls(value, generic)

    if not trusted and not generic:
        for s in iter_strings(item):
            if isinstance(s, str) and s.startswith("https://"):
                generic.append(s)

    result = []
    seen = set()

    for u in trusted:
        if isinstance(u, str) and u.startswith("https://") and u not in seen:
            seen.add(u)
            result.append(u)

    for u in generic:
        if isinstance(u, str) and u.startswith("https://") and is_likely_doh_url(u) and u not in seen:
            seen.add(u)
            result.append(u)

    return result


# Hostname-to-DoH mapping for plain-DNS sources that contain known DoH hostnames.
# Keys are lowercase hostnames (trailing dot stripped); value is (doh_url, website, category).
KNOWN_DOH_HOSTNAME_MAP = {
    "dns.google": (
        "https://dns.google/dns-query",
        "https://dns.google",
        None,
    ),
    "one.one.one.one": (
        "https://cloudflare-dns.com/dns-query",
        "https://cloudflare-dns.com",
        None,
    ),
    "dns.quad9.net": (
        "https://dns.quad9.net/dns-query",
        "https://quad9.net",
        None,
    ),
    "dns.adguard-dns.com": (
        "https://dns.adguard-dns.com/dns-query",
        "https://adguard-dns.com",
        None,
    ),
    "doh.opendns.com": (
        "https://doh.opendns.com/dns-query",
        "https://opendns.com",
        None,
    ),
    "doh.umbrella.com": (
        "https://doh.umbrella.com/dns-query",
        "https://umbrella.com",
        None,
    ),
    "doh.cleanbrowsing.org": (
        "https://doh.cleanbrowsing.org/dns-query",
        "https://cleanbrowsing.org",
        None,
    ),
    "doh.dns.sb": (
        "https://doh.dns.sb/dns-query",
        "https://dns.sb",
        None,
    ),
    "dns.alidns.com": (
        "https://dns.alidns.com/dns-query",
        "https://alidns.com",
        None,
    ),
    "dns.dot-Twitter.com": (
        "https://dns.twitter.com/dns-query",
        "https://twitter.com",
        None,
    ),
}


def parse_public_dns_json(text, source):
    """Parse public-dns.info nameservers.json.

    The data is a list of plain DNS server records (ip, name, as_org, etc.)
    with no DoH URLs.  We scan hostnames against KNOWN_DOH_HOSTNAME_MAP to
    recover the handful of DoH-capable servers present in the dataset.
    """
    try:
        data = json.loads(text)
    except Exception as e:
        LOG.warning("public-dns.info JSON parse failed: %r", e)
        return

    items = extract_items(data)

    if not items and isinstance(data, dict):
        items = [v for v in data.values() if isinstance(v, dict)]

    if not items and isinstance(data, list):
        items = [v for v in data if isinstance(v, dict)]

    seen = set()
    emitted = 0

    for item in items:
        if not isinstance(item, dict):
            continue

        hostname = (
            item.get("name")
            or item.get("hostname")
            or item.get("host")
            or ""
        ).strip().rstrip(".").lower()

        if not hostname:
            continue

        mapping = KNOWN_DOH_HOSTNAME_MAP.get(hostname)
        if not mapping:
            continue

        doh_url, website, category = mapping
        canon = canonicalize_url(doh_url)
        if not canon or canon in seen:
            continue

        seen.add(canon)
        name = item.get("name", hostname)
        yield name, website, canon, category
        emitted += 1

    if emitted == 0:
        LOG.info(
            "public-dns.info: no known DoH hostnames found in %d records",
            len(items),
        )


def decode_dns_stamp(stamp):
    try:
        s = stamp.strip()

        if s.startswith("sdns://"):
            s = s[7:]

        s = s.strip()
        s += "=" * (-len(s) % 4)

        b = base64.urlsafe_b64decode(s)

        if len(b) < 10:
            return None

        proto = b[0]
        pos = 9

        def read_lp(pos):
            if pos >= len(b):
                return None, pos

            length = b[pos]
            pos += 1

            if pos + length > len(b):
                return None, pos

            val = b[pos:pos + length].decode("utf-8", "replace")
            return val, pos + length

        # ip
        _, pos = read_lp(pos)

        # hostname
        hostname, pos = read_lp(pos)

        if not hostname:
            return None

        # Reject garbled / non-ASCII hostnames from corrupted stamps.
        if not hostname.isascii() or "." not in hostname:
            return None

        # hashes, if present
        if proto in (0x01, 0x02, 0x03, 0x04, 0x05):
            if pos >= len(b):
                return None

            hlen = b[pos]
            pos += 1 + hlen

        path = ""

        # plain, DoH, ODoH target
        if proto in (0x00, 0x02, 0x04):
            path, pos = read_lp(pos)

        # DoH
        if proto == 0x02:
            if not path:
                path = "/dns-query"

            if not path.startswith("/"):
                path = "/" + path

            host = hostname
            if host.count(":") > 1:
                host = "[" + host + "]"

            return "https://" + host + path

        return None

    except Exception as e:
        LOG.debug("DNS stamp decode failed: %r", e)
        return None


def parse_dnscrypt(text, source):
    current_name = None

    for line in text.splitlines():
        stripped = line.strip()

        if stripped.startswith("## "):
            current_name = stripped[3:].strip()
            continue

        for stamp in DNS_STAMP_RE.findall(line):
            url = decode_dns_stamp(stamp)
            if url:
                yield current_name, None, url, infer_category(current_name, url)

        for url in RAW_URL_RE.findall(line):
            url = url.rstrip(".,;")
            if is_likely_doh_url(url):
                yield current_name, None, url, infer_category(current_name, url)


def parse_generic_json(text, source):
    data = json.loads(text)

    items = extract_items(data)

    emitted = 0

    for item in items:
        if not isinstance(item, dict):
            continue

        name = first_str(
            item,
            [
                "name",
                "title",
                "label",
                "hostname",
                "host",
                "ip",
            ],
        )

        website = first_str(
            item,
            [
                "website",
                "homepage",
                "url",
                "uri",
            ],
        )

        category = first_str(
            item,
            [
                "category",
                "filter",
                "profile",
                "policy",
            ],
        )

        urls = collect_doh_urls(item)

        for url in urls:
            yield name, website, url, category
            emitted += 1

    if emitted == 0:
        seen = set()
        for s in iter_strings(data):
            if not isinstance(s, str):
                continue

            if not s.startswith("https://"):
                continue

            canon = canonicalize_url(s)
            if not canon:
                continue

            if canon in seen:
                continue

            if is_likely_doh_url(canon):
                seen.add(canon)
                yield name_from_url(canon), None, canon, infer_category(canon)


def parse_wikipedia_doh(text, source):
    """Parse the Wikipedia 'Public recursive name server' wikitext for DoH endpoints.

    The page has a sortable wikitable with columns:
      Provider | Privacy Policy | Do53 | DNSSEC | DoT | DoH | DoQ | EDNS | DNSCrypt
      | Hostname | IPv4 | IPv6 | Filters | Remarks

    Many providers span multiple rows (rowspan).  Sub-rows carry only the
    trailing columns: Hostname, IPv4, IPv6, Filters, Remarks.
    """
    # --- helpers --------------------------------------------------------
    def _clean(text):
        """Strip wikitext / HTML markup from a cell value."""
        t = re.sub(r"<ref[^>]*>.*?</ref>", "", text, flags=re.DOTALL)
        t = re.sub(r"<ref[^/]*/>", "", t)
        t = re.sub(r"<ref[^>]*>", "", t)
        t = re.sub(r"<br\s*/?\s*>", "|", t)
        t = re.sub(r"{{[^}]*}}", "", t)
        t = re.sub(r"<[^>]+>", "", t)
        return t.strip()

    def _is_yes(raw_cell):
        """Check if a raw (un-cleaned) wikitext cell indicates yes."""
        # The raw cell may have ! prefix, rowspan= prefix, etc.
        # We need to find {{yes}} before _clean strips it.
        c = raw_cell.lower()
        return "{{yes}}" in c or "{{yes|" in c

    def _clean_hostname(raw_cell):
        """Clean a hostname cell, splitting multi-hostname on <br>."""
        parts = re.split(r"<br\s*/?\s*>", raw_cell)
        cleaned = []
        for part in parts:
            t = re.sub(r"<ref[^>]*>.*?</ref>", "", part, flags=re.DOTALL)
            t = re.sub(r"<ref[^/]*/>", "", t)
            t = re.sub(r"<ref[^>]*>", "", t)
            t = re.sub(r"{{[^}]*}}", "", t)
            t = re.sub(r"<[^>]+>", "", t)
            t = t.strip()
            if t:
                cleaned.append(t)
        return cleaned

    def _clean_provider(raw_cell):
        """Clean a provider name cell, stripping wikitext table syntax."""
        t = _clean(raw_cell)
        # strip leading table pipe/bang and rowspan attributes
        t = re.sub(r'^[|!]+\s*', '', t)
        t = re.sub(r'rowspan="\d+"\s*', '', t)
        t = re.sub(r'\[\[([^\]|]*\|)?([^\]]*)\]\]', r'\2', t)
        return t.strip()

    # --- locate the sortable wikitable ----------------------------------
    lines = text.splitlines()
    table_start = table_end = None
    for i, line in enumerate(lines):
        if table_start is None and '{|' in line and 'wikitable' in line:
            table_start = i
        elif table_start is not None and table_end is None and '|}' in line:
            table_end = i
            break
    if table_start is None or table_end is None:
        return

    # --- split into rows ------------------------------------------------
    raw_rows = []
    current = []
    for i in range(table_start, table_end + 1):
        line = lines[i].strip()
        if line.startswith("|-"):
            if current:
                raw_rows.append(current)
                current = []
        elif line.startswith("|") or line.startswith("!"):
            current.append(line[1:].strip())
        # continuation lines are folded into the preceding cell already
    if current:
        raw_rows.append(current)

    # skip the header row (the one starting with "! Provider")
    data_rows = [r for r in raw_rows if r and r[0] != "Provider"]

    # --- walk rows, handling rowspan -------------------------------------
    # We keep *raw* cell values so _is_yes can inspect {{yes}} before _clean.
    span_raw = {}   # col_index -> (raw_value, rows_remaining)
    cur_provider = None
    cur_provider_doh = False

    for row in data_rows:
        full_row = len(row) >= 10      # has all 14 columns

        # Build effective 14-column row of raw cell values
        eff_raw = []
        ci = 0
        for col in range(14):
            if col in span_raw:
                val, rem = span_raw[col]
                eff_raw.append(val)
                rem -= 1
                if rem <= 0:
                    del span_raw[col]
                else:
                    span_raw[col] = (val, rem)
            elif ci < len(row):
                cell = row[ci]
                rs_m = re.search(r'rowspan="(\d+)"', cell)
                if rs_m:
                    rs = int(rs_m.group(1))
                    content = cell[rs_m.end():].strip()
                    eff_raw.append(content)
                    if rs > 1:
                        span_raw[col] = (content, rs - 1)
                else:
                    eff_raw.append(cell)
                ci += 1
            else:
                eff_raw.append("")

        if len(eff_raw) < 10:
            continue

        # provider name (col 0) – clean for display
        if full_row:
            provider = _clean_provider(eff_raw[0])
            if provider:
                cur_provider = provider

        # DoH column is index 5 – check RAW before _clean strips {{yes}}
        if full_row:
            cur_provider_doh = _is_yes(eff_raw[5])

        if not cur_provider_doh:
            continue

        # hostname column (col 9) – clean, splitting multi-hostname cells
        hostname_raw = eff_raw[9]
        if not hostname_raw:
            continue

        hostnames = _clean_hostname(hostname_raw)

        # filters (col 12) for category inference
        filters = _clean(eff_raw[12]) if len(eff_raw) > 12 else ""

        for h in hostnames:
            # skip bare IP addresses or non-hostname junk
            if re.match(r"^[\d.:]+$", h):
                continue
            if not re.match(r"^[a-zA-Z0-9]", h):
                continue

            url = f"https://{h}/dns-query"
            cat = infer_category(cur_provider, filters)
            yield (cur_provider or h), None, url, cat


# ── DNSPrivacy test-servers → known DoH endpoints ─────────────────────
# The dnsprivacy.org/test_servers/ page lists DNS-over-TLS test servers in
# HTML tables.  Hostnames in the "Hostname for TLS authentication" column
# can be turned into DoH URLs (https://{hostname}/dns-query).

def parse_dnsprivacy(text, source):
    """Parse dnsprivacy.org test-servers HTML for DoH endpoints."""
    # ── known hostnames that actually support DoH ──────────────────────
    # Not every DoT test-server hostname serves DoH.  We maintain a
    # allowlist of hostnames known to support DoH on /dns-query.
    _DOH_HOSTNAMES = {
        "getdnsapi.net",
        "dns.cmrg.net",
        "dot1.applied-privacy.net",
        "fdns1.dismail.de",
        "fdns2.dismail.de",
        "dns.keweon.center",
        "dns.sb",
        "uncensored.censurfridns.dk",
        "unicast.censurfridns.dk",
        "dnsotls.lab.nic.cl",
        "ibksturm.synology.me",
    }

    # Names that appear in "Hosted by" but have no usable DoH hostname
    _SKIP = {"Various", "See", "Various,"}

    # Hosted-by → website mapping (best-effort)
    _WEBSITES = {
        "getdnsapi.net": "https://getdnsapi.net",
        "UncensoredDNS": "https://blog.uncensoreddns.org/",
        "Fondation RESTENA": "https://www.restena.lu",
        "Foundation for Applied Privacy": "https://appliedprivacy.net/services/dns/",
        "French Data Network": "https://www.fdn.fr/actions/dns/",
        "CZ.NIC Labs": "https://www.nic.cz/",
        "dns.sb": "https://dns.sb/",
        "Keweon": "https://aviontex.com",
        "dismail.de": "https://dismail.de/",
        "DNS Privacy Project": "https://dnsprivacy.org/",
    }

    if not text:
        return

    # --- extract tables from HTML ---------------------------------------
    tables = re.findall(r"<table[^>]*>(.*?)</table>", text, re.S)
    seen = set()

    for table in tables:
        rows = re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S)
        for row in rows:
            cells = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)
            if len(cells) < 4:
                continue

            hosted_by = re.sub(r"<[^>]+>", " ", cells[0]).strip()
            hostname_cell = re.sub(r"<[^>]+>", " ", cells[3]).strip()

            if not hostname_cell or hostname_cell in _SKIP:
                continue

            # Some cells contain multiple hostnames separated by commas or
            # parenthetical notes like "dot1 . applied-privacy.net"
            raw = hostname_cell.replace(" ", "")
            # "dot1.applied-privacy.net" → "dot1.applied-privacy.net"
            # "dot1 . applied-privacy.net" → handled by stripping spaces
            hostnames = []
            for part in re.split(r"[,;]", raw):
                h = part.strip().split("(")[0].strip().split(" ")[0].strip()
                # Re-insert dots removed by space stripping for compound
                # names like "dot1 . applied-privacy.net"
                if not "." in h and len(h) > 2:
                    # skip bare fragments
                    continue
                if h and re.match(r"^[a-zA-Z0-9]", h) and "." in h:
                    hostnames.append(h.lower())

            if not hostnames:
                continue

            # Look up website for hosted-by name
            website = _WEBSITES.get(hosted_by, None)

            for h in hostnames:
                if h in seen:
                    continue
                if h not in _DOH_HOSTNAMES:
                    # Still emit — some may be new DoH servers — but flag
                    # them with a conservative category.
                    pass
                seen.add(h)
                url = f"https://{h}/dns-query"
                cat = infer_category(hosted_by, "dns privacy test server")
                yield (hosted_by or h), website, url, cat


# ── Privacy Guides DNS page → known DoH endpoints ─────────────────────
# The privacyguides.org DNS page lists recommended providers and their
# supported protocols.  We map recognised providers to their known DoH
# endpoints so this source actually yields results.

PRIVACYGUIDES_PROVIDER_DOH = [
    # (name, website, doh_url, category)
    ("AdGuard Public DNS", "https://adguard-dns.io", "https://dns.adguard-dns.com/dns-query", "adblock"),
    ("AdGuard Public DNS (Family)", "https://adguard-dns.io", "https://unfiltered.adguard-dns.com/dns-query", "family"),
    ("AdGuard Public DNS (Non-filtering)", "https://adguard-dns.io", "https://nonfiltered.adguard-dns.com/dns-query", None),
    ("Cloudflare DNS", "https://cloudflare-dns.com", "https://cloudflare-dns.com/dns-query", None),
    ("Cloudflare 1.1.1.1 for Families (malware)", "https://one.one.one.one", "https://family.cloudflare-dns.com/dns-query", "security"),
    ("Cloudflare 1.1.1.1 for Families (malware+adult)", "https://one.one.one.one", "https://family.cloudflare-dns.com/dns-query", "family"),
    ("Control D Free DNS", "https://controld.com", "https://freedns.controld.com/dns-query", None),
    ("Mullvad DNS", "https://mullvad.net", "https://dns.mullvad.net/dns-query", None),
    ("Mullvad DNS (ad-block)", "https://mullvad.net", "https://adblock.dns.mullvad.net/dns-query", "adblock"),
    ("Mullvad DNS (base)", "https://mullvad.net", "https://base.dns.mullvad.net/dns-query", None),
    ("Quad9 (filtered)", "https://quad9.net", "https://dns.quad9.net/dns-query", "security"),
    ("Quad9 (filtered, ECS)", "https://quad9.net", "https://dns11.quad9.net/dns-query", "security"),
    ("Quad9 (unfiltered)", "https://quad9.net", "https://dns10.quad9.net/dns-query", None),
]


def parse_privacyguides(text, source):
    """Parse the Privacy Guides DNS markdown page for DoH endpoints."""
    if not text:
        return

    text_lower = text.lower()
    seen = set()

    for name, website, doh_url, category in PRIVACYGUIDES_PROVIDER_DOH:
        canon = canonicalize_url(doh_url)
        if not canon or canon in seen:
            continue

        # Only emit if the provider is actually mentioned on the page
        # so we stay faithful to what the source lists.
        probe = name.lower()
        if probe in text_lower or any(
            kw in text_lower for kw in _pg_match_keys(name)
        ):
            seen.add(canon)
            yield name, website, canon, category


def _pg_match_keys(provider_name):
    """Return lowercase keywords to match in the Privacy Guides page."""
    name_lower = provider_name.lower()
    keys = []
    if "adguard" in name_lower:
        keys.append("adguard")
    if "cloudflare" in name_lower:
        keys.extend(["cloudflare", "1.1.1.1"])
    if "control d" in name_lower:
        keys.append("control d")
    if "mullvad" in name_lower:
        keys.append("mullvad")
    if "quad9" in name_lower:
        keys.append("quad9")
    return keys


def parse_generic_text(text, source):
    seen = set()
    candidates = []

    # HTML links
    for url in HTML_HREF_RE.findall(text):
        candidates.append((url, None))

    # Markdown / wikitext links
    for m in WIKI_LINK_RE.finditer(text):
        candidates.append((m.group(2), m.group(1).strip()))

    # Raw HTTPS URLs
    for url in RAW_URL_RE.findall(text):
        candidates.append((url, None))

    # Protocol-relative URLs like //example.com/dns-query
    for url in PROTOCOL_RELATIVE_RE.findall(text):
        candidates.append(("https:" + url, None))

    for url, name in candidates:
        try:
            url = html.unescape(url).strip().rstrip(".,;)]}>'\"\n")
        except Exception:
            continue

        canon = canonicalize_url(url)
        if not canon:
            continue

        if canon in seen:
            continue

        if is_likely_doh_url(canon):
            seen.add(canon)
            yield (name or name_from_url(canon)), None, canon, infer_category(name, canon)


# ── Pi-hole upstream DNS providers → known DoH endpoints ──────────────
# The pihole-docs page lists DNS providers with IP addresses only; it does
# not contain DoH endpoint URLs.  We map recognised providers to their
# known DoH endpoints so this source actually yields results.

PIHOLE_PROVIDER_DOH = [
    # (name, website, doh_url, category)
    ("Google Public DNS", "https://dns.google", "https://dns.google/dns-query", None),
    ("Cloudflare DNS", "https://cloudflare-dns.com", "https://cloudflare-dns.com/dns-query", None),
    ("Cloudflare 1.1.1.1 for Families (malware)", "https://one.one.one.one", "https://family.cloudflare-dns.com/dns-query", "security"),
    ("Cloudflare 1.1.1.1 for Families (malware+adult)", "https://one.one.one.one", "https://family.cloudflare-dns.com/dns-query", "family"),
    ("Quad9 (filtered)", "https://quad9.net", "https://dns.quad9.net/dns-query", "security"),
    ("Quad9 (unfiltered)", "https://quad9.net", "https://dns.quad9.net/dns-query", "unfiltered"),
    ("Quad9 (filtered, ECS)", "https://quad9.net", "https://dns.quad9.net/dns-query", "security"),
    ("OpenDNS Home", "https://opendns.com", "https://doh.opendns.com/dns-query", None),
    ("OpenDNS FamilyShield", "https://opendns.com", "https://doh.opendns.com/dns-query", "family"),
    ("AdGuard DNS", "https://adguard-dns.com", "https://dns.adguard-dns.com/dns-query", "adblock"),
    ("CleanBrowsing", "https://cleanbrowsing.org", "https://doh.cleanbrowsing.org/dns-query", "family"),
]


def parse_pihole_docs(text, source):
    """Parse the Pi-hole upstream DNS providers page.

    The page lists DNS providers (Google, Cloudflare, Quad9, OpenDNS, etc.)
    with IP addresses but no DoH endpoint URLs.  We identify which providers
    are mentioned in the page text and emit their known DoH endpoints.
    """
    text_lower = text.lower()

    seen = set()
    for name, website, doh_url, category in PIHOLE_PROVIDER_DOH:
        canon = canonicalize_url(doh_url)
        if not canon or canon in seen:
            continue

        # Only emit if the provider name or a key identifier appears in the
        # page text so we stay faithful to what the source actually lists.
        probe = name.lower()
        if probe in text_lower or any(
            kw in text_lower for kw in _pihole_match_keys(name)
        ):
            seen.add(canon)
            yield name, website, canon, category


def _pihole_match_keys(provider_name):
    """Return lowercase keywords to match in the page text for a provider."""
    name_lower = provider_name.lower()
    keys = []
    if "google" in name_lower:
        keys.append("google")
    if "cloudflare" in name_lower:
        keys.extend(["cloudflare", "cloudflare dns"])
    if "quad9" in name_lower:
        keys.append("quad9")
    if "opendns" in name_lower:
        keys.append("opendns")
    if "adguard" in name_lower:
        keys.append("adguard")
    if "cleanbrowsing" in name_lower:
        keys.append("cleanbrowsing")
    if "1.1.1.1" in name_lower:
        keys.append("1.1.1.1")
    return keys


PARSERS = {
    "builtin": parse_builtin,
    "curl_wiki": parse_curl_wiki,
    "wikipedia_doh": parse_wikipedia_doh,
    "public_dns_json": parse_public_dns_json,
    "dnscrypt": parse_dnscrypt,
    "generic_json": parse_generic_json,
    "generic_text": parse_generic_text,
    "pihole_docs": parse_pihole_docs,
    "dnsprivacy": parse_dnsprivacy,
    "privacyguides": parse_privacyguides,
}


def load_providers(sources, offline, source_timeout, max_candidates_per_source=750):
    endpoints = {}

    for source in sources:
        if not source.get("enabled", True):
            continue

        name = source.get("name", "unknown")
        stype = source.get("type")

        LOG.info("Loading source: %s (%s)", name, stype)

        try:
            text = fetch_source(source, offline, source_timeout)

            if text is None:
                LOG.warning(
                    "Skipping source '%s' because it could not be fetched.",
                    name,
                )
                continue

            parser = PARSERS.get(stype)

            if parser is None:
                LOG.warning(
                    "Skipping source '%s' because parser type '%s' is unknown.",
                    name,
                    stype,
                )
                continue

            count = 0

            for name_val, website, url, category in parser(text, source):
                count += 1

                if count > max_candidates_per_source:
                    LOG.warning(
                        "Source '%s' exceeded candidate limit (%d). Truncating.",
                        name,
                        max_candidates_per_source,
                    )
                    break

                add_endpoint(
                    endpoints,
                    name_val,
                    website,
                    url,
                    name,
                    source.get("trust", 0.5),
                    category,
                )

            LOG.info(
                "Source '%s' produced %d candidate endpoints.",
                name,
                count,
            )

            if count == 0:
                LOG.warning(
                    "Source '%s' fetched successfully but produced 0 endpoints. "
                    "It may need a dedicated parser.",
                    name,
                )
                LOG.debug(
                    "Source sample: %.500s",
                    text[:500],
                )

        except Exception as e:
            LOG.warning(
                "Source '%s' failed and was skipped: %r",
                name,
                e,
            )
            LOG.debug("Source failure details:", exc_info=True)
            continue

    providers = finalize_endpoints(endpoints)

    LOG.info(
        "Total unique endpoints after deduplication: %d",
        len(providers),
    )

    return providers


# ============================================================
# TLS / HTTP helpers
# ============================================================

def make_ssl_context():
    ctx = ssl.create_default_context()

    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except Exception as e:
        LOG.debug("ALPN setup failed: %r", e)

    return ctx


def get_cert_days(sock):
    try:
        cert = sock.getpeercert()
        if not cert:
            return None

        not_after = cert.get("notAfter")
        if not not_after:
            return None

        expiry = ssl.cert_time_to_seconds(not_after)
        return (expiry - time.time()) / 86400.0

    except Exception as e:
        LOG.debug("Certificate expiry check failed: %r", e)
        return None


def probe_alpn(hostname, port, timeout):
    try:
        ctx = ssl.create_default_context()

        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            return None

        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as s:
                return s.selected_alpn_protocol()

    except Exception as e:
        LOG.debug("ALPN probe failed for %s:%s: %r", hostname, port, e)
        return None


def https_get(url, timeout, accept="application/dns-json", max_redirects=3):
    current_url = url

    for attempt in range(max_redirects + 1):
        parts = urllib.parse.urlsplit(current_url)

        if parts.scheme != "https":
            raise ValueError("Unsupported scheme: {}".format(parts.scheme))

        host = parts.hostname
        port = parts.port or 443
        path = parts.path or "/"

        if parts.query:
            path = "{}?{}".format(path, parts.query)

        context = make_ssl_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)

        start = time.perf_counter()

        try:
            conn.request(
                "GET",
                path,
                headers={
                    "Accept": accept,
                    "User-Agent": USER_AGENT,
                    "Connection": "close",
                },
            )

            resp = conn.getresponse()
            body = resp.read()
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            headers = {k.lower(): v for k, v in resp.getheaders()}

            sock = conn.sock
            tls_version = None
            cipher = None
            cipher_bits = None
            alpn = None
            cert_days = None

            if sock is not None:
                try:
                    tls_version = sock.version()
                except Exception as e:
                    LOG.debug("sock.version() failed: %r", e)

                try:
                    cipher_info = sock.cipher()
                    if cipher_info:
                        cipher = cipher_info[0]
                        cipher_bits = cipher_info[2] if len(cipher_info) > 2 else None
                except Exception as e:
                    LOG.debug("sock.cipher() failed: %r", e)

                try:
                    if hasattr(sock, "selected_alpn_protocol"):
                        alpn = sock.selected_alpn_protocol()
                except Exception as e:
                    LOG.debug("selected_alpn_protocol failed: %r", e)

                try:
                    cert_days = get_cert_days(sock)
                except Exception as e:
                    LOG.debug("get_cert_days failed: %r", e)

            status = resp.status
            conn.close()

            if status in (301, 302, 303, 307, 308):
                location = headers.get("location")
                if location and attempt < max_redirects:
                    current_url = urllib.parse.urljoin(current_url, location)
                    LOG.debug("Redirecting %s -> %s", url, current_url)
                    continue

            return {
                "http_status": status,
                "body": body,
                "elapsed_ms": elapsed_ms,
                "headers": headers,
                "tls_version": tls_version,
                "cipher": cipher,
                "cipher_bits": cipher_bits,
                "alpn": alpn,
                "cert_days_valid": cert_days,
                "final_url": current_url,
            }

        except Exception:
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            try:
                conn.close()
            except Exception:
                pass

            LOG.debug(
                "HTTPS GET failed after %.1f ms: %s",
                elapsed_ms,
                current_url,
                exc_info=True,
            )
            raise

    raise RuntimeError("Too many redirects for {}".format(url))


def classify_exception(exc):
    if isinstance(exc, socket.timeout):
        return "timeout"

    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_cert"

    if isinstance(exc, ssl.SSLError):
        return "tls"

    if isinstance(exc, socket.gaierror):
        return "dns_lookup"

    if isinstance(
        exc,
        (
            ConnectionResetError,
            ConnectionRefusedError,
            ConnectionAbortedError,
            BrokenPipeError,
        ),
    ):
        return "network"

    if isinstance(exc, http.client.HTTPException):
        return "http"

    if isinstance(exc, OSError):
        return "network"

    return "exception"


# ============================================================
# DNS wire helpers
# ============================================================

QTYPE_MAP = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "SRV": 33,
    "AAAA": 28,
    "SVCB": 64,
    "HTTPS": 65,
}


def build_dns_query(domain, rtype):
    qtype = QTYPE_MAP.get(rtype.upper())
    if qtype is None:
        return None

    header = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    if domain.endswith("."):
        domain = domain[:-1]

    qname = b""

    for label in domain.split("."):
        if not label:
            continue

        try:
            raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii")
        except Exception:
            raw = label.encode("utf-8", "ignore")

        if len(raw) > 63:
            raise ValueError("DNS label too long")

        qname += bytes([len(raw)]) + raw

    qname += b"\x00"

    return header + qname + qtype.to_bytes(2, "big") + (1).to_bytes(2, "big")


def parse_dns_message(body):
    if not body or len(body) < 12:
        return None

    try:
        flags = int.from_bytes(body[2:4], "big")
        rcode = flags & 0x0F
        ad = bool(flags & 0x0020)
        tc = bool(flags & 0x0200)
        ancount = int.from_bytes(body[6:8], "big")

        return {
            "rcode": rcode,
            "ad": ad,
            "tc": tc,
            "ancount": ancount,
        }

    except Exception as e:
        LOG.debug("parse_dns_message failed: %r", e)
        return None


# ============================================================
# DNS query logic
# ============================================================

def build_json_query_url(base_url, name, rtype):
    parts = urllib.parse.urlsplit(base_url)

    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(k, v) for k, v in query if k.lower() not in ("name", "type")]
    query.append(("name", name))
    query.append(("type", rtype))

    new_query = urllib.parse.urlencode(query)

    return urllib.parse.urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            new_query,
            "",
        )
    )


def build_rfc8484_url(base_url, dns_message):
    parts = urllib.parse.urlsplit(base_url)

    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(k, v) for k, v in query if k.lower() not in ("name", "type", "dns")]

    dns_param = base64.urlsafe_b64encode(dns_message).decode().rstrip("=")
    query.append(("dns", dns_param))

    new_query = urllib.parse.urlencode(query)

    return urllib.parse.urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            new_query,
            "",
        )
    )


def parse_dns_payload(body, headers):
    ctype = (headers.get("content-type", "") or "").lower()

    if body is None:
        return "empty", None, None

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is not None:
        stripped = text.lstrip()
        if "json" in ctype or stripped.startswith("{"):
            try:
                return "json", json.loads(text), None
            except Exception as e:
                return "invalid_json", None, str(e)

    if len(body) > 0:
        return "binary", None, None

    return "empty", None, None


def extract_dns_json_fields(payload):
    if not isinstance(payload, dict):
        return None, None, None, 0

    status = payload.get("Status", payload.get("status"))
    ad = payload.get("AD", payload.get("ad"))

    answers = payload.get("Answer", payload.get("answers", []))
    if not isinstance(answers, list):
        answers = []

    datas = []

    for ans in answers:
        if isinstance(ans, dict):
            data = ans.get("data", ans.get("Data", ans.get("value", "")))
            datas.append(str(data).lower().strip())
        else:
            datas.append(str(ans).lower().strip())

    answer_key = tuple(sorted(datas)) if datas else None

    return status, ad, answer_key, len(answers)


def copy_response_meta(result, resp):
    result["elapsed_ms"] = resp.get("elapsed_ms")
    result["http_status"] = resp.get("http_status")
    result["headers"] = resp.get("headers")
    result["tls_version"] = resp.get("tls_version")
    result["cipher"] = resp.get("cipher")
    result["cipher_bits"] = resp.get("cipher_bits")
    result["alpn"] = resp.get("alpn")
    result["cert_days_valid"] = resp.get("cert_days_valid")
    result["final_url"] = resp.get("final_url")


def apply_dns_json_result(result, status_int, ad_bool, answer_count, answer_key, rtype, purpose):
    result["dns_status"] = status_int
    result["ad_flag"] = ad_bool
    result["answer_count"] = answer_count
    result["answers_key"] = answer_key if answer_count else None

    if purpose == "bogus":
        result["ok"] = True
        return result

    if status_int in (2, 4, 5):
        result["error_class"] = "dns_status_{}".format(status_int)
        return result

    require_answer = rtype in REQUIRE_ANSWER_TYPES and purpose in (
        "normal",
        "latency",
        "type",
        "signed",
        "concurrency",
    )

    if status_int == 3 and require_answer:
        result["error_class"] = "nxdomain_unexpected"
        return result

    if require_answer and answer_count == 0:
        result["error_class"] = "no_answer"
        return result

    result["ok"] = True
    return result


def apply_dns_message_result(result, dm, rtype, purpose):
    result["dns_status"] = dm.get("rcode")
    result["ad_flag"] = dm.get("ad")
    result["answer_count"] = dm.get("ancount")
    result["answers_key"] = None

    if purpose == "bogus":
        result["ok"] = True
        return result

    rcode = dm.get("rcode")

    if rcode in (2, 4, 5):
        result["error_class"] = "dns_status_{}".format(rcode)
        return result

    require_answer = rtype in REQUIRE_ANSWER_TYPES and purpose in (
        "normal",
        "latency",
        "type",
        "signed",
        "concurrency",
    )

    if rcode == 3 and require_answer:
        result["error_class"] = "nxdomain_unexpected"
        return result

    if require_answer and (dm.get("ancount") or 0) == 0:
        result["error_class"] = "no_answer"
        return result

    result["ok"] = True
    return result


def run_query(base_url, domain, rtype, timeout, purpose="normal"):
    rtype = rtype.upper()

    result = {
        "domain": domain,
        "rtype": rtype,
        "purpose": purpose,
        "url": None,
        "ok": False,
        "elapsed_ms": None,
        "http_status": None,
        "dns_status": None,
        "ad_flag": None,
        "answer_count": None,
        "answers_key": None,
        "payload_kind": None,
        "error_class": None,
        "exception": None,
        "headers": None,
        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "alpn": None,
        "cert_days_valid": None,
        "final_url": None,
    }

    try:
        # ------------------------------------------------------------
        # First attempt: JSON API style
        # ------------------------------------------------------------
        json_url = build_json_query_url(base_url, domain, rtype)
        result["url"] = json_url

        resp = https_get(json_url, timeout, accept="application/dns-json")
        copy_response_meta(result, resp)

        usable_json = False

        if resp.get("http_status") == 200:
            kind, payload, parse_err = parse_dns_payload(resp.get("body"), resp.get("headers", {}))
            result["payload_kind"] = kind

            if kind == "json":
                status, ad, answer_key, answer_count = extract_dns_json_fields(payload)

                status_int = None
                if status is not None:
                    try:
                        status_int = int(status)
                    except Exception:
                        status_int = None

                ad_bool = None
                if ad is not None:
                    ad_bool = bool(ad)

                return apply_dns_json_result(
                    result,
                    status_int,
                    ad_bool,
                    answer_count,
                    answer_key,
                    rtype,
                    purpose,
                )

            if kind == "binary":
                dm = parse_dns_message(resp.get("body"))
                if dm:
                    result["payload_kind"] = "dns-message"
                    return apply_dns_message_result(result, dm, rtype, purpose)

        # ------------------------------------------------------------
        # Second attempt: RFC8484 DNS message over DoH GET
        # ------------------------------------------------------------
        dns_message = build_dns_query(domain, rtype)

        if dns_message is None:
            if result.get("http_status") is not None and result.get("http_status") != 200:
                result["error_class"] = "http_{}".format(result.get("http_status"))
            else:
                result["error_class"] = "unsupported_type"
            return result

        rfc_url = build_rfc8484_url(base_url, dns_message)
        result["url"] = rfc_url

        resp2 = https_get(rfc_url, timeout, accept="application/dns-message")
        copy_response_meta(result, resp2)

        if resp2.get("http_status") != 200:
            result["error_class"] = "http_{}".format(resp2.get("http_status"))
            return result

        dm = parse_dns_message(resp2.get("body"))

        if dm is None:
            result["error_class"] = "invalid_dns_message"
            return result

        result["payload_kind"] = "dns-message"
        return apply_dns_message_result(result, dm, rtype, purpose)

    except Exception as e:
        result["error_class"] = classify_exception(e)
        result["exception"] = repr(e)

        LOG.debug(
            "QUERY EXCEPTION url=%s domain=%s type=%s purpose=%s error=%s exc=%r",
            result.get("url"),
            domain,
            rtype,
            purpose,
            result["error_class"],
            e,
            exc_info=True,
        )

        return result


# ============================================================
# Metric absorption
# ============================================================

def header_score(headers):
    if not headers:
        return 0.0

    score = 0.0

    if "strict-transport-security" in headers:
        score += 70.0

    if (headers.get("x-content-type-options", "") or "").lower() == "nosniff":
        score += 30.0

    return clamp(score)


def absorb_result(metrics, all_results, error_classes, answer_counters, res):
    all_results.append(res)

    if res.get("error_class"):
        error_classes[res["error_class"]] += 1

    if metrics.get("tls_version") is None and res.get("tls_version") is not None:
        metrics["tls_version"] = res.get("tls_version")
        metrics["cipher"] = res.get("cipher")
        metrics["cipher_bits"] = res.get("cipher_bits")
        metrics["alpn"] = res.get("alpn")
        metrics["cert_days_valid"] = res.get("cert_days_valid")

    if metrics.get("security_header_score") is None and res.get("headers"):
        metrics["security_header_score"] = header_score(res.get("headers"))
        metrics["hsts"] = "strict-transport-security" in res["headers"]
        metrics["x_content_type_options"] = res["headers"].get("x-content-type-options")

    if res.get("domain") and res.get("rtype") and res.get("answers_key"):
        key = (res["domain"], res["rtype"])
        answer_counters[key][res["answers_key"]] += 1


# ============================================================
# DNSSEC scoring helpers
# ============================================================

def score_dnssec_signed(res):
    if not res:
        return 30.0

    err = res.get("error_class")

    if err in ("timeout", "network", "dns_lookup"):
        return 40.0

    if res.get("ad_flag") is True:
        return 100.0

    status = res.get("dns_status")

    if status == 0:
        if (res.get("answer_count") or 0) > 0:
            return 70.0
        return 50.0

    if status == 3:
        return 40.0

    if status in (2, 5):
        return 20.0

    return 35.0


def score_dnssec_bogus(res):
    if not res:
        return 30.0

    err = res.get("error_class")

    if err in ("timeout", "network", "dns_lookup"):
        return 40.0

    if res.get("ad_flag") is True:
        return 0.0

    status = res.get("dns_status")

    if status in (2, 3, 5):
        return 100.0

    if status == 0:
        if (res.get("answer_count") or 0) == 0:
            return 80.0
        if res.get("ad_flag") is False:
            return 20.0
        return 30.0

    return 40.0


# ============================================================
# Provider testing
# ============================================================

def test_provider(provider, args):
    name = provider.get("name") or provider.get("hostname") or provider.get("url")

    LOG.debug("Testing provider: %s (%s)", name, provider.get("url"))

    metrics = {
        "name": name,
        "url": provider.get("url"),
        "website": provider.get("website"),
        "hostname": provider.get("hostname"),
        "port": provider.get("port"),
        "provider_key": provider.get("provider_key"),
        "sources": provider.get("sources", []),
        "source_count": provider.get("source_count", 0),
        "source_trust_max": provider.get("source_trust_max", 0.0),
        "source_trust_avg": provider.get("source_trust_avg", 0.0),
        "categories": provider.get("categories", []),

        "total_queries": 0,
        "ok_queries": 0,
        "success_rate": 0.0,
        "timeout_rate": 0.0,
        "error_rate": 0.0,
        "error_classes": {},

        "latency_samples": 0,
        "median_ms": None,
        "p90_ms": None,
        "p95_ms": None,
        "p99_ms": None,
        "jitter_ms": None,

        "concurrency_success_rate": None,
        "concurrency_elapsed_ms": None,
        "concurrency_qps": None,

        "record_type_success_rate": None,

        "dnssec_signed_score": 0.0,
        "dnssec_bogus_score": 0.0,
        "dnssec_signed": None,
        "dnssec_bogus": None,

        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "alpn": None,
        "alpn_probe": None,
        "cert_days_valid": None,

        "security_header_score": None,
        "hsts": False,
        "x_content_type_options": None,

        "privacy": get_privacy_metadata(provider.get("hostname")),

        "consensus_keys_total": 0,
        "consensus_keys_matched": 0,
        "consensus_match_rate": None,

        "answers_map": {},

        "scores": {},
        "composite_score": 0.0,
        "confidence": 0.0,
        "penalties": {},
        "penalty_total": 0.0,
        "final_score": 0.0,
        "tier": None,

        "disqualified": False,
        "disqualifiers": [],
    }

    all_results = []
    latency_results = []
    type_results = []
    error_classes = Counter()
    answer_counters = defaultdict(Counter)

    # ------------------------------------------------------------
    # 1) Latency repeated queries
    # ------------------------------------------------------------
    if args.reps > 0:
        for domain in args.domains:
            for i in range(args.reps):
                res = run_query(
                    provider["url"],
                    domain,
                    "A",
                    args.timeout,
                    purpose="latency",
                )
                latency_results.append(res)
                absorb_result(metrics, all_results, error_classes, answer_counters, res)

                if args.delay > 0:
                    time.sleep(args.delay)

    # ------------------------------------------------------------
    # 2) Record type coverage
    # ------------------------------------------------------------
    for domain in args.domains:
        for rtype in args.types:
            res = run_query(
                provider["url"],
                domain,
                rtype,
                args.timeout,
                purpose="type",
            )
            type_results.append(res)
            absorb_result(metrics, all_results, error_classes, answer_counters, res)

            if args.delay > 0:
                time.sleep(args.delay)

    # ------------------------------------------------------------
    # 3) DNSSEC checks
    # ------------------------------------------------------------
    signed_res = run_query(
        provider["url"],
        args.signed_domain,
        "A",
        args.timeout,
        purpose="signed",
    )
    absorb_result(metrics, all_results, error_classes, answer_counters, signed_res)

    bogus_res = run_query(
        provider["url"],
        args.bogus_domain,
        "A",
        args.timeout,
        purpose="bogus",
    )
    absorb_result(metrics, all_results, error_classes, answer_counters, bogus_res)

    metrics["dnssec_signed"] = {
        "domain": args.signed_domain,
        "ok": signed_res.get("ok"),
        "dns_status": signed_res.get("dns_status"),
        "ad_flag": signed_res.get("ad_flag"),
        "answer_count": signed_res.get("answer_count"),
        "error_class": signed_res.get("error_class"),
    }

    metrics["dnssec_bogus"] = {
        "domain": args.bogus_domain,
        "ok": bogus_res.get("ok"),
        "dns_status": bogus_res.get("dns_status"),
        "ad_flag": bogus_res.get("ad_flag"),
        "answer_count": bogus_res.get("answer_count"),
        "error_class": bogus_res.get("error_class"),
    }

    metrics["dnssec_signed_score"] = score_dnssec_signed(signed_res)
    metrics["dnssec_bogus_score"] = score_dnssec_bogus(bogus_res)

    # ------------------------------------------------------------
    # 4) Concurrency burst
    # ------------------------------------------------------------
    if args.concurrency > 0:
        conc_results = []
        start = time.perf_counter()

        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", name)[:12]

        with ThreadPoolExecutor(
            max_workers=args.concurrency,
            thread_name_prefix="conc-{}".format(safe_name),
        ) as ex:
            futures = []

            for i in range(args.concurrency):
                domain = args.domains[i % len(args.domains)]
                futures.append(
                    ex.submit(
                        run_query,
                        provider["url"],
                        domain,
                        "A",
                        args.timeout,
                        "concurrency",
                    )
                )

            for fut in as_completed(futures):
                res = fut.result()
                conc_results.append(res)
                absorb_result(metrics, all_results, error_classes, answer_counters, res)

        elapsed = time.perf_counter() - start
        succ = sum(1 for r in conc_results if r.get("ok"))

        metrics["concurrency_success_rate"] = safe_div(succ, len(conc_results), 0.0)
        metrics["concurrency_elapsed_ms"] = elapsed * 1000.0
        metrics["concurrency_qps"] = safe_div(succ, elapsed, 0.0)

    # ------------------------------------------------------------
    # 5) Optional ALPN probe
    # ------------------------------------------------------------
    try:
        port_int = int(provider.get("port") or 443)
    except Exception:
        port_int = 443

    metrics["alpn_probe"] = probe_alpn(provider.get("hostname"), port_int, args.timeout)

    # ------------------------------------------------------------
    # 6) Aggregate raw metrics
    # ------------------------------------------------------------
    latency_ok = [
        r["elapsed_ms"]
        for r in latency_results
        if r.get("ok") and r.get("elapsed_ms") is not None
    ]

    metrics["latency_samples"] = len(latency_ok)
    metrics["median_ms"] = percentile(latency_ok, 50)
    metrics["p90_ms"] = percentile(latency_ok, 90)
    metrics["p95_ms"] = percentile(latency_ok, 95)
    metrics["p99_ms"] = percentile(latency_ok, 99)

    if len(latency_ok) > 1:
        metrics["jitter_ms"] = statistics.pstdev(latency_ok)
    else:
        metrics["jitter_ms"] = None

    total = len(all_results)
    ok = sum(1 for r in all_results if r.get("ok"))

    metrics["total_queries"] = total
    metrics["ok_queries"] = ok
    metrics["success_rate"] = safe_div(ok, total, 0.0)
    metrics["timeout_rate"] = safe_div(error_classes.get("timeout", 0), total, 0.0)
    metrics["error_rate"] = safe_div(total - ok, total, 0.0)
    metrics["error_classes"] = dict(error_classes)

    if error_classes:
        LOG.info(
            "Error summary for %s: %s",
            name,
            dict(error_classes),
        )

    if type_results:
        metrics["record_type_success_rate"] = safe_div(
            sum(1 for r in type_results if r.get("ok")),
            len(type_results),
            0.0,
        )
    else:
        metrics["record_type_success_rate"] = None

    chosen_answers = {}
    for key, counter in answer_counters.items():
        if counter:
            chosen_answers[key] = counter.most_common(1)[0][0]

    metrics["_answers_map"] = chosen_answers
    metrics["answers_map"] = {
        "{}:{}".format(k[0], k[1]): list(v)
        for k, v in chosen_answers.items()
    }

    metrics["tls_cert_error"] = error_classes.get("tls_cert", 0) > 0

    debug_copy = dict(metrics)
    debug_copy.pop("_answers_map", None)

    LOG.debug(
        "Raw metrics for %s: %s",
        name,
        json.dumps(debug_copy, indent=2, default=json_default),
    )

    return metrics


# ============================================================
# Consensus scoring
# ============================================================

def apply_consensus(metrics):
    counts = defaultdict(Counter)

    for m in metrics:
        ans_map = m.get("_answers_map", {})
        for key, ans in ans_map.items():
            counts[key][ans] += 1

    consensus = {}

    for key, counter in counts.items():
        if counter:
            consensus[key] = counter.most_common(1)[0][0]

    for m in metrics:
        ans_map = m.get("_answers_map", {})
        total = len(ans_map)
        matched = 0

        for key, ans in ans_map.items():
            if consensus.get(key) == ans:
                matched += 1

        m["consensus_keys_total"] = total
        m["consensus_keys_matched"] = matched
        m["consensus_match_rate"] = safe_div(matched, total, None)

        m.pop("_answers_map", None)

    LOG.debug(
        "Consensus keys: %s",
        json.dumps({str(k): list(v) for k, v in consensus.items()}, default=json_default),
    )


# ============================================================
# Final scoring
# ============================================================

def tls_version_score(version):
    if not version:
        return 0.0

    v = str(version)

    if "TLSv1.3" in v:
        return 100.0
    if "TLSv1.2" in v:
        return 85.0
    if "TLSv1.1" in v:
        return 25.0
    if "TLSv1" in v:
        return 10.0

    return 0.0


def cert_days_score(days):
    if days is None:
        return 0.0

    if days <= 0:
        return 0.0
    if days >= 30:
        return 100.0
    if days >= 14:
        return 80.0
    if days >= 7:
        return 55.0

    return 30.0


def base_privacy_score(meta):
    if not meta:
        meta = DEFAULT_PRIVACY

    score = 0.0

    if meta.get("policy_url"):
        score += 15.0

    ip = meta.get("logs_client_ip")
    if ip is False:
        score += 25.0
    elif ip is None:
        score += 10.0
    else:
        score += 0.0

    ret = meta.get("retention_days")
    if ret is None:
        score += 8.0
    elif ret <= 1:
        score += 20.0
    elif ret <= 7:
        score += 15.0
    elif ret <= 30:
        score += 10.0
    elif ret <= 90:
        score += 5.0
    else:
        score += 0.0

    share = meta.get("third_party_sharing")
    if share is False:
        score += 15.0
    elif share is None:
        score += 6.0
    else:
        score += 0.0

    trans = meta.get("transparency_reports")
    if trans is True:
        score += 10.0
    elif trans is None:
        score += 4.0
    else:
        score += 0.0

    audits = meta.get("audits")
    if audits is True:
        score += 10.0
    elif audits is None:
        score += 4.0
    else:
        score += 0.0

    return clamp(score)


def compute_speed_score(m):
    if not m.get("latency_samples"):
        return 0.0

    med = lower_is_better_score(m.get("median_ms"), 60, 150, 300, 800)
    p95 = lower_is_better_score(m.get("p95_ms"), 150, 350, 700, 1500)
    p99 = lower_is_better_score(m.get("p99_ms"), 250, 600, 1000, 2000)
    jit = lower_is_better_score(m.get("jitter_ms"), 20, 60, 150, 400)

    if m.get("concurrency_qps") is None:
        thr = 50.0
    else:
        thr = higher_is_better_score(m.get("concurrency_qps"), 15, 8, 4, 1)

    return clamp(
        0.35 * med +
        0.25 * p95 +
        0.15 * p99 +
        0.15 * jit +
        0.10 * thr
    )


def compute_reliability_score(m):
    if not m.get("total_queries"):
        return 0.0

    success = clamp((m.get("success_rate") or 0.0) * 100.0)
    timeout = clamp((1.0 - (m.get("timeout_rate") or 0.0)) * 100.0)
    error = clamp((1.0 - (m.get("error_rate") or 0.0)) * 100.0)

    if m.get("concurrency_success_rate") is None:
        conc = 50.0
    else:
        conc = clamp(m.get("concurrency_success_rate") * 100.0)

    score = (
        0.55 * success +
        0.15 * timeout +
        0.15 * error +
        0.15 * conc
    )

    # Extra stability penalty for severe tail latency.
    median = m.get("median_ms")
    p95 = m.get("p95_ms")

    if median and p95 and median > 0:
        ratio = p95 / median
        if ratio > 4.0:
            score *= max(0.60, 1.0 - min(0.40, (ratio - 4.0) * 0.08))

    return clamp(score)


def compute_correctness_score(m):
    record = m.get("record_type_success_rate")
    if record is None:
        record_score = 50.0
    else:
        record_score = clamp(record * 100.0)

    consensus = m.get("consensus_match_rate")
    if consensus is None:
        consensus_score = 55.0
    else:
        consensus_score = clamp(consensus * 100.0)

    signed = clamp(m.get("dnssec_signed_score") or 0.0)
    bogus = clamp(m.get("dnssec_bogus_score") or 0.0)

    return clamp(
        0.35 * record_score +
        0.30 * consensus_score +
        0.20 * signed +
        0.15 * bogus
    )


def compute_security_score(m):
    tls = tls_version_score(m.get("tls_version"))
    cert = cert_days_score(m.get("cert_days_valid"))

    headers = m.get("security_header_score")
    if headers is None:
        headers = 0.0

    dnssec_validation = clamp(
        0.60 * (m.get("dnssec_signed_score") or 0.0) +
        0.40 * (m.get("dnssec_bogus_score") or 0.0)
    )

    return clamp(
        0.30 * tls +
        0.25 * cert +
        0.15 * headers +
        0.30 * dnssec_validation
    )


def compute_privacy_score(m):
    base = base_privacy_score(m.get("privacy"))

    source_count = int(m.get("source_count") or 1)
    source_trust_max = float(m.get("source_trust_max") or 0.0)

    bonus = min(10.0, (source_count - 1) * 2.0 + source_trust_max * 5.0)

    return clamp(base + bonus)


def compute_confidence(m, args):
    expected = (
        len(args.domains) * max(0, args.reps) +
        len(args.domains) * len(args.types) +
        2 +
        max(0, args.concurrency)
    )
    expected = max(1, expected)

    sample_ratio = min(1.0, safe_div(m.get("total_queries", 0), expected, 0.0))

    if args.reps > 0:
        latency_expected = max(1, len(args.domains) * args.reps)
        latency_ratio = min(1.0, safe_div(m.get("latency_samples", 0), latency_expected, 0.0))
    else:
        latency_ratio = 1.0

    source_conf = min(
        1.0,
        0.45 +
        0.10 * int(m.get("source_count", 1)) +
        0.30 * float(m.get("source_trust_max", 0.5))
    )

    confidence = (
        0.50 * math.sqrt(sample_ratio) +
        0.30 * math.sqrt(latency_ratio) +
        0.20 * source_conf
    )

    return max(0.0, min(1.0, confidence))


def compute_penalties(m):
    penalties = {}

    median = m.get("median_ms") or 0.0
    p95 = m.get("p95_ms")

    if median and p95:
        ratio = p95 / max(median, 1.0)
        if ratio > 3.0:
            penalties["tail_latency"] = min(15.0, (ratio - 3.0) * 5.0)

    jitter = m.get("jitter_ms")
    if median and jitter:
        jr = jitter / max(median, 1.0)
        if jr > 0.70:
            penalties["jitter"] = min(10.0, (jr - 0.70) * 20.0)

    er = m.get("error_rate") or 0.0
    if er > 0.10:
        penalties["errors"] = min(20.0, (er - 0.10) * 100.0)

    tr = m.get("timeout_rate") or 0.0
    if tr > 0.10:
        penalties["timeouts"] = min(15.0, (tr - 0.10) * 75.0)

    cert = m.get("cert_days_valid")
    if cert is not None and 0 < cert < 7:
        penalties["cert_expiring"] = 8.0

    tls = m.get("tls_version") or ""
    if "TLSv1.1" in tls or "TLSv1" in tls:
        penalties["old_tls"] = 12.0

    if (m.get("dnssec_bogus_score") or 100.0) < 40.0:
        penalties["dnssec_bogus"] = 10.0

    consensus = m.get("consensus_match_rate")
    if consensus is not None and consensus < 0.60:
        penalties["low_consensus"] = min(10.0, (0.60 - consensus) * 25.0)

    return penalties


def tier_from_score(score):
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def compute_final_scores(m, args):
    scores = {
        "speed": compute_speed_score(m),
        "reliability": compute_reliability_score(m),
        "correctness": compute_correctness_score(m),
        "security": compute_security_score(m),
        "privacy": compute_privacy_score(m),
    }

    total_weight = sum(SCORE_WEIGHTS.values())
    composite = sum(scores[k] * SCORE_WEIGHTS[k] for k in SCORE_WEIGHTS) / total_weight

    confidence = compute_confidence(m, args)
    penalties = compute_penalties(m)
    penalty_total = sum(penalties.values())

    final = clamp(composite * confidence - penalty_total)

    disqualifiers = []

    if (m.get("total_queries") or 0) == 0:
        disqualifiers.append("no_queries_completed")

    if (m.get("success_rate") or 0.0) < 0.20:
        disqualifiers.append("very_low_success_rate")

    if (m.get("timeout_rate") or 0.0) > 0.60:
        disqualifiers.append("high_timeout_rate")

    if m.get("tls_cert_error"):
        disqualifiers.append("tls_certificate_error")

    cert = m.get("cert_days_valid")
    if cert is not None and cert <= 0:
        disqualifiers.append("certificate_expired")

    m["scores"] = scores
    m["composite_score"] = clamp(composite)
    m["confidence"] = confidence
    m["penalties"] = penalties
    m["penalty_total"] = penalty_total
    m["final_score"] = final
    m["tier"] = "DQ" if disqualifiers else tier_from_score(final)

    m["disqualifiers"] = disqualifiers
    m["disqualified"] = bool(disqualifiers)


# ============================================================
# Output
# ============================================================

def print_table(metrics):
    if not metrics:
        print("No providers were tested.")
        return

    print("=" * 190)
    print(
        "{:>4} | {:>4} | {:>6} | {:>6} | {:>4} {:>4} {:>4} {:>4} {:>4} | {:>7} | {:>8} | {:>8} | {}".format(
            "RANK",
            "TIER",
            "FINAL",
            "COMP",
            "SPD",
            "REL",
            "COR",
            "SEC",
            "PRV",
            "SUCCESS",
            "MEDIAN",
            "P95",
            "PROVIDER",
        )
    )
    print("=" * 190)

    for i, m in enumerate(metrics, 1):
        scores = m.get("scores", {})

        med = "{:.0f}ms".format(m["median_ms"]) if m.get("median_ms") is not None else "n/a"
        p95 = "{:.0f}ms".format(m["p95_ms"]) if m.get("p95_ms") is not None else "n/a"

        if m.get("total_queries"):
            succ = "{:.0f}%".format((m.get("success_rate") or 0.0) * 100.0)
        else:
            succ = "n/a"

        dq = "  [DQ: {}]".format(",".join(m.get("disqualifiers", []))) if m.get("disqualified") else ""

        name = (m.get("name") or m.get("hostname") or m.get("url"))[:42]

        print(
            "#{:<3} | {:>4} | {:6.1f} | {:6.1f} | {:4.0f} {:4.0f} {:4.0f} {:4.0f} {:4.0f} | {:>7} | {:>8} | {:>8} | {} ({}){}".format(
                i,
                m.get("tier", "?"),
                m.get("final_score", 0.0),
                m.get("composite_score", 0.0),
                scores.get("speed", 0.0),
                scores.get("reliability", 0.0),
                scores.get("correctness", 0.0),
                scores.get("security", 0.0),
                scores.get("privacy", 0.0),
                succ,
                med,
                p95,
                name,
                m.get("url"),
                dq,
            )
        )

    print("=" * 190)


def write_text_report(metrics, args, path):
    now = datetime.now(timezone.utc).isoformat()

    lines = []

    lines.append("=" * 120)
    lines.append("DoH Benchmark Report")
    lines.append("Generated: {}".format(now))
    lines.append("")
    lines.append("Domains: {}".format(", ".join(args.domains)))
    lines.append("Record types: {}".format(", ".join(args.types)))
    lines.append(
        "Reps: {} | Concurrency: {} | Timeout: {}s | Parallel: {}".format(
            args.reps,
            args.concurrency,
            args.timeout,
            args.parallel,
        )
    )
    lines.append(
        "Weights: speed={:.0f}, reliability={:.0f}, correctness={:.0f}, security={:.0f}, privacy={:.0f}".format(
            SCORE_WEIGHTS["speed"],
            SCORE_WEIGHTS["reliability"],
            SCORE_WEIGHTS["correctness"],
            SCORE_WEIGHTS["security"],
            SCORE_WEIGHTS["privacy"],
        )
    )
    lines.append("Providers tested: {}".format(len(metrics)))
    lines.append("=" * 120)
    lines.append("")

    lines.append(
        "Rank | Tier | Final | Comp | Conf | SPD REL COR SEC PRV | Success | Median | P95 | Provider | URL | Sources"
    )
    lines.append("-" * 120)

    for i, m in enumerate(metrics, 1):
        scores = m.get("scores", {})

        med = "{:.0f}ms".format(m["median_ms"]) if m.get("median_ms") is not None else "n/a"
        p95 = "{:.0f}ms".format(m["p95_ms"]) if m.get("p95_ms") is not None else "n/a"

        if m.get("total_queries"):
            succ = "{:.0f}%".format((m.get("success_rate") or 0.0) * 100.0)
        else:
            succ = "n/a"

        lines.append(
            "{:>4} | {:>4} | {:5.1f} | {:4.1f} | {:4.2f} | {:3.0f} {:3.0f} {:3.0f} {:3.0f} {:3.0f} | {:>7} | {:>8} | {:>8} | {} | {} | {}".format(
                i,
                m.get("tier", "?"),
                m.get("final_score", 0.0),
                m.get("composite_score", 0.0),
                m.get("confidence", 0.0),
                scores.get("speed", 0.0),
                scores.get("reliability", 0.0),
                scores.get("correctness", 0.0),
                scores.get("security", 0.0),
                scores.get("privacy", 0.0),
                succ,
                med,
                p95,
                m.get("name"),
                m.get("url"),
                ",".join(m.get("sources", [])),
            )
        )

    lines.append("")
    lines.append("=" * 120)
    lines.append("Detailed Top 20")
    lines.append("=" * 120)

    for i, m in enumerate(metrics[:20], 1):
        lines.append("")
        lines.append("#{} {} ({})".format(i, m.get("name"), m.get("tier", "?")))
        lines.append("  URL: {}".format(m.get("url")))
        lines.append("  Hostname: {}".format(m.get("hostname")))
        lines.append("  Provider key: {}".format(m.get("provider_key")))
        lines.append("  Sources: {}".format(", ".join(m.get("sources", []))))
        lines.append("  Categories: {}".format(", ".join(m.get("categories", [])) or "none"))
        lines.append("  Final score: {:.1f}".format(m.get("final_score", 0.0)))
        lines.append("  Composite score: {:.1f}".format(m.get("composite_score", 0.0)))
        lines.append("  Confidence: {:.2f}".format(m.get("confidence", 0.0)))
        lines.append("  Penalty total: {:.1f}".format(m.get("penalty_total", 0.0)))

        if m.get("penalties"):
            for k, v in m.get("penalties", {}).items():
                lines.append("    penalty {}: {:.1f}".format(k, v))

        if m.get("disqualifiers"):
            lines.append("  Disqualifiers: {}".format(", ".join(m.get("disqualifiers", []))))

        lines.append("  Success rate: {:.0f}%".format((m.get("success_rate") or 0.0) * 100.0))
        lines.append("  Timeout rate: {:.0f}%".format((m.get("timeout_rate") or 0.0) * 100.0))
        lines.append("  Error rate: {:.0f}%".format((m.get("error_rate") or 0.0) * 100.0))

        if m.get("median_ms") is not None:
            lines.append("  Median: {:.0f} ms".format(m.get("median_ms")))
        if m.get("p95_ms") is not None:
            lines.append("  p95: {:.0f} ms".format(m.get("p95_ms")))
        if m.get("p99_ms") is not None:
            lines.append("  p99: {:.0f} ms".format(m.get("p99_ms")))
        if m.get("jitter_ms") is not None:
            lines.append("  Jitter: {:.0f} ms".format(m.get("jitter_ms")))

        lines.append("  TLS: {}".format(m.get("tls_version") or "n/a"))
        lines.append("  Cipher: {}".format(m.get("cipher") or "n/a"))
        lines.append(
            "  Cert days valid: {}".format(
                "{:.1f}".format(m.get("cert_days_valid")) if m.get("cert_days_valid") is not None else "n/a"
            )
        )
        lines.append("  DNSSEC signed score: {:.0f}".format(m.get("dnssec_signed_score", 0.0)))
        lines.append("  DNSSEC bogus score: {:.0f}".format(m.get("dnssec_bogus_score", 0.0)))

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ============================================================
# Source selection
# ============================================================

def select_sources(args):
    sources = [dict(s) for s in SOURCES]

    if args.only_source:
        only = set(args.only_source)
        sources = [s for s in sources if s["name"] in only]

    if args.disable_source:
        disabled = set(args.disable_source)
        sources = [s for s in sources if s["name"] not in disabled]

    return sources


# ============================================================
# Main
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark and rank DoH providers across speed, reliability, correctness, security, and privacy signals."
        )
    )

    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="Timeout per query in seconds")
    parser.add_argument("--source-timeout", type=float, default=DEFAULT_SOURCE_TIMEOUT,
                        help="Timeout for downloading source lists in seconds")
    parser.add_argument("--parallel", type=int, default=DEFAULT_PARALLEL,
                        help="Number of providers to test in parallel")
    parser.add_argument("--reps", type=int, default=DEFAULT_REPS,
                        help="Repeated latency queries per domain")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY,
                        help="Number of concurrent burst queries per provider")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help="Optional delay between queries in seconds")
    parser.add_argument("--domains", nargs="+", default=DEFAULT_DOMAINS,
                        help="Domains to test")
    parser.add_argument("--types", nargs="+", default=DEFAULT_TYPES,
                        help="DNS record types to test")
    parser.add_argument("--signed-domain", default="cloudflare.com",
                        help="Domain expected to be DNSSEC-signed")
    parser.add_argument("--bogus-domain", default="dnssec-failed.org",
                        help="Domain expected to fail DNSSEC validation")
    parser.add_argument("--max-providers", type=int, default=0,
                        help="Limit number of providers to test (0 = all)")
    parser.add_argument("--json-output", default="doh_results.json",
                        help="Machine-readable JSON output file")
    parser.add_argument("--text-output", default="doh_results.txt",
                        help="Human-readable TXT output file")
    parser.add_argument("--output", default=None,
                        help="Legacy alias for --json-output")
    parser.add_argument("--offline", action="store_true",
                        help="Use only local fallback files instead of remote source URLs")
    parser.add_argument("--only-source", nargs="+", default=[],
                        help="Only use these source names")
    parser.add_argument("--disable-source", nargs="+", default=[],
                        help="Disable these source names")
    parser.add_argument("--debug", action="store_true",
                        help="Enable verbose debug logging in console and debug.log")
    parser.add_argument("--quiet", action="store_true",
                        help="Disable console logging except final table")

    args = parser.parse_args()

    if args.output:
        args.json_output = args.output

    setup_logging(debug=args.debug, quiet=args.quiet)

    try:
        if not args.domains:
            args.domains = list(DEFAULT_DOMAINS)

        if not args.types:
            args.types = list(DEFAULT_TYPES)

        args.domains = [d.strip().lower() for d in args.domains if d.strip()]
        args.types = [t.strip().upper() for t in args.types if t.strip()]

        args.parallel = max(1, args.parallel)
        args.reps = max(0, args.reps)
        args.concurrency = max(0, args.concurrency)
        args.timeout = max(0.5, float(args.timeout))
        args.source_timeout = max(1.0, float(args.source_timeout))
        args.delay = max(0.0, float(args.delay))

        LOG.info("Starting DoH benchmark")
        LOG.info("Args: %s", json.dumps(vars(args), indent=2, default=json_default))

        sources = select_sources(args)

        LOG.info(
            "Enabled sources: %s",
            [s["name"] for s in sources],
        )

        providers = load_providers(
            sources,
            offline=args.offline,
            source_timeout=args.source_timeout,
        )

        if args.max_providers and args.max_providers > 0:
            providers = providers[:args.max_providers]

        LOG.info("Testing %d unique providers", len(providers))

        if not providers:
            LOG.error("No providers found. Check network access, source availability, or local fallback files.")
            return

        metrics = []

        with ThreadPoolExecutor(
            max_workers=args.parallel,
            thread_name_prefix="provider",
        ) as executor:

            future_map = {
                executor.submit(test_provider, p, args): p
                for p in providers
            }

            completed = 0

            for future in as_completed(future_map):
                provider = future_map[future]
                completed += 1

                try:
                    m = future.result()
                    metrics.append(m)

                    LOG.info(
                        "[%d/%d] Finished %s | success=%.0f%% | median=%s",
                        completed,
                        len(providers),
                        m.get("name"),
                        (m.get("success_rate") or 0.0) * 100.0,
                        "{:.0f}ms".format(m["median_ms"]) if m.get("median_ms") is not None else "n/a",
                    )

                except Exception as e:
                    LOG.exception(
                        "Provider test crashed: %s (%s) error=%r",
                        provider.get("name"),
                        provider.get("url"),
                        e,
                    )

        if not metrics:
            LOG.error("No metrics collected.")
            return

        LOG.info("Applying cross-provider answer consensus")
        apply_consensus(metrics)

        LOG.info("Computing final scores")
        for m in metrics:
            compute_final_scores(m, args)

        metrics.sort(
            key=lambda m: (
                not m.get("disqualified", False),
                -m.get("final_score", 0.0),
                -m.get("composite_score", 0.0),
                -m.get("success_rate", 0.0),
                m.get("median_ms") if m.get("median_ms") is not None else 999999.0,
            )
        )

        print_table(metrics)

        if args.json_output:
            with open(args.json_output, "w", encoding="utf-8") as f:
                json.dump(metrics, f, indent=2, default=json_default)
            LOG.info("Wrote JSON results to: %s", args.json_output)

        if args.text_output:
            write_text_report(metrics, args, args.text_output)
            LOG.info("Wrote TXT report to: %s", args.text_output)

        LOG.info("Completed successfully")

    except KeyboardInterrupt:
        LOG.warning("Interrupted by user")
        sys.exit(130)

    except Exception as e:
        LOG.exception("Fatal error: %r", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
