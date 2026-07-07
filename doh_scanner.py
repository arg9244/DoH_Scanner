#!/usr/bin/env python
#
# Scrape DoH provider URLs from Curl's DNS-over-HTTPS wiki, then test them in parallel.
#
import argparse
import json
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# ================================================
# Domains to test — edit freely
# ================================================
DOMAINS = [
    "x.com",
    "youtube.com",
    "reddit.com",
    "discord.com",
    "gemini.google.com",
    "kimi.com",
]
# ================================================

DOH_TIMEOUT = 5  # seconds per query (socket timeout)
PARALLEL = 20  # number of providers to test simultaneously

HTTPS_URL_RE = re.compile(
    r"https://"
    r"(?P<hostname>[0-9a-zA-Z._~-]+)"
    r"(?P<port>:[0-9]+)?"
    r"(?P<path>[0-9a-zA-Z._~/-]+)?"
)

PROVIDER_RE = re.compile(r"(\[([^\]]+)\]\(([^)]+))\)|(.*)")

do_not_include = [
    "my.nextdns.io",
    "blog.cloudflare.com",
    "https://blog.cloudflare.com/welcome-hidden-resolver",
    "https://my.nextdns.io/start",
]


def get_doh_providers():
    found_table = False
    with urllib.request.urlopen(
        "https://raw.githubusercontent.com/wiki/curl/curl/DNS-over-HTTPS.md"
    ) as fp:
        for line in fp:
            line = line.decode()
            if line.startswith("|"):
                if not found_table:
                    found_table = True
                    continue
                cols = line.split("|")
                provider_col = cols[1].strip()
                website = None
                provider_name = None
                matches = PROVIDER_RE.findall(provider_col)
                if matches[0][3] != "":
                    provider_name = matches[0][3]
                if matches[0][1] != "":
                    provider_name = matches[0][1]
                if matches[0][2] != "":
                    website = matches[0][2]
                if provider_name is not None:
                    provider_name = re.sub(r"([^[]+)\s?(.*)", r"\1", provider_name)
                    while provider_name[-1] == " ":
                        provider_name = provider_name[:-1]
                if len(cols) < 3:
                    continue
                url_col = cols[2]
                doh_url_matches = HTTPS_URL_RE.findall(url_col)
                if len(doh_url_matches) == 0:
                    continue
                else:
                    for doh_url in doh_url_matches:
                        if doh_url[0] in do_not_include:
                            continue
                        yield {
                            "name": provider_name,
                            "website": website,
                            "url": "https://{}{}{}".format(
                                doh_url[0],
                                ":{}".format(doh_url[1])
                                if len(doh_url[1]) != 0
                                else "",
                                doh_url[2],
                            ),
                            "hostname": doh_url[0],
                            "port": doh_url[1] if len(doh_url[1]) != 0 else "443",
                            "path": doh_url[2],
                        }
            if found_table and line.startswith("#"):
                break
    return


def _do_http_get(url, container, idx):
    """HTTP GET — runs in a daemon thread. Socket timeout is set inside."""
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/dns-json")
    try:
        with urllib.request.urlopen(req, timeout=DOH_TIMEOUT) as resp:
            container[idx] = resp.read()
    except Exception as e:
        container[idx] = e


def test_single_domain(base_url, domain):
    """Test one domain via an unscoped daemon thread.
    The thread join timeout is the only thing that bounds DNS + TCP + TLS + response.
    Returns (domain, success, elapsed_ms)."""
    if "?" in base_url:
        url = "{}&name={}&type=A".format(base_url, domain)
    else:
        url = "{}?name={}&type=A".format(base_url, domain)

    start = time.time()
    container = {}
    t = threading.Thread(target=_do_http_get, args=(url, container, 0), daemon=True)
    t.start()
    # Hard cap includes everything: DNS resolution, TCP, TLS, HTTP response
    t.join(timeout=DOH_TIMEOUT + 5)

    elapsed = time.time() - start

    if t.is_alive() or 0 not in container:
        return (domain, False, elapsed * 1000)

    data = container[0]
    if isinstance(data, Exception):
        return (domain, False, elapsed * 1000)

    answered = False
    try:
        j = json.loads(data.decode())
        if j.get("Answer") and len(j["Answer"]) > 0:
            answered = True
        elif j.get("answers") and len(j["answers"]) > 0:
            answered = True
    except (json.JSONDecodeError, UnicodeDecodeError):
        if data and len(data) > 0:
            answered = True

    return (domain, answered, elapsed * 1000)


def test_doh_provider(provider, domains):
    """Test a DoH provider against all domains sequentially.
    Returns (success_count, avg_ping_ms)."""
    successes = 0
    total_time = 0.0

    for domain in domains:
        _, ok, elapsed_ms = test_single_domain(provider["url"], domain)
        if ok:
            successes += 1
        total_time += elapsed_ms

    avg_ping = total_time / len(domains)
    return successes, avg_ping


def main():
    parser = argparse.ArgumentParser(
        description="Scrape DoH providers and test them against domains in parallel."
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DOH_TIMEOUT,
        help="Socket timeout per query in seconds (default: {})".format(DOH_TIMEOUT),
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=PARALLEL,
        help="Number of providers to test in parallel (default: {})".format(PARALLEL),
    )
    args = parser.parse_args()

    globals()["DOH_TIMEOUT"] = args.timeout

    print("Fetching DoH providers from curl's wiki...")
    providers = list(get_doh_providers())
    print("Found {} providers.\n".format(len(providers)))

    # Deduplicate by URL
    seen = set()
    unique_providers = []
    for p in providers:
        url = p["url"].rstrip("/")
        if url not in seen:
            seen.add(url)
            unique_providers.append(p)

    print(
        "Testing {} unique DoH servers against {} domains ({}s timeout, {} parallel)...\n".format(
            len(unique_providers), len(DOMAINS), DOH_TIMEOUT, args.parallel
        )
    )

    results = []
    completed = 0

    with ThreadPoolExecutor(max_workers=args.parallel) as executor:
        future_map = {
            executor.submit(test_doh_provider, p, DOMAINS): p for p in unique_providers
        }

        for future in as_completed(future_map):
            p = future_map[future]
            successes, avg_ping = future.result()
            results.append(
                (successes, avg_ping, p.get("name") or p["hostname"], p["url"])
            )
            completed += 1

            if successes > 0:
                label = p.get("name") or p["hostname"]
                print(
                    "[{}/{}] {} -> {} / {}  ({:.0f} ms)".format(
                        completed,
                        len(unique_providers),
                        label,
                        successes,
                        len(DOMAINS),
                        avg_ping,
                    )
                )

    print("\nTested {} providers total.\n".format(completed))

    # Filter out 0/6 and sort
    non_zero = [r for r in results if r[0] > 0]
    non_zero.sort(key=lambda r: (-r[0], r[1]))

    if not non_zero:
        print("No providers successfully resolved any domains.")
        return

    print("=" * 95)
    print("  RANK  | SUCCESSES |  AVG PING  | PROVIDER")
    print("=" * 95)

    rank = 0
    prev_success = -1
    for successes, avg_ping, label, url in non_zero:
        if successes != prev_success:
            rank += 1
            prev_success = successes
        ping_str = "{:>6.0f} ms".format(avg_ping) if avg_ping < 99999 else "  timeout"
        print(
            "  #{:<3d}  |   {}/{}    | {}  | {} ({})".format(
                rank, successes, len(DOMAINS), ping_str, label, url
            )
        )

    print("=" * 95)


if __name__ == "__main__":
    main()
