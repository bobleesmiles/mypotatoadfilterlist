#!/usr/bin/env python3
"""Builds a blocklist of public Reddit and X/Twitter mirror (alternative front-end) domains.

Sources are the instance lists the front-end projects publish themselves. Output goes to three files
with the same domains in three formats, so any blocker can use one of them:

  blocklist.txt   adblock syntax  (AdGuard Home, AdGuard apps, uBlock Origin, Pi-hole, NextDNS-style tools)
  hosts.txt       hosts syntax    (Pi-hole, hosts files, most routers)
  domains.txt     one per line    (anything else)

Edit extra.txt to add domains by hand and allow.txt to keep a domain out. Standard library only.
"""
import json, re, sys, urllib.request
from datetime import datetime, timezone

SOURCES = {
    "redlib": "https://raw.githubusercontent.com/redlib-org/redlib-instances/main/instances.json",
    "libredirect": "https://raw.githubusercontent.com/libredirect/instances/main/data.json",
    "farside": "https://raw.githubusercontent.com/benbusby/farside/main/services.json",
    "nitter_status": "https://status.d420.de/api/v1/instances",
}
# front-end names (as the sources call them) that mirror Reddit or X/Twitter
REDDIT = {"redlib", "libreddit", "teddit"}
TWITTER = {"nitter", "shitter"}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
# never block these even if a source lists them (a bad upstream entry must not take out a real site)
NEVER = {"reddit.com", "www.reddit.com", "old.reddit.com", "x.com", "twitter.com", "github.com", "google.com"}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "mirror-blocklist"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def host(x):
    """Bare hostname from a URL or host string; None for onion/i2p/IP/invalid entries."""
    if not isinstance(x, str):
        return None
    h = re.sub(r"^[a-z]+://", "", x.strip().lower()).split("/")[0].split(":")[0].strip(".")
    if h.endswith((".onion", ".i2p", ".loki")) or not DOMAIN.match(h):
        return None
    return h


def walk(obj):
    """Every string found anywhere inside a JSON value."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk(v)


def collect():
    found, problems = {}, []

    def add(group, items):
        for it in items:
            h = host(it)
            if h and h not in NEVER:
                found.setdefault(h, group)

    for name, url in SOURCES.items():
        try:
            d = fetch(url)
            if name == "redlib":
                add("reddit", (i.get("url") for i in d.get("instances", [])))
            elif name == "libredirect":
                for k, v in d.items():
                    if k in REDDIT | TWITTER:
                        add("reddit" if k in REDDIT else "x", walk(v))
            elif name == "farside":
                for s in d:
                    if s.get("type") in REDDIT | TWITTER:
                        add("reddit" if s["type"] in REDDIT else "x", s.get("instances", []) + [s.get("fallback")])
            elif name == "nitter_status":
                add("x", (i.get("domain") or i.get("url") for i in d.get("hosts", [])))
        except Exception as e:  # one dead source must not empty the list
            problems.append("%s: %s" % (name, e))
    return found, problems


def read_list(path):
    try:
        return [host(l.split("#")[0]) for l in open(path, encoding="utf-8") if host(l.split("#")[0])]
    except FileNotFoundError:
        return []


def main():
    found, problems = collect()
    for h in read_list("extra.txt"):
        found.setdefault(h, "extra")
    for h in read_list("allow.txt"):
        found.pop(h, None)
    # keep anything already listed: instances go offline and come back, and a source outage
    # should never shrink the list
    for h in read_list("domains.txt"):
        found.setdefault(h, "kept")
    domains = sorted(found, key=lambda h: h.split(".")[::-1])
    if len(domains) < 10:
        sys.exit("refusing to write a near-empty list (%d domains); problems: %s" % (len(domains), problems))
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    head = ["Reddit and X/Twitter mirror domains", "Updated: " + stamp, "Entries: %d" % len(domains)]
    with open("blocklist.txt", "w", encoding="utf-8") as f:
        f.write("".join("! %s\n" % h for h in ["Title: Reddit and X mirror blocklist"] + head[1:]))
        f.write("".join("||%s^\n" % d for d in domains))
    with open("hosts.txt", "w", encoding="utf-8") as f:
        f.write("".join("# %s\n" % h for h in head) + "".join("0.0.0.0 %s\n" % d for d in domains))
    with open("domains.txt", "w", encoding="utf-8") as f:
        f.write("".join("%s\n" % d for d in domains))
    by = {}
    for g in found.values():
        by[g] = by.get(g, 0) + 1
    print("%d domains %s" % (len(domains), by))
    for p in problems:
        print("WARNING source failed:", p)


if __name__ == "__main__":
    main()
