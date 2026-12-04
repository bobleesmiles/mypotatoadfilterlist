#!/usr/bin/env python3
"""Builds an AdGuard Home blocklist of public mirrors (alternative front-ends) for social media sites:
Reddit, X/Twitter, YouTube, TikTok, Instagram, Twitch, Pinterest, Tumblr, Imgur, Pixiv and others.

Sources are the instance lists the front-end projects publish themselves, plus extra.txt (hand-added
rules). Output is one file, blocklist.txt, in AdGuard syntax (||example.com^).

extra.txt   rules to add by hand: ||example.com^, a bare domain, a wildcard such as ||name*^,
            or a hostname regex such as /pattern/ (optionally with $denyallow=a.com|b.com)
allow.txt   domains to keep out

Standard library only.
"""
import json, re, sys, urllib.request
from datetime import datetime, timezone

SOURCES = {
    "redlib": "https://raw.githubusercontent.com/redlib-org/redlib-instances/main/instances.json",
    "libredirect": "https://raw.githubusercontent.com/libredirect/instances/main/data.json",
    "farside": "https://raw.githubusercontent.com/benbusby/farside/main/services.json",
    "nitter_status": "https://status.d420.de/api/v1/instances",
}
# Alternative front-ends to block, by the site they mirror. Names are the ones the sources use
# (compared case-insensitively). Front-ends for search, translation, wikis, code hosting, Q&A for
# programmers and the like are deliberately left out.
CATEGORIES = {
    "reddit": {"redlib", "libreddit", "teddit"},
    "x": {"nitter", "shitter"},
    "youtube": {"invidious", "materialious", "piped", "pipedmaterial", "viewtube", "cloudtube", "poketube", "hyperpipe"},
    "tiktok": {"proxitok"},
    "instagram": {"kittygram", "proxigram"},
    "twitch": {"safetwitch", "twineo"},
    "pinterest": {"binternet", "painterest"},
    "tumblr": {"priviblur"},
    "imgur": {"rimgo"},
    "pixiv": {"pixivfe", "vixipy", "litexiv"},
    "deviantart": {"skunkyart"},
    "quora": {"quetre"},
    "medium": {"scribe", "libmedium"},
    "video-other": {"librarian", "koub"},
    "imageboards": {"gelbooru-go", "booruview"},
}
GROUP = {name: cat for cat, names in CATEGORIES.items() for name in names}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
# never block these even if a source lists them (a bad upstream entry must not take out a real site)
# Size cap. Common ad/adult blocklists hold roughly 80,000-200,000 entries (StevenBlack hosts ~80k,
# its adult list ~77k, AdGuard DNS filter ~200k); this list is capped at half of the smallest of those.
MAX_DOMAINS = 40000
NEVER = {"reddit.com", "www.reddit.com", "old.reddit.com", "x.com", "twitter.com", "github.com", "google.com"}


def fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "mirror-blocklist"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def fetch(url):
    return json.loads(fetch_text(url))


def host(x):
    """Bare hostname from a URL or host string; None for onion/i2p/IP/invalid entries."""
    if not isinstance(x, str):
        return None
    h = re.sub(r"^[a-z]+://", "", x.strip().lower()).split("/")[0].split(":")[0].strip(".")
    if h.endswith((".onion", ".i2p", ".loki", ".ygg")) or not DOMAIN.match(h):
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
                    if k.lower() in GROUP:
                        add(GROUP[k.lower()], walk(v))
            elif name == "farside":
                for s in d:
                    if str(s.get("type", "")).lower() in GROUP:
                        add(GROUP[s["type"].lower()], s.get("instances", []) + [s.get("fallback")])
            elif name == "nitter_status":
                add("x", (i.get("domain") or i.get("url") for i in d.get("hosts", [])))
        except Exception as e:  # one dead source must not empty the list
            problems.append("%s: %s" % (name, e))
    return found, problems


REGEX_RULE = re.compile(r"^/.+/(\$denyallow=[a-z0-9.|-]+)?$")
WILDCARD = re.compile(r"^\|\|[a-z0-9.-]*\*[a-z0-9.*-]*\^$")


def read_rules(path):
    """(domains, wildcard rules) from a file of ||domain^ lines, bare domains and ||name*^ wildcards.
    Comments (! or #) and anything else are ignored."""
    domains, wild = [], set()
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        return domains, wild
    for l in lines:
        l = l.strip()
        if not l or l[0] in "!#":
            continue
        if REGEX_RULE.match(l):                  # /regex/ rules pass through untouched (case matters)
            try:
                re.compile(l[1:l.rindex("/")])
                wild.add(l)
            except re.error:
                print("WARNING: skipped invalid regex rule:", l)
            continue
        l = l.lower()
        if WILDCARD.match(l):
            wild.add(l)
            continue
        m = re.match(r"^\|\|([^\^$*]+)\^$", l)
        h = host(m.group(1) if m else l.split("#")[0])
        if h:
            domains.append(h)
    return domains, wild


def main():
    found, problems = collect()
    extra, rules = read_rules("extra.txt")
    for h in extra:
        found[h] = "extra"                       # hand-added entries are static: never trimmed
    # keep anything already published: instances go offline and come back, and a source outage
    # should never shrink the list
    for h in read_rules("blocklist.txt")[0]:
        found.setdefault(h, "kept")
    for h in read_rules("allow.txt")[0]:         # allow.txt wins over everything, applied last
        found.pop(h, None)
    # enforce the cap: drop entries no source lists any more first, then source entries; never extra.txt
    if len(found) > MAX_DOMAINS:
        n_extra = sum(1 for g in found.values() if g == "extra")
        if n_extra > MAX_DOMAINS:
            sys.exit("extra.txt alone has %d domains, over the cap of %d: shorten it or raise MAX_DOMAINS" % (n_extra, MAX_DOMAINS))
        for group in ["kept"] + sorted(CATEGORIES, reverse=True):
            for h in sorted(h for h, g in found.items() if g == group):
                if len(found) <= MAX_DOMAINS:
                    break
                del found[h]
        problems.append("list trimmed to the cap of %d domains" % MAX_DOMAINS)
    domains = sorted(found, key=lambda h: h.split(".")[::-1])
    rules = sorted(rules)
    if len(domains) < 10:
        sys.exit("refusing to write a near-empty list (%d domains); problems: %s" % (len(domains), problems))
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    head = ["Social media mirror domains", "Updated: " + stamp, "Entries: %d (cap %d)" % (len(domains), MAX_DOMAINS)]
    body = "".join("%s\n" % r for r in rules) + "".join("||%s^\n" % d for d in domains)
    try:
        old = "".join(l for l in open("blocklist.txt", encoding="utf-8") if not l.startswith("!"))
    except FileNotFoundError:
        old = None
    if body == old:
        print("no change to the rules; blocklist.txt left as it is")
    else:
        # rewrite (and bump the Updated line) only when the rules themselves change, so the
        # repo gets a commit per real change instead of one per day
        with open("blocklist.txt", "w", encoding="utf-8") as f:
            f.write("".join("! %s\n" % h for h in ["Title: Social media mirror blocklist"] + head[1:]) + body)
    by = {}
    for g in found.values():
        by[g] = by.get(g, 0) + 1
    print("%d domains %s, %d wildcard rules" % (len(domains), by, len(rules)))
    for p in problems:
        print("WARNING:", p)


if __name__ == "__main__":
    main()
