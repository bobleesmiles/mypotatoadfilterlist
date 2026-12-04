# Reddit and X mirror blocklist

A daily-updated list of public alternative front-ends ("mirrors") for Reddit and X/Twitter:
Redlib, Libreddit, Teddit, Nitter and similar. Built automatically from the instance lists those
projects publish.

| File | Format | Use with |
|---|---|---|
| `blocklist.txt` | adblock (`||example.com^`) | AdGuard Home, AdGuard apps, uBlock Origin, Pi-hole |
| `hosts.txt` | hosts (`0.0.0.0 example.com`) | Pi-hole, hosts files, routers |
| `domains.txt` | one domain per line | anything else |

Subscribe to the raw URL of the file you want, e.g.
`https://raw.githubusercontent.com/<account>/<repo>/main/blocklist.txt`.

- `extra.txt`: domains to add by hand. `allow.txt`: domains to keep out.
- Domains are never dropped automatically, since instances come and go. To remove one, add it to `allow.txt` and delete it from `domains.txt`.
- This blocks at DNS level only. It does not block reddit.com or x.com themselves.
