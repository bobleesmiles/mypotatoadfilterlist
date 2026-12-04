# Social media mirror blocklist

A daily-updated AdGuard Home blocklist of public alternative front-ends ("mirrors") for social media:
Reddit, X/Twitter, YouTube, TikTok, Instagram, Twitch, Pinterest, Tumblr, Imgur, Pixiv, DeviantArt,
Quora and Medium (Redlib, Nitter, Invidious, Piped, ProxiTok, Proxigram and similar). Built
automatically from the instance lists those projects publish, plus a hand-maintained set of other
rules in `extra.txt`. The categories are listed at the top of `build.py`.

Add it in AdGuard Home under Filters → DNS blocklists → Add blocklist → Add a custom list:
`https://raw.githubusercontent.com/<account>/<repo>/main/blocklist.txt`

- `extra.txt`: rules to add by hand, in AdGuard syntax (`||example.com^`, or a wildcard such as `||name*^`). Never removed automatically.
- `allow.txt`: domains to keep out.
- Mirror domains are never dropped automatically, since instances come and go. To remove one, add it to `allow.txt`.
- The list is capped at 40,000 domains, about half the size of a typical ad or adult-content blocklist. If the cap is hit, entries no source lists any more are dropped first; `extra.txt` entries are never dropped.
- This blocks at DNS level only. It does not block the original sites themselves.
