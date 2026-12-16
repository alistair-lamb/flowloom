#!/usr/bin/env python3
"""Build lists/top-sites.txt: 10,000 popular sites that flowloom can hide as background noise.

Popular does not mean safe. A site is left out when anyone can host content or run an API on it,
when a threat feed names it (or several of its subdomains), and when it is a dynamic DNS,
link shortener, tunnel, VPN, adult, gambling or piracy site.

  git clone --depth 1 https://github.com/MISP/misp-warninglists
  # from https://github.com/hagezi/dns-blocklists/tree/main/wildcard : the *-onlydomains.txt files in HAGEZI
  # from https://github.com/publicsuffix/list : public_suffix_list.dat
  python3 tools/make_sitelist.py misp-warninglists/ feeds/ lists/top-sites.txt
"""
import collections, json, pathlib, sys

N = 10_000
HAGEZI = {"threat feed": "tif", "adult": "nsfw", "gambling": "gambling", "piracy": "anti.piracy", "proxy / VPN": "doh-vpn-proxy-bypass",
          "dynamic DNS": "dyndns", "file host": "hoster", "link shortener": "urlshortener"}
MAX_BAD_SUBDOMAINS = 4   # more flagged subdomains than this means other people's content lives there

# Big names used as command channels or payload hosts that the feeds can't list outright.
ABUSED = set("""
dropbox.com dropboxusercontent.com dropboxapi.com box.com boxcdn.net mega.nz mega.co.nz mediafire.com wetransfer.com we.tl sendspace.com 4shared.com
discord.com discordapp.com discord.gg discordapp.net telegram.org telegram.me t.me slack.com slack-edge.com slack-files.com
github.com githubusercontent.com github.io githubassets.com gitlab.com gitlab.io bitbucket.org sourceforge.net gitee.com
pastebin.com paste.ee ghostbin.com hastebin.com rentry.co controlc.com notion.so notion.site trello.com evernote.com airtable.com
ngrok.io ngrok.com ngrok-free.app trycloudflare.com loca.lt serveo.net portmap.io
amazonaws.com awsstatic.com cloudfront.net azurewebsites.net azureedge.net azurefd.net windows.net cloudapp.net azure.com herokuapp.com workers.dev pages.dev
r2.dev digitaloceanspaces.com ondigitalocean.app linodeobjects.com backblazeb2.com wasabisys.com vercel.app netlify.app netlify.com firebaseapp.com web.app
appspot.com run.app fastly.net akamaihd.net b-cdn.net
blogspot.com wordpress.com tumblr.com weebly.com wix.com wixsite.com squarespace.com medium.com substack.com livejournal.com
googleusercontent.com sharepoint.com sharepointonline.com onedrive.com 1drv.com
steamcommunity.com reddit.com twitter.com x.com imgur.com ibb.co archive.org scribd.com slideshare.net issuu.com
anydesk.com teamviewer.com screenconnect.com logmein.com zoho.com ipinfo.io ip-api.com ipify.org icanhazip.com ifconfig.me checkip.amazonaws.com
""".split())

# Kept, but these corners are open to anyone, so they are never hidden ("!" lines in the output).
EXCEPT = {
    "google.com": "docs drive script sites sheets forms groups firebasestorage translate calendar".split(),
    "googleapis.com": "storage firebasestorage sheets docs drive script calendar-json gmail www".split(),
    "microsoft.com": "graph devtunnels login".split(),
    "live.com": "onedrive storage skydrive".split(),
    "office.com": "forms sway".split(),
    "yandex.ru": "disk cloud-api translate".split(),
    "yandex.com": "disk translate".split(),
    "baidu.com": "pan".split(),
    "naver.com": "blog cafe".split(),
}

# Background services nobody visits or links to, so only DNS rankings know them. Checked by hand.
INFRA = set("""
windowsupdate.com msftncsi.com msedge.net a-msedge.net b-msedge.net ax-msedge.net bx-msedge.net ln-msedge.net sfx.ms bing.net bingapis.com clarity.ms gamepass.com
aaplimg.com apple-dns.net apple-cloudkit.com cdn-apple.com icloud-content.com mzstatic.com
gvt1.com gvt2.com gvt3.com googlevideo.com google-analytics.com googletagservices.com app-measurement.com crashlytics.com 2mdn.net pki.goog
facebook.net whatsapp.net nflxso.net nflxvideo.net spotifycdn.com ttvnw.net tiktokcdn.com tiktokv.com rbxcdn.com ssl-images-amazon.com hulustream.com aiv-cdn.net aiv-delivery.net amazonvideo.com amazonalexa.com amazontrust.com espncdn.com bamgrid.com jwpcdn.com opera-mini.net
lencr.org comodoca.com digicert.cn cloudflareinsights.com cookielaw.org bootstrapcdn.com cloudsink.net nr-data.net wyzecam.com
acrobat.com adobe.io adobedtm.com adobelogin.com adobesc.com demdex.net
3lift.com adnxs.com adsafeprotected.com casalemedia.com criteo.net doubleverify.com imrworldwide.com openx.net rubiconproject.com scorecardresearch.com chartbeat.net
""".split())

misp, feeds, out = map(pathlib.Path, sys.argv[1:4])
def warn(name):
    return json.loads((misp / "lists" / name / "list.json").read_text())
def names(name):
    return {d.strip().lower().strip(".") for d in warn(name)["list"]}
def feed(name):
    return {l.strip() for l in (feeds / (name + "-onlydomains.txt")).read_text().splitlines() if l and l[0] != "#"}

# ---- public suffix list: "example.co.uk" is a site, "co.uk" is not
icann, private, part = set(), set(), None
for line in (feeds / "psl.dat").read_text().splitlines():
    if "BEGIN ICANN" in line: part = icann
    elif "BEGIN PRIVATE" in line: part = private
    elif line and not line.startswith("//"): part.add(line.strip().lower().encode("idna").decode() if line.isascii() else line.strip().lower())
def site(d):
    """The registrable domain, using the ICANN rules only."""
    p = d.split(".")
    for i in range(len(p)):
        tail = ".".join(p[i:])
        if "!" + tail in icann: return tail
        if tail in icann or (i + 1 < len(p) and "*." + ".".join(p[i + 1:]) in icann): return ".".join(p[i - 1:]) if i else None
    return None
def parents(d):
    p = d.split(".")
    return (".".join(p[i:]) for i in range(1, len(p) - 1))

# ---- candidates: Majestic (links) and Umbrella (DNS volume), ranked by how many rankings agree
points = collections.Counter()
for lst, pts in [("majestic_million", 3), ("cisco_top1000", 3), ("cisco_top5k", 2), ("cisco_top10k", 1), ("cisco_top20k", 1)]:
    for s in {site(d) for d in names(lst)} - {None}: points[s] += pts
majestic = {site(d) for d in names("majestic_million")}
volume = collections.Counter(site(d) for d in names("cisco_top1m"))   # hostnames seen per site, breaks ties
tranco, tranco10k, visited = names("tranco"), names("tranco10k"), {site(d) for d in names("google-chrome-crux-1million")}
for s, n in volume.most_common(4000):   # fill the tail with busy sites below Umbrella's top 20k
    if s and s not in points: points[s] = 0
candidates = len(points)
for s in list(points):
    if s in tranco10k: points[s] += 3

# ---- filters
why = collections.Counter(); dropped = {}
hosts_content = {site(d.lstrip("*.!")) for d in private} - {None}
flagged = {k: feed(v) for k, v in HAGEZI.items()}
flagged["dynamic DNS"] |= names("dynamic-dns"); flagged["link shortener"] |= names("url-shortener"); flagged["disposable mail"] = names("disposable-email")
below = collections.Counter(p for d in flagged["threat feed"] for p in parents(d))
def reason(s):
    if s not in tranco: return "not in Tranco top 1M"
    if s not in majestic and s not in visited and s not in INFRA: return "DNS volume only"
    if s in ABUSED: return "known abused platform"
    if s in EXCEPT: return None
    if s in hosts_content: return "hosts user content"
    for k, v in flagged.items():
        if s in v: return k
    if below[s] > MAX_BAD_SUBDOMAINS: return "flagged subdomains"
for s in points:
    r = reason(s)
    if r: why[r] += 1; dropped[s] = r
keep = sorted((s for s in points if s not in dropped), key=lambda s: (-points[s], -volume[s], s))
picked = sorted(keep[:N])

ver = warn("majestic_million")["version"]
head = f"""# flowloom: {len(picked):,} popular sites to hide as background noise. Popular, NOT guaranteed safe.
# One site per line; subdomains match too. "!" marks a subdomain that is never hidden.
# Built by tools/make_sitelist.py from list version {ver}.
# Sources: Majestic Million (majestic.com, CC BY 3.0) and Cisco Umbrella Top 1M, via MISP warning lists; changed by filtering and merging.
# Cross-checked against Tranco, the Public Suffix List and HaGeZi's DNS blocklists (used as filters only).
"""
ex = [f"!{sub}.{s}" for s in sorted(EXCEPT) if s in set(picked) for sub in EXCEPT[s]]
out.parent.mkdir(exist_ok=True)
out.write_text(head + "\n".join(ex + picked) + "\n")
print(f"{candidates} candidates, {len(dropped)} dropped, {len(keep)} left, {len(picked)} written, {len(ex)} exceptions")
for k, v in why.most_common(): print(f"  {v:5}  {k:24}", ", ".join(sorted((d for d in dropped if dropped[d] == k), key=lambda d: (-points[d], d))[:9]))
if "-v" in sys.argv: print("cutoff points", points[keep[:N][-1]], "big names kept:", [s for s in "google.com microsoft.com apple.com amazon.com netflix.com facebook.com cloudflare.com youtube.com wikipedia.org office365.com gvt1.com digicert.com windowsupdate.com googleapis.com gstatic.com supertms.com spotify.com zoom.us".split() if s in picked])
