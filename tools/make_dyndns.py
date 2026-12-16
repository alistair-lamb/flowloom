#!/usr/bin/env python3
"""Build lists/dynamic-dns.txt: domains where anyone can point a free hostname at their own machine.

Entries come from the MISP "dynamic-dns" warning list (CC0). That list has over 45,000 domains, many of
them personal domains shared on a free DNS service, so only those that a second list also names are kept.

  git clone --depth 1 https://github.com/MISP/misp-warninglists
  # https://github.com/hagezi/dns-blocklists/blob/main/wildcard/dyndns-onlydomains.txt (used as a filter only)
  python3 tools/make_dyndns.py misp-warninglists/ dyndns-onlydomains.txt lists/dynamic-dns.txt
"""
import json, pathlib, sys

EXTRA = {"con-ip.com"}   # seen in the AsyncRAT test capture, missing from the MISP list

misp, second, out = map(pathlib.Path, sys.argv[1:4])
warn = json.loads((misp / "lists/dynamic-dns/list.json").read_text())
first = {d.strip(".").lower() for d in warn["list"]}
other = {l.strip().lower() for l in second.read_text().splitlines() if l.strip() and l[0] != "#"}
keep = (first & other) | EXTRA
keep = sorted(d for d in keep if not any(d.endswith("." + p) for p in keep if p != d))
out.parent.mkdir(exist_ok=True)
out.write_text(f"# {len(keep)} dynamic DNS domains. Built by tools/make_dyndns.py from the MISP dynamic-dns warning list (CC0), version {warn['version']}.\n" + "\n".join(keep) + "\n")
print(len(keep), "domains")
