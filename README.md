# flowloom

**Runs entirely offline in one HTML file. Your capture never leaves your machine.**

Drop a `.pcap` or `.pcapng` into flowloom and every conversation becomes an animated Sankey diagram: source hosts → services → destinations. Filter it, scrub through time, and click any band for the full connection details. There's no server, no install and no upload; parsing happens in your browser.

![flowloom replaying a capture](docs/demo.gif)

## Try it

- **Live demo:** open `dist/flowloom.html` (or the GitHub Pages link) and it starts with a synthetic home-network capture already loaded.
- **Your own traffic:** click **Open capture** or drag a `.pcap` / `.pcapng` onto the page. Parsing runs in a Web Worker in your browser, so the file never leaves your machine.

To capture your own:

```sh
sudo tcpdump -i en0 -w home.pcap          # or: tshark -i eth0 -w home.pcapng
```

### Sample captures to try

These are real malware traffic captures published for training. They aren't included in this repo; download them from the source. They can contain live malware payloads, so open them in a VM or on a machine you don't mind, and expect your antivirus to complain.

- [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html): Brad Duncan's traffic-analysis exercises and infection captures
- [Active Countermeasures, "Malware of the Day"](https://www.activecountermeasures.com/): lab captures of C2 frameworks, with 1-hour and 24-hour pcaps that make beaconing obvious
- [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap): captures of common commodity malware (AgentTesla, FormBook, LokiBot, RedLine, SquirrelWaffle) with sandbox reports and IOCs
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures): protocol samples of every kind

## What it does

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.png">
  <img alt="flowloom overview of the demo capture" src="docs/screenshot.png">
</picture>

| | |
|---|---|
| **Sankey of conversations** | Each band is a conversation: same source IP, destination IP, destination port and protocol. Its width is bytes, bytes sent, bytes received, packets or sessions (you choose), on a linear, √ or log scale so small flows stay visible. |
| **Trace and drill down** | Hover any band or node to light up its full path. Click it for the details: bytes and packets in each direction, every session with its timing and TCP state, DNS names, TLS SNI and ALPN, HTTP requests and user agents, and the source MAC for local hosts. |
| **Names, not just IPs** | Destinations are labeled from DNS answers seen in the capture, falling back to TLS SNI and HTTP `Host`. |
| **Timeline replay** | A mirrored sent/received histogram sits under the chart. Drag across it to pick a time window and the Sankey re-flows to show only that slice. Press ▶ to replay the whole capture through a sliding window. |
| **Query bar** | `src:192.168.1.0/24 dport:443 host:*github* !proto:udp bytes>1M`, with autocomplete from the capture's own values. |
| **Built-in triage** | Conversations are tagged when they look *periodic* (sessions on a regular interval with low jitter, the classic beacon), have *no DNS lookup* (a public IP contacted without resolving a name first), are *upload heavy*, or carry *cleartext HTTP*. The overview panel lists them under "Worth a look". |
| **Layer 2 too** | Non-IP frames are counted by type (ARP, LLDP, LLC…); hover the count for the breakdown. ARP is parsed, and an IP address claimed by more than one MAC is flagged as possible ARP spoofing. |
| **Hide the noise** | One click hides broadcast and multicast traffic, detected from the destination MAC as well as the IP range. |
| **Light or dark** | Light by default, dark one click away; the choice is remembered. |
| **Fits the screen** | Each column shows as many nodes as fit and folds the long tail into an **Other (n)** node. Click it to expand. |
| **Export** | The current view as JSON (nodes, links and per-conversation records) or the diagram as SVG. |

## Filter syntax

Different fields must all match. Repeating a field means either value. Put `!` in front to exclude.

| Field | Matches | Examples |
|---|---|---|
| `src` `dst` `ip` | source, destination or either address: exact, CIDR, glob, or a hostname | `src:192.168.1.0/24` `dst:*.github.com` |
| `sport` `dport` `port` | ports, ranges, lists | `dport:443` `dport:8000-9000` `port:53,853` |
| `svc` | service (port/protocol or its name) | `svc:443/udp` `svc:https` |
| `proto` | `tcp`, `udp`, `icmp`, or a protocol number | `!proto:icmp` |
| `host` `sni` | DNS name, TLS SNI or HTTP Host (substring or glob) | `host:*google*` `sni:api.github.com` |
| `method` `uri` `ua` | HTTP request method, path and user agent | `method:POST` `uri:*firmware*` |
| `bytes` `sent` `recv` `packets` `sessions` | size tests on whole conversations | `bytes>1M` `sent>500k` `sessions>=10` |

A bare word searches addresses, names, SNI, and HTTP hosts and paths. Press `/` to jump to the filter bar, `Esc` to clear the selection, and `Space` to play or pause.

## On a real infection

![flowloom on a LokiBot infection capture](docs/demo-lokibot.gif)

This is a LokiBot infection capture from 2021-09-14: one Windows host, ten minutes, 3,679 packets. Out of 23 conversations, "Worth a look" surfaces exactly two, both reached by raw IP with no DNS lookup and both over cleartext HTTP:

- **103.232.55.148**: a 1.5 MB download, the malware being fetched from `/service/`
- **136.243.159.53**: the capture's only HTTP POSTs, to `/~element/page.php`, the LokiBot command-and-control check-ins

Typing `method:POST` isolates the C2 in one step.

*Capture credit:* [`2021-09-14-lokibot.pcap`](https://github.com/brett-fitz/malware-pcap/tree/main/lokibot) from [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap), whose analysis identifies the download URL and the C2. The capture isn't redistributed here.

## The demo capture

`demo/demo.pcap` is **synthetic**, generated by `tools/make_demo.py`. It covers twenty minutes on a small home network: video streaming, a Zoom call, an upload-heavy IP camera, phone and smart-TV chatter, a Windows update over plain HTTP, and a workstation that beacons to a raw IP every ~60 s before pushing about 6 MB out over the same channel. Halfway through, a device starts answering ARP for the gateway with its own MAC. Try `dport:8443`, or switch the width to **Sent**.

All remote hosts use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Bulk data segments are stored snaplen-truncated (headers only, original length preserved), which is why 244 MB of traffic fits in a ~750 KB file. `.gitignore` keeps every other capture out of the repo.

## How it works

```
pcap / pcapng ──► parser (Web Worker)                    ──► viewer (main thread)
                   link layer: Ethernet, VLAN, Linux SLL/SLL2,     filter ► time window ► conversations
                   loopback, raw IP                                ► top-N + Other per column
                   IPv4 / IPv6 (+ extension headers)               ► d3-sankey layout ► animated SVG
                   TCP / UDP / ICMP sessions, client/server by
                   SYN direction or port heuristics
                   DNS answers, TLS ClientHello (SNI/ALPN),
                   HTTP request line + Host, ARP bindings
```

- **Sessions** are TCP connections (split on a new SYN after FIN/RST, or after 15 minutes idle) and UDP/other exchanges (split after 2 minutes of silence).
- **Conversations** group sessions by source IP, destination IP, destination port and protocol. Each conversation becomes one path through the three columns, so highlighting a band always traces real end-to-end traffic.
- Per-packet timestamps, lengths and directions are kept in typed arrays, so re-slicing by time window is a binary search plus a tight loop.

## Build

The shipped `dist/flowloom.html` is self-contained (d3 7.9, d3-sankey 0.12.3, parser, viewer and demo all inlined). To rebuild it:

```sh
npm install        # only needed if vendor/ is missing
npm run build      # -> dist/flowloom.html   (npm run build:nodemo for a version without the demo)
npm test           # parser and triage tests
npm run demo       # regenerate the synthetic capture
```

Source lives in `src/`: `parser.js` (pure JS, also runs under Node), `triage.js` (the "Worth a look" rules, also runs under Node), `app.js` (the viewer) and `index.html` (layout and styles).

## Limits

- The whole capture is loaded into browser memory. Hundreds of MB is fine; multi-GB captures want a command-line pre-processor (on the roadmap).
- No TCP stream reassembly. SNI and HTTP are read from the first segments a client sends, which covers normal ClientHellos and request lines.
- QUIC is shown as `443/udp quic`, without SNI (its Initial packets are encrypted).
- 802.11 radiotap captures aren't supported yet. Capture on the wired or monitor-decoded interface.

## Roadmap

- Import Zeek `conn.log`, so large or long-running captures can be explored without the raw pcap
- Command-line pre-processor that turns big captures into flowloom JSON
- JA4 fingerprints in the session details
- PNG export and shareable view links

## Background

flowloom rebuilds an idea from traffic Sankey visualizations I made in Splunk around 2015, this time as a standalone tool that runs offline on a raw capture.

## License

MIT. d3 and d3-sankey are ISC-licensed; their license files are in `vendor/`.
