# BluekNight Free Configs — Automated Checker

GitHub Actions checks proxy links from \`BlueKnight.txt\` with Xray Core.

## Schedule
- Every push.
- Daily at 00:00 UTC.
- Manual run through Actions → Test proxy configurations → Run workflow.

The first run downloads Xray. Later runs restore Xray and Cloudflare CIDR caches when available. Every run repeats the connection tests; previous results are not reused.

## Stages
1. Parse VMess, VLESS, Shadowsocks and Trojan links.
2. Resolve endpoints and run a bounded TCP connectivity check.
3. Match destination IPs against Cloudflare's official IPv4 and IPv6 CIDR lists.
4. Start Xray and make an HTTPS request to Cloudflare Trace through the proxy SOCKS tunnel. The returned \`loc\` is the egress country.
5. Record the tunneled HTTP request duration as latency.

## Artifacts (7-day retention)
- \`working.txt\`: successful non-Cloudflare proxies, sorted by egress country and latency.
- \`cloudflare.txt\`: successful Cloudflare-destination proxies.
- \`failed-parse.txt\`, \`failed-tcp.txt\`, \`failed-tunnel.txt\`: failures by stage.
- \`summary.json\`: run counts.

Names include the egress country code and flag. Cloudflare entries also end in \`-CF\`.

## Notes
- TCP success is only a preliminary check; it does not count as a working proxy.
- Country and latency are obtained through the proxy tunnel.
- Cloudflare CIDRs are fetched from Cloudflare's official \`ips-v4\` and \`ips-v6\` endpoints and cached for up to 24 hours.
- Artifacts contain original proxy URIs and their embedded credentials. This repository is public, so anyone with access to its Actions artifacts can download them.
- GitHub-hosted runners and public proxy endpoints may impose network restrictions or rate limits. A failed check describes that runner at that time, not necessarily permanent unavailability.
