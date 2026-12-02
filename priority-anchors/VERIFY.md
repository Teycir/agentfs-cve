# Anchor verification — agentfs-cve

- Captured locally (UTC): 2026-12-02T23:29:51Z
- Source: Wayback raw capture `id_` — <https://web.archive.org/web/20261202202500id_/https://github.com/Teycir/agentfs-cve>
- Archived bytes: `wayback-20261202202500.html` (53517 bytes), sha256 `cec0135dce465a440bba5e122c847083cd513b9ca241a4241ad03e760858f255`
- CDX row: `wayback-20261202202500.cdx.json`, sha256 `a51d3c1fd5bab33a6c3091311aecd27ea8ecfe6c9a1101cf9d82108c75d8ab66`
- Integrity: SHA-1 of the archived bytes, Base32-encoded, equals the CDX `digest`: `GFJQSV7TE3MI5O5PJB5FRI4NL3NGE4GQ` — **match**
- Capture timestamp was chosen by the Internet Archive (2026-12-02), independent of the reporter.

## Software Heritage

- Full visit 2026-12-02T21:00:10Z — `swh:1:snp:7f0f5816285e95455d22b92b54298a3a4be084fd`
- <https://archive.softwareheritage.org/swh:1:snp:7f0f5816285e95455d22b92b54298a3a4be084fd>
- Origin save request: <https://archive.softwareheritage.org/api/1/origin/save/2718648/>

## Reproduce

```sh
curl -sSL https://web.archive.org/web/20261202202500id_/https://github.com/Teycir/agentfs-cve | sha1sum
# expect GFJQSV7TE3MI5O5PJB5FRI4NL3NGE4GQ (Base32 of the SHA-1) and the sha256 above
```
