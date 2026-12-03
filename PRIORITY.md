# Priority record — agentfs NFSv3 LOOKUP path traversal

Citation-ready statement of authorship and first disclosure. Cite this file with the
public repository URL; the CVE assigning body should reference it so credit follows
the research even if the same issue is reported again.

| Field | Value |
|---|---|
| Finding | NFSv3 LOOKUP handler escapes the export: arbitrary host file read plus server OOM crash |
| Finding ID | AFS-NFS-01 |
| Affected | v0.6.4 (`3a5ed2b8`); current `main` `0a014ebd` (2026-06-03) still affected |
| Reporter | Teycir (<https://github.com/Teycir>) |
| Public report | https://github.com/Teycir/agentfs-cve |
| Vendor notified | 2026-11-23T20:40:10Z — tursodatabase/agentfs (`security@turso.tech`, ticket TUR-277) |
| This repository public | 2026-11-27T18:31:14Z |
| CVE | none assigned |
| CNA | VulnCheck case `09cfc547-ec96-4c0f-a469-48823a8137b1` (no CVE reserved, backlog); VulDB submitted 2026-12-03T17:21:36Z (entry pending); MITRE CNA-LR CAN `CAN-2026-2046698` submitted 2026-12-03T19:02Z — awaiting review |
| CNA status request | 2026-12-02 email to `disclosure@vulncheck.com`, reply deadline 2026-12-04T12:00:00Z — VulnCheck replied 2026-12-02: backlog, no ETA |
| Advisory source | `cve-submission/advisory.md` — sha256 `7df9191a6339f7fb05564430274dfeb1f8d7bf1055e4ffe3cf4ee17c164060cf` |

## Basis for priority

- The vendor notice predates every public artifact and is archived as raw `.eml` with its
  Message-ID in `disclosure/contact-log.md` or `cna/`.
- The advisory and reproduction package were public before any CVE record for this finding
  existed; no CVE ID has been reserved or published.
- The commit history of this repository carries the disclosure timeline, and the advisory
  hash above pins the text a CNA can reference.

## Independent timestamps

- Wayback Machine snapshot 2026-12-02T20:25:00Z: <https://web.archive.org/web/20261202202500/https://github.com/Teycir/agentfs-cve>
- Software Heritage full visit 2026-12-02T21:00:10Z: `swh:1:snp:7f0f5816285e95455d22b92b54298a3a4be084fd` — <https://archive.softwareheritage.org/swh:1:snp:7f0f5816285e95455d22b92b54298a3a4be084fd>
- Archived Wayback capture committed under `priority-anchors/` (sha256 pinned in `priority-anchors/VERIFY.md`); its SHA-1 Base32 equals the CDX digest `GFJQSV7TE3MI5O5PJB5FRI4NL3NGE4GQ`.

## Not claimed

- No CVE ID, no GHSA, and no vendor acknowledgement of the finding itself.
- Severity ratings are the reporter's own and are not vendor-confirmed.
