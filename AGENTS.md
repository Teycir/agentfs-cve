# AGENTS.md

Entry point for agents working with `Teycir/agentfs-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and the published CVE record and are current as of 2026-12-07.

## Summary

- **Title:** agentfs: NFSv3 overlay LOOKUP path escape (AFS-NFS-01)
- **Product:** tursodatabase/agentfs (agentfs / agentfs-sdk 0.6.4) (https://github.com/tursodatabase/agentfs)
- **Issue:** `serve nfs` overlay mode: an NFSv3 LOOKUP path escape leaves the overlay base directory, giving arbitrary host file disclosure and server DoS. A separate low-severity finding (AFS-MCP-01): the MCP `--tools` allowlist filters discovery but not `tools/call`.
- **Affected:** CVE record: 0.4.0 through 0.6.4. Repository verification: v0.6.4 (3a5ed2b8); current main 0a014ebd (2026-06-03) still affected
- **Fix status:** No fix recorded; main 0a014ebd still affected (PRIORITY.md)
- **CVE:** CVE-2026-145355. Published 2026-12-04 by VulnCheck, credited to teycirb; covers AFS-NFS-01. Source: https://www.cve.org/CVERecord?id=CVE-2026-145355
- **Disclosure:** As recorded before publication: VulnCheck case 09cfc547-ec96-4c0f-a469-48823a8137b1 (backlog, no CVE reserved); VulDB submitted 2026-12-03T17:21:36Z (entry pending); MITRE CNA-LR candidate CAN-2026-2046698 submitted 2026-12-03T19:02Z (awaiting review). CAN-... is a candidate ID, not a CVE ID.
- **Status:** CVE-2026-145355 published 2026-12-04; record states no fixed version.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| AFS-NFS-01 | NFSv3 overlay LOOKUP path escape -> arbitrary host file disclosure + server DoS | High | 7.7 `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H` | CVE-2026-145355; Vendor contacted 2026-11-23; VulnCheck case 09cfc547 |
| AFS-MCP-01 | MCP `--tools` allowlist filters discovery but not `tools/call` invocation | Low | 3.1 `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` | Confirmed; separate candidate, not in this submission |

- AFS-NFS-01: README alternatives: 9.1 if `--bind` exposes the port off-loopback; 6.2 without availability impact
- AFS-MCP-01: README states 3.1, but its vector computes to 3.3 under CVSS 3.1

## Where to look

Read in this order: `advisory.json`, `README.md`, `PRIORITY.md`.

| Path | Contents |
|---|---|
| `PRIORITY.md` | Authorship / first-disclosure record with CVE and CNA status rows |
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `cve-submission/` | Pack submitted to the CNA (advisory, PoC copy, manifest) |
| `disclosure/` | Vendor/CNA contact log and sent messages |
| `evidence/` | Captured transcripts and proof artifacts |
| `pocs/` | Proof-of-concept scripts (authorised lab use only) |
| `priority-anchors/` | Wayback / Software Heritage anchors for first-disclosure timing |
| `submission/` | Submission pack |

## Integrity

Checksum manifests, checked with `sha256sum -c` on 2026-12-07:

- `evidence/SHA256SUMS.txt`: verifies when run from the repository root

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
- The CVE ID comes from the published CVE record. Where README.md, PRIORITY.md or other files here say none is assigned, they predate the record.
