# Disclosure contact log — agentfs AFS-NFS-01

Target: `tursodatabase/agentfs` @ `v0.6.4` (`3a5ed2b88e5d5a5f9b2c7fe02d012b50fd19e3c0`); `0a014eb` has identical vulnerable files.
Channel: `security@turso.tech` per `https://turso.tech/.well-known/security.txt` — the repo has no `SECURITY.md` and GitHub private vulnerability reporting is disabled.

| # | Contact | Address | Purpose | Status | Date (UTC) | Reference |
|---|---------|---------|---------|--------|------------|-----------|
| 1 | Turso security | `security@turso.tech` (cc `info@turso.tech`) | Vendor notice + report + evidence package | sent | 2026-11-23T20:40:10Z | Message-ID `<gEF5WfS9UfM_wLoDJirvxWqJ8o_Rp8_cqvXqUBV6iMqWtPwHLfV5g9idDXyqB04S0UszLQcLJPe2bjlWsH5BsTbyt4qRZ5pNjMswgj8vKgk=@protonmail.com>`; raw copy [`sent/20261123T204010Z-vendor-security-report-agentfs-nfs01.eml`](sent/20261123T204010Z-vendor-security-report-agentfs-nfs01.eml) (sha256 `b12406fb…811b`); attachment `agentfs-cve-submission-20261123.zip` sha256 `bc1982040cc3ece2a293066870446d4bd6cd2a2ec1d94c546dde8fd2a6765999` |
| 2 | Turso support auto-ack | ticket `TUR-277` | Automated acknowledgement from generic support queue | received; recorded | 2026-11-23T20:41Z | Recorded in [`../cve-submission/report_20261123_181454.md`](../cve-submission/report_20261123_181454.md#disclosure-timeline-utc) |
| 3 | Turso security routing | ticket `TUR-277` | Clarification reply requesting security-team routing | sent; recorded | 2026-11-23T20:44Z | Recorded in [`../cve-submission/report_20261123_181454.md`](../cve-submission/report_20261123_181454.md#disclosure-timeline-utc) |
| 4 | VulnCheck | web form / `disclosure@vulncheck.com` | CVE assignment request for AFS-NFS-01 | submitted | 2026-11-27T18:31:14Z | VulnCheck case `09cfc547-ec96-4c0f-a469-48823a8137b1`; package draft: [`../submission/vulncheck/timeline.md`](../submission/vulncheck/timeline.md) |
| 5 | VulnCheck | `disclosure@vulncheck.com` | Status + deadline check on the CVE request | sent | 2026-12-02 | Consolidated email covering five VulnCheck cases (`09cfc547…`, `8f436f9b…`, `9b27e637…`, `acd9d6e3…`, `4782edc1…`) sent to `disclosure@vulncheck.com`: the case has no CVE reservation and no written status; reply requested by **2026-12-04T12:00:00Z** to confirm/decline/redirect. Assignment only — vendor notification and coordination were handled by the reporter. |
| 6 | VulnCheck | `disclosure@vulncheck.com` | Reply to the status/deadline email | received | 2026-12-02 | **VulnCheck replied 2026-12-02** (Josh Bressers, Vulnerability Analyst): substantial backlog; "We will issue IDs for your submissions when we get to them in our queue"; asked that no deadlines be set. No reservation, no ETA, no decline — the case is claimed, no reply will be sent; the MITRE CNA-LR submission proceeds at 2026-12-04T12:00Z with this reply quoted. |
| 7 | VulDB | `vuldb.com/?submit` | CNA submission for AFS-NFS-01 (vendor `Turso (tursodatabase)`, product `agentfs`, v0.6.4/`0a014eb`, CWE-22+CWE-73, CVSS 7.7) | submitted | 2026-12-03T17:21:36Z | VulDB confirmation received — title "Turso (tursodatabase) agentfs NFSv3 filesystem server 09cfc547 Path traversal / arbitrary file read"; raw copy [`received/20261203T172136Z_vuldb_submit_received.eml`](received/20261203T172136Z_vuldb_submit_received.eml) (sha256 `cfaa485c…19fff`). Note: form's Source field was `github.com/tursodatabase/agentfs` (upstream repo) rather than this report repo. Entry ID pending — `vuldb.com/my/submits` |
| 8 | MITRE CNA-LR | `cveform.mitre.org` web form | CVE ID request for AFS-NFS-01 (fallback after VulnCheck backlog) | submitted | 2026-12-03T19:02Z | CAN `CAN-2026-2046698` — "submission was successfully created. We will notify you by email about new activity"; awaiting CNA-LR review → real CVE ID. Form answers: [`../submission/mitre/form-answers.md`](../submission/mitre/form-answers.md) |

## Sent package

- Attachment: `agentfs-cve-submission-20261123.zip`
- Zip SHA-256: `bc1982040cc3ece2a293066870446d4bd6cd2a2ec1d94c546dde8fd2a6765999`
- Contents: `advisory.md`, `attack-path-simple.md`, `attacker-cost.md`, `range-verification.txt`, `build-patch-v064.diff`, `MANIFEST.txt`, `report_20261123_181454.md`, and `pocs/` (NFS traversal/enum/db-read/exhaust/crash clients)
- Report repo: <https://github.com/Teycir/agentfs-cve> — made public manually after VulnCheck submission on 2026-11-27T18:31:14Z

## Vendor expectations

- No `SECURITY.md` in `tursodatabase/agentfs`; GitHub private vulnerability reporting is disabled.
- Published channel is `security@turso.tech` per `https://turso.tech/.well-known/security.txt`.
- No vendor acknowledgement window was located; timing remains flexible and deferred to the vendor/CNA.

## Watch items

- [ ] Vendor security-team acknowledgement / routing confirmation
- [x] VulnCheck submission for AFS-NFS-01 — case `09cfc547-ec96-4c0f-a469-48823a8137b1` recorded
- [x] VulnCheck status/deadline email sent 2026-12-02 — **replied 2026-12-02**: backlog, will assign when the case reaches the queue, no ETA
- [x] VulDB submission for AFS-NFS-01 — `vuldb.com/?submit`, confirmation 2026-12-03T17:21:36Z — entry ID pending
- [x] MITRE CNA-LR request for AFS-NFS-01 — CAN `CAN-2026-2046698`, submitted 2026-12-03T19:02Z — awaiting review/CVE assignment
- [ ] CVE/GHSA assignment (VulnCheck queue — no ETA) — update `README.md`, `report.md`, and this log if assigned
- [ ] Fix release — re-verify against PoCs before any further public disclosure
- [ ] Disclosure timing — flexible, deferred to vendor/CNA; no fixed-day embargo
