# MITRE CNA-LR CVE ID request — agentfs AFS-NFS-01 — **SUBMITTED**

**Status: SUBMITTED 2026-12-03T19:02Z — CAN `CAN-2026-2046698`.**
Portal confirmed: "submission was successfully created. We will notify you by email
about new activity on this submission." Awaiting CNA-LR review; the real
`CVE-YYYY-NNNNN` is assigned later — watch the CAN link and email for
"YOUR REQUEST WAS ACCEPTED AND ASSIGNED THIS CVE ID".

Fallback/supplement because VulnCheck case `09cfc547-ec96-4c0f-a469-48823a8137b1`
(2026-11-27) has not reserved a CVE (backlog; replied 2026-12-02: "will issue IDs
when we get to them", no ETA). VulDB submission confirmed 2026-12-03T17:21:36Z
(entry pending). MITRE CNA-LR assigns directly when no CNA covers the product —
`tursodatabase/agentfs` has no CNA, no `SECURITY.md`, GitHub private reporting
disabled (email `security@turso.tech` per security.txt is the vendor channel).

Portal: <https://mitre.github.io/mitre-cve-roles/cve-id-request/>
Entry: <https://cveform.mitre.org/> → "CVE ID Requests" → "Go to web form"

## Portal flow

1. Login with Google (Production) — reporter does this.
2. **Reserve One CAN** → tracking number `CAN-2026-#######` (NOT a CVE ID).
3. Open the CAN link → fill record (fields below) → **Submit Request**.
4. Watch for "YOUR REQUEST WAS ACCEPTED AND ASSIGNED THIS CVE ID" → real CVE.

## Field values (Vulnogram record form)

### Problem types (CWE)

- `CWE-22` — Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
- `CWE-73` — External Control of File Name or Path

### Vendor or project

`Turso` — https://github.com/tursodatabase/agentfs
(tursodatabase org; `agentfs`/`agentfs-sdk` crates)

### Product name

`agentfs` — NFSv3 overlay filesystem server (`agentfs serve nfs`)
Package: crates `agentfs`, `agentfs-sdk`

### Version(s)

- `0.6.4` — affected (tag `v0.6.4` = `3a5ed2b88e5d5a5f9b2c7fe02d012b50fd19e3c0`, verified live)
- `0a014eb` — affected (2 commits ahead of v0.6.4; vulnerable files identical)
- macOS source-level affected (runtime pending)
- Patched versions: none — no fix commit or advisory upstream as of 2026-12-03

### Vulnerability Description (paste verbatim)

The NFSv3 LOOKUP handler in `agentfs serve nfs` (`cli/src/nfsserve/nfs_handlers.rs:256`)
deserializes client `diropargs3` and calls `vfs.lookup(dirid, &dirops.name)` after only a
parent execute check — the `filename3` is forwarded unchanged through `AgentNFS::lookup`
to `OverlayFS::lookup`, which delegates to `HostFS::lookup`. On Linux, `HostFS::lookup`
uses `openat(parent_fd, name, O_PATH|O_NOFOLLOW)`; on macOS `parent_path.join(name)`.
Neither enforces single-component semantics: absolute paths ignore the dirfd and `..`
sequences escape the configured HostFS root.

`check_permission` trusts client-supplied `AUTH_UNIX` credentials (`uid=0` → allow), so
no authentication is required. An unauthenticated ONC RPC client can MOUNT the export
and LOOKUP/READ arbitrary host files outside the configured base — `/etc/passwd`,
mode-600 files owned by the server user — enumerate host directories via READDIR, and
read the `.agentfs/<id>.db*` SQLite delta DB/WAL containing recoverable copies of files
previously served through the overlay.

Secondary availability impact: every open on a base-backed inode triggers a full-file
copy-up into the delta. Demonstrated: 1-byte READ of a 128 MB sparse file → server RSS
66 MB → 551 MB peak, DB+WAL +464 MB in 0.9 s; 1-byte READ of a 1 TB sparse file →
~51.5 GB RSS → kernel OOM-kill of the `agentfs` listener PID (verified via journalctl
and post-crash MOUNT probe). Host file write/delete is NOT possible — mutations are
redirected to the SQLite delta (verified).

Negative control: `LOOKUP ".."` at the export root is clamped by the delta layer; the
exploit uses absolute paths and slash/`..`-containing names that bypass that handling.

CVSS 3.1: 7.7 — `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H`
(9.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H` if the NFS port is bound off-loopback;
6.2 conservative without the availability impact.)

### References URL(s)

- https://github.com/Teycir/agentfs-cve (report + PoCs + evidence)
- https://github.com/tursodatabase/agentfs (affected product)
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- CWE-73: https://cwe.mitre.org/data/definitions/73.html
- CVSS calculator: https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H

### Supporting facts for CNA review

- Vendor notified 2026-11-23T20:40:10Z (`security@turso.tech`, Turso ticket TUR-277);
  clarification reply 20:44Z; no fix/ack as of 2026-12-03.
- PoCs verified against source built from upstream `v0.6.4` tag on 2026-11-23
  (traversal, absolute path, mode-600 uid spoof, READDIR enum, DB/WAL read,
  copy-up exhaustion, kernel OOM kill — all live-captured with SHA-256 evidence).
- VulnCheck case `09cfc547-ec96-4c0f-a469-48823a8137b1`; VulDB submission confirmed
  2026-12-03T17:21:36Z (entry pending).
- Reporter: Teycir Ben Soltane (`github.com/Teycir`, `teycir@gmail.com`).
