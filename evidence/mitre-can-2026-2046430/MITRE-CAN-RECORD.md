# MITRE CNA-LR tracking — CAN-2026-2046430

- Captured (UTC): 2026-12-02T23:50:46Z
- Source: authenticated `https://cveform-api.mitre.org/api` (read-only)
- Record: `cveMetadata.cveId=CAN-2026-2046430`, state PUBLISHED
- Reserved: 2026-12-02T13:42:44.937Z · Published: 2026-12-02T14:40:20.639Z
- assignerShortName: `teycir:gmail.com..0` · assignerOrgId: `397c5922-3da6-48de-95f3-538a0e9568e8`
- Official CVE: **none** (`x_Official_CVE_ID=null`); CAN is a request tracking id, not a CVE
- Request type: `x_Publication_Request=NO` (CVE ID assignment request; no publication)
- CVSS v4.0 base 9.3 · CWE-288, CWE-306
- Vendor notice: 2026-11-21T21:03:02Z, no response as of 2026-12-02
- VulnCheck report: `3fd9874f-480e-49c5-868a-2b0bf24d1a6b` (2026-11-26, assignment unavailable)
- Unattributed spare reservation from same session: `CAN-2026-2046431` (RESERVED, no record — 404 `CVE_RECORD_DNE`)

## Files

| File | sha256 |
|---|---|
| `605738b59a0580049c6b937afbcf927a12d8b30b05f85d03c9e5392ededb4304` | cve-id-CAN-2026-2046430.json |
| `3c945e7c7f36fa1cf115f1649df14ead129f5ca3ce96d78fe86f4a7e8725e774` | cve-record-CAN-2026-2046430.json |
| `2ed39779d67728e1867736e48fe5271d0be6b439eb191856dc7b8fbb20aff0ce` | cve-id-CAN-2026-2046431.json |

## Reproduce (read-only)

```http
GET /api/cve/CAN-2026-2046430 HTTP/1.1
Host: cveform-api.mitre.org
Authorization: Bearer <portal JWT>
→ 200 CVE_RECORD v5.2 (8238 bytes)
```

No portal writes were performed.
