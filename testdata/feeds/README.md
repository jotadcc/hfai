# Feed fixtures (real captures)

All files here are verbatim responses captured on 2026-11-19 (America/Buenos_Aires).

| File | Source URL |
|---|---|
| `cve-tracker/cves-xz-utils-limit3-offset0.json` | https://ubuntu.com/security/cves.json?package=xz-utils&limit=3&offset=0 |
| `cve-tracker/cves-xz-utils-limit3-offset3.json` | https://ubuntu.com/security/cves.json?package=xz-utils&limit=3&offset=3 |
| `cve-tracker/cves-xz-utils-limit3-offset6.json` | https://ubuntu.com/security/cves.json?package=xz-utils&limit=3&offset=6 |
| `launchpad/getPublishedSources-xz-utils-noble.json` | https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=xz-utils&exact_match=true&status=Published&distro_series=https://api.launchpad.net/1.0/ubuntu/noble&ws.size=5 |

The three CVE Tracker pages form one paginated listing (total_results 7,
limit 3): pages of 3, 3 and 1 rows.

`oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2` is a
bzip2 compression of the stage 0 OVAL excerpt, captured 2026-11-19 from
https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2.
Decompression was compared byte-for-byte with the XML excerpt in
`../stage0/ubuntu-oval/`.
