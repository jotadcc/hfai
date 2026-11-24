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

`oval/noble-cve-oval-trimmed.xml` is a trimmed verbatim extract of
https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2,
captured 2026-11-19; Last-Modified: Wed, 18 Nov 2026 21:36:01 GMT.
It contains definitions 100, 200224390000000, 2006100020000000,
2020123510000000, 2020123520000000, 2020244900000000, and 2021474880000000, with their
referenced elements, including the kernel local variable.

The `synthetic-*.xml` files contain hypothetical OVAL cases.
`oval/synthetic-f4-mozjs-needed.xml` is a minimal synthetic noble OVAL document
whose stateless `dpkginfo_test` makes the installed binary `libmozjs-115-0t64`
(source `mozjs115`) read `needed`; `oval/synthetic-f4-mozjs-needed.xml.bz2` is
its bzip2 compression (Go has no bzip2 writer), used to drive the F4 tracker
cross-check scope test through the real `BuildFeedSet`. Not a live recapture.

## Inventory (measurement input)

`inventory/noble-server-cloudimg-amd64.txt` (664 rows, dpkg-query pipeline
format) was built on 2026-11-19 by `hack/oval-measure/build_inventory.py` from:

- https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.manifest
  (Last-Modified: Sat, 17 Oct 2026 13:17:19 GMT) for binary package names and versions;
- `http://archive.ubuntu.com/ubuntu/dists/{noble,noble-updates,noble-security}/{main,universe}/binary-amd64/Packages.xz`
  (fetched 2026-11-19) for the source package and source version of each binary.

625 rows resolved exactly. For 39 rows whose exact version is no longer in
those indexes, the source name comes from another listed version of the same
binary and the source version is set to the manifest version (approximation).

`oval/noble-cve-2024-41079.xml` is a trimmed verbatim extract of the
same noble OVAL capture, containing the CVE-2024-41079 definition and its
referenced elements. The XML root and namespace declarations are retained.

`osv/bulk-records/` contains verbatim JSON records extracted from
https://security-metadata.canonical.com/osv/osv-all.tar.xz, captured
2026-11-19. They include other releases and product channels as well as
standard noble records.
