# OVAL evaluation measurement

Measures how much of the real noble CVE OVAL feed the evaluator resolves
against a realistic installed-package set. Development aid only; nothing here
runs in CI or touches the network from tests.

## Inputs

- OVAL: https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2
  (decompress it first; the test reads plain XML).
- Inventory: `testdata/feeds/inventory/noble-server-cloudimg-amd64.txt`, built by
  `build_inventory.py` from
  https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.manifest
  and the archive indexes
  `http://archive.ubuntu.com/ubuntu/dists/{noble,noble-updates,noble-security}/{main,universe}/binary-amd64/Packages.xz`
  (see `testdata/feeds/README.md` for capture dates).

## Run

```sh
HFAI_OVAL_FILE=/path/com.ubuntu.noble.cve.oval.xml \
HFAI_INVENTORY_FILE=testdata/feeds/inventory/noble-server-cloudimg-amd64.txt \
HFAI_RUNNING_KERNEL=6.8.0-147-generic \
go test -run TestOVALMeasureRealInventory -v ./internal/feeds
```

The running kernel value matches the `linux-image-6.8.0-147-generic` package
listed in that manifest.
