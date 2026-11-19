#!/usr/bin/env python3
"""Build a dpkg-query pipeline-format inventory from an Ubuntu cloud image
manifest, resolving binary -> source package/version from the Ubuntu archive
Packages indexes.

Usage: build_inventory.py MANIFEST PACKAGES.xz... > inventory.txt

Output rows: source|sourceVersion|binary|version|arch|install ok installed
When the exact (binary, version) pair is no longer listed in the indexes
(superseded), the source name is taken from any listed version of that
binary whose source version equals its binary version, and the manifest
version is used as the source version. The number of such rows is printed
to stderr.
"""
import lzma
import re
import sys


def main():
    manifest, indexes = sys.argv[1], sys.argv[2:]
    exact, by_name = {}, {}
    for path in indexes:
        for stanza in lzma.open(path, "rt").read().split("\n\n"):
            fields = {}
            for line in stanza.split("\n"):
                if ": " in line and not line.startswith(" "):
                    k, v = line.split(": ", 1)
                    fields[k] = v
            if "Package" not in fields:
                continue
            src, src_ver = fields.get("Source", fields["Package"]), fields["Version"]
            m = re.match(r"(\S+) \((.+)\)", src)
            if m:
                src, src_ver = m.group(1), m.group(2)
            exact[(fields["Package"], fields["Version"])] = (src, src_ver)
            by_name[fields["Package"]] = (src, src_ver == fields["Version"])
    approx = 0
    for line in open(manifest):
        binary, version = line.split()
        binary = binary.split(":")[0]
        src = exact.get((binary, version))
        if src is None:
            name, same = by_name.get(binary, ("", False))
            src = (name, version) if same else ("", "")
            approx += 1
        print("|".join([src[0], src[1], binary, version, "amd64", "install ok installed"]))
    print(f"approximated rows: {approx}", file=sys.stderr)


if __name__ == "__main__":
    main()
