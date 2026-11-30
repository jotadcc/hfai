#!/usr/bin/env python3
"""Cut small real fixtures for the questing/resolute/stonking Ubuntu
releases (issue #35) from the live feed captures under
/workspace/hfai-logs/multidistro/data/, into testdata/feeds/ubuntu/<codename>/.

For each codename this writes:
  - one real OSV record (one `affected` entry, for the release's main
    archive ecosystem; any unrelated `affected` entries and the long
    per-release `versions` list are trimmed, same as the existing
    testdata/feeds/osv/beta fixtures)
  - one real OVAL definition, bzip2-compressed, with the one test/object/state
    it references (same shape as the existing
    testdata/feeds/oval/com.ubuntu.noble.cve.oval-excerpt-CVE-2024-11003.xml.bz2)

Resolute additionally gets one OSV record for the bare "Ubuntu:26.04"
ecosystem (6 records total, see internal/distro), next to its
"Ubuntu:26.04:LTS" record, to document that oddity.

Deterministic: picking the smallest matching real record/definition from a
fixed archive snapshot always yields the same fixture.

Usage: hack/cut-fixtures/ubuntu-releases.py [output-dir]
(default output dir: testdata/feeds/ubuntu, relative to the repo root)
"""
import bz2
import json
import lzma
import os
import sys
import tarfile
import xml.etree.ElementTree as ET

DATA_DIR = "/workspace/hfai-logs/multidistro/data"
OSV_ARCHIVE = os.path.join(DATA_DIR, "osv-all.tar.xz")
CAPTURE_DATE = "2026-11-27"

# codename -> (main ecosystem, OVAL file name). Mirrors internal/distro.go.
RELEASES = {
    "questing": ("Ubuntu:25.10", "com.ubuntu.questing.cve.oval.xml.bz2"),
    "resolute": ("Ubuntu:26.04:LTS", "com.ubuntu.resolute.cve.oval.xml.bz2"),
    "stonking": ("Ubuntu:26.10", "com.ubuntu.stonking.cve.oval.xml.bz2"),
}
# The bare "Ubuntu:26.04" ecosystem (6 records, per the design survey) is
# distinct from "Ubuntu:26.04:LTS" and must not be matched loosely
# (internal/distro.go OSVEcosystem doc comment). Captured for resolute only.
ODDITY_CODENAME, ODDITY_ECOSYSTEM = "resolute", "Ubuntu:26.04"


def strip_ns(tag):
    return tag.split("}")[-1]


def sanitize(name):
    return name.replace("/", "-").replace(":", "-")


# --- OSV -------------------------------------------------------------------


def smallest_osv_records(targets):
    """One pass over the OSV archive; returns {ecosystem: (name, record)} for
    the smallest record carrying each target ecosystem. A cheap byte-string
    pre-check skips json.loads for the overwhelming majority of records that
    cannot match."""
    needles = {eco: f'"{eco}"'.encode() for eco in targets}
    best = {}
    with lzma.open(OSV_ARCHIVE) as f:
        tf = tarfile.open(fileobj=f, mode="r|")
        for member in tf:
            if not member.isfile() or not member.name.endswith(".json"):
                continue
            data = tf.extractfile(member).read()
            candidates = [eco for eco, needle in needles.items() if needle in data]
            if not candidates:
                continue
            try:
                rec = json.loads(data)
            except ValueError:
                continue
            ecos = {a.get("package", {}).get("ecosystem", "") for a in rec.get("affected", [])}
            for eco in candidates:
                if eco not in ecos:
                    continue
                prev = best.get(eco)
                if prev is None or len(data) < prev[2]:
                    best[eco] = (member.name, rec, len(data))
    return {eco: (name, rec) for eco, (name, rec, _size) in best.items()}


def trim_osv_record(rec, ecosystem):
    """Keep only the `affected` entry for `ecosystem`, drop its `versions`
    list (HFAI's OSV reader never consumes it; see internal/feeds/osv.go
    osvAffected), and keep every other field verbatim."""
    out = dict(rec)
    affected = [a for a in rec.get("affected", []) if a.get("package", {}).get("ecosystem") == ecosystem]
    for a in affected:
        a.pop("versions", None)
    out["affected"] = affected
    return out


def write_osv_fixture(outdir, name, rec, ecosystem):
    trimmed = trim_osv_record(rec, ecosystem)
    base = os.path.basename(name)
    path = os.path.join(outdir, base)
    with open(path, "w") as f:
        json.dump(trimmed, f, indent=2, sort_keys=True)
        f.write("\n")
    size = os.path.getsize(path)
    assert size < 50 * 1024, f"{path}: {size} bytes, over the 50 KB fixture budget"
    return base, size


# --- OVAL --------------------------------------------------------------------


def smallest_simple_definition(defs_el, tests_by_id):
    """The smallest "class=vulnerability" definition whose criteria is just
    (extend_definition, one dpkginfo_test criterion with one state) -- the
    minimal unit that exercises a real fixed-version dpkginfo check. Ties are
    broken by definition id so the pick is deterministic."""
    best = None
    for d in defs_el:
        if d.get("class") != "vulnerability":
            continue
        crit = [c for c in d if strip_ns(c.tag) == "criteria"][0]
        kids = list(crit)
        if len(kids) != 2 or strip_ns(kids[0].tag) != "extend_definition" or strip_ns(kids[1].tag) != "criterion":
            continue
        test = tests_by_id.get(kids[1].get("test_ref"))
        if test is None or strip_ns(test.tag) != "dpkginfo_test":
            continue
        if len([c for c in test if strip_ns(c.tag) == "state"]) != 1:
            continue
        size = len(ET.tostring(d))
        key = (size, d.get("id"))
        if best is None or key < best[0]:
            best = (key, d, test)
    if best is None:
        return None, None
    return best[1], best[2]


def build_oval_excerpt(codename, oval_path):
    data = bz2.open(oval_path).read()
    root = ET.fromstring(data)
    sections = {strip_ns(c.tag): c for c in root}
    tests_by_id = {t.get("id"): t for t in sections["tests"]}
    objs_by_id = {o.get("id"): o for o in sections["objects"]}
    states_by_id = {s.get("id"): s for s in sections["states"]}

    definition, test = smallest_simple_definition(sections["definitions"], tests_by_id)
    if definition is None:
        raise RuntimeError(f"{codename}: no simple dpkginfo definition found")
    obj_ref = [c for c in test if strip_ns(c.tag) == "object"][0].get("object_ref")
    state_ref = [c for c in test if strip_ns(c.tag) == "state"][0].get("state_ref")
    obj = objs_by_id[obj_ref]
    state = states_by_id[state_ref]

    for prefix, uri in [
        ("", "http://oval.mitre.org/XMLSchema/oval-definitions-5"),
        ("oval", "http://oval.mitre.org/XMLSchema/oval-common-5"),
        ("ind-def", "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"),
        ("unix-def", "http://oval.mitre.org/XMLSchema/oval-definitions-5#unix"),
        ("linux-def", "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"),
        ("xsi", "http://www.w3.org/2001/XMLSchema-instance"),
    ]:
        ET.register_namespace(prefix, uri)

    new_root = ET.Element(root.tag, root.attrib)
    defs_out = ET.SubElement(new_root, "{http://oval.mitre.org/XMLSchema/oval-definitions-5}definitions")
    defs_out.append(definition)
    tests_out = ET.SubElement(new_root, "{http://oval.mitre.org/XMLSchema/oval-definitions-5}tests")
    tests_out.append(test)
    objs_out = ET.SubElement(new_root, "{http://oval.mitre.org/XMLSchema/oval-definitions-5}objects")
    objs_out.append(obj)
    states_out = ET.SubElement(new_root, "{http://oval.mitre.org/XMLSchema/oval-definitions-5}states")
    states_out.append(state)

    cve = next(r.get("ref_id") for r in definition.findall(".//{*}reference") if r.get("source") == "CVE")
    comment = (
        f" Trimmed excerpt from com.ubuntu.{codename}.cve.oval.xml.bz2 (full file retrieved "
        f"{CAPTURE_DATE} from https://security-metadata.canonical.com/oval/com.ubuntu.{codename}."
        f"cve.oval.xml.bz2). Shows one complete definition ({cve}) plus its referenced "
        f"test/object/state elements. "
    )
    xml_bytes = b"<?xml version='1.0' encoding='UTF-8'?>\n<!--" + comment.encode() + b"-->\n" + ET.tostring(new_root)
    return cve, xml_bytes


def write_oval_fixture(outdir, codename, oval_file):
    cve, xml_bytes = build_oval_excerpt(codename, os.path.join(DATA_DIR, oval_file))
    path = os.path.join(outdir, oval_file)
    with open(path, "wb") as f:
        f.write(bz2.compress(xml_bytes))
    size = os.path.getsize(path)
    assert size < 50 * 1024, f"{path}: {size} bytes, over the 50 KB fixture budget"
    return cve, size


# --- main --------------------------------------------------------------------


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    outbase = sys.argv[1] if len(sys.argv) > 1 else os.path.join(repo_root, "testdata", "feeds", "ubuntu")

    targets = {eco for eco, _ in RELEASES.values()} | {ODDITY_ECOSYSTEM}
    print(f"scanning {OSV_ARCHIVE} for {sorted(targets)} ...", file=sys.stderr)
    found = smallest_osv_records(targets)

    report = []
    for codename, (ecosystem, oval_file) in RELEASES.items():
        outdir = os.path.join(outbase, codename)
        os.makedirs(outdir, exist_ok=True)

        name, rec = found[ecosystem]
        osv_file, osv_size = write_osv_fixture(outdir, name, rec, ecosystem)
        cve, oval_size = write_oval_fixture(outdir, codename, oval_file)
        report.append((codename, ecosystem, osv_file, osv_size, oval_file, oval_size, cve))

    oddity_dir = os.path.join(outbase, ODDITY_CODENAME)
    name, rec = found[ODDITY_ECOSYSTEM]
    oddity_file, oddity_size = write_osv_fixture(oddity_dir, "oddity-" + os.path.basename(name), rec, ODDITY_ECOSYSTEM)
    report.append((ODDITY_CODENAME, ODDITY_ECOSYSTEM, oddity_file, oddity_size, None, None, None))

    for row in report:
        print(row, file=sys.stderr)
    return report


if __name__ == "__main__":
    main()
