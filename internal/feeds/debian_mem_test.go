package feeds

// TestDebianScanMemory measures the peak RSS of a Debian 12 (bookworm) scan from
// the real Debian feed files, cold and warm cache, to verify the design §4
// acceptance budget (peak RSS below 512 MB). It is skipped unless HFAI_MEM_DATA
// points at a directory holding debian-osv-all.zip and debian-tracker.json, so a
// normal `go test ./...` does not run it.
//
// The feed files are served through a custom http.RoundTripper that hands the
// cache an *os.File body (never an in-memory copy) and answers a conditional
// request with 304, so the measurement exercises the real file-backed
// download/validate/parse path without binding a socket or loading a blob into
// the harness. VmHWM from /proc/self/status is the same high-water mark
// /usr/bin/time -v reports as "Maximum resident set size"; it is read after the
// cold build (the cold peak) and again after the warm build.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/cache"
	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/distro"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/score"
	"github.com/jotadcc/hfai/internal/system"
)

const memBudgetKB = 512 * 1024 // design §4: peak RSS below 512 MB

// memSourcePackages models a minimal Debian 12 base install's source packages.
// The wanted-package filter (design §4) retains advisories only for these, so a
// realistic few-hundred-package host is modelled rather than the whole archive.
var memSourcePackages = []string{
	"apt", "base-files", "bash", "bsdutils", "coreutils", "dash", "debconf",
	"debianutils", "diffutils", "dpkg", "e2fsprogs", "findutils", "gcc-12",
	"glibc", "grep", "gzip", "hostname", "init-system-helpers", "libacl",
	"libcap2", "libgcrypt20", "libselinux", "libxml2", "login", "mawk",
	"ncurses", "openssl", "pam", "perl", "procps", "sed", "shadow", "systemd",
	"sysvinit", "tar", "util-linux", "zlib", "curl", "wget", "openssh",
	"ca-certificates", "gnutls28", "krb5", "nghttp2", "libssh2", "zstd", "xz-utils",
	"bzip2", "pcre2", "libgpg-error", "libtasn1-6", "p11-kit", "gmp", "nettle",
	"libidn2", "libunistring", "lz4", "elfutils", "attr", "audit", "libcap-ng",
	"cryptsetup", "lvm2", "dbus", "expat", "sqlite3", "python3.11", "readline",
	"icu", "freetype", "fontconfig", "libpng1.6", "libjpeg-turbo", "tiff",
	"cairo", "pango1.0", "glib2.0", "gdk-pixbuf", "harfbuzz", "libx11", "libxcb",
	"mesa", "wayland", "db5.3", "gdbm", "libffi", "json-c", "jansson", "c-ares",
	"libev", "libuv1", "brotli", "libevent", "7zip", "dnsdist", "389-ds-base",
	"hoteldruid", "opendnssec", "adplug",
}

// fileTransport serves a request from a file under dir, streaming the file as
// the response body (so the test harness never holds the blob in memory). A
// conditional request (If-Modified-Since set) gets a 304, exercising the warm
// 304 fast path. The URL path's base name selects the file.
type fileTransport struct{ dir string }

func (ft fileTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	const lastMod = "Mon, 27 Nov 2026 00:00:00 GMT"
	h := make(http.Header)
	h.Set("ETag", "mem-fixture")
	h.Set("Last-Modified", lastMod)
	if r.Header.Get("If-None-Match") == "mem-fixture" || r.Header.Get("If-Modified-Since") != "" {
		return &http.Response{StatusCode: http.StatusNotModified, Header: h, Body: http.NoBody, Request: r}, nil
	}
	f, err := os.Open(filepath.Join(ft.dir, filepath.Base(r.URL.Path)))
	if err != nil {
		return &http.Response{StatusCode: http.StatusNotFound, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: f, Request: r}, nil
}

func TestDebianScanMemory(t *testing.T) {
	data := os.Getenv("HFAI_MEM_DATA")
	if data == "" {
		// Fall back to the validation data directory used during development, so
		// the measurement can be run without setting the env var.
		if _, err := os.Stat("/workspace/hfai-logs/multidistro/data/debian-osv-all.zip"); err == nil {
			data = "/workspace/hfai-logs/multidistro/data"
		}
	}
	if data == "" {
		t.Skip("set HFAI_MEM_DATA to a directory with debian-osv-all.zip and debian-tracker.json")
	}

	cacheDir := t.TempDir()
	httpClient := &http.Client{Transport: fileTransport{dir: data}}

	rel, ok := distro.Lookup("debian", "12", "bookworm")
	if !ok {
		t.Fatal("no Debian 12 registry row")
	}
	pkgs := make([]dpkg.ResolvedPackage, 0, len(memSourcePackages))
	for _, p := range memSourcePackages {
		pkgs = append(pkgs, dpkg.ResolvedPackage{BinaryPackage: p, BinaryVersion: "1.0-1", SourcePackage: p, SourceVersion: "1.0-1"})
	}
	inv := inventory.Inventory{
		Release:  system.OSRelease{ID: "debian", VersionID: "12", VersionCodename: "bookworm"},
		Arch:     "amd64",
		Packages: pkgs,
	}
	opts := BuildOptions{Codename: rel.Codename, Release: rel, Packages: memSourcePackages, Inventory: inv}

	scan := func() (int, correlate.Result, score.Result, time.Duration) {
		c, err := cache.New(cache.Config{Root: cacheDir, HTTPClient: httpClient, RequestTimeout: 120 * time.Second, MaxRetries: 1})
		if err != nil {
			t.Fatalf("cache: %v", err)
		}
		client := NewClient(c)
		client.DebianOSVURL = "https://feeds.invalid/debian-osv-all.zip"
		client.DebianTrackerURL = "https://feeds.invalid/debian-tracker.json"
		start := time.Now()
		fs := client.BuildFeedSet(context.Background(), opts)
		res := correlate.Correlate(inv, fs)
		sc := score.Score(res)
		return peakRSSKB(t), res, sc, time.Since(start).Round(time.Millisecond)
	}

	coldPeak, res, sc, coldElapsed := scan()
	fmt.Printf("RESULT mode=cold peakRSS=%dKB (%.1fMB) findings=%d assessable=%v score=%d informational=%d primaries=%v elapsed=%s\n",
		coldPeak, float64(coldPeak)/1024, len(res.Findings), res.Assessable, sc.Score, len(sc.Informational), res.PrimarySources, coldElapsed)

	warmPeak, _, _, warmElapsed := scan()
	fmt.Printf("RESULT mode=warm peakRSS=%dKB (%.1fMB) elapsed=%s  (process high-water mark; warm did not exceed it when equal to cold)\n",
		warmPeak, float64(warmPeak)/1024, warmElapsed)

	if coldPeak == 0 || warmPeak == 0 {
		t.Fatalf("could not read peak RSS")
	}
	if coldPeak >= memBudgetKB || warmPeak >= memBudgetKB {
		t.Fatalf("peak RSS cold=%d warm=%d KB exceeds the %d KB budget", coldPeak, warmPeak, memBudgetKB)
	}
	if !res.Assessable {
		t.Fatalf("expected an assessable Debian 12 scan, got coverage %+v", res.Coverage)
	}
}

// peakRSSKB reads VmHWM (peak resident set size, KB) from /proc/self/status.
func peakRSSKB(t *testing.T) int {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, _ := strconv.Atoi(f[1])
				return n
			}
		}
	}
	return 0
}
