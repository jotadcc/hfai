package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/cache"
)

// All records in this fixture are synthetic.
func TestNVDIndexEquivalenceAndRecovery(t *testing.T) {
	doc := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2025-0001","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":4}},{"type":"Primary","cvssData":{"baseScore":8}}]}}},{"cve":{"id":"CVE-2025-0002","metrics":{"cvssMetricV40":[{"type":"Secondary","cvssData":{"baseScore":7}}]}}},{"cve":{"id":"CVE-2025-0003","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":5}}]}}},{"cve":{"id":"CVE-2025-0004","vulnStatus":"Rejected","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":9}}]}}},{"cve":{"id":"CVE-2025-0005"}}]}`)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	_, _ = z.Write(doc)
	_ = z.Close()
	sum := sha256.Sum256(doc)
	meta := fmt.Sprintf("size:%d\ngzSize:%d\nsha256:%x\n", len(doc), compressed.Len(), sum)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".meta") {
			_, _ = w.Write([]byte(meta))
		} else {
			_, _ = w.Write(compressed.Bytes())
		}
	}))
	defer srv.Close()
	root := t.TempDir()
	cc, err := cache.New(cache.Config{Root: root, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(cc)
	c.NVDFeedURL = srv.URL
	expected, err := ParseNVDSelected(bytes.NewReader(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) != 3 || expected["CVE-2025-0001"].Score != 8 || expected["CVE-2025-0002"].Version != "4.0" || expected["CVE-2025-0003"].Version != "2.0" {
		t.Fatalf("fixture: %+v", expected)
	}
	path := filepath.Join(root, "nvd", "nvdcve-2.0-2025.index.jsonl")
	for _, corruption := range []string{"initial", "truncated", "corrupt"} {
		if corruption != "initial" {
			data, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if corruption == "truncated" {
				data = data[:len(data)/2]
			} else {
				data[len(data)/2] ^= 1
			}
			if e = os.WriteFile(path, data, 0600); e != nil {
				t.Fatal(e)
			}
		}
		got, _, e := c.FetchNVDYearForUpdate(context.Background(), "2025", nil)
		if e != nil || !reflect.DeepEqual(got, expected) {
			t.Fatalf("%s: got %+v, err %v", corruption, got, e)
		}
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		indexed, e := readNVDIndex(f, fmt.Sprintf("%x", sum), []byte(meta), compressed.Len(), nil)
		f.Close()
		if e != nil || !reflect.DeepEqual(indexed, expected) {
			t.Fatalf("%s index: %+v %v", corruption, indexed, e)
		}
	}
}
