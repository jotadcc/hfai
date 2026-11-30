package feeds

import (
	"fmt"
	"net/http"
	"strings"
)

type nvdNetworkGuard struct{ next http.RoundTripper }

func (g nvdNetworkGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	if host := strings.ToLower(r.URL.Hostname()); host == "nvd.nist.gov" || strings.HasSuffix(host, ".nvd.nist.gov") {
		return nil, fmt.Errorf("test blocked NVD network request")
	}
	return g.next.RoundTrip(r)
}
func init() { http.DefaultTransport = nvdNetworkGuard{next: http.DefaultTransport} }
