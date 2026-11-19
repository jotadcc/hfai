package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/jotadcc/hfai/internal/correlate"
)

// launchpadPage is one page of getPublishedSources results.
type launchpadPage struct {
	Entries []struct {
		SourcePackageVersion string `json:"source_package_version"`
		Pocket               string `json:"pocket"`
		Status               string `json:"status"`
	} `json:"entries"`
	TotalSize          int    `json:"total_size"`
	NextCollectionLink string `json:"next_collection_link"`
}

func parseLaunchpadPage(r io.Reader) (launchpadPage, error) {
	var p launchpadPage
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return launchpadPage{}, fmt.Errorf("feeds: decode Launchpad page: %w", err)
	}
	return p, nil
}

// publishedSources fetches the published source versions for a source package
// on a release codename, following next_collection_link pagination. The
// result is remediation evidence only — it never establishes exposure. On any
// failure it returns an error so the caller can degrade Remediation to
// UNKNOWN rather than assuming a fix is published.
func (c *Client) publishedSources(ctx context.Context, sourcePackage, codename string) (correlate.RemediationEvidence, error) {
	first := fmt.Sprintf("%s/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name=%s&exact_match=true&status=Published&distro_series=%s/1.0/ubuntu/%s",
		c.LaunchpadBaseURL, sourcePackage, c.LaunchpadBaseURL, codename)

	var evidence correlate.RemediationEvidence
	evidence.Checked = true
	next := first
	for page := 0; next != ""; page++ {
		res, err := c.fetch(ctx, fetchSpec{
			source: "launchpad",
			name:   fmt.Sprintf("published-%s-%s-%d", sanitizeName(sourcePackage), codename, page),
			url:    next,
			schema: schemaLaunchpad,
			validate: func(b []byte) error {
				_, perr := parseLaunchpadPage(bytesReader(b))
				return perr
			},
		})
		if err != nil {
			return correlate.RemediationEvidence{}, fmt.Errorf("feeds: Launchpad getPublishedSources for %q: %w", sourcePackage, err)
		}
		p, err := parseLaunchpadPage(bytesReader(res.Data))
		if err != nil {
			return correlate.RemediationEvidence{}, err
		}
		for _, e := range p.Entries {
			evidence.Published = append(evidence.Published, correlate.PublishedSource{
				Version: e.SourcePackageVersion,
				Pocket:  e.Pocket,
				Status:  e.Status,
			})
		}
		// Guard against a server echoing the same link forever.
		if p.NextCollectionLink == next {
			break
		}
		next = p.NextCollectionLink
	}
	return evidence, nil
}
