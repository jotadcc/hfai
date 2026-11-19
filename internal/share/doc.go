// Package share renders cards from an explicit privacy allow-list of scores,
// verdicts, aggregate counts, version, confidence, and timestamp. The card
// never shows the operating system, distribution, or release version.
// Cards are 1080 by 1350 pixels, in a vertical 4:5 format.
// The CLI can build a Card from Scan.Result and aggregate counts, then call
// VerdictFor to obtain its canonical verdict and WriteFile to save it. The CLI aggregates findings by Canonical priority
// critical, high, and medium; lower severities are not shown.
package share
