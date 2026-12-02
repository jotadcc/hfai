# Examples

These are synthetic fixture outputs, not a capture from a real machine. They
exist so a reader can see HFAI's actual output format before running it.

- `summary.txt` — terminal output of `hfai` / `hfai scan`.
- `summary-detailed.txt` — the same synthetic scan with `--detailed`.
- `summary-recent.txt` — the same scan viewed through `hfai --recent 7d`
  (a view filter: the score is unchanged, only the findings list narrows).
- `share-card.png` — the PNG `hfai share` writes, 1080×1350, with the
  "Example data" marker so it's never mistaken for a real scan.

All outputs come from one synthetic result: every CVE ID is
`CVE-SYNTHETIC-000N`, every package is `pkg-N` or a kernel source name that
mirrors Ubuntu naming (`linux`, `linux-signed`). The data is the same
fixture `internal/render/render_test.go`'s `sample()` uses to build
`internal/render/testdata/summary.golden`, so the numbers here are exactly
what that test asserts, not invented.

## Regenerating

```sh
go run ./hack/gen-examples examples
```

This runs the real `internal/render` and `internal/share` packages against
the fixture above — it makes no network calls and does not read anything
from the host it runs on. See `hack/gen-examples/main.go`.
