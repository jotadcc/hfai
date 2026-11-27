// Command gen-hero renders a README image from the synthetic example scan.
package main

import (
	"bytes"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jotadcc/hfai/internal/examplefixture"
	"github.com/jotadcc/hfai/internal/render"
)

type part struct{ Text, Class string }

var tokens = regexp.MustCompile(`Risk score:|85 / 100|● CRITICAL|CVE-SYNTHETIC-[0-9]+|fix available|no fix(?: yet)?|known.exploited`)

func parts(s string) []part {
	var out []part
	pos := 0
	for _, loc := range tokens.FindAllStringIndex(s, -1) {
		if loc[0] > pos {
			out = append(out, part{s[pos:loc[0]], ""})
		}
		v := s[loc[0]:loc[1]]
		class := "cve"
		switch {
		case v == "Risk score:":
			class = "label"
		case v == "85 / 100":
			class = "number"
		case v == "● CRITICAL":
			class = "critical"
		case v == "fix available":
			class = "fix"
		case strings.HasPrefix(v, "no fix") || strings.HasPrefix(v, "known"):
			class = "warning"
		}
		out = append(out, part{v, class})
		pos = loc[1]
	}
	if pos < len(s) {
		out = append(out, part{s[pos:], ""})
	}
	return out
}

type page struct {
	Fonts           string
	Card            template.URL
	Summary, Recent []string
}

const markup = `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:jb;src:url('{{.Fonts}}/JetBrainsMonoNL-Regular.ttf')}@font-face{font-family:jb;src:url('{{.Fonts}}/JetBrainsMonoNL-ExtraBold.ttf');font-weight:800}@font-face{font-family:jb;src:url('{{.Fonts}}/JetBrainsMonoNL-Italic.ttf');font-style:italic}
*{box-sizing:border-box}body{margin:0;background:#0b0f17;color:#e6e9ef;font-family:jb,monospace;width:1024px;height:640px}.brand{text-align:center;padding:12px 0 10px}.top{display:flex;justify-content:center;align-items:center;gap:17px}.icon{border:1px solid #263043;border-radius:14px;background:#121826;width:62px;height:62px;display:flex;align-items:center;justify-content:center;font-size:28px;color:#4ade80}.icon span{color:#67e8f9}.name{font-size:84px;font-weight:800;line-height:1;background:linear-gradient(90deg,#4ade80,#22d3ee);color:transparent;background-clip:text}.tag{font-style:italic;color:#8b95a7;font-size:15px;margin-top:8px}.platform{color:#6b7385;letter-spacing:4px;font-size:10px;margin-top:10px}.grid{display:grid;grid-template-columns: 1.15fr 1fr;gap:15px;margin:0 32px}.window{background:#0f1420;border:1px solid #1f2737;border-radius:12px;overflow:hidden}.bar{height:35px;border-bottom:1px solid #1f2737;position:relative;display:flex;align-items:center;justify-content:center;color:#6b7385;font-size:10px}.dots{position:absolute;left:13px;display:flex;gap:6px}.dots i{width:8px;height:8px;border-radius:50%;background:#ff5f57}.dots i:nth-child(2){background:#febc2e}.dots i:nth-child(3){background:#28c840}.body{padding:14px;font-size:9px;line-height:1.35;white-space:pre}.cmd{font-size:12px;margin-bottom:8px}.prompt{color:#4ade80}.section{color:#c4b5fd}.score{color:#67e8f9;font-size:13px;font-weight:800}.finding{color:#e6e9ef}.cve,.label{color:#67e8f9}.number{color:#e6e9ef;font-size:15px}.critical{color:#f87171}.fix{color:#4ade80}.warning{color:#fb923c}.dim{color:#6b7385}.right{margin-bottom:10px}.thumb{display:block;height:150px;width:auto;border-radius:8px;margin:8px auto 0}.caption{text-align:center;margin:12px 0 40px;color:#6b7385;font-size:10px}
</style></head><body><div class="brand"><div class="top"><div class="icon">&gt;<span>_</span></div><div class="name">hfai</div></div><div class="tag">how fragile am i?</div><div class="platform">ubuntu · debian</div></div><div class="grid"><div class="window"><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai scan</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai scan</div>{{range .Summary}}<div class="{{class .}}">{{range parts .}}<span class="{{.Class}}">{{.Text}}</span>{{end}}</div>{{end}}</div></div><div><div class="window right"><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai --recent 7d</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai --recent 7d</div>{{range .Recent}}<div class="{{class .}}">{{range parts .}}<span class="{{.Class}}">{{.Text}}</span>{{end}}</div>{{end}}</div></div><div class="window"><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai share</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai share</div><div>Wrote share card to ./hfai-card.png</div><img class="thumb" src="{{.Card}}" alt="Example share card"></div></div></div></div><div class="caption">synthetic example data · read-only</div></body></html>`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	chrome := os.Getenv("CHROME")
	if chrome == "" {
		for _, n := range []string{"google-chrome", "chromium", "chromium-browser"} {
			if p, e := exec.LookPath(n); e == nil {
				chrome = p
				break
			}
		}
	}
	if chrome == "" {
		return fmt.Errorf("gen-hero: Chrome not found; set CHROME or install google-chrome/chromium")
	}
	out := "docs/assets/hero.png"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	fonts, err := filepath.Abs("internal/share/fonts")
	if err != nil {
		return err
	}
	fontURL := (&url.URL{Scheme: "file", Path: fonts}).String()
	card, err := filepath.Abs("examples/share-card.png")
	if err != nil {
		return err
	}
	cardURL := (&url.URL{Scheme: "file", Path: card}).String()
	fs, res := examplefixture.Sample()
	var a, b bytes.Buffer
	if err = render.Summary(&a, res, fs, nil, render.Options{Width: 80, Now: examplefixture.Now}); err != nil {
		return err
	}
	if err = render.Summary(&b, res, fs, nil, render.Options{Width: 80, Now: examplefixture.Now, Recent: 7 * 24 * time.Hour, RecentLabel: "7d"}); err != nil {
		return err
	}
	lines := strings.Split(a.String(), "\n")
	end := 0
	for i, s := range lines {
		if strings.HasPrefix(s, "Remediation (") {
			end = i
			break
		}
	}
	recent := strings.Split(b.String(), "\n")
	start := 0
	for i, s := range recent {
		if strings.HasPrefix(s, "Findings disclosed") {
			start = i
			break
		}
	}
	funcs := template.FuncMap{"parts": parts, "class": func(s string) string {
		switch {
		case strings.HasPrefix(s, "Risk score:"):
			return "score"
		case s == "Why this score" || s == "Data quality" || strings.HasPrefix(s, "Findings disclosed"):
			return "section"
		case strings.Contains(s, "CVE-SYNTHETIC"):
			return "finding"
		case strings.Contains(s, "view filter") || strings.Contains(s, "usable disclosure"):
			return "dim"
		}
		return ""
	}}
	t, err := template.New("hero").Funcs(funcs).Parse(markup)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "hfai-hero-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "hero.html")
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	err = t.Execute(f, page{fontURL, template.URL(cardURL), lines[:end], recent[start:]})
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	u := (&url.URL{Scheme: "file", Path: path}).String()
	cmd := exec.Command(chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-sandbox", "--allow-file-access-from-files", "--force-device-scale-factor=2", "--window-size=1024,640", "--screenshot="+out, u)
	if data, e := cmd.CombinedOutput(); e != nil {
		return fmt.Errorf("gen-hero: Chrome: %w: %s", e, data)
	}
	return nil
}
