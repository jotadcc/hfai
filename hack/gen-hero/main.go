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
*{box-sizing:border-box}body{margin:0;background:#0b0f17;color:#e6e9ef;font-family:jb,monospace;width:1024px;height:640px}.brand{text-align:center;padding:12px 0 10px}.top{display:flex;justify-content:center;align-items:center;gap:17px}.icon{border:1px solid #263043;border-radius:14px;background:#121826;width:62px;height:62px;display:flex;align-items:center;justify-content:center;font-size:28px;color:#4ade80}.icon span{color:#67e8f9}.name{font-size:84px;font-weight:800;line-height:1;background:linear-gradient(90deg,#4ade80,#22d3ee);color:transparent;background-clip:text}.tag{font-style:italic;color:#8b95a7;font-size:15px;margin-top:8px}.platform{color:#6b7385;letter-spacing:4px;font-size:10px;margin-top:10px}.grid{display:grid;grid-template-columns: 1.15fr 1fr;gap:15px;margin:0 32px}.window{position:relative;background:#0f1420;border:1px solid #1f2737;border-radius:12px;overflow:hidden}.glass{position:absolute;inset:0;pointer-events:none;z-index:1}.window>.bar,.window>.body{position:relative;z-index:2}.bar{height:35px;border-bottom:1px solid #1f2737;position:relative;display:flex;align-items:center;justify-content:center;color:#6b7385;font-size:10px}.dots{position:absolute;left:13px;display:flex;gap:6px}.dots i{width:8px;height:8px;border-radius:50%;background:#ff5f57}.dots i:nth-child(2){background:#febc2e}.dots i:nth-child(3){background:#28c840}.body{padding:14px;font-size:9px;line-height:1.35;white-space:pre}.cmd{font-size:12px;margin-bottom:8px}.prompt{color:#4ade80}.section{color:#c4b5fd}.score{color:#67e8f9;font-size:13px;font-weight:800}.finding{color:#e6e9ef}.cve,.label{color:#67e8f9}.number{color:#e6e9ef;font-size:15px}.critical{color:#f87171}.fix{color:#4ade80}.warning{color:#fb923c}.dim{color:#6b7385}.right{margin-bottom:10px}.thumb{display:block;height:150px;width:auto;border-radius:8px;margin:8px auto 0}.caption{text-align:center;margin:12px 0 40px;color:#6b7385;font-size:10px}
</style></head><body><div class="brand"><div class="top"><div class="icon">&gt;<span>_</span></div><div class="name">hfai</div></div><div class="tag">how fragile am i?</div><div class="platform">ubuntu · debian</div></div><div class="grid"><div class="window"><svg class="glass" width="100%" height="100%" aria-hidden="true"><svg x="100%" y="100%" width="240" height="200" viewBox="0 0 240 200" style="overflow:visible;transform:translate(-240px,-200px)">
<defs><radialGradient id="crack-fade" gradientUnits="userSpaceOnUse" cx="190" cy="150" r="170"><stop offset="0" stop-color="#ffffff" stop-opacity=".32"/><stop offset=".35" stop-color="#cffafe" stop-opacity=".16"/><stop offset="1" stop-color="#cffafe" stop-opacity=".06"/></radialGradient><filter id="crack-glow" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="1.2"/></filter><g id="cracks" fill="none" stroke-linecap="round" stroke-linejoin="round"><path stroke-width="1.2" d="M190 150 l-3 -13 -5 -10 -2 -13 M190 150 l-12 -7 -10 -2 -11 -9 M190 150 l-14 3 -11 -2 -12 5 M190 150 l-7 10 -9 5 -4 10 M190 150 l4 12 7 7 2 12 M190 150 l11 7 9 1 10 7 M190 150 l12 -4 8 1 10 -5 M190 150 l7 -11 8 -6 3 -11"/><path stroke-width=".75" d="M180 114 l-4 -17 2 -14 -5 -16 M157 132 l-15 -7 -12 -1 -15 -9 M153 156 l-18 -2 -16 4 -17 -2 M170 175 l-4 8 -7 5 M203 181 l4 7 1 8 M220 165 l8 4 6 -1 M220 142 l8 -5 7 1 M208 122 l5 -11 1 -9"/><path stroke-width=".4" d="M173 67 l-3 -13 2 -13 -4 -13 M115 115 l-13 -4 -12 -9 M102 156 l-18 3 -15 -2 -16 3"/><path stroke-width=".65" d="M180 114 l10 4 8 7 7 8 M157 132 l-2 11 1 12 7 10 M176 132 l-5 8 1 11 6 9 M198 139 l4 7 -1 9 -6 6"/></g></defs>
<path d="M190 150 L180 114 L176 132 Z" fill="#ffffff" opacity=".025"/><use href="#cracks" stroke="#cffafe" opacity=".15" filter="url(#crack-glow)"/><use href="#cracks" stroke="#67e8f9" opacity=".08" transform="translate(1 1)"/><use href="#cracks" stroke="url(#crack-fade)"/><path d="M190 145 L191 149 L195 150 L191 151 L190 155 L189 151 L185 150 L189 149 Z" fill="#ffffff" opacity=".35"/><circle cx="190" cy="150" r="1.1" fill="#cffafe" opacity=".45"/></svg></svg><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai scan</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai scan</div>{{range .Summary}}<div class="{{class .}}">{{range parts .}}<span class="{{.Class}}">{{.Text}}</span>{{end}}</div>{{end}}</div></div><div><div class="window right"><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai --recent 7d</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai --recent 7d</div>{{range .Recent}}<div class="{{class .}}">{{range parts .}}<span class="{{.Class}}">{{.Text}}</span>{{end}}</div>{{end}}</div></div><div class="window"><div class="bar"><div class="dots"><i></i><i></i><i></i></div>hfai share</div><div class="body"><div class="cmd"><span class="prompt">$</span> hfai share</div><div>Wrote share card to ./hfai-card.png</div><img class="thumb" src="{{.Card}}" alt="Example share card"></div></div></div></div><div class="caption">synthetic example data · read-only</div></body></html>`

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
