package share

import (
	"bytes"
	"flag"
	"image/png"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jotadcc/hfai/internal/distro"
	"golang.org/x/image/font"
)

var update = flag.Bool("update", false, "update golden images")

// Cards in these tests are synthetic.
func cards() []Card {
	base := Card{Confidence: "HIGH", HFAIVersion: "dev", CreatedAt: time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)}
	var out []Card
	for _, v := range []struct {
		level, verdict string
		score          int
		counts         SeverityCounts
	}{
		{"LOW", verdictLow, 10, SeverityCounts{1, 2, 3}},
		// The MODERATE fixture has zero Critical and Medium counts so the
		// greyed-tile rendering is exercised by the goldens and the pixel test.
		{"MODERATE", verdictModerate, 35, SeverityCounts{0, 2, 0}},
		{"HIGH", verdictHigh, 65, SeverityCounts{1, 2, 3}},
		{"CRITICAL", verdictCritical, 90, SeverityCounts{1, 2, 3}},
		{"", verdictUnavailable, 0, SeverityCounts{1, 2, 3}},
	} {
		c := base
		c.Level = v.level
		c.Verdict = v.verdict
		c.Score = v.score
		c.Counts = v.counts
		c.Unavailable = v.level == ""
		out = append(out, c)
	}
	return out
}
func TestRenderGolden(t *testing.T) {
	for _, c := range cards() {
		name := strings.ToLower(c.Level)
		if c.Unavailable {
			name = "unavailable"
		}
		t.Run(name, func(t *testing.T) {
			var a, b bytes.Buffer
			if err := Encode(&a, c); err != nil {
				t.Fatal(err)
			}
			if err := Encode(&b, c); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.Bytes(), b.Bytes()) {
				t.Fatal("non-deterministic PNG")
			}
			img, err := png.Decode(bytes.NewReader(a.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if img.Bounds().Dx() != Width || img.Bounds().Dy() != Height {
				t.Fatal(img.Bounds())
			}
			for y := 0; y < Height; y++ {
				for x := 0; x < Width; x++ {
					_, _, _, alpha := img.At(x, y).RGBA()
					if alpha != 65535 {
						t.Fatal("transparent pixel")
					}
				}
			}
			path := filepath.Join("testdata", "golden_"+name+".png")
			if *update {
				if err := os.MkdirAll("testdata", 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, a.Bytes(), 0644); err != nil {
					t.Fatal(err)
				}
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			want, err := png.Decode(f)
			if err != nil {
				t.Fatal(err)
			}
			if want.Bounds() != img.Bounds() {
				t.Fatal("golden size")
			}
			bad := 0
			worst := 0
			for y := 0; y < Height; y++ {
				for x := 0; x < Width; x++ {
					r, g, b, a := img.At(x, y).RGBA()
					rr, gg, bb, aa := want.At(x, y).RGBA()
					diff := false
					for _, pair := range [][2]uint32{{r, rr}, {g, gg}, {b, bb}, {a, aa}} {
						d := int(pair[0]>>8) - int(pair[1]>>8)
						if d < 0 {
							d = -d
						}
						if d > 0 {
							diff = true
						}
						if d > worst {
							worst = d
						}
					}
					if diff {
						bad++
					}
				}
			}
			if worst > 8 || bad > Width*Height/1000 {
				p := filepath.Join(os.TempDir(), "hfai-got-"+name+".png")
				_ = os.WriteFile(p, a.Bytes(), 0644)
				t.Fatalf("golden differs: %d pixels, max %d; got %s", bad, worst, p)
			}
		})
	}
}
func TestValidationAndPrivacy(t *testing.T) {
	c := cards()[0]
	for _, change := range []func(*Card){func(c *Card) { c.Score = -1 }, func(c *Card) { c.Score = 101 }, func(c *Card) { c.Level = "OTHER" }, func(c *Card) { c.Verdict = verdictHigh }, func(c *Card) { c.Counts.Medium = -1 }, func(c *Card) { c.Verdict = "HOW F#CKED AM I?" }} {
		v := c
		change(&v)
		if v.Validate() == nil {
			t.Fatal("accepted invalid card")
		}
	}
	fields := []string{"Score", "Level", "Verdict", "Confidence", "Unavailable", "Example", "Counts", "HFAIVersion", "CreatedAt"}
	typ := reflect.TypeOf(c)
	if _, ok := typ.FieldByName("Release"); ok {
		t.Fatal("card must not contain Release")
	}
	if typ.NumField() != len(fields) {
		t.Fatal("card fields changed")
	}
	for i, name := range fields {
		f := typ.Field(i)
		if f.Name != name {
			t.Fatal(f.Name)
		}
		switch f.Type.Kind() {
		case reflect.Int, reflect.Bool, reflect.String:
		case reflect.Struct:
			if f.Type != reflect.TypeOf(time.Time{}) && f.Type != reflect.TypeOf(SeverityCounts{}) {
				t.Fatal(f.Type)
			}
		default:
			t.Fatal(f.Type)
		}
	}
	ct := reflect.TypeOf(SeverityCounts{})
	if ct.NumField() != 3 {
		t.Fatal("count fields changed")
	}
	for i := 0; i < ct.NumField(); i++ {
		if ct.Field(i).Type.Kind() != reflect.Int {
			t.Fatal(ct.Field(i).Type)
		}
	}
	for _, leak := range []string{"web-prod-01", "192.168.1.1", "2001:db8::1", "00:11:22:33:44:55", "alice", "/home/alice", "6.8.0-45-generic", "openssl 3.0.13-0ubuntu3", "CVE-0000-0000", "Ubuntu 24.04 LTS", "24.04", "noble", "Ubuntu", "Debian 12", "Linux", "jammy"} {
		for _, set := range []func(*Card){func(c *Card) { c.HFAIVersion = leak }, func(c *Card) { c.Verdict = leak }, func(c *Card) { c.Level = leak }, func(c *Card) { c.Confidence = leak }} {
			v := c
			set(&v)
			if v.Validate() == nil {
				t.Fatalf("accepted %q", leak)
			}
			if _, err := Render(v); err == nil {
				t.Fatal("render accepted leak")
			}
		}
	}
}
func TestTextAndWrapping(t *testing.T) {
	osText := regexp.MustCompile(`(?i)ubuntu|debian|noble|jammy|lts|\b\d{2}\.\d{2}\b`)
	deny := regexp.MustCompile(`(?i)\b(?:f[u#*]ck\w*|sh[i#*]t\w*|bitch|asshole|damn|crap)\b`)
	for _, s := range []string{"f#ck", "f*ck", "sh*t", "sh#t", "you are f#cked"} {
		if !deny.MatchString(s) {
			t.Fatal(s)
		}
	}
	f, err := newFaces()
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	for _, c := range cards() {
		lines := wrapVerdict(c.Verdict, f.regular)
		if len(lines) > 5 || strings.Join(lines, " ") != c.Verdict {
			t.Fatal(lines)
		}
		for _, s := range lines {
			if font.MeasureString(f.regular, s).Ceil() > verdictTextWidth {
				t.Fatal(s)
			}
		}
		for _, s := range c.Texts() {
			if osText.MatchString(s) {
				t.Errorf("OS information in text %q", s)
			}
			if deny.MatchString(strings.ReplaceAll(s, "HOW F#CKED AM I?", "")) {
				t.Fatalf("disallowed text %q", s)
			}
		}
	}
}

// TestFixtureTextsHaveNoSensitiveData checks that every fixture card's rendered
// text contains none of: package-like names, CVE ids, IPs or OS/distro names.
func TestFixtureTextsHaveNoSensitiveData(t *testing.T) {
	sensitive := regexp.MustCompile(`(?i)CVE-\d{4}-\d+|\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-f]{1,4}(:[0-9a-f]{1,4}){3,}|\bubuntu\b|\bdebian\b|\bnoble\b|\bjammy\b|\bfocal\b|\bbookworm\b|\blinux-image\b|\b\d+\.\d+\.\d+-\d+\b`)
	allowed := map[string]bool{"github.com/jotadcc/hfai": true}
	for _, c := range cards() {
		for _, s := range c.Texts() {
			if allowed[s] {
				continue
			}
			if sensitive.MatchString(s) {
				t.Errorf("fixture %q text %q looks sensitive", c.Level, s)
			}
		}
	}
}

func BenchmarkRender(b *testing.B) {
	c := cards()[0]
	for i := 0; i < b.N; i++ {
		if _, err := Render(c); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRenderTime(t *testing.T) {
	if raceEnabled {
		t.Skip("render timing is not representative under the race detector")
	}
	if testing.Short() {
		t.Skip("render timing skipped in short mode")
	}
	start := time.Now()
	if _, err := Render(cards()[0]); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 300*time.Millisecond {
		t.Fatalf("render took %s", elapsed)
	}
}

func TestSamples(t *testing.T) {
	dir := os.Getenv("HFAI_SHARE_SAMPLES_DIR")
	if dir == "" {
		t.Skip("HFAI_SHARE_SAMPLES_DIR is unset")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for i, c := range cards() {
		c.Score = []int{12, 38, 67, 91, 0}[i]
		c.Example = true
		c.Counts = []SeverityCounts{{0, 1, 3}, {0, 2, 5}, {1, 3, 6}, {3, 5, 9}, {0, 0, 0}}[i]
		c.HFAIVersion = "v0.1.0"
		c.CreatedAt = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
		name := strings.ToLower(c.Level)
		if c.Unavailable {
			name = "unavailable"
		}
		if err := WriteFile(filepath.Join(dir, name+".png"), c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTextsAllowList(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-f]{1,4}:[0-9a-f:]+|/home/|\b\d+\.\d+\.\d+-\d+|\b[a-z]+ \d+\.\d+\.\d+|CVE-\d|@)`)
	static := map[string]bool{"hfai": true, "_": true, "HOW F#CKED AM I?": true, "CVE SECURITY CHECK": true, "My score": true, "/ 100": true, "LOW RISK": true, "MODERATE RISK": true, "HIGH RISK": true, "CRITICAL RISK": true, "NOT ASSESSED": true, "–": true, "Critical": true, "High": true, "Medium": true, "Example data": true, "github.com/jotadcc/hfai": true}
	digits := regexp.MustCompile(`^\d+$`)
	f, err := newFaces()
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	for _, c := range cards() {
		allowed := map[string]bool{"N/A": true, c.CreatedAt.UTC().Format("2006-01-02") + " UTC · hfai " + c.HFAIVersion: true, "Confidence: " + c.Confidence + " · " + c.CreatedAt.UTC().Format("2006-01-02") + " UTC · hfai " + c.HFAIVersion: true}
		for _, line := range wrapVerdict(c.Verdict, f.regular) {
			allowed[line] = true
		}
		for _, s := range c.Texts() {
			if !static[s] && !allowed[s] && !digits.MatchString(s) {
				t.Errorf("unexpected text %q", s)
			}
			if forbidden.MatchString(s) {
				t.Errorf("sensitive-looking text %q", s)
			}
		}
	}
}

func TestRenderProperties(t *testing.T) {
	var images [][]byte
	for _, c := range cards() {
		img, err := Render(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, prev := range images {
			if bytes.Equal(prev, img.Pix) {
				t.Fatal("different levels rendered identically")
			}
		}
		images = append(images, img.Pix)
		if img.Bounds().Dx() != 1080 || img.Bounds().Dy() != 1350 {
			t.Fatal(img.Bounds())
		}
	}
	c := cards()[0]
	a, _ := Render(c)
	c.Counts.High++
	b, _ := Render(c)
	if bytes.Equal(a.Pix[540*a.Stride:710*a.Stride], b.Pix[540*b.Stride:710*b.Stride]) {
		t.Fatal("counts did not change chip row")
	}
}

func TestUnavailableTexts(t *testing.T) {
	c := cards()[4]
	texts := c.Texts()
	if texts[5] != "2025-01-02 UTC · hfai dev" {
		t.Errorf("meta = %q", texts[5])
	}
	for _, i := range []int{8, 10, 12} {
		if texts[i] != "–" {
			t.Errorf("tile text at %d = %q", i, texts[i])
		}
	}
}

func TestVersionValidation(t *testing.T) {
	for _, tt := range []struct {
		version string
		valid   bool
	}{
		{"v1.2.3-jammy", false}, {"v0.1.0-ubuntu24.04", false}, {"1.2.3-jammy", false},
		{"v1.2.3-rc.1", true}, {"v0.1.0-3-g1a2b3c4", true}, {"v1.2.3-beta2", true},
		{"v1.2.3-rc1jammy", false}, {"v1.2.3-3-g1a2b3c4/host", false},
	} {
		t.Run(tt.version, func(t *testing.T) {
			c := cards()[0]
			c.HFAIVersion = tt.version
			if (c.Validate() == nil) != tt.valid {
				t.Errorf("valid = %v", tt.valid)
			}
		})
	}
}

func TestScoreBands(t *testing.T) {
	for _, tt := range []struct {
		level string
		score int
		valid bool
	}{
		{"LOW", 0, true}, {"LOW", 24, true}, {"LOW", 25, false}, {"LOW", 95, false},
		{"MODERATE", 24, false}, {"MODERATE", 25, true}, {"MODERATE", 49, true}, {"MODERATE", 50, false},
		{"HIGH", 49, false}, {"HIGH", 50, true}, {"HIGH", 79, true}, {"HIGH", 80, false},
		{"CRITICAL", 79, false}, {"CRITICAL", 80, true}, {"CRITICAL", 100, true},
	} {
		c := cards()[0]
		c.Level = tt.level
		c.Score = tt.score
		c.Verdict, _ = VerdictFor(tt.level, false)
		if (c.Validate() == nil) != tt.valid {
			t.Errorf("%s %d: valid = %v", tt.level, tt.score, tt.valid)
		}
	}
}

func TestVerdictFor(t *testing.T) {
	for _, c := range cards() {
		verdict, err := VerdictFor(c.Level, c.Unavailable)
		if err != nil || verdict != c.Verdict {
			t.Fatalf("%q: %q, %v", c.Level, verdict, err)
		}
		c.Verdict = verdict
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for _, unavailable := range []bool{false, true} {
		if _, err := VerdictFor("OTHER", unavailable); err == nil {
			t.Fatal("accepted unknown level")
		}
	}
}

func TestPrivacyPattern(t *testing.T) {
	for _, value := range []string{"prefixjammySuffix", "v1.2.3-ubuntu24.04", "host 192.168.1.1 suffix", "host 2001:db8:abcd:1234 suffix", "host ::1", "mac 00-11-22-33-44-55", "path/secret", "user@example", "CVE-2025-1234", "LTS"} {
		if !privacyPattern.MatchString(value) {
			t.Errorf("did not detect %q", value)
		}
	}
}

// TestPrivacyPatternCoversRegistry confirms every internal/distro registry
// row's ID, codename and version string is rejected, supported and rejected
// releases alike, so a future registry row is blocked here with no second
// edit required.
func TestPrivacyPatternCoversRegistry(t *testing.T) {
	for _, r := range distro.All() {
		for _, value := range []string{r.ID, r.Codename, r.VersionID, "prefix-" + r.Codename + "-suffix", "host running " + r.ID + " " + r.VersionID} {
			if !privacyPattern.MatchString(value) {
				t.Errorf("release %s %s (%s): did not detect %q", r.ID, r.VersionID, r.Codename, value)
			}
		}
	}
}

// TestVerdictsAvoidBelow checks that no card verdict points "below" to a
// findings list the card does not have.
func TestVerdictsAvoidBelow(t *testing.T) {
	for _, v := range []string{verdictLow, verdictModerate, verdictHigh, verdictCritical, verdictUnavailable} {
		if strings.Contains(strings.ToLower(v), "below") {
			t.Errorf("verdict contains \"below\": %q", v)
		}
	}
}

// tileCenters returns the x of the centre of each severity tile, matching the
// layout in Render.
func tileCenters() [3]int {
	const tileGap = 20
	var centers [3]int
	for i := 0; i < 3; i++ {
		x := margin + i*(contentWidth+tileGap)/3
		end := margin + (i+1)*(contentWidth+tileGap)/3 - tileGap
		centers[i] = (x + end) / 2
	}
	return centers
}

// TestZeroCountTileIsGray renders the MODERATE fixture, whose Critical and
// Medium counts are 0 while its High count is not, and inspects the tile accent
// lines: the zero tiles go grey and the non-zero tile keeps its severity colour.
// The accent lines are solid fills, so their pixels match the colour exactly.
func TestZeroCountTileIsGray(t *testing.T) {
	var mod Card
	for _, c := range cards() {
		if c.Level == "MODERATE" {
			mod = c
		}
	}
	if mod.Counts != (SeverityCounts{0, 2, 0}) {
		t.Fatalf("fixture counts changed: %+v", mod.Counts)
	}
	img, err := Render(mod)
	if err != nil {
		t.Fatal(err)
	}
	centers := tileCenters()
	// Locate the accent row by the non-zero High tile, which keeps orange.
	accentY := -1
	for y := 0; y < Height; y++ {
		if img.NRGBAAt(centers[1], y) == orange {
			accentY = y
			break
		}
	}
	if accentY < 0 {
		t.Fatal("no severity-coloured accent found for the non-zero tile")
	}
	if got := img.NRGBAAt(centers[0], accentY); got != grey {
		t.Errorf("zero Critical tile accent = %v, want grey", got)
	}
	if got := img.NRGBAAt(centers[1], accentY); got != orange {
		t.Errorf("non-zero High tile accent = %v, want orange", got)
	}
	if got := img.NRGBAAt(centers[2], accentY); got != grey {
		t.Errorf("zero Medium tile accent = %v, want grey", got)
	}
}
