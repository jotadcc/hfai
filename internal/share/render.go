package share

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/image/font"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

var green = color.NRGBA{111, 207, 138, 255}
var yellow = color.NRGBA{227, 199, 102, 255}
var orange = color.NRGBA{227, 154, 92, 255}
var red = color.NRGBA{227, 107, 119, 255}
var grey = color.NRGBA{142, 153, 168, 255}
var white = color.NRGBA{236, 238, 242, 255}
var secondary = color.NRGBA{163, 169, 181, 255}
var tertiary = color.NRGBA{124, 131, 145, 255}
var panelFill = color.NRGBA{38, 40, 48, 255}
var panelBorder = color.NRGBA{52, 54, 63, 255}

const (
	margin           = 64
	contentWidth     = Width - 2*margin
	verdictPadding   = 32
	verdictTextWidth = contentWidth - 2*verdictPadding
)

func levelColor(c Card) color.NRGBA {
	if c.Unavailable {
		return grey
	}
	switch c.Level {
	case "LOW":
		return green
	case "MODERATE":
		return yellow
	case "HIGH":
		return orange
	default:
		return red
	}
}
func textAt(dst draw.Image, face font.Face, s string, x, y int, col color.Color) {
	d := font.Drawer{Dst: dst, Src: image.NewUniform(col), Face: face, Dot: fixed.P(x, y)}
	d.DrawString(s)
}
func polygon(dst draw.Image, col color.Color, points ...float64) {
	minX, minY, maxX, maxY := points[0], points[1], points[0], points[1]
	for i := 2; i < len(points); i += 2 {
		minX = math.Min(minX, points[i])
		maxX = math.Max(maxX, points[i])
		minY = math.Min(minY, points[i+1])
		maxY = math.Max(maxY, points[i+1])
	}
	bounds := image.Rect(int(math.Floor(minX))-1, int(math.Floor(minY))-1, int(math.Ceil(maxX))+1, int(math.Ceil(maxY))+1).Intersect(dst.Bounds())
	if bounds.Empty() {
		return
	}
	z := vector.NewRasterizer(bounds.Dx(), bounds.Dy())
	z.MoveTo(float32(points[0]-float64(bounds.Min.X)), float32(points[1]-float64(bounds.Min.Y)))
	for i := 2; i < len(points); i += 2 {
		z.LineTo(float32(points[i]-float64(bounds.Min.X)), float32(points[i+1]-float64(bounds.Min.Y)))
	}
	z.ClosePath()
	z.Draw(dst, bounds, image.NewUniform(col), image.Point{})
}
func rounded(dst draw.Image, x, y, w, h, r float64, col color.Color) {
	var p []float64
	centers := [][2]float64{{x + w - r, y + r}, {x + w - r, y + h - r}, {x + r, y + h - r}, {x + r, y + r}}
	for j, c := range centers {
		for i := 0; i <= 8; i++ {
			a := (-90 + float64(j)*90 + float64(i)*90/8) * math.Pi / 180
			p = append(p, c[0]+r*math.Cos(a), c[1]+r*math.Sin(a))
		}
	}
	polygon(dst, col, p...)
}
func segment(dst draw.Image, x1, y1, x2, y2, width float64, col color.Color) {
	dx, dy := x2-x1, y2-y1
	n := math.Hypot(dx, dy)
	if n == 0 {
		return
	}
	dx, dy = -dy/n*width/2, dx/n*width/2
	polygon(dst, col, x1+dx, y1+dy, x2+dx, y2+dy, x2-dx, y2-dy, x1-dx, y1-dy)
}

func panel(dst draw.Image, x, y, w, h int) {
	rounded(dst, float64(x), float64(y), float64(w), float64(h), 20, panelBorder)
	rounded(dst, float64(x+1), float64(y+1), float64(w-2), float64(h-2), 19, panelFill)
}

func Render(c Card) (*image.NRGBA, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	f, err := newFaces()
	if err != nil {
		return nil, err
	}
	defer f.close()
	dst := image.NewNRGBA(image.Rect(0, 0, Width, Height))
	for y := 0; y < Height; y++ {
		t := float64(y) / float64(Height-1)
		col := color.NRGBA{uint8(34 - 7*t), uint8(35 - 7*t), uint8(42 - 9*t), 255}
		draw.Draw(dst, image.Rect(0, y, Width, y+1), image.NewUniform(col), image.Point{}, draw.Src)
	}
	border := image.NewUniform(color.NRGBA{51, 53, 61, 255})
	for _, r := range []image.Rectangle{image.Rect(0, 0, Width, 1), image.Rect(0, Height-1, Width, Height), image.Rect(0, 0, 1, Height), image.Rect(Width-1, 0, Width, Height)} {
		draw.Draw(dst, r, border, image.Point{}, draw.Src)
	}
	lc := levelColor(c)
	texts := c.texts(f.regular)
	idx := 0
	next := func() string { s := texts[idx]; idx++; return s }
	spacedRight := func(s string, y int) {
		width := 0
		for _, r := range s {
			width += font.MeasureString(f.small, string(r)).Ceil() + 2
		}
		width -= 2
		x := Width - margin - width
		for _, r := range s {
			letter := string(r)
			textAt(dst, f.small, letter, x, y, secondary)
			x += font.MeasureString(f.small, letter).Ceil() + 2
		}
	}
	rounded(dst, margin, 64, 52, 52, 10, green)
	rounded(dst, margin+2, 66, 48, 48, 8, color.NRGBA{34, 35, 42, 255})
	segment(dst, 77, 78, 86, 88, 3, green)
	segment(dst, 86, 88, 77, 98, 3, green)
	segment(dst, 91, 99, 104, 99, 3, green)
	textAt(dst, f.mono, next(), 132, 106, white)
	textAt(dst, f.mono, next(), 132+font.MeasureString(f.mono, "hfai").Ceil(), 106, green)
	spacedRight(next(), 84)
	spacedRight(next(), 114)
	draw.Draw(dst, image.Rect(margin, 140, Width-margin, 141), border, image.Point{}, draw.Src)
	// Keep the title close to the score and distribute the remaining space.
	lines := wrapVerdict(c.Verdict, f.regular)
	const titleTop, titleHeight = 170, 45
	const scoreHeight, barHeight, tileHeight, lineHeight = 160, 10, 190, 50
	const footerBaseline, metaBaseline = Height - 64, Height - 148
	bannerHeight := 2*verdictPadding + len(lines)*lineHeight
	metaHeight := f.meta.Metrics().Ascent.Ceil()
	const titleGap = 28
	gap := (metaBaseline - metaHeight - titleTop - titleHeight - titleGap - scoreHeight - barHeight - tileHeight - bannerHeight) / 4
	scoreTop := titleTop + titleHeight + titleGap
	barY := scoreTop + scoreHeight + gap
	tileY := barY + barHeight + gap
	bannerY := tileY + tileHeight + gap
	textAt(dst, f.title, next(), margin, titleTop+f.title.Metrics().Ascent.Ceil(), secondary)
	meta := next()
	score := next()
	scoreFace := f.score
	if c.Unavailable {
		scoreFace = f.unavailable
	}
	scoreBaseline := scoreTop + scoreHeight - 8
	textAt(dst, scoreFace, score, margin, scoreBaseline, lc)
	if !c.Unavailable {
		textAt(dst, f.chip, next(), margin+font.MeasureString(f.score, score).Ceil()+20, scoreBaseline, tertiary)
	}
	level := next()
	pillW := font.MeasureString(f.bold, level).Ceil() + 48
	pillX, pillY := Width-margin-pillW, scoreTop+55
	rounded(dst, float64(pillX), float64(pillY), float64(pillW), 58, 16, lc)
	blend := color.NRGBA{uint8((int(panelFill.R)*88 + int(lc.R)*12) / 100), uint8((int(panelFill.G)*88 + int(lc.G)*12) / 100), uint8((int(panelFill.B)*88 + int(lc.B)*12) / 100), 255}
	rounded(dst, float64(pillX+2), float64(pillY+2), float64(pillW-4), 54, 14, blend)
	textAt(dst, f.bold, level, pillX+24, pillY+29+(f.bold.Metrics().Ascent.Ceil()-f.bold.Metrics().Descent.Ceil())/2, lc)
	rounded(dst, margin, float64(barY), contentWidth, 10, 5, color.NRGBA{46, 48, 57, 255})
	if !c.Unavailable && c.Score > 0 {
		w := float64(contentWidth) * float64(c.Score) / 100
		rounded(dst, margin, float64(barY), w, 10, math.Min(5, w/2), lc)
	}
	for _, pct := range []float64{.25, .50, .80} {
		x := margin + int(contentWidth*pct)
		draw.Draw(dst, image.Rect(x, barY-4, x+1, barY+14), image.NewUniform(tertiary), image.Point{}, draw.Src)
	}
	const tileGap = 20
	colors := []color.NRGBA{red, orange, yellow}
	counts := []int{c.Counts.Critical, c.Counts.High, c.Counts.Medium}
	for i := 0; i < 3; i++ {
		x := margin + i*(contentWidth+tileGap)/3
		end := margin + (i+1)*(contentWidth+tileGap)/3 - tileGap
		// A tile with nothing to report — a count of 0, or an unavailable card
		// that shows "–" — is muted: the accent line and the number go grey,
		// while the label stays readable in white.
		accent := colors[i]
		if c.Unavailable || counts[i] == 0 {
			accent = grey
		}
		panel(dst, x, tileY, end-x, tileHeight)
		draw.Draw(dst, image.Rect(x+20, tileY+1, end-20, tileY+4), image.NewUniform(accent), image.Point{}, draw.Src)
		textAt(dst, f.count, next(), x+24, tileY+98, accent)
		textAt(dst, f.label, next(), x+24, tileY+150, white)
	}
	panel(dst, margin, bannerY, contentWidth, bannerHeight)
	rounded(dst, margin+1, float64(bannerY+16), 6, float64(bannerHeight-32), 3, lc)
	baseline := bannerY + verdictPadding + (lineHeight-(f.regular.Metrics().Ascent.Ceil()+f.regular.Metrics().Descent.Ceil()))/2 + f.regular.Metrics().Ascent.Ceil()
	for i := range lines {
		textAt(dst, f.regular, next(), margin+verdictPadding, baseline+i*lineHeight, white)
	}
	metaFace, err := fitMetaFace(meta)
	if err != nil {
		return nil, err
	}
	defer metaFace.Close()
	textAt(dst, metaFace, meta, margin, metaBaseline, tertiary)
	footer := next()
	if c.Example {
		example := footer
		footer = next()
		pillWidth := font.MeasureString(f.small, example).Ceil() + 24
		urlWidth := font.MeasureString(f.meta, footer).Ceil()
		x := (Width - pillWidth - 20 - urlWidth) / 2
		rounded(dst, float64(x), float64(footerBaseline-29), float64(pillWidth), 38, 10, panelBorder)
		textAt(dst, f.small, example, x+12, footerBaseline, secondary)
		textAt(dst, f.meta, footer, x+pillWidth+20, footerBaseline, secondary)
	} else {
		textAt(dst, f.meta, footer, (Width-font.MeasureString(f.meta, footer).Ceil())/2, footerBaseline, secondary)
	}
	if idx != len(texts) {
		return nil, fmt.Errorf("share: not all text was rendered")
	}
	return dst, nil
}
func Encode(w io.Writer, c Card) error {
	img, err := Render(c)
	if err != nil {
		return err
	}
	if err = png.Encode(w, img); err != nil {
		return fmt.Errorf("share: encode PNG: %w", err)
	}
	return nil
}
func WriteFile(path string, c Card) error {
	if err := c.Validate(); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".hfai-*.png")
	if err != nil {
		return fmt.Errorf("share: create temporary file: %w", err)
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0644); err != nil {
		_ = f.Close()
		return fmt.Errorf("share: set file mode: %w", err)
	}
	if err = Encode(f, c); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("share: close PNG: %w", err)
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("share: rename PNG: %w", err)
	}
	return nil
}
