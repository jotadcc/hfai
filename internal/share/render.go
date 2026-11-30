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

var green = color.NRGBA{74, 222, 128, 255}
var yellow = color.NRGBA{250, 204, 21, 255}
var orange = color.NRGBA{251, 146, 60, 255}
var red = color.NRGBA{248, 113, 113, 255}
var grey = color.NRGBA{107, 115, 133, 255}
var white = color.NRGBA{230, 233, 239, 255}
var secondary = color.NRGBA{139, 149, 167, 255}
var panelFill = color.NRGBA{15, 20, 32, 255}
var panelBorder = color.NRGBA{31, 39, 55, 255}
var cyan = color.NRGBA{103, 232, 249, 255}

const (
	margin           = 64
	contentWidth     = Width - 2*margin
	verdictPadding   = 32
	verdictTextWidth = contentWidth - 2*verdictPadding
	brandBaseline    = 117
	taglineBaseline  = 164
	panelTop         = 510
	rowStep          = 44
	verdictBaseline  = 972
	verdictLineStep  = 49
	footerTop        = 1170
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
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.NRGBA{11, 15, 23, 255}), image.Point{}, draw.Src)
	texts := c.texts(f.regular)
	idx := 0
	next := func() string { v := texts[idx]; idx++; return v }
	rounded(dst, 64, 58, 104, 104, 21, color.NRGBA{38, 48, 67, 255})
	rounded(dst, 66, 60, 100, 100, 19, color.NRGBA{18, 24, 38, 255})
	textAt(dst, f.mono, next(), 83, 129, green)
	textAt(dst, f.mono, next(), 113, 129, cyan)
	brand := next()
	mask := image.NewAlpha(dst.Bounds())
	textAt(mask, f.title, brand, 190, brandBaseline, color.Alpha{255})
	x0 := 190
	w := font.MeasureString(f.title, brand).Ceil()
	for x := x0; x < x0+w; x++ {
		t := float64(x-x0) / float64(w)
		col := color.NRGBA{uint8(74*(1-t) + 34*t), uint8(222*(1-t) + 211*t), uint8(128*(1-t) + 238*t), 255}
		draw.DrawMask(dst, image.Rect(x, 40, x+1, 140), image.NewUniform(col), image.Point{}, mask, image.Pt(x, 40), draw.Over)
	}
	textAt(dst, f.italic, next(), 190, taglineBaseline, secondary)
	lc := levelColor(c)
	score := next()
	sf := f.score
	if c.Unavailable {
		sf = f.unavailable
	}
	textAt(dst, sf, score, 64, 380, lc)
	if !c.Unavailable {
		textAt(dst, f.chip, next(), 64+font.MeasureString(sf, score).Ceil()+20, 380, grey)
	}
	textAt(dst, f.bold, next(), 68, 440, lc)
	panelHeight := 399
	if c.Unavailable {
		panelHeight -= rowStep
	}
	panel(dst, 64, panelTop, 952, panelHeight)
	for i, col := range []color.NRGBA{{255, 95, 87, 255}, {254, 188, 46, 255}, {40, 200, 64, 255}} {
		rounded(dst, float64(96+i*27), panelTop+21, 14, 14, 7, col)
	}
	title := next()
	textAt(dst, f.small, title, (Width-font.MeasureString(f.small, title).Ceil())/2, panelTop+34, grey)
	draw.Draw(dst, image.Rect(65, panelTop+50, 1015, panelTop+51), image.NewUniform(panelBorder), image.Point{}, draw.Src)
	textAt(dst, f.label, next(), 96, panelTop+98, green)
	row := func(y int, valueColor color.Color) {
		textAt(dst, f.label, next(), 96, y, cyan)
		textAt(dst, f.label, next(), 480, y, valueColor)
	}
	textAt(dst, f.label, next(), 96, panelTop+142, cyan)
	textAt(dst, f.label, next(), 480, panelTop+142, white)
	if !c.Unavailable {
		textAt(dst, f.label, next(), 558, panelTop+142, grey)
	}
	row(panelTop+186, white)
	y := panelTop + 230
	if !c.Unavailable {
		row(y, white)
		y += rowStep
	}
	counts := []int{c.Counts.Critical, c.Counts.High, c.Counts.Medium}
	cols := []color.NRGBA{red, orange, white}
	for i := 0; i < 3; i++ {
		col := cols[i]
		if c.Unavailable || counts[i] == 0 {
			col = grey
		}
		row(y, col)
		y += rowStep
	}
	for i := range wrapVerdict(c.Verdict, f.regular) {
		textAt(dst, f.regular, next(), 64, verdictBaseline+i*verdictLineStep, color.NRGBA{201, 206, 216, 255})
	}
	chipX := 64
	if c.Example {
		label := next()
		w := font.MeasureString(f.small, label).Ceil() + 32
		rounded(dst, float64(chipX), footerTop, float64(w), 42, 12, panelBorder)
		textAt(dst, f.small, label, chipX+16, 1200, secondary)
		chipX += w + 16
	}
	if c.EndOfLife {
		label := next()
		w := font.MeasureString(f.small, label).Ceil() + 32
		rounded(dst, float64(chipX), footerTop, float64(w), 42, 12, panelBorder)
		textAt(dst, f.small, label, chipX+16, 1200, yellow)
	}
	meta := next()
	mf, err := fitMetaFace(meta)
	if err != nil {
		return nil, err
	}
	defer mf.Close()
	textAt(dst, mf, meta, 64, 1260, grey)
	textAt(dst, f.meta, next(), 64, 1308, grey)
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
