package share

import (
	_ "embed"
	"fmt"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
)

//go:embed fonts/JetBrainsMonoNL-Regular.ttf
var regularData []byte

//go:embed fonts/JetBrainsMonoNL-Bold.ttf
var boldData []byte

//go:embed fonts/JetBrainsMonoNL-ExtraBold.ttf
var monoData []byte

//go:embed fonts/JetBrainsMonoNL-Italic.ttf
var italicData []byte
var italicFont *opentype.Font
var fontOnce sync.Once
var regularFont, boldFont, monoFont *opentype.Font
var fontErr error

func loadFonts() {
	regularFont, fontErr = opentype.Parse(regularData)
	if fontErr != nil {
		return
	}
	boldFont, fontErr = opentype.Parse(boldData)
	if fontErr != nil {
		return
	}
	monoFont, fontErr = opentype.Parse(monoData)
	if fontErr != nil {
		return
	}
	italicFont, fontErr = opentype.Parse(italicData)
}

type faces struct{ regular, bold, score, unavailable, mono, small, meta, chip, count, label, title, italic font.Face }

func newFaces() (faces, error) {
	fontOnce.Do(loadFonts)
	if fontErr != nil {
		return faces{}, fmt.Errorf("share: parse fonts: %w", fontErr)
	}
	var f faces
	specs := []struct {
		target *font.Face
		source *opentype.Font
		size   float64
	}{{&f.regular, regularFont, 36}, {&f.bold, boldFont, 30}, {&f.score, boldFont, 170}, {&f.unavailable, boldFont, 136}, {&f.mono, monoFont, 48}, {&f.small, regularFont, 26}, {&f.meta, regularFont, 28}, {&f.chip, regularFont, 46}, {&f.count, boldFont, 76}, {&f.label, regularFont, 36}, {&f.title, monoFont, 76}, {&f.italic, italicFont, 30}}
	for _, s := range specs {
		face, err := opentype.NewFace(s.source, &opentype.FaceOptions{Size: s.size, DPI: 72, Hinting: font.HintingNone})
		if err != nil {
			f.close()
			return faces{}, fmt.Errorf("share: create font face: %w", err)
		}
		*s.target = face
	}
	return f, nil
}
func (f faces) close() {
	for _, face := range []font.Face{f.regular, f.bold, f.score, f.unavailable, f.mono, f.small, f.meta, f.chip, f.count, f.label, f.title, f.italic} {
		if face != nil {
			_ = face.Close()
		}
	}
}

// fitMetaFace returns the largest face up to 28 pixels that fits the line.
func fitMetaFace(s string) (font.Face, error) {
	for size := 28.0; size > 0; size -= 0.5 {
		face, err := opentype.NewFace(regularFont, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingNone})
		if err != nil {
			return nil, fmt.Errorf("share: create meta font face: %w", err)
		}
		if font.MeasureString(face, s).Ceil() <= contentWidth {
			return face, nil
		}
		_ = face.Close()
	}
	return nil, fmt.Errorf("share: meta line too long to fit")
}
