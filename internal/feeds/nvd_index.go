package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
)

type nvdIndexLine struct {
	Size     int64        `json:"size,omitempty"`
	GzSize   int64        `json:"gz_size,omitempty"`
	Schema   int          `json:"schema,omitempty"`
	Tag      string       `json:"tag,omitempty"`
	ID       string       `json:"id,omitempty"`
	Score    *NVDSeverity `json:"severity,omitempty"`
	Count    int          `json:"count,omitempty"`
	Checksum string       `json:"checksum,omitempty"`
}

func readNVDIndex(r io.Reader, tag string, descriptor []byte, gzSize int, wanted map[string]bool) (map[string]NVDSeverity, error) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 1024*1024)
	h := sha256.New()
	out := make(map[string]NVDSeverity)
	count := 0
	first, ended := true, false
	for s.Scan() {
		line := s.Bytes()
		var v nvdIndexLine
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, err
		}
		if ended {
			return nil, fmt.Errorf("trailing index data")
		}
		if first {
			if v.Schema != 1 || v.Tag != tag || tag == "" {
				return nil, fmt.Errorf("index tag mismatch")
			}
			if v.Size <= 0 || v.GzSize != int64(gzSize) {
				return nil, fmt.Errorf("index size mismatch")
			}
			if descriptor != nil {
				m, err := parseNVDMeta(descriptor)
				if err != nil || m.hash != tag || m.size != v.Size || m.gzSize != v.GzSize {
					return nil, fmt.Errorf("index metadata mismatch")
				}
			}
			first = false
		} else if v.Checksum != "" {
			if v.Count != count || v.Checksum != hex.EncodeToString(h.Sum(nil)) {
				return nil, fmt.Errorf("index checksum mismatch")
			}
			ended = true
			continue
		} else {
			if v.ID == "" || v.Score == nil || v.Score.Score < 0 || v.Score.Score > 10 || (v.Score.Version != "3.1" && v.Score.Version != "3.0" && v.Score.Version != "4.0" && v.Score.Version != "2.0") || (v.Score.Type != "Primary" && v.Score.Type != "Secondary" && v.Score.Type != "") {
				return nil, fmt.Errorf("invalid index record")
			}
			count++
			if wanted == nil || wanted[v.ID] {
				out[v.ID] = *v.Score
			}
		}
		h.Write(line)
		h.Write([]byte{'\n'})
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if !ended {
		return nil, fmt.Errorf("incomplete index")
	}
	return out, nil
}

func writeNVDIndex(w io.Writer, body []byte, descriptor []byte, tag string, wanted map[string]bool) (map[string]NVDSeverity, error) {
	if tag == "" {
		return nil, fmt.Errorf("missing index tag")
	}
	var meta *nvdMeta
	if descriptor != nil {
		m, err := parseNVDMeta(descriptor)
		if err != nil {
			return nil, err
		}
		meta = &m
		if m.hash != tag || int64(len(body)) != m.gzSize {
			return nil, fmt.Errorf("feed metadata mismatch")
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	feedHash := sha256.New()
	counted := &countReader{r: io.TeeReader(gz, feedHash)}
	h := sha256.New()
	output := io.MultiWriter(w, h)
	encode := json.NewEncoder(output)
	// The size is known from the descriptor, or from the gzip trailer on fallback.
	size := int64(0)
	if meta != nil {
		size = meta.size
	} else if len(body) >= 4 {
		size = int64(binary.LittleEndian.Uint32(body[len(body)-4:]))
	}
	if err := encode.Encode(nvdIndexLine{Schema: 1, Tag: tag, Size: size, GzSize: int64(len(body))}); err != nil {
		return nil, err
	}
	selected := make(map[string]NVDSeverity)
	count := 0
	err = parseNVDEach(counted, func(id string, score NVDSeverity) error {
		count++
		if wanted == nil || wanted[id] {
			selected[id] = score
		}
		return encode.Encode(nvdIndexLine{ID: id, Score: &score})
	})
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(feedHash.Sum(nil)) != tag || counted.n != size {
		return nil, fmt.Errorf("feed size or checksum mismatch")
	}
	if err := json.NewEncoder(w).Encode(nvdIndexLine{Count: count, Checksum: hex.EncodeToString(h.Sum(nil))}); err != nil {
		return nil, err
	}
	return selected, nil
}
