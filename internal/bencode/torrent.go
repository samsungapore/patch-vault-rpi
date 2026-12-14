package bencode

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"hash"
	"net/url"
	"sort"
	"strconv"
)

// PieceLengthForSize picks a sane BitTorrent v1 piece size (power of 2) so
// torrent metadata stays compact for large files while staying responsive for small ones.
func PieceLengthForSize(size int64) int64 {
	switch {
	case size <= 4*1024*1024:
		return 64 * 1024 // 64 KiB
	case size <= 64*1024*1024:
		return 256 * 1024 // 256 KiB
	case size <= 512*1024*1024:
		return 512 * 1024 // 512 KiB
	default:
		return 1024 * 1024 // 1 MiB
	}
}

// PieceHasher computes concatenated 20-byte SHA-1 piece digests in a single streaming pass.
type PieceHasher struct {
	pieceLen int64
	curHash  hash.Hash
	curLen   int64
	total    int64
	pieces   bytes.Buffer
}

func NewPieceHasher(pieceLen int64) *PieceHasher {
	if pieceLen <= 0 {
		pieceLen = 512 * 1024
	}
	return &PieceHasher{
		pieceLen: pieceLen,
		curHash:  sha1.New(),
	}
}

func (p *PieceHasher) Write(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		rem := p.pieceLen - p.curLen
		chunk := b
		if int64(len(chunk)) > rem {
			chunk = b[:rem]
		}
		p.curHash.Write(chunk)
		p.curLen += int64(len(chunk))
		p.total += int64(len(chunk))
		written += len(chunk)
		b = b[len(chunk):]
		if p.curLen == p.pieceLen {
			p.pieces.Write(p.curHash.Sum(nil))
			p.curHash.Reset()
			p.curLen = 0
		}
	}
	return written, nil
}

// Sum finalizes any partial last piece and returns concatenated SHA-1 hashes.
func (p *PieceHasher) Sum() []byte {
	out := make([]byte, p.pieces.Len(), p.pieces.Len()+sha1.Size)
	copy(out, p.pieces.Bytes())
	if p.curLen > 0 {
		out = append(out, p.curHash.Sum(nil)...)
	}
	return out
}

func (p *PieceHasher) PieceLength() int64 { return p.pieceLen }
func (p *PieceHasher) TotalBytes() int64  { return p.total }

// Encode writes a canonical bencoded value (int64, string, []byte, []any, map[string]any).
func Encode(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case int:
		buf.WriteByte('i')
		buf.WriteString(strconv.Itoa(val))
		buf.WriteByte('e')
	case int64:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatInt(val, 10))
		buf.WriteByte('e')
	case string:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.WriteString(val)
	case []byte:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.Write(val)
	case []string:
		buf.WriteByte('l')
		for _, s := range val {
			buf.WriteString(strconv.Itoa(len(s)))
			buf.WriteByte(':')
			buf.WriteString(s)
		}
		buf.WriteByte('e')
	case []any:
		buf.WriteByte('l')
		for _, item := range val {
			if err := Encode(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('d')
		for _, k := range keys {
			buf.WriteString(strconv.Itoa(len(k)))
			buf.WriteByte(':')
			buf.WriteString(k)
			if err := Encode(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	default:
		return fmt.Errorf("unsupported bencode type %T", v)
	}
	return nil
}

// TorrentMeta holds the generated .torrent bytes, info_hash (v1 hex), and magnet URI.
type TorrentMeta struct {
	Bytes    []byte
	InfoHash string
	Magnet   string
}

// BuildSingleFileTorrent builds a deterministic BEP-3 + BEP-19 WebSeed .torrent file.
func BuildSingleFileTorrent(filename string, length int64, pieceLen int64, pieces []byte, webSeeds []string, comment string, createdUnix int64) (*TorrentMeta, error) {
	info := map[string]any{
		"length":       length,
		"name":         filename,
		"piece length": pieceLen,
		"pieces":       pieces,
	}

	var infoBuf bytes.Buffer
	if err := Encode(&infoBuf, info); err != nil {
		return nil, err
	}
	ih := sha1.Sum(infoBuf.Bytes())
	infoHashHex := hex.EncodeToString(ih[:])

	root := map[string]any{
		"created by":    "patch-vault/1.0",
		"creation date": createdUnix,
		"info":          info,
	}
	if comment != "" {
		root["comment"] = comment
	}
	cleanSeeds := make([]string, 0, len(webSeeds))
	for _, ws := range webSeeds {
		if ws != "" {
			cleanSeeds = append(cleanSeeds, ws)
		}
	}
	if len(cleanSeeds) == 1 {
		root["url-list"] = cleanSeeds[0]
	} else if len(cleanSeeds) > 1 {
		root["url-list"] = cleanSeeds
	}

	var rootBuf bytes.Buffer
	if err := Encode(&rootBuf, root); err != nil {
		return nil, err
	}

	magnet := fmt.Sprintf("magnet:?xt=urn:btih:%s&dn=%s", infoHashHex, url.QueryEscape(filename))
	for _, ws := range cleanSeeds {
		magnet += "&ws=" + url.QueryEscape(ws)
	}

	return &TorrentMeta{
		Bytes:    rootBuf.Bytes(),
		InfoHash: infoHashHex,
		Magnet:   magnet,
	}, nil
}
