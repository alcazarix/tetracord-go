// Package accountability is the participant client for the Alcazarix Tetracord pilot-v1 sandbox.
package accountability

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Alias creates a random session or idempotency key.
func Alias() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func isHex(value string, n int) bool {
	if len(value) != n {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

var errJSON = errors.New("invalid pilot JSON")

// Reject duplicate names (including escaped spellings) before Go can merge
// fields. Explicit struct tags are case sensitive in this profile.
func strictJSON(raw []byte, out any) error {
	if !utf8.Valid(raw) || out == nil || reflect.TypeOf(out).Kind() != reflect.Pointer {
		return errJSON
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !walkJSON(d, reflect.TypeOf(out).Elem(), 0) {
		return errJSON
	}
	if _, err := d.Token(); err != io.EOF {
		return errJSON
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errJSON
	}
	return nil
}

func walkJSON(d *json.Decoder, t reflect.Type, depth int) bool {
	if depth > 48 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	if tok == nil {
		return depth > 0
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeOf(json.RawMessage{}) {
		t = nil
	}
	delim, container := tok.(json.Delim)
	if !container {
		return true
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		var fields map[string]reflect.Type
		if t != nil && t.Kind() == reflect.Struct {
			fields = map[string]reflect.Type{}
			for _, f := range reflect.VisibleFields(t) {
				if !f.IsExported() {
					continue
				}
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name == "-" {
					continue
				}
				if name == "" {
					name = f.Name
				}
				fields[name] = f.Type
			}
		}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			var child reflect.Type
			if fields != nil {
				child = fields[name]
				if child == nil {
					return false
				}
			} else if t != nil && t.Kind() == reflect.Map {
				child = t.Elem()
			}
			if !walkJSON(d, child, depth+1) {
				return false
			}
		}
	case '[':
		var child reflect.Type
		if t != nil && (t.Kind() == reflect.Array || t.Kind() == reflect.Slice) {
			child = t.Elem()
		}
		for d.More() {
			if !walkJSON(d, child, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	end, err := d.Token()
	return err == nil && (delim == '{' && end == json.Delim('}') || delim == '[' && end == json.Delim(']'))
}
