// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

const maxEntries = 4096
const maxBytes = 65536

type entry struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Executable bool   `json:"executable,omitempty"`
}

type report struct {
	Snapshot string   `json:"sha256,omitempty"`
	Count    int      `json:"records,omitempty"`
	Size     int      `json:"archive_bytes,omitempty"`
	Trust    string   `json:"trust"`
	Path     string   `json:"path"`
	Entries  *[]entry `json:"entries,omitempty"`
	Text     *string  `json:"text,omitempty"`
}

// Keep terminal controls, bidirectional text and invisible characters escaped.
func encode(r any) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, c := range string(b) {
		switch {
		case c < 127:
			out.WriteByte(byte(c))
		case c <= 65535:
			fmt.Fprintf(&out, "\\u%04x", c)
		default:
			c -= 65536
			fmt.Fprintf(&out, "\\u%04x\\u%04x", 0xd800+c/1024, 0xdc00+c%1024)
		}
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func output(r report) error {
	b, err := encode(r)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
