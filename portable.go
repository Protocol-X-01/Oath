//go:build !(linux && (amd64 || arm64))

// Copyright 2026 Protocol-X. See LICENSE.
// Portable list/read for downloadable Windows and macOS builds.
// This path never executes workspace files. It does not provide the Linux
// openat2, seccomp, snapshot, or sandbox guarantees.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

func portableKind(info fs.FileInfo) string {
	mode := info.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	case mode.IsRegular():
		return "file"
	default:
		return "special"
	}
}

func portableJoin(root, rel string) (string, error) {
	if rel == "." {
		return root, nil
	}
	if !fs.ValidPath(rel) || len(rel) > 4096 || strings.Count(rel, "/") >= 64 {
		return "", errors.New("invalid relative path")
	}
	current := root
	for _, name := range strings.Split(rel, "/") {
		if !utf8.ValidString(name) {
			return "", errors.New("non-UTF-8 entry name")
		}
		current = filepath.Join(current, name)
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("unsafe or unexpected file type")
		}
	}
	return current, nil
}

func portableList(dir string) ([]entry, error) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(items) > maxEntries {
		return nil, errors.New("directory exceeds 4096 entries")
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name() < items[j].Name() })
	out := make([]entry, 0, len(items))
	for _, item := range items {
		name := item.Name()
		if !utf8.ValidString(name) {
			return nil, errors.New("non-UTF-8 entry name")
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		kind := portableKind(info)
		out = append(out, entry{name, kind, kind == "file" && info.Mode()&0111 != 0})
	}
	return out, nil
}

func portableRead(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if portableKind(before) != "file" || before.Size() > maxBytes {
		return "", errors.New("unsafe or oversized file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	after, err := os.Lstat(path)
	if err != nil || after.Size() != before.Size() || after.ModTime() != before.ModTime() || int64(len(b)) != before.Size() {
		return "", errors.New("file changed during inspection")
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return "", errors.New("expected UTF-8 text without NUL")
	}
	return string(b), nil
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "sandbox", "sandbox-scoped", "evaluate", "evaluate-scoped", "snapshot-import", "snapshot", "verify", "snap-list", "snap-read":
			return errors.New("this command requires Linux amd64 or arm64")
		}
	}
	if len(args) < 2 || len(args) > 3 || (args[0] != "list" && args[0] != "read") || (args[0] == "read" && len(args) != 3) || !filepath.IsAbs(args[1]) {
		return errors.New("usage: oath list /absolute/root [relative-directory] | oath read /absolute/root relative-file")
	}
	root := filepath.Clean(args[1])
	if root != args[1] {
		return errors.New("expected canonical absolute workspace")
	}
	info, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("open root: %w", err)
	}
	if portableKind(info) != "directory" {
		return errors.New("workspace root must be a directory")
	}
	rel := "."
	if len(args) == 3 {
		rel = args[2]
	}
	target, err := portableJoin(root, rel)
	if err != nil {
		return err
	}
	r := report{Trust: "untrusted", Path: rel}
	if args[0] == "read" {
		text, err := portableRead(target)
		r.Text = &text
		if err != nil {
			return err
		}
		return output(r)
	}
	entries, err := portableList(target)
	r.Entries = &entries
	if err != nil {
		return err
	}
	return output(r)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "oath:", err)
		os.Exit(1)
	}
}
