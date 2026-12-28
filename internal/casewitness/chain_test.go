// Copyright 2026 Protocol-X. See LICENSE.
package casewitness

import (
	"encoding/json"
	"strings"
	"testing"
)

func sample(t *testing.T) Record {
	t.Helper()
	r := Record{Case: "lab-case"}
	var err error
	for _, ev := range [][3]string{
		{"2026-12-28T21:00:00Z", "brief", "scope recorded"},
		{"2026-12-28T21:01:00Z", "export", "export fingerprint recorded"},
		{"2026-12-28T21:02:00Z", "limit", "location is not a verdict"},
	} {
		r, err = Append(r, ev[0], ev[1], ev[2])
		if err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestVerifyAcceptsIntactChain(t *testing.T) {
	r := sample(t)
	if err := Verify(r); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil || got.RootHash != r.RootHash {
		t.Fatal(err)
	}
}

func TestAlteredEventRejected(t *testing.T) {
	r := sample(t)
	r.Events[1].Detail = "rewritten export"
	if err := Verify(r); err != ErrAltered {
		t.Fatalf("altered detail: %v", err)
	}
	r = sample(t)
	r.Events[1].Hash = r.Events[0].Hash
	if err := Verify(r); err != ErrAltered {
		t.Fatalf("altered hash: %v", err)
	}
	r = sample(t)
	r.RootHash = r.Events[0].Hash
	if err := Verify(r); err != ErrAltered {
		t.Fatalf("altered root: %v", err)
	}
}

func TestRewrittenChainFailsIndependentBind(t *testing.T) {
	original := sample(t)
	text, err := BindText(original)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := Record{Case: original.Case}
	for _, ev := range original.Events {
		detail := ev.Detail
		if ev.Seq == 2 {
			detail = "silently replaced export"
		}
		rewritten, err = Append(rewritten, ev.At, ev.Kind, detail)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := Verify(rewritten); err != nil {
		t.Fatal("rewritten chain should be internally consistent", err)
	}
	if rewritten.RootHash == original.RootHash {
		t.Fatal("rewrite did not change the root")
	}
	if err := MatchBind(rewritten, string(text)); err != ErrBind {
		t.Fatalf("independent bind accepted rewrite: %v", err)
	}
}

func TestTruncatedChainRejectedAgainstBind(t *testing.T) {
	full := sample(t)
	text, err := BindText(full)
	if err != nil {
		t.Fatal(err)
	}
	short := full
	short.Events = append([]Event{}, full.Events[:2]...)
	short.RootHash = short.Events[1].Hash
	if err := Verify(short); err != nil {
		t.Fatal(err)
	}
	if err := MatchBind(short, string(text)); err != ErrBind {
		t.Fatalf("truncated chain accepted: %v", err)
	}
}

func TestUnknownFieldAndEmptyRejected(t *testing.T) {
	if _, err := Parse([]byte(`{"protocol":"oath-case-v1","case":"lab-case","events":[],"root_hash":"` + Genesis + `"}`)); err == nil {
		t.Fatal("empty chain")
	}
	r := sample(t)
	raw, _ := json.Marshal(r)
	raw = append(raw[:len(raw)-1], []byte(`,"extra":1}`)...)
	if _, err := Parse(raw); err == nil {
		t.Fatal("unknown field")
	}
	if _, err := ParseBind(strings.Repeat("x", 8)); err == nil {
		t.Fatal("bind garbage")
	}
}
