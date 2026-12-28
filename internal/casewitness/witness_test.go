// Copyright 2026 Protocol-X. See LICENSE.
package casewitness

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func labDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeKey(t *testing.T, dir string) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "signing.seed"), key.Seed(), 0400); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func labPolicy(t *testing.T) (Policy, []string, string) {
	t.Helper()
	p := Policy{Case: "lab-case", Vault: "case-lab", Public: stringsRepeat("a", 64)}
	var dirs []string
	for i := 0; i < 4; i++ {
		d := labDir(t)
		p.Witnesses = append(p.Witnesses, writeKey(t, d))
		dirs = append(dirs, d)
	}
	if !p.Valid() {
		t.Fatal("policy")
	}
	return p, dirs, Hash(Canonical(p))
}

func stringsRepeat(s string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = s[0]
	}
	return string(b)
}

func pin(epoch uint64, tag string) string {
	return fmtPin(epoch, Hash([]byte(tag)))
}

func fmtPin(epoch uint64, digest string) string {
	return itoa(epoch) + ":" + digest
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestWitnessRejectsRollbackAndFork(t *testing.T) {
	p, dirs, policyHash := labPolicy(t)
	for _, d := range dirs {
		if err := Enroll(d, policyHash); err != nil {
			t.Fatal(err)
		}
	}
	r := sample(t)
	first := pin(1, "tip-1")
	second := pin(2, "tip-2")
	q1, err := NewChallenge(policyHash, first, r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	var votes []Vote
	for _, d := range dirs {
		v, err := Witness(d, policyHash, q1, r)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, v)
	}
	if err := Quorum(p, q1, votes[:3]); err != nil {
		t.Fatal(err)
	}
	q2, err := NewChallenge(policyHash, second, r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	votes = nil
	for _, d := range dirs {
		v, err := Witness(d, policyHash, q2, r)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, v)
	}
	if err := CheckAnchors(p, dirs, second); err != nil {
		t.Fatal(err)
	}
	if err := Advance(dirs[0], policyHash, first); err != ErrRollback {
		t.Fatalf("rollback accepted: %v", err)
	}
	if _, err := Witness(dirs[1], policyHash, q1, r); err != ErrRollback {
		t.Fatalf("witness signed rolled-back pin: %v", err)
	}
	fork := pin(2, "other-tip")
	if err := Advance(dirs[2], policyHash, fork); err != ErrRollback {
		t.Fatalf("fork accepted: %v", err)
	}
	if err := CheckAnchors(p, dirs, first); err != ErrRollback {
		t.Fatalf("anchors accepted rolled-back pin: %v", err)
	}
	if err := Audit(r, mustBind(t, r), first, first, p, dirs, votes[:3], q1); err != ErrRollback {
		t.Fatalf("audit accepted rollback: %v", err)
	}
}

func TestAuditRejectsAlteredChain(t *testing.T) {
	p, dirs, policyHash := labPolicy(t)
	for _, d := range dirs {
		if err := Enroll(d, policyHash); err != nil {
			t.Fatal(err)
		}
	}
	r := sample(t)
	tip := pin(1, "bound")
	text := mustBind(t, r)
	q, err := NewChallenge(policyHash, tip, r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	var votes []Vote
	for i := 0; i < 3; i++ {
		v, err := Witness(dirs[i], policyHash, q, r)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, v)
	}
	if _, err := Witness(dirs[3], policyHash, q, r); err != nil {
		t.Fatal(err)
	}
	if err := Audit(r, text, tip, tip, p, dirs, votes, q); err != nil {
		t.Fatal(err)
	}
	altered := r
	altered.Events = append([]Event{}, r.Events...)
	altered.Events[0].Detail = "changed"
	if err := Audit(altered, text, tip, tip, p, dirs, votes, q); err != ErrAltered {
		t.Fatalf("altered chain: %v", err)
	}
	if err := Audit(r, text, tip, pin(1, "other"), p, dirs, votes, q); err != ErrRollback {
		t.Fatalf("receipt mismatch: %v", err)
	}
}

func mustBind(t *testing.T, r Record) string {
	t.Helper()
	b, err := BindText(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestQuorumRejectsShortOrForeignVotes(t *testing.T) {
	p, dirs, policyHash := labPolicy(t)
	for _, d := range dirs {
		if err := Enroll(d, policyHash); err != nil {
			t.Fatal(err)
		}
	}
	r := sample(t)
	q, err := NewChallenge(policyHash, pin(1, "q"), r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	var votes []Vote
	for _, d := range dirs {
		v, err := Witness(d, policyHash, q, r)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, v)
	}
	if err := Quorum(p, q, votes[:2]); err != ErrWitness {
		t.Fatal("short quorum")
	}
	dup := []Vote{votes[0], votes[0], votes[1]}
	if err := Quorum(p, q, dup); err != ErrWitness {
		t.Fatal("duplicate vote")
	}
}

func TestCheckAnchorsRejectsRepeatedWitnessDirectory(t *testing.T) {
	p, dirs, policyHash := labPolicy(t)
	for _, d := range dirs {
		if err := Enroll(d, policyHash); err != nil {
			t.Fatal(err)
		}
	}
	r := sample(t)
	tip := pin(1, "once")
	q, err := NewChallenge(policyHash, tip, r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Witness(dirs[0], policyHash, q, r); err != nil {
		t.Fatal(err)
	}
	repeated := []string{dirs[0], dirs[0], dirs[0], dirs[0]}
	if err := CheckAnchors(p, repeated, tip); err != ErrWitness {
		t.Fatalf("repeated directory counted as quorum: %v", err)
	}
	if err := CheckAnchors(p, dirs, tip); err != ErrWitness {
		t.Fatalf("one matching store counted as quorum: %v", err)
	}
}

func TestCreateOnceSurvivesRestrictiveUmask(t *testing.T) {
	_, dirs, policyHash := labPolicy(t)
	old := unix.Umask(0400)
	defer unix.Umask(old)
	if err := Enroll(dirs[0], policyHash); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dirs[0], "policy"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0400 {
		t.Fatalf("published mode %o", st.Mode().Perm())
	}
	r := sample(t)
	tip := pin(1, "umask")
	q, err := NewChallenge(policyHash, tip, r.RootHash, uint64(len(r.Events)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Witness(dirs[0], policyHash, q, r); err != nil {
		t.Fatal(err)
	}
	if _, err := Witness(dirs[0], policyHash, q, r); err != nil {
		t.Fatalf("retry after umask publish: %v", err)
	}
}
