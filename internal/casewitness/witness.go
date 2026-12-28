// Copyright 2026 Protocol-X. See LICENSE.
package casewitness

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	witnessDomain = "Oath/case-witness/v1\n"
	quorum        = 3
	witnessCount  = 4
)

type Policy struct {
	Case      string   `json:"case"`
	Vault     string   `json:"vault"`
	Public    string   `json:"public"`
	Witnesses []string `json:"witnesses"`
}

type Challenge struct {
	Policy string `json:"policy"`
	Pin    string `json:"pin"`
	Root   string `json:"root"`
	Events uint64 `json:"events"`
	Nonce  string `json:"nonce"`
}

type Vote struct {
	Key       string `json:"key"`
	Signature []byte `json:"signature"`
}

func (p Policy) Valid() bool {
	if !namePattern.MatchString(p.Case) || !namePattern.MatchString(p.Vault) || !digestPattern.MatchString(p.Public) || len(p.Witnesses) != witnessCount {
		return false
	}
	seen := map[string]bool{p.Public: true}
	for _, key := range p.Witnesses {
		if !digestPattern.MatchString(key) || key == strings.Repeat("0", 64) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func ParsePolicy(raw []byte) (Policy, error) {
	var p Policy
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &p) != nil || !bytes.Equal(raw, Canonical(p)) || !p.Valid() {
		return Policy{}, ErrInvalid
	}
	return p, nil
}

func (q Challenge) valid(policyHash string) bool {
	_, _, err := ParsePin(q.Pin)
	return err == nil && q.Policy == policyHash && digestPattern.MatchString(q.Root) && q.Events > 0 && q.Events <= maxEvents && digestPattern.MatchString(q.Nonce) && q.Nonce != strings.Repeat("0", 64)
}

func (q Challenge) message() []byte {
	return append([]byte(witnessDomain), Canonical(q)...)
}

func NewChallenge(policyHash, pin, root string, events uint64) (Challenge, error) {
	n, err := nonce()
	if err != nil {
		return Challenge{}, err
	}
	q := Challenge{policyHash, pin, root, events, n}
	if !q.valid(policyHash) {
		return Challenge{}, ErrInvalid
	}
	return q, nil
}

func anchorName(epoch uint64) string { return fmt.Sprintf("%012d.anchor", epoch) }

func Enroll(dir, policyHash string) error {
	if !digestPattern.MatchString(policyHash) {
		return ErrInvalid
	}
	d, e := privateDir(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	if _, e = SigningKey(dir); e != nil {
		return e
	}
	return createOnce(d, "policy", []byte(policyHash), false)
}

func latestAnchor(d *os.File) (uint64, string, error) {
	copyfd, e := unixDupDir(d)
	if e != nil {
		return 0, "", e
	}
	f := os.NewFile(uintptr(copyfd), "state")
	names, e := f.Readdirnames(maxEvents + 4)
	f.Close()
	if e != nil && e != io.EOF {
		return 0, "", ErrWitness
	}
	var anchors []string
	hasPolicy, hasSeed := false, false
	for _, name := range names {
		switch name {
		case "policy":
			hasPolicy = true
		case "signing.seed":
			hasSeed = true
		default:
			anchors = append(anchors, name)
		}
	}
	if !hasPolicy || !hasSeed {
		return 0, "", ErrWitness
	}
	slices.Sort(anchors)
	var latest string
	for i, name := range anchors {
		if name != anchorName(uint64(i+1)) {
			return 0, "", ErrRollback
		}
		b, e := readFile(d, name, 128)
		if e != nil {
			return 0, "", ErrWitness
		}
		pin := string(b)
		epoch, _, e := ParsePin(pin)
		if e != nil || epoch != uint64(i+1) {
			return 0, "", ErrRollback
		}
		latest = pin
	}
	return uint64(len(anchors)), latest, nil
}

func unixDupDir(d *os.File) (int, error) {
	return dupDir(int(d.Fd()))
}

func Advance(dir, policyHash, pin string) error {
	epoch, _, err := ParsePin(pin)
	if err != nil || !digestPattern.MatchString(policyHash) {
		return ErrRollback
	}
	d, e := privateDir(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	if e = lock(d); e != nil {
		return e
	}
	defer unlock(d)
	got, e := readFile(d, "policy", 64)
	if e != nil || string(got) != policyHash {
		return ErrWitness
	}
	n, latest, e := latestAnchor(d)
	if e != nil {
		return e
	}
	switch {
	case epoch < n:
		return ErrRollback
	case epoch == n:
		if latest != pin {
			return ErrRollback
		}
		return nil
	case epoch == n+1:
		return createOnce(d, anchorName(epoch), []byte(pin), false)
	default:
		return ErrRollback
	}
}

func Latest(dir string) (string, error) {
	d, e := privateDir(dir)
	if e != nil {
		return "", e
	}
	defer d.Close()
	n, pin, e := latestAnchor(d)
	if e != nil || n == 0 {
		return "", ErrWitness
	}
	return pin, nil
}

func Witness(dir, policyHash string, q Challenge, record Record) (Vote, error) {
	if err := Verify(record); err != nil {
		return Vote{}, err
	}
	if !q.valid(policyHash) || q.Root != record.RootHash || q.Events != uint64(len(record.Events)) {
		return Vote{}, ErrWitness
	}
	if err := Advance(dir, policyHash, q.Pin); err != nil {
		return Vote{}, err
	}
	key, err := SigningKey(dir)
	if err != nil {
		return Vote{}, err
	}
	defer clear(key)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	return Vote{pub, ed25519.Sign(key, q.message())}, nil
}

func Quorum(p Policy, q Challenge, votes []Vote) error {
	policyHash := Hash(Canonical(p))
	if !p.Valid() || !q.valid(policyHash) || len(votes) < quorum || len(votes) > witnessCount {
		return ErrWitness
	}
	used := map[string]bool{}
	for _, v := range votes {
		k, e := PublicKey(v.Key)
		if e != nil || used[v.Key] || !slices.Contains(p.Witnesses, v.Key) || len(v.Signature) != ed25519.SignatureSize || !ed25519.Verify(k, q.message(), v.Signature) {
			return ErrWitness
		}
		used[v.Key] = true
	}
	return nil
}

func witnessIdentity(dir string) (uint64, uint64, string, error) {
	d, e := privateDir(dir)
	if e != nil {
		return 0, 0, "", e
	}
	defer d.Close()
	var st unix.Stat_t
	if unix.Fstat(int(d.Fd()), &st) != nil {
		return 0, 0, "", ErrWitness
	}
	key, e := SigningKey(dir)
	if e != nil {
		return 0, 0, "", e
	}
	defer clear(key)
	return uint64(st.Dev), st.Ino, hex.EncodeToString(key.Public().(ed25519.PublicKey)), nil
}

func CheckAnchors(p Policy, dirs []string, pin string) error {
	if !p.Valid() || len(dirs) != witnessCount {
		return ErrWitness
	}
	seenDir := map[string]bool{}
	seenIno := map[[2]uint64]bool{}
	seenKey := map[string]bool{}
	ok := 0
	for i, dir := range dirs {
		if dir == "" || seenDir[dir] {
			return ErrWitness
		}
		seenDir[dir] = true
		dev, ino, key, err := witnessIdentity(dir)
		if err != nil {
			continue
		}
		id := [2]uint64{dev, ino}
		if seenIno[id] || seenKey[key] || key != p.Witnesses[i] || !slices.Contains(p.Witnesses, key) {
			return ErrWitness
		}
		seenIno[id] = true
		seenKey[key] = true
		got, err := Latest(dir)
		if err != nil {
			continue
		}
		if got == pin {
			ok++
			continue
		}
		gotEpoch, _, e1 := ParsePin(got)
		wantEpoch, _, e2 := ParsePin(pin)
		if e1 == nil && e2 == nil && gotEpoch > wantEpoch {
			return ErrRollback
		}
	}
	if ok < quorum {
		return ErrWitness
	}
	return nil
}

func Audit(record Record, bindText, pin, independent string, p Policy, dirs []string, votes []Vote, q Challenge) error {
	if err := Verify(record); err != nil {
		return err
	}
	if pin != independent {
		return ErrRollback
	}
	if err := MatchBind(record, bindText); err != nil {
		return err
	}
	if q.Pin != pin || q.Root != record.RootHash || q.Events != uint64(len(record.Events)) || q.Policy != Hash(Canonical(p)) {
		return ErrWitness
	}
	if p.Case != record.Case {
		return ErrInvalid
	}
	if err := CheckAnchors(p, dirs, pin); err != nil {
		return err
	}
	return Quorum(p, q, votes)
}
