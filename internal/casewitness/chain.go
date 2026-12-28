// Copyright 2026 Protocol-X. See LICENSE.
// Package casewitness verifies a hash-chained case record and binds its tip
// to an independently held vault receipt and lab witnesses.
package casewitness

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	Protocol     = "oath-case-v1"
	BindProtocol = "oath-case-bind-v1"
	Genesis      = "0000000000000000000000000000000000000000000000000000000000000000"
	maxEvents    = 2048
	maxRecord    = 1 << 20
	maxDetail    = 4096
	maxField     = 128
	maxBind      = 64 << 10
)

var (
	namePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	pinPattern    = regexp.MustCompile(`^[1-9][0-9]{0,11}:[a-f0-9]{64}$`)

	ErrInvalid  = errors.New("invalid case record")
	ErrAltered  = errors.New("case chain altered")
	ErrRollback = errors.New("case chain rollback or missing independent receipt")
	ErrWitness  = errors.New("independent witness refused the case chain")
	ErrBind     = errors.New("vault receipt does not bind this case chain")
)

type Event struct {
	Seq      uint64 `json:"seq"`
	At       string `json:"at"`
	Kind     string `json:"kind"`
	Detail   string `json:"detail"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

type Record struct {
	Protocol string  `json:"protocol"`
	Case     string  `json:"case"`
	Events   []Event `json:"events"`
	RootHash string  `json:"root_hash"`
}

type Bind struct {
	Protocol    string `json:"protocol"`
	Case        string `json:"case"`
	Events      uint64 `json:"events"`
	RootHash    string `json:"root_hash"`
	ChainSHA256 string `json:"chain_sha256"`
}

func Hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func Canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func eventHash(e Event) string {
	return Hash([]byte(fmt.Sprintf("%d|%s|%s|%s|%s", e.Seq, e.At, e.Kind, e.Detail, e.PrevHash)))
}

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0) && !strings.ContainsRune(s, '|')
}

func Parse(raw []byte) (Record, error) {
	var r Record
	if len(raw) == 0 || len(raw) > maxRecord {
		return r, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil {
		return Record{}, ErrInvalid
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return Record{}, ErrInvalid
	}
	if err := Verify(r); err != nil {
		return Record{}, err
	}
	return r, nil
}

func Verify(r Record) error {
	if r.Protocol != Protocol || !namePattern.MatchString(r.Case) || len(r.Events) == 0 || len(r.Events) > maxEvents || !digestPattern.MatchString(r.RootHash) {
		return ErrInvalid
	}
	prev := Genesis
	for i, e := range r.Events {
		if e.Seq != uint64(i+1) || e.PrevHash != prev || !digestPattern.MatchString(e.PrevHash) || !digestPattern.MatchString(e.Hash) {
			return ErrAltered
		}
		if !validText(e.At, maxField) || !validText(e.Kind, maxField) || !validText(e.Detail, maxDetail) {
			return ErrInvalid
		}
		if e.Hash != eventHash(e) {
			return ErrAltered
		}
		prev = e.Hash
	}
	if r.RootHash != prev {
		return ErrAltered
	}
	return nil
}

func Append(r Record, at, kind, detail string) (Record, error) {
	if r.Protocol == "" {
		r.Protocol = Protocol
	}
	if err := Verify(Record{Protocol: r.Protocol, Case: r.Case, Events: r.Events, RootHash: rootOrGenesis(r)}); err != nil && len(r.Events) > 0 {
		return Record{}, err
	}
	if r.Protocol != Protocol || !namePattern.MatchString(r.Case) || len(r.Events) >= maxEvents {
		return Record{}, ErrInvalid
	}
	if len(r.Events) == 0 {
		r.RootHash = Genesis
	} else if err := Verify(r); err != nil {
		return Record{}, err
	}
	prev := r.RootHash
	e := Event{Seq: uint64(len(r.Events) + 1), At: at, Kind: kind, Detail: detail, PrevHash: prev}
	e.Hash = eventHash(e)
	r.Events = append(r.Events, e)
	r.RootHash = e.Hash
	if err := Verify(r); err != nil {
		return Record{}, err
	}
	return r, nil
}

func rootOrGenesis(r Record) string {
	if r.RootHash == "" {
		return Genesis
	}
	return r.RootHash
}

func BindText(r Record) ([]byte, error) {
	if err := Verify(r); err != nil {
		return nil, err
	}
	b := Bind{BindProtocol, r.Case, uint64(len(r.Events)), r.RootHash, Hash(Canonical(r))}
	return Canonical(b), nil
}

func ParseBind(text string) (Bind, error) {
	var b Bind
	raw := bytes.TrimSuffix([]byte(text), []byte{'\n'})
	if len(raw) == 0 || len(raw) > maxBind || json.Unmarshal(raw, &b) != nil || !bytes.Equal(raw, Canonical(b)) {
		return Bind{}, ErrBind
	}
	if b.Protocol != BindProtocol || !namePattern.MatchString(b.Case) || b.Events == 0 || b.Events > maxEvents || !digestPattern.MatchString(b.RootHash) || !digestPattern.MatchString(b.ChainSHA256) {
		return Bind{}, ErrBind
	}
	return b, nil
}

func MatchBind(r Record, text string) error {
	want, err := BindText(r)
	if err != nil {
		return err
	}
	got, err := ParseBind(text)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, Canonical(got)) {
		return ErrBind
	}
	return nil
}

func ParsePin(pin string) (uint64, string, error) {
	if !pinPattern.MatchString(pin) {
		return 0, "", ErrRollback
	}
	seq, digest, _ := strings.Cut(pin, ":")
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil || n == 0 {
		return 0, "", ErrRollback
	}
	return n, digest, nil
}

func PublicKey(s string) ([]byte, error) {
	if !digestPattern.MatchString(s) {
		return nil, ErrInvalid
	}
	return hex.DecodeString(s)
}
