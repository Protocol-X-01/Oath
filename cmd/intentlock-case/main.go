// Copyright 2026 Protocol-X. See LICENSE.
// Laboratory case-chain binder and witness. Production acceptance remains open.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"

	"golang.org/x/sys/unix"
	"intentlock/internal/casewitness"
)

var usage = errors.New("usage: verify | bind | append CASE AT KIND DETAIL | policy CASE VAULT PUBLIC W0 W1 W2 W3 | enroll KEYDIR POLICY POLICYSHA | witness KEYDIR POLICY POLICYSHA PIN NONCE CHAIN | audit POLICY POLICYSHA PIN INDEPENDENT VAULTBIN OBJECTS LEDGER VAULT PUBLIC CHAIN W0 W1 W2 W3")

func readAll(r io.Reader, n int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if err != nil || len(b) > n {
		return nil, errors.New("empty, unreadable or oversized input")
	}
	return bytes.TrimSuffix(b, []byte{'\n'}), nil
}

func loadPolicy(path, pin string) (casewitness.Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return casewitness.Policy{}, err
	}
	b = bytes.TrimSuffix(b, []byte{'\n'})
	if casewitness.Hash(b) != pin {
		return casewitness.Policy{}, casewitness.ErrInvalid
	}
	return casewitness.ParsePolicy(b)
}

func vaultCmd(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	return cmd
}

func vaultAudit(bin, objects, ledger, vault, pub, pin string) error {
	cmd := vaultCmd(bin, "local", objects, ledger, vault, pub, "audit", pin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", casewitness.ErrRollback, bytes.TrimSpace(out))
	}
	return nil
}

func vaultRead(bin, objects, ledger, vault, pub, pin string) (string, error) {
	cmd := vaultCmd(bin, "local", objects, ledger, vault, pub, "read", pin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", casewitness.ErrRollback, bytes.TrimSpace(stderr.Bytes()))
	}
	var rec struct {
		Pin  string `json:"pin"`
		Text string `json:"instructions"`
	}
	if json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rec) != nil || rec.Pin != pin || rec.Text == "" {
		return "", casewitness.ErrBind
	}
	return rec.Text, nil
}

func command(args []string, in io.Reader) ([]byte, error) {
	if len(args) < 1 {
		return nil, usage
	}
	switch args[0] {
	case "verify":
		if len(args) != 1 {
			return nil, usage
		}
		raw, err := readAll(in, 1<<20)
		if err != nil || len(raw) == 0 {
			return nil, casewitness.ErrInvalid
		}
		r, err := casewitness.Parse(raw)
		if err != nil {
			return nil, err
		}
		return casewitness.Canonical(map[string]any{"case": r.Case, "events": len(r.Events), "root_hash": r.RootHash, "production_acceptance": "open"}), nil
	case "bind":
		if len(args) != 1 {
			return nil, usage
		}
		raw, err := readAll(in, 1<<20)
		if err != nil || len(raw) == 0 {
			return nil, casewitness.ErrInvalid
		}
		r, err := casewitness.Parse(raw)
		if err != nil {
			return nil, err
		}
		return casewitness.BindText(r)
	case "append":
		if len(args) != 5 {
			return nil, usage
		}
		raw, err := readAll(in, 1<<20)
		if err != nil {
			return nil, err
		}
		var r casewitness.Record
		if len(raw) == 0 || string(raw) == "{}" {
			r.Case = args[1]
		} else {
			r, err = casewitness.Parse(raw)
			if err != nil {
				return nil, err
			}
			if r.Case != args[1] {
				return nil, casewitness.ErrInvalid
			}
		}
		r, err = casewitness.Append(r, args[2], args[3], args[4])
		if err != nil {
			return nil, err
		}
		return casewitness.Canonical(r), nil
	case "policy":
		if len(args) != 8 {
			return nil, usage
		}
		p := casewitness.Policy{Case: args[1], Vault: args[2], Public: args[3], Witnesses: args[4:]}
		if !p.Valid() {
			return nil, casewitness.ErrInvalid
		}
		return casewitness.Canonical(p), nil
	case "enroll":
		if len(args) != 4 {
			return nil, usage
		}
		if _, err := loadPolicy(args[2], args[3]); err != nil {
			return nil, err
		}
		if err := casewitness.Enroll(args[1], args[3]); err != nil {
			return nil, err
		}
		return []byte(args[3]), nil
	case "witness":
		if len(args) != 7 {
			return nil, usage
		}
		p, err := loadPolicy(args[2], args[3])
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(args[6])
		if err != nil {
			return nil, err
		}
		r, err := casewitness.Parse(bytes.TrimSuffix(raw, []byte{'\n'}))
		if err != nil {
			return nil, err
		}
		if r.Case != p.Case {
			return nil, casewitness.ErrInvalid
		}
		q := casewitness.Challenge{Policy: args[3], Pin: args[4], Root: r.RootHash, Events: uint64(len(r.Events)), Nonce: args[5]}
		vote, err := casewitness.Witness(args[1], args[3], q, r)
		if err != nil {
			return nil, err
		}
		return casewitness.Canonical(vote), nil
	case "audit":
		if len(args) != 15 {
			return nil, usage
		}
		p, err := loadPolicy(args[1], args[2])
		if err != nil {
			return nil, err
		}
		pin, independent := args[3], args[4]
		if pin != independent {
			return nil, casewitness.ErrRollback
		}
		if args[8] != p.Vault || args[9] != p.Public {
			return nil, casewitness.ErrInvalid
		}
		raw, err := os.ReadFile(args[10])
		if err != nil {
			return nil, err
		}
		r, err := casewitness.Parse(bytes.TrimSuffix(raw, []byte{'\n'}))
		if err != nil {
			return nil, err
		}
		if err := vaultAudit(args[5], args[6], args[7], p.Vault, p.Public, pin); err != nil {
			return nil, err
		}
		text, err := vaultRead(args[5], args[6], args[7], p.Vault, p.Public, pin)
		if err != nil {
			return nil, err
		}
		if err := casewitness.MatchBind(r, strings.TrimSuffix(text, "\n")); err != nil {
			return nil, err
		}
		dirs := args[11:]
		if err := casewitness.CheckAnchors(p, dirs, pin); err != nil {
			return nil, err
		}
		q, err := casewitness.NewChallenge(args[2], pin, r.RootHash, uint64(len(r.Events)))
		if err != nil {
			return nil, err
		}
		var votes []casewitness.Vote
		for i, dir := range dirs {
			vote, err := casewitness.Witness(dir, args[2], q, r)
			if err != nil {
				if latest, lerr := casewitness.Latest(dir); lerr == nil {
					gotEpoch, _, e1 := casewitness.ParsePin(latest)
					wantEpoch, _, e2 := casewitness.ParsePin(pin)
					if e1 == nil && e2 == nil && (gotEpoch > wantEpoch || (gotEpoch == wantEpoch && latest != pin)) {
						return nil, err
					}
				}
				continue
			}
			if vote.Key != p.Witnesses[i] {
				return nil, casewitness.ErrWitness
			}
			votes = append(votes, vote)
		}
		if len(votes) < 3 {
			return nil, casewitness.ErrWitness
		}
		if err := casewitness.Audit(r, text, pin, independent, p, dirs, votes, q); err != nil {
			return nil, err
		}
		return casewitness.Canonical(map[string]any{
			"result":                 "witnessed_lab",
			"case":                   r.Case,
			"pin":                    pin,
			"root_hash":              r.RootHash,
			"events":                 len(r.Events),
			"production_acceptance":  "open",
			"locates_attacker":       false,
			"every_evading_attacker": "not claimed",
		}), nil
	default:
		return nil, usage
	}
}

func run(args []string, in io.Reader, out, log io.Writer) int {
	b, err := command(args, in)
	if err != nil {
		_ = json.NewEncoder(log).Encode(map[string]string{"failure": err.Error()})
		return 1
	}
	if _, err = out.Write(append(b, '\n')); err != nil {
		return 1
	}
	return 0
}

func main() {
	_, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
