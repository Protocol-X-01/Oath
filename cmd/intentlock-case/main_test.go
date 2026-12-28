// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"intentlock/internal/casewitness"
)

func TestLabWitnessRejectsRollbackAndAlteration(t *testing.T) {
	root := t.TempDir()
	vaultBin := filepath.Join(root, "intentlock-vault")
	build := exec.Command("go", "build", "-o", vaultBin, "intentlock/cmd/intentlock-vault")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build vault: %s", out)
	}

	mkdir := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keygen := func(name string) (string, string) {
		dir := mkdir(name)
		out, err := exec.Command(vaultBin, "keygen", dir).Output()
		if err != nil {
			t.Fatal(err)
		}
		return dir, string(bytes.TrimSpace(out))
	}

	vaultKey, vaultPub := keygen("vault-key")
	objects, ledger := mkdir("objects"), mkdir("ledger")
	var witnessDirs, witnessPubs []string
	for i := 0; i < 4; i++ {
		dir, pub := keygen("witness-" + string(rune('0'+i)))
		witnessDirs = append(witnessDirs, dir)
		witnessPubs = append(witnessPubs, pub)
	}

	call := func(ok bool, input []byte, args ...string) []byte {
		t.Helper()
		var out, logs bytes.Buffer
		rc := run(args, bytes.NewReader(input), &out, &logs)
		if (rc == 0) != ok {
			t.Fatalf("rc=%d args=%v log=%s", rc, args, logs.String())
		}
		if !ok && out.Len() > 0 {
			t.Fatal("failure wrote stdout")
		}
		return bytes.TrimSpace(out.Bytes())
	}
	vault := func(ok bool, input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(vaultBin, args...)
		cmd.Stdin = bytes.NewReader(input)
		var out, logs bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &logs
		err := cmd.Run()
		if (err == nil) != ok {
			t.Fatalf("vault %v: %s", args, logs.String())
		}
		return bytes.TrimSpace(out.Bytes())
	}

	chainPath := filepath.Join(root, "case.json")
	writeChain := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(chainPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	raw := call(true, nil, "append", "lab-case", "2026-12-28T21:00:00Z", "brief", "scope recorded")
	raw = call(true, raw, "append", "lab-case", "2026-12-28T21:01:00Z", "export", "export fingerprint recorded")
	writeChain(raw)
	call(true, raw, "verify")
	bind1 := call(true, raw, "bind")

	until := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	signed1 := vault(true, bind1, "sign", vaultKey, "case-lab", "genesis", until)
	pin1 := string(vault(true, signed1, "receipt", "case-lab", vaultPub))
	vault(true, signed1, "local", objects, ledger, "case-lab", vaultPub, "init")

	policy := call(true, nil, append([]string{"policy", "lab-case", "case-lab", vaultPub}, witnessPubs...)...)
	policyPath := filepath.Join(root, "policy.json")
	if err := os.WriteFile(policyPath, policy, 0600); err != nil {
		t.Fatal(err)
	}
	policySHA := casewitness.Hash(policy)
	for _, dir := range witnessDirs {
		call(true, nil, "enroll", dir, policyPath, policySHA)
	}
	nonce1 := casewitness.Hash([]byte("nonce-1"))
	for _, dir := range witnessDirs {
		call(true, nil, "witness", dir, policyPath, policySHA, pin1, nonce1, chainPath)
	}

	audit := func(ok bool, pin, independent string) {
		t.Helper()
		args := []string{"audit", policyPath, policySHA, pin, independent, vaultBin, objects, ledger, "case-lab", vaultPub, chainPath}
		args = append(args, witnessDirs...)
		call(ok, nil, args...)
	}
	audit(true, pin1, pin1)

	raw = call(true, raw, "append", "lab-case", "2026-12-28T21:02:00Z", "limit", "location is not a verdict")
	writeChain(raw)
	bind2 := call(true, raw, "bind")
	signed2 := vault(true, bind2, "sign", vaultKey, "case-lab", pin1, until)
	pin2 := string(vault(true, signed2, "receipt", "case-lab", vaultPub))
	vault(true, signed2, "local", objects, ledger, "case-lab", vaultPub, "commit", pin1)
	nonce2 := casewitness.Hash([]byte("nonce-2"))
	for _, dir := range witnessDirs {
		call(true, nil, "witness", dir, policyPath, policySHA, pin2, nonce2, chainPath)
	}
	audit(true, pin2, pin2)

	var rec casewitness.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Events[1].Detail = "altered export body"
	altered, _ := json.Marshal(rec)
	writeChain(altered)
	call(false, altered, "verify")
	audit(false, pin2, pin2)
	writeChain(raw)

	rewritten := []byte{}
	rewritten = call(true, nil, "append", "lab-case", "2026-12-28T21:00:00Z", "brief", "scope recorded")
	rewritten = call(true, rewritten, "append", "lab-case", "2026-12-28T21:01:00Z", "export", "silently replaced export")
	rewritten = call(true, rewritten, "append", "lab-case", "2026-12-28T21:02:00Z", "limit", "location is not a verdict")
	call(true, rewritten, "verify")
	writeChain(rewritten)
	audit(false, pin2, pin2)
	writeChain(raw)

	// Operator copy rolls back to the earlier witnessed tip. Independent receipt stays pin2.
	short := call(true, nil, "append", "lab-case", "2026-12-28T21:00:00Z", "brief", "scope recorded")
	short = call(true, short, "append", "lab-case", "2026-12-28T21:01:00Z", "export", "export fingerprint recorded")
	writeChain(short)
	mustRemove(t, filepath.Join(ledger, "case-lab.000000000002.head"))
	_, digest2, err := casewitness.ParsePin(pin2)
	if err != nil {
		t.Fatal(err)
	}
	mustRemove(t, filepath.Join(objects, digest2+".record"))
	audit(false, pin2, pin2)
	audit(false, pin1, pin2)
	audit(false, pin1, pin1)

	for _, dir := range witnessDirs {
		call(false, nil, "witness", dir, policyPath, policySHA, pin1, nonce1, chainPath)
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestCLIRejectsMismatchedIndependentReceipt(t *testing.T) {
	var out, logs bytes.Buffer
	if rc := run([]string{"audit", "p", "s", "1:" + casewitness.Hash([]byte("a")), "1:" + casewitness.Hash([]byte("b"))}, bytes.NewReader(nil), &out, &logs); rc == 0 {
		t.Fatal("short audit accepted")
	}
}

type labAudit struct {
	root, vaultBin, objects, ledger, vaultKey, vaultPub, policyPath, policySHA, chainPath, pin string
	witnessDirs                                                                                []string
	call                                                                                       func(ok bool, input []byte, args ...string) []byte
}

func setupLabAudit(t *testing.T) labAudit {
	t.Helper()
	root := t.TempDir()
	vaultBin := filepath.Join(root, "intentlock-vault")
	build := exec.Command("go", "build", "-o", vaultBin, "intentlock/cmd/intentlock-vault")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build vault: %s", out)
	}
	mkdir := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keygen := func(name string) (string, string) {
		dir := mkdir(name)
		out, err := exec.Command(vaultBin, "keygen", dir).Output()
		if err != nil {
			t.Fatal(err)
		}
		return dir, string(bytes.TrimSpace(out))
	}
	vaultKey, vaultPub := keygen("vault-key")
	objects, ledger := mkdir("objects"), mkdir("ledger")
	var witnessDirs, witnessPubs []string
	for i := 0; i < 4; i++ {
		dir, pub := keygen("witness-" + string(rune('0'+i)))
		witnessDirs = append(witnessDirs, dir)
		witnessPubs = append(witnessPubs, pub)
	}
	call := func(ok bool, input []byte, args ...string) []byte {
		t.Helper()
		var out, logs bytes.Buffer
		rc := run(args, bytes.NewReader(input), &out, &logs)
		if (rc == 0) != ok {
			t.Fatalf("rc=%d args=%v log=%s", rc, args, logs.String())
		}
		if !ok && out.Len() > 0 {
			t.Fatal("failure wrote stdout")
		}
		return bytes.TrimSpace(out.Bytes())
	}
	vault := func(ok bool, input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(vaultBin, args...)
		cmd.Stdin = bytes.NewReader(input)
		var out, logs bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &logs
		err := cmd.Run()
		if (err == nil) != ok {
			t.Fatalf("vault %v: %s", args, logs.String())
		}
		return bytes.TrimSpace(out.Bytes())
	}
	raw := call(true, nil, "append", "lab-case", "2026-12-28T21:00:00Z", "brief", "scope recorded")
	chainPath := filepath.Join(root, "case.json")
	if err := os.WriteFile(chainPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	bind := call(true, raw, "bind")
	until := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	signed := vault(true, bind, "sign", vaultKey, "case-lab", "genesis", until)
	pin := string(vault(true, signed, "receipt", "case-lab", vaultPub))
	vault(true, signed, "local", objects, ledger, "case-lab", vaultPub, "init")
	policy := call(true, nil, append([]string{"policy", "lab-case", "case-lab", vaultPub}, witnessPubs...)...)
	policyPath := filepath.Join(root, "policy.json")
	if err := os.WriteFile(policyPath, policy, 0600); err != nil {
		t.Fatal(err)
	}
	policySHA := casewitness.Hash(policy)
	nonce := casewitness.Hash([]byte("nonce-lab"))
	for _, dir := range witnessDirs {
		call(true, nil, "enroll", dir, policyPath, policySHA)
		call(true, nil, "witness", dir, policyPath, policySHA, pin, nonce, chainPath)
	}
	return labAudit{root, vaultBin, objects, ledger, vaultKey, vaultPub, policyPath, policySHA, chainPath, pin, witnessDirs, call}
}

func (l labAudit) auditArgs(vault, pub string, dirs []string) []string {
	args := []string{"audit", l.policyPath, l.policySHA, l.pin, l.pin, l.vaultBin, l.objects, l.ledger, vault, pub, l.chainPath}
	return append(args, dirs...)
}

func TestAuditRequiresPinnedVaultIdentity(t *testing.T) {
	lab := setupLabAudit(t)
	lab.call(true, nil, lab.auditArgs("case-lab", lab.vaultPub, lab.witnessDirs)...)
	lab.call(false, nil, lab.auditArgs("other-lab", lab.vaultPub, lab.witnessDirs)...)
	lab.call(false, nil, lab.auditArgs("case-lab", casewitness.Hash([]byte("other-key")), lab.witnessDirs)...)
}

func TestAuditAcceptsThreeVotesWhenFourthUnavailable(t *testing.T) {
	lab := setupLabAudit(t)
	fourth := lab.witnessDirs[3]
	if err := os.Chmod(fourth, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fourth, 0700) })
	lab.call(true, nil, lab.auditArgs("case-lab", lab.vaultPub, lab.witnessDirs)...)
	if err := os.Chmod(lab.witnessDirs[2], 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lab.witnessDirs[2], 0700) })
	lab.call(false, nil, lab.auditArgs("case-lab", lab.vaultPub, lab.witnessDirs)...)
}
