# Case-chain witnesses · laboratory path

**Laboratory candidate. Production acceptance remains open.** A hash-chained case record can be verified locally, bound to a signed instruction-vault receipt, and recorded by independent lab witnesses. A single operator copy of the chain, vault and receipt cannot silently roll the timeline back while those witnesses retain a later pin. This path does not collect customer telemetry, reconstruct leftover access, or locate an attacker. It cannot promise that every evading attacker will be located.

## Trust boundary

Keep four values outside the operator copy of the case record:

- the case-chain bytes under review
- the vault public key and dedicated vault name
- the independently retained vault receipt
- the four witness directories, each with its own signing seed

Never derive the expected receipt from the vault head on the same request. If the operator copy, the vault and the independent receipt all roll back together, freshness then depends on the witnesses. Local witness directories are a laboratory stand-in. They do not withstand privileged deletion, shared administration or a replaced policy. Production witness hosts, organizational key custody, WORM retention of case bytes and independent review remain open.

The vault stores a canonical bind document, not the case events. The bind names the case, event count, root hash and SHA-256 of the canonical case record. Existing vault signing, receipts, local audit and predecessor checks apply unchanged. See [VAULT.md](VAULT.md).

## Case record

A case record is UTF-8 JSON with protocol `oath-case-v1`, a vault-style case name, a non-empty event list and a root hash. Each event carries `seq`, `at`, `kind`, `detail`, `prev_hash` and `hash`. The first previous hash is 64 zero hex digits. Each event hash is SHA-256 of `seq|at|kind|detail|prev_hash`. The `at`, `kind` and `detail` fields must not contain `|`, so two different events cannot share one hash. Verification fails if a sequence, previous hash, event hash or root hash does not match. An internally consistent rewrite still fails later audit when it disagrees with the independent receipt or a witness pin.

```sh
make build
./bin/intentlock-case append lab-case 2026-12-28T21:00:00Z brief 'scope recorded' < /dev/null
```

`append` reads an existing record on stdin, or starts a new record when stdin is empty. `verify` checks the chain. `bind` emits the vault instruction text for the current tip.

## Laboratory acceptance

Use disposable keys and directories. Keep the receipt in a separate shell variable for the demonstration only.

```bash
set -euo pipefail
umask 077
trial=$(mktemp -d)
mkdir "$trial"/{vault-key,objects,ledger,w0,w1,w2,w3}
vault=./bin/intentlock-vault
case=./bin/intentlock-case
pub=$("$vault" keygen "$trial/vault-key")
w0=$("$vault" keygen "$trial/w0")
w1=$("$vault" keygen "$trial/w1")
w2=$("$vault" keygen "$trial/w2")
w3=$("$vault" keygen "$trial/w3")
until=$(date -u -d '+1 day' +%FT%TZ)
"$case" append lab-case 2026-12-28T21:00:00Z brief 'scope recorded' </dev/null >"$trial/case.json"
"$case" verify <"$trial/case.json"
"$case" bind <"$trial/case.json" | "$vault" sign "$trial/vault-key" case-lab genesis "$until" >"$trial/signed"
pin=$("$vault" receipt case-lab "$pub" <"$trial/signed")
"$vault" local "$trial/objects" "$trial/ledger" case-lab "$pub" init <"$trial/signed"
"$case" policy lab-case case-lab "$pub" "$w0" "$w1" "$w2" "$w3" >"$trial/policy.json"
policy_sha=$(python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read().rstrip(b'\n')).hexdigest())" "$trial/policy.json")
for w in w0 w1 w2 w3; do
  "$case" enroll "$trial/$w" "$trial/policy.json" "$policy_sha"
  "$case" witness "$trial/$w" "$trial/policy.json" "$policy_sha" "$pin" "$(printf '11%.0s' {1..32})" "$trial/case.json"
done
independent=$pin
"$case" audit "$trial/policy.json" "$policy_sha" "$pin" "$independent" "$vault" "$trial/objects" "$trial/ledger" case-lab "$pub" "$trial/case.json" "$trial/w0" "$trial/w1" "$trial/w2" "$trial/w3"
```

Promote the independent receipt only after audit succeeds. For a successor, append events, bind, sign against the current receipt, commit, witness the new pin, then replace the independent receipt. Audit requires the vault name and public key pinned in the policy, four distinct witness directories, and three valid votes. A stale pin, a rewritten event, a truncated chain, a rolled-back vault, a vault outside the policy, a repeated witness store, or a witness that already holds a later pin fails closed.

Witnesses accept the same pin again, or the next epoch only. A shorter pin is a rollback. A different pin at the same epoch is a fork. Three matching witnesses are required. One unavailable or lagging witness does not block audit when three valid votes remain. A witness that already holds a later pin still stops the audit.

## Open production gates

Local directories, a single host and disposable keys do not establish independent administration. Before any production use: separate witness hosts, protect seeds, retain case bytes on WORM storage, measure full-chain audit latency, test privileged deletion and restore, and complete an independent review. Results stay advisory. Human review stays mandatory. This candidate does not change the default launcher.
