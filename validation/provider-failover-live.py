"""Test IntentLock failover against private, disposable S3, Azure and B2 replicas."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time
from urllib.error import HTTPError, URLError

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


def load_module(name, filename):
    spec = spec_from_file_location(name, Path(__file__).with_name(filename))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cloud_fixtures = load_module("cloud_fixtures", "cloud-intake-live.py")
codex_fixture = load_module("codex_fixture", "failover-intake-live.py")
fixture = cloud_fixtures.fixture


class S3:
    name = "s3"
    region = "eu-west-2"
    location = region

    def __init__(self):
        # AWS CLI login is the operator credential broker; storage calls use the SDK.
        creds = json.loads(subprocess.check_output(
            ["aws", "configure", "export-credentials", "--format", "process"], timeout=30))
        self.env = {f"INTENTLOCK_HANDOFF_{name}": creds[field] for name, field in (
            ("ACCESS_KEY_ID", "AccessKeyId"), ("SECRET_ACCESS_KEY", "SecretAccessKey"),
            ("SESSION_TOKEN", "SessionToken"),
        )}
        session = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                                aws_session_token=creds["SessionToken"], region_name=self.region)
        self.owner = session.client("sts").get_caller_identity()["Account"]
        self.client = session.client("s3", config=Config(
            connect_timeout=12, read_timeout=20, retries={"total_max_attempts": 1},
            s3={"addressing_style": "path"}))
        self.bucket = "intentlock-handoff-" + secrets.token_hex(9)
        self.scope = {"Bucket": self.bucket, "ExpectedBucketOwner": self.owner}

    def create(self):
        self.client.create_bucket(Bucket=self.bucket, CreateBucketConfiguration={"LocationConstraint": self.region},
                                  ObjectLockEnabledForBucket=True, ObjectOwnership="BucketOwnerEnforced")
        self.client.put_public_access_block(**self.scope, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        })

    def put(self, key, archive, mode, deadline):
        return self.client.put_object(**self.scope, Key=key, Body=archive.read_bytes(), ServerSideEncryption="AES256",
                                      ChecksumAlgorithm="SHA256", ObjectLockMode=mode,
                                      ObjectLockRetainUntilDate=deadline)["VersionId"]

    def latest(self, key):
        return self.client.head_object(**self.scope, Key=key)["VersionId"]

    def delete(self, key, version):
        self.client.delete_object(**self.scope, Key=key, VersionId=version)

    def early_delete(self, key, version):
        try:
            self.delete(key, version)
        except ClientError as error:
            if error.response["Error"]["Code"] == "AccessDenied":
                return
            raise
        raise RuntimeError("S3 accepted early Compliance version deletion")

    def cleanup(self, key):
        listing = self.client.list_object_versions(**self.scope)
        versions = listing.get("Versions", []) + listing.get("DeleteMarkers", [])
        assert not listing["IsTruncated"] and all(item["Key"] == key for item in versions)
        for item in versions:
            self.delete(key, item["VersionId"])
        listing = self.client.list_object_versions(**self.scope)
        assert not listing.get("Versions") and not listing.get("DeleteMarkers")
        self.client.delete_bucket(**self.scope)
        try:
            self.client.head_bucket(**self.scope)
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                return
            raise
        raise RuntimeError("temporary S3 bucket remains visible")


def b2_credentials(path):
    allowed = {"INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY", "INTENTLOCK_B2_REGION"}
    values = {}
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077 or meta.st_size > 4096:
            raise RuntimeError("B2 credential file must be private and owned by the operator")
        for line in stream:
            match = re.fullmatch(r"\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*?)\s*", line)
            if match and match[1] in allowed:
                value = match[2]
                if value[:1] in {"'", '"'} and value[-1:] == value[:1]:
                    value = value[1:-1]
                if match[1] in values or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", value):
                    raise RuntimeError("invalid B2 credential file")
                values[match[1]] = value
    if not allowed.difference({"INTENTLOCK_B2_REGION"}).issubset(values):
        raise RuntimeError("B2 credential file is missing required names")
    return values


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, timeout=15)


def put_fixture(cloud, key, archive, mode, lock):
    # Retrying an isolated synthetic fixture can leave extra pinned versions.
    # Cleanup enumerates every version under the single fixture key.
    for attempt in range(3):
        try:
            return cloud.put(key, archive, mode, lock)
        except (URLError, TimeoutError) as error:
            if cloud.name != "b2" or isinstance(error, HTTPError) or attempt == 2:
                raise
            print(f"B2 fixture transport interrupted; retrying upload ({attempt + 1}/2)", flush=True)


def cleanup_fixture(cloud, key):
    for attempt in range(3):
        try:
            cloud.cleanup(key)
            return
        except RuntimeError as error:
            # A prior ARM deletion may have succeeded before its absence check
            # lost the connection. The next version listing confirms absence.
            if cloud.name == "azure" and str(error) == "Azure GET returned HTTP 404, ContainerNotFound":
                return
            raise
        except (URLError, TimeoutError) as error:
            if isinstance(error, HTTPError) or attempt == 2:
                raise
            time.sleep(2)


def approved_cases(directory, prepared, providers, versions, wrong, lock, transport_env, driver):
    _, reader, _, _, digest, archive, _ = prepared
    retain = fixture.utc(lock - timedelta(seconds=5))
    by_name = {cloud.name: cloud for cloud in providers}

    def replica(provider, version):
        cloud = by_name[provider]
        scope = dict(provider=provider, location=cloud.location, bucket=cloud.bucket)
        if provider == "s3":
            scope["owner"] = cloud.owner
        return dict(scope, version=version)

    # A separate production reader invocation verifies the bytes and provider
    # retention before the fixture verifier signs any positive plan.
    for provider, version in versions.items():
        cloud = by_name[provider]
        if provider == "s3":
            coords = (cloud.region, cloud.bucket, cloud.owner)
        else:
            coords = (provider, cloud.location, cloud.bucket)
        fetched = subprocess.run([reader, *coords, version, digest, retain],
                                 env={"LANG": "C", **cloud.env}, capture_output=True, timeout=30)
        assert fetched.returncode == 0 and fetched.stdout == archive.read_bytes(), provider
        print(f"{provider}: independent exact-version read verified", flush=True)

    cases = [
        ("s3-outage", ("s3", "azure", "b2"), ("s3",), "azure", "", ["azure"]),
        ("azure-outage", ("azure", "b2", "s3"), ("azure",), "b2", "", ["b2", "b2:retention"]),
        ("b2-outage", ("b2", "s3", "azure"), ("b2",), "s3", "", ["s3"]),
        ("all-outage", ("s3", "azure", "b2"), ("s3", "azure", "b2"), "", "unavailable", []),
        ("changed-live-copy", ("s3", "azure", "b2"), ("s3",), "", "copy", ["azure"]),
        ("invalid-verifier", ("s3", "azure", "b2"), (), "", "approval", []),
    ]
    signers = ("publisher", "verifier")
    try:
        for signer in signers:
            private = directory / f"{signer}.key"
            openssl("genpkey", "-algorithm", "ED25519", "-out", private)
            openssl("pkey", "-in", private, "-pubout", "-out", directory / f"{signer}.pem")
        for name, order, faults, selected, want_error, live_calls in cases:
            case = directory / name
            case.mkdir()
            plan = case / "plan.json"
            plan.write_text(json.dumps(dict(
                schema="intentlock.handoff.failover.v1", sha256=digest, retain_through=retain, expires_at=retain,
                replicas=[replica(provider, wrong["azure"] if name == "changed-live-copy" and provider == "azure"
                                  else versions[provider]) for provider in order],
            )))
            for signer in signers:
                openssl("pkeyutl", "-sign", "-rawin", "-inkey", directory / f"{signer}.key",
                        "-in", plan, "-out", case / f"{signer}.sig")
            if name == "invalid-verifier":
                (case / "verifier.sig").write_bytes((case / "publisher.sig").read_bytes())
            (case / "case.json").write_text(json.dumps(dict(
                args=[digest, retain, str(plan), *(str(directory / f"{role}.pem") for role in signers),
                      *(str(case / f"{role}.sig") for role in signers)], outages=faults, selected=selected,
                want_error=want_error, remote_calls=live_calls,
            )))
    finally:
        for signer in signers:
            (directory / f"{signer}.key").unlink(missing_ok=True)

    for name, _, _, selected, _, _ in cases:
        case = directory / name
        result = subprocess.run([driver, "-test.run", "^TestLiveProviderFailover$", "-test.v", "-test.timeout=35s"],
                                env={**transport_env, "INTENTLOCK_LIVE_PROVIDER_CASE": str(case)},
                                capture_output=True, timeout=40)
        print(name, result.stdout.decode(), flush=True)
        result.check_returncode()
        if selected:
            assert (case / "fallback.ils").is_file()
    (directory / "provider-checks-passed").touch()


def run_codex_cases(directory, digest, variables, names=("s3-outage", "azure-outage", "b2-outage"), complete=True):
    # All retrievals finish before starting Codex, which consumes only local imports.
    for name in names:
        case = directory / name
        workflow = case / "codex-workflow"
        workflow.mkdir()
        for filename in ("intentlock", "intentlock-eval", "intentlock-mcp", "producer", "denied-producer"):
            shutil.copy2(directory / filename, workflow / filename)
        shutil.copy2(case / "fallback.ils", workflow / "fallback.ils")
        consume_env = {k: os.environ[k] for k in ("PATH", "HOME")}
        consume_env.update(variables)
        subprocess.run(["python3", Path(codex_fixture.__file__).resolve(), workflow, "--consume", digest],
                       env=consume_env, check=True, timeout=150)
        print(f"{name}: live Codex accepted the verified fallback", flush=True)
    if complete:
        (directory / "codex-checks-passed").touch()


@contextmanager
def staged_by_monitor(reader, base, base_sha, target, case, env):
    state = case / "monitor-state"
    state.mkdir(mode=0o700)
    proposal = state / f"{base_sha}-{target}.repair.json"
    event_path = case / "monitor.jsonl"
    with event_path.open("w") as events, (case / "monitor.err").open("w") as errors:
        monitor = subprocess.Popen([reader, "monitor", *base, base_sha, state, "15s"],
                                   env=env, stdout=events, stderr=errors)
        try:
            until = time.monotonic() + 85
            while not proposal.is_file():
                if monitor.poll() is not None or time.monotonic() >= until:
                    states = [line for line in event_path.read_text().splitlines() if target in line]
                    raise RuntimeError(f"{target}: monitor did not stage repair: {states[-4:]}")
                time.sleep(0.2)
            assert sorted(path.suffix for path in state.iterdir()) == [".attempt", ".json"]
            yield proposal
            assert monitor.poll() is None
        finally:
            if monitor.poll() is None:
                monitor.terminate()
            try:
                monitor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                monitor.kill()
                monitor.wait()
                raise
    states = [json.loads(line) for line in event_path.read_text().splitlines()]
    missing = [event for event in states if event["provider"] == target and event["state"] == "missing"]
    assert len(missing) >= 2 and any(event.get("proposal") == proposal.name for event in states)
    assert sorted(path.suffix for path in state.iterdir()) == [".attempt", ".json"]


def retire_seed(cloud, key, version):
    if cloud.name == "azure":
        cloud.request("DELETE", 202, key, {"versionid": version})
    elif cloud.name == "s3":
        cloud.delete(key, version)
    else:
        cloud.s3("delete-object", "--key", key, "--version-id", version)


def repair_cases(directory, providers, prepared, versions, changed_archive, lock, read_env, driver, retired=None):
    _, reader, _, _, digest, archive, variables = prepared
    by_name = {cloud.name: cloud for cloud in providers}
    retain = fixture.utc(lock - timedelta(seconds=5))
    replicas = []
    for provider in ("s3", "azure", "b2"):
        cloud = by_name[provider]
        pin = dict(provider=provider, location=cloud.location, bucket=cloud.bucket)
        if provider == "s3":
            pin["owner"] = cloud.owner
        replicas.append(dict(pin, version=versions[provider]))
    signers = ("publisher", "verifier")
    private = {role: directory / f"{role}.key" for role in signers}
    public = {role: directory / f"{role}.pem" for role in signers}
    writer_names = {
        "s3": {"INTENTLOCK_HANDOFF_" + field: "INTENTLOCK_REPAIR_AWS_" + field
               for field in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN")},
        "azure": {"INTENTLOCK_AZURE_STORAGE_TOKEN": "INTENTLOCK_REPAIR_AZURE_STORAGE_TOKEN"},
        "b2": {f"INTENTLOCK_B2_{field}": f"INTENTLOCK_REPAIR_B2_{field}" for field in ("KEY_ID", "APPLICATION_KEY")},
    }

    def sign(path, role):
        signature = path.with_name(path.stem + "-" + role + ".sig")
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", private[role], "-in", path, "-out", signature)
        return str(signature)

    def invoke(args, env, audit):
        result = subprocess.run([reader, *args], env=env, capture_output=True, timeout=70)
        audit.write_bytes(result.stderr)
        return result

    def signed_plan(path, pins):
        path.write_text(json.dumps(dict(schema="intentlock.handoff.failover.v1", sha256=digest,
                                        retain_through=retain, expires_at=retain, replicas=pins)))
        return [digest, retain, str(path), *(str(public[role]) for role in signers),
                *(sign(path, role) for role in signers)], sha256(path.read_bytes()).hexdigest()

    try:
        for role in signers:
            openssl("genpkey", "-algorithm", "ED25519", "-out", private[role])
            openssl("pkey", "-in", private[role], "-pubout", "-out", public[role])
        base, base_sha = signed_plan(directory / "repair-base.json", replicas)
        pending = directory / "approval-pending"
        pending.mkdir()
        if not retired:
            (pending / "case.json").write_text(json.dumps(dict(
                args=base, outages=["s3"], selected="azure", want_error="", remote_calls=["azure"],
            )))
            subprocess.run([driver, "-test.run", "^TestLiveProviderFailover$", "-test.v", "-test.timeout=35s"],
                           env={**read_env, "INTENTLOCK_LIVE_PROVIDER_CASE": str(pending)}, check=True, timeout=40)
        for target in ("s3", "azure", "b2"):
            case = directory / f"{target}-repaired"
            case.mkdir()
            source = "azure" if target == "s3" else "s3"
            cloud = by_name[target]
            writer = {new: cloud.env[old] for old, new in writer_names[target].items()}
            if retired:
                old = next(pin for pin in replicas if pin["provider"] == target)
                pins = [dict(old, version=retired[target]), *(pin for pin in replicas if pin != old)]
                base, base_sha = signed_plan(case / "missing-base.json", pins)
                proposal_context = staged_by_monitor(reader, base, base_sha, target, case, {**read_env, **writer})
            else:
                result = invoke(["repair", *base, base_sha, source, target], {**read_env, **writer}, case / "repair.log")
                if result.returncode:
                    raise RuntimeError(f"{target} repair failed: {result.stderr.decode().strip()}")
                proposal = case / "proposal.json"
                proposal.write_bytes(result.stdout)
                proposal_context = nullcontext(proposal)
            with proposal_context as proposal:
                if retired:
                    # Sign a copy outside the monitor's exclusively owned state.
                    reviewed = case / "proposal.json"
                    shutil.copyfile(proposal, reviewed)
                    proposal = reviewed
                record = json.loads(proposal.read_bytes())
                replica = record["replica"]
                assert record["base_plan_sha256"] == base_sha
                assert replica["provider"] == target and replica["version"] != versions[target]
                if retired:
                    assert replica["version"] != retired[target]
                candidate = replica["version"]
                # Rotate current again. Failback can use only the approved repaired pin.
                mode = "Locked" if target == "azure" else "COMPLIANCE"
                newer = put_fixture(cloud, f"intentlock/snapshots/{digest}.ils", changed_archive, mode, lock)
                assert newer != candidate and cloud.latest(f"intentlock/snapshots/{digest}.ils") == newer
                pub = sign(proposal, "publisher")
                failback = ["failback", *base, base_sha, str(proposal), pub]
                refused = invoke([*failback, pub], read_env, case / "refused.log")
                assert refused.returncode != 0 and not refused.stdout and b"unapproved handoff repair" in refused.stderr
                if target == "s3":
                    if retired:
                        fallback = invoke(["failover", *base], read_env, pending / "failover.log")
                        assert fallback.returncode == 0 and fallback.stdout == archive.read_bytes(), fallback.stderr
                        assert b"handoff s3 missing" in fallback.stderr and b"handoff azure verified" in fallback.stderr
                        (pending / "fallback.ils").write_bytes(fallback.stdout)
                    run_codex_cases(directory, digest, variables, ("approval-pending",), complete=False)
                assert cloud.latest(f"intentlock/snapshots/{digest}.ils") == newer
            # Independently read the exact repaired version before the verifier signs.
            coords = ((cloud.region, cloud.bucket, cloud.owner) if target == "s3"
                      else (target, cloud.location, cloud.bucket))
            verified = invoke([*coords, candidate, digest, retain], cloud.env, case / "independent-read.log")
            assert verified.returncode == 0 and verified.stdout == archive.read_bytes()
            cloud.early_delete(f"intentlock/snapshots/{digest}.ils", candidate)
            approved = invoke([*failback, sign(proposal, "verifier")], read_env, case / "failback.log")
            assert approved.returncode == 0 and approved.stdout == archive.read_bytes(), approved.stderr
            assert f"handoff {target} verified".encode() in approved.stderr
            (case / "fallback.ils").write_bytes(approved.stdout)
            print(f"{target}: repaired, rejected publisher-only approval, independently verified and selected", flush=True)
    finally:
        for path in private.values():
            path.unlink(missing_ok=True)
    (directory / "provider-checks-passed").touch()
    run_codex_cases(directory, digest, variables, ("s3-repaired", "azure-repaired", "b2-repaired"))


def exercise(directory, providers, prepared, driver, repair=False, monitor=False):
    _, _, _, _, digest, archive, _ = prepared
    key = f"intentlock/snapshots/{digest}.ils"
    newer = directory / "different.ils"
    original = archive.read_bytes()
    newer.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    credential_env = {"LANG": "C", **{name: value for cloud in providers for name, value in cloud.env.items()}}
    created = []
    lock = None
    (directory / "cleanup-scope.json").write_text(json.dumps(
        {cloud.name: {"region": cloud.region, "location": cloud.location, "bucket": cloud.bucket, "key": key}
         for cloud in providers}, indent=2))
    try:
        for cloud in providers:
            cloud.create()
            created.append(cloud)
        lock = (datetime.now(timezone.utc) + timedelta(minutes=6 if monitor else 5)).replace(microsecond=0)
        (directory / "retain-until").write_text(fixture.utc(lock) + "\n")
        versions, wrong, retired, seed_expiry = {}, {}, {}, {}
        for cloud in providers:
            mode = "Locked" if cloud.name == "azure" else "COMPLIANCE"
            if monitor:
                expiry = (datetime.now(timezone.utc) + timedelta(seconds=70)).replace(microsecond=0)
                retired[cloud.name] = put_fixture(cloud, key, archive, mode, expiry)
                seed_expiry[cloud.name] = expiry
            versions[cloud.name] = put_fixture(cloud, key, archive, mode, lock)
            if not repair:
                wrong[cloud.name] = put_fixture(cloud, key, newer, mode, lock)
                assert versions[cloud.name] != wrong[cloud.name] and cloud.latest(key) == wrong[cloud.name]
                cloud.early_delete(key, versions[cloud.name])
        print(f"Version-pinned fixtures are retained through {fixture.utc(lock)}.", flush=True)
        if repair:
            if monitor:
                for cloud in providers:
                    while (remaining := (seed_expiry[cloud.name] - datetime.now(timezone.utc)).total_seconds()) >= -1:
                        time.sleep(min(remaining + 2, 10))
                    retire_seed(cloud, key, retired[cloud.name])
                    print(f"{cloud.name}: removed the expired test version by exact ID; approved source remains locked",
                          flush=True)
            repair_cases(directory, providers, prepared, versions, newer, lock, credential_env, driver,
                         retired=retired if monitor else None)
        else:
            approved_cases(directory, prepared, providers, versions, wrong, lock, credential_env, driver)
            run_codex_cases(directory, digest, prepared[-1])
        (directory / "checks-passed").touch()
    except Exception as error:
        print(f"Provider acceptance stopped: {error}", flush=True)
        raise
    finally:
        if lock:
            while (remaining := (lock - datetime.now(timezone.utc)).total_seconds()) >= -1:
                time.sleep(min(remaining + 2, 15))
        failures = []
        for cloud in reversed(created):
            try:
                cleanup_fixture(cloud, key)
                (directory / f"{cloud.name}-removed").touch()
                print(f"{cloud.name}: fixture versions and storage container removed", flush=True)
            except Exception as error:
                failures.append(f"{cloud.name}: {error}")
        if failures:
            raise RuntimeError("cleanup incomplete: " + ", ".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--azure-scope", type=Path, required=True)
    parser.add_argument("--b2-env-file", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--repair", action="store_true", help="exercise repair and independently approved failback")
    mode.add_argument("--monitor", action="store_true", help="exercise automatic repair of expired, deleted test versions")
    args = parser.parse_args()
    if not __debug__:
        parser.error("acceptance requires Python assertions")
    os.umask(0o077)
    directory = args.output.resolve()
    if directory.is_relative_to(fixture.ROOT):
        parser.error("choose a private directory outside the checkout")
    directory.mkdir()
    # Prepare the binaries and fixture before opening the retention window.
    prepared = fixture.prepare(directory)
    driver = directory / "live-provider-test"
    subprocess.run(["go", "test", "-c", "-o", driver, "./cmd/intentlock-handoff"], check=True,
                   cwd=fixture.ROOT, timeout=90)
    b2_env = b2_credentials(args.b2_env_file)
    try:
        os.environ.update(b2_env)
        b2 = cloud_fixtures.B2(directory)
    finally:
        for name in b2_env:
            os.environ.pop(name, None)
    azure = cloud_fixtures.Azure(json.loads(args.azure_scope.read_text()))
    exercise(directory, [azure, S3(), b2], prepared, driver,
             repair=args.repair or args.monitor, monitor=args.monitor)


if __name__ == "__main__":
    main()
