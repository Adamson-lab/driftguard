"""Reference AWS adapter (S3 buckets + EC2 security groups) using boto3.
NOT exercised by the offline test-suite: run against a sandbox account first.
Structural recreation (MISSING) is intentionally NOT done via API: it must go through your IaC pipeline."""
from __future__ import annotations
from .base import Provider, ProviderError


def _fmt_rule(proto, lo, hi, cidr):
    if proto in ("-1", -1):
        return f"all:{cidr}"
    port = f"{lo}" if lo == hi else f"{lo}-{hi}"
    return f"{proto}/{port}:{cidr}"


def _parse_rule(s):
    head, cidr = s.split(":", 1)
    if head == "all":
        return "-1", None, None, cidr
    proto, port = head.split("/")
    lo, _, hi = port.partition("-")
    return proto, int(lo), int(hi or lo), cidr


class AwsProvider(Provider):
    cloud = "aws"

    def __init__(self, region="us-east-1", profile=None, log_bucket=None, **_):
        try:
            import boto3
        except ImportError as e:  # pragma: no cover
            raise ProviderError("boto3 not installed: pip install 'driftguard[aws]'") from e
        sess = boto3.Session(profile_name=profile, region_name=region)
        self.s3, self.ec2 = sess.client("s3"), sess.client("ec2")
        self.log_bucket = log_bucket

    # ---- read ----
    def _bucket(self, name):
        from botocore.exceptions import ClientError
        def code(e): return e.response.get("Error", {}).get("Code", "")
        try:
            pab = self.s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            public = not all(pab.values())
        except ClientError as e:
            if code(e) != "NoSuchPublicAccessBlockConfiguration":
                raise
            public = True
        try:
            self.s3.get_bucket_encryption(Bucket=name)
            enc = True
        except ClientError as e:
            if code(e) != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            enc = False
        ver = self.s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
        log = "LoggingEnabled" in self.s3.get_bucket_logging(Bucket=name)
        try:
            tags = {t["Key"]: t["Value"] for t in self.s3.get_bucket_tagging(Bucket=name)["TagSet"]}
        except ClientError as e:
            if code(e) != "NoSuchTagSet":
                raise
            tags = {}
        return {"cloud": "aws", "type": "object_storage", "id": name, "native_type": "aws_s3_bucket",
                "attrs": {"public_access": public, "encryption_enabled": enc, "versioning_enabled": ver,
                          "logging_enabled": log, "tags": tags}}

    def _sg(self, sg):
        rules = []
        for p in sg.get("IpPermissions", []):
            for rng in p.get("IpRanges", []):
                rules.append(_fmt_rule(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"), rng["CidrIp"]))
        tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}
        return {"cloud": "aws", "type": "firewall", "id": sg["GroupName"], "native_type": "aws_security_group",
                "attrs": {"ingress_rules": sorted(rules), "tags": tags}, "_group_id": sg["GroupId"]}

    def list_resources(self):
        try:
            out = [self._bucket(b["Name"]) for b in self.s3.list_buckets()["Buckets"]]
            out += [self._sg(sg) for sg in self.ec2.describe_security_groups()["SecurityGroups"]]
            return out
        except Exception as e:
            raise ProviderError(f"{type(e).__name__}: {e}") from e

    # ---- write ----
    def update(self, rtype, rid, patch):
        try:
            if rtype == "object_storage":
                return self._update_bucket(rid, patch)
            if rtype == "firewall":
                return self._update_sg(rid, patch)
        except ProviderError:
            raise
        except Exception as e:
            raise ProviderError(f"{type(e).__name__}: {e}") from e
        raise ProviderError(f"AWS adapter does not manage type {rtype}")

    def _update_bucket(self, name, patch):
        for attr, val in patch.items():
            if attr == "public_access":
                flag = not val
                self.s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
                    "BlockPublicAcls": flag, "IgnorePublicAcls": flag,
                    "BlockPublicPolicy": flag, "RestrictPublicBuckets": flag})
            elif attr == "encryption_enabled" and val:
                self.s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
            elif attr == "versioning_enabled":
                self.s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={
                    "Status": "Enabled" if val else "Suspended"})
            elif attr == "logging_enabled" and val:
                if not self.log_bucket:
                    raise ProviderError("log_bucket not configured; cannot re-enable access logging")
                self.s3.put_bucket_logging(Bucket=name, BucketLoggingStatus={"LoggingEnabled": {
                    "TargetBucket": self.log_bucket, "TargetPrefix": f"{name}/"}})
            elif attr == "tags":
                cur = {t["Key"]: t["Value"] for t in self._safe_tags(name)}
                cur.update(val)
                self.s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in cur.items()]})
            elif attr == "quarantined":
                pass  # represented by the other attrs in the patch (public access blocked)
            else:
                raise ProviderError(f"unsupported S3 attribute change: {attr}={val}")

    def _safe_tags(self, name):
        try:
            return self.s3.get_bucket_tagging(Bucket=name)["TagSet"]
        except Exception:
            return []

    def _update_sg(self, name, patch):
        cur = next((self._sg(s) for s in self.ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [name]}])["SecurityGroups"]), None)
        if cur is None:
            raise ProviderError(f"security group {name} not found")
        gid = cur["_group_id"]
        if "ingress_rules" in patch:
            have, want = set(cur["attrs"]["ingress_rules"]), set(patch["ingress_rules"])
            def perm(s):
                proto, lo, hi, cidr = _parse_rule(s)
                p = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}]}
                if lo is not None:
                    p["FromPort"], p["ToPort"] = lo, hi
                return p
            if have - want:
                self.ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[perm(s) for s in have - want])
            if want - have:
                self.ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[perm(s) for s in want - have])

    def create(self, resource):
        raise ProviderError("recreate via IaC pipeline (terraform apply), not via drift auto-remediation")
