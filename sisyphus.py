#!/usr/bin/env python3
"""
Read-only AWS alternate server-access review.

Read-only CloudShell assessment of who can access EC2 servers outside Arcon via:
  - AWS console / EC2 launch
  - SSM Session Manager and Run Command
  - EC2 Instance Connect and EC2 Serial Console
  - direct SSH/RDP exposure and key/password retrieval
  - instance reconfiguration and volume/snapshot access
  - ECS Exec and EKS Kubernetes API

The script evaluates identity-based IAM policy entitlements and reports observed
activity. It does not modify AWS, and it does not treat Arcon as an AWS identity
provider because Arcon activity is outside AWS IAM visibility.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import fnmatch
import gzip
import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

VERSION = "1.3"
DEFAULT_MGMT_ACCOUNT = os.environ.get("MGMT_ACCOUNT_ID", "")
DEFAULT_PROD_ACCOUNT = os.environ.get("PROD_ACCOUNT_ID", "")
DEFAULT_REGIONS = os.environ.get("AWS_REVIEW_REGIONS", "ap-south-1,ap-south-2")
DEFAULT_IDC_REGION = os.environ.get("IDC_REGION", "ap-south-1")
DEFAULT_ARCON_ROSTER = os.environ.get("ARCON_ROSTER", "")
DEFAULT_SOURCE_IPS = os.environ.get("SOURCE_IPS", "")
DEFAULT_INCLUDE_CLOUDTRAIL = os.environ.get("INCLUDE_CLOUDTRAIL", "false").lower() in ("1", "true", "yes")
DEFAULT_PROD_ROLE = os.environ.get("PROD_ROLE_NAME", "OrganizationAccountAccessRole")
REDACTED = "<redacted>"

CAPABILITIES = [
    ("launch", "Launch EC2", ["ec2:RunInstances", "ec2:CreateFleet", "ec2:RequestSpotInstances", "ec2:RunScheduledInstances"]),
    ("ssm_shell", "SSM shell", ["ssm:StartSession", "ssm:ResumeSession"]),
    ("ssm_run", "SSM run command", ["ssm:SendCommand", "ssm:StartAutomationExecution", "ssm:CreateAssociation"]),
    ("eic", "EC2 Instance Connect", ["ec2-instance-connect:SendSSHPublicKey", "ec2-instance-connect:OpenTunnel"]),
    ("serial", "EC2 serial console", ["ec2-instance-connect:SendSerialConsoleSSHPublicKey"]),
    ("password", "Windows password retrieval", ["ec2:GetPasswordData"]),
    ("reconfig", "Instance reconfiguration", [
        "ec2:ModifyInstanceAttribute", "ec2:ReplaceIamInstanceProfileAssociation",
        "ec2:AssociateIamInstanceProfile", "ec2:StopInstances", "ec2:StartInstances",
        "ec2:ModifyInstanceMetadataOptions",
    ]),
    ("disk", "Volume/snapshot data access", [
        "ec2:CreateSnapshot", "ec2:ModifySnapshotAttribute", "ec2:CopySnapshot",
        "ec2:AttachVolume", "ec2:DetachVolume",
    ]),
    ("output", "Console output/screenshot", ["ec2:GetConsoleOutput", "ec2:GetConsoleScreenshot"]),
    ("keys", "Key-pair control", ["ec2:CreateKeyPair", "ec2:ImportKeyPair", "ec2:DeleteKeyPair"]),
    ("iam_passrole", "Attach IAM role at launch", ["iam:PassRole"]),
    ("ecs_exec", "ECS Exec", ["ecs:ExecuteCommand"]),
    ("eks_api", "EKS Kubernetes API", ["eks:AccessKubernetesApi"]),
]
CAP_LABEL = {k: label for k, label, _ in CAPABILITIES}
CAP_ACTIONS = {k: actions for k, _, actions in CAPABILITIES}

CLOUDTRAIL_EVENTS = [
    "RunInstances", "StartInstances", "StopInstances", "RebootInstances",
    "ModifyInstanceAttribute", "ReplaceIamInstanceProfileAssociation",
    "CreateKeyPair", "ImportKeyPair", "GetPasswordData", "GetConsoleScreenshot",
    "SendSSHPublicKey", "SendSerialConsoleSSHPublicKey",
    "StartSession", "SendCommand", "StartAutomationExecution", "CreateAssociation",
    "ExecuteCommand", "ConsoleLogin",
]


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value)[:120]


def json_load(value, default=None):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        try:
            return json.loads(urllib.parse.unquote(value))
        except Exception:
            return default


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


class AwsClient:
    def __init__(self, label: str, errors: list, commands: list, profile: str | None = None,
                 credentials: dict | None = None):
        self.label = label
        self.errors = errors
        self.commands = commands
        self.profile = profile
        self.credentials = credentials
        self.env = os.environ.copy()
        self.env["AWS_PAGER"] = ""
        if profile:
            # An explicit profile must not be silently overridden by CloudShell/container credentials.
            for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
                        "AWS_SECURITY_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
                        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                        "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE"):
                self.env.pop(key, None)
        if credentials:
            self.env.pop("AWS_PROFILE", None)
            self.env.pop("AWS_DEFAULT_PROFILE", None)
            self.env["AWS_ACCESS_KEY_ID"] = credentials["AccessKeyId"]
            self.env["AWS_SECRET_ACCESS_KEY"] = credentials["SecretAccessKey"]
            self.env["AWS_SESSION_TOKEN"] = credentials["SessionToken"]

    def call(self, args: list[str], region: str | None = None, allow_fail: bool = False,
             timeout: int = 240, attempts: int = 2):
        cmd = ["aws"]
        if self.profile:
            cmd += ["--profile", self.profile]
        if region:
            cmd += ["--region", region]
        cmd += args + ["--output", "json", "--no-cli-pager"]
        display = " ".join(cmd)
        self.commands.append({"account": self.label, "command": display, "time": utcnow()})
        last_error = ""
        for attempt in range(attempts):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, env=self.env, timeout=timeout)
            except Exception as exc:
                last_error = str(exc)
                break
            if proc.returncode == 0:
                try:
                    return json.loads(proc.stdout) if proc.stdout.strip() else {}
                except json.JSONDecodeError:
                    return {"_raw": proc.stdout}
            last_error = (proc.stderr or proc.stdout or "unknown AWS CLI error").strip()
            if "Throttl" in last_error or "Rate exceeded" in last_error:
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        if allow_fail:
            self.errors.append({"account": self.label, "region": region or "", "command": display,
                                "error": last_error[-1200:]})
            return None
        raise RuntimeError(f"AWS command failed ({self.label}): {' '.join(args)}\n{last_error[-1600:]}")

    def text(self, args: list[str], region: str | None = None, allow_fail: bool = False) -> str | None:
        cmd = ["aws"]
        if self.profile:
            cmd += ["--profile", self.profile]
        if region:
            cmd += ["--region", region]
        cmd += args + ["--no-cli-pager"]
        self.commands.append({"account": self.label, "command": " ".join(cmd), "time": utcnow()})
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, env=self.env, timeout=240)
            if proc.returncode == 0:
                return proc.stdout
            error = (proc.stderr or proc.stdout or "unknown AWS CLI error").strip()
        except Exception as exc:
            error = str(exc)
        if allow_fail:
            self.errors.append({"account": self.label, "region": region or "", "command": " ".join(cmd),
                                "error": error[-1200:]})
            return None
        raise RuntimeError(error)


def parse_accounts(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


def save_call(client: AwsClient, raw: Path, filename: str, args: list[str], region: str | None = None):
    result = client.call(args, region=region, allow_fail=True)
    write_json(raw / filename, result if result is not None else {"_error": "collection failed"})
    return result


def decode_policy(value):
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    for candidate in (value, urllib.parse.unquote(value)):
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return None


def request_account_credentials(mgmt: AwsClient, role_arn: str, errors: list) -> dict:
    error_count = len(mgmt.errors)
    response = mgmt.call([
        "sts", "assume-role",
        "--role-arn", role_arn,
        "--role-session-name", "ia-server-access-review",
    ], allow_fail=True)
    if not response or "Credentials" not in response:
        detail = ""
        if len(mgmt.errors) > error_count:
            detail = mgmt.errors[-1].get("error", "")
        raise RuntimeError(
            f"Unable to assume Prod role {role_arn}. "
            f"AWS said: {detail or 'no additional error detail returned'}. "
            "The caller needs sts:AssumeRole and the target role trust must allow it. "
            "Alternatively use --management-profile and --prod-profile with two working read-only profiles."
        )
    return response["Credentials"]


def collect_management(mgmt: AwsClient, raw: Path, prod_account: str, mgmt_account: str,
                       idc_region: str, regions: list[str], errors: list) -> dict:
    data = {"identity": mgmt.call(["sts", "get-caller-identity"], allow_fail=True)}
    if not data["identity"]:
        raise RuntimeError("Unable to resolve the management caller identity.")
    actual_mgmt = data["identity"].get("Account")
    if mgmt_account and actual_mgmt != mgmt_account:
        raise RuntimeError(
            f"Management profile resolves to account {actual_mgmt}, expected {mgmt_account}. "
            "Run from the management account or correct --management-profile before collecting evidence."
        )

    data["organization"] = save_call(mgmt, raw, "organizations_organization.json",
                                     ["organizations", "describe-organization"])
    data["accounts"] = save_call(mgmt, raw, "organizations_accounts.json",
                                 ["organizations", "list-accounts"]) or {}
    data["scp_policies"] = save_call(mgmt, raw, "organizations_scp_policies.json",
                                     ["organizations", "list-policies", "--filter", "SERVICE_CONTROL_POLICY"]) or {}

    # Identity Center is regional. Try the supplied region, then common home regions.
    candidates = []
    for region in [idc_region, "ap-south-1", "us-east-1"]:
        if region and region not in candidates:
            candidates.append(region)
    instances = None
    used_region = None
    for region in candidates:
        response = mgmt.call(["sso-admin", "list-instances"], region=region, allow_fail=True)
        if response and response.get("Instances"):
            instances = response["Instances"]
            used_region = region
            write_json(raw / f"identity_center_instances_{region}.json", response)
            break
    data["idc"] = None
    if not instances:
        errors.append({"account": "management", "region": idc_region, "command": "sso-admin list-instances",
                       "error": "No IAM Identity Center instance found or permission denied."})
        return data

    instance = next((x for x in instances if x.get("OwnerAccountId") == actual_mgmt), instances[0])
    instance_arn = instance["InstanceArn"]
    identity_store_id = instance["IdentityStoreId"]
    data["idc"] = {
        "instance": instance, "instance_region": used_region,
        "users": [], "groups": [], "group_memberships": [], "permission_sets": [],
        "assignments": [],
    }
    users = mgmt.call(["identitystore", "list-users", "--identity-store-id", identity_store_id],
                      region=used_region, allow_fail=True) or {}
    groups = mgmt.call(["identitystore", "list-groups", "--identity-store-id", identity_store_id],
                       region=used_region, allow_fail=True) or {}
    data["idc"]["users"] = users.get("Users", [])
    data["idc"]["groups"] = groups.get("Groups", [])
    write_json(raw / "identity_center_users.json", users)
    write_json(raw / "identity_center_groups.json", groups)

    # Membership by member is straightforward and avoids assuming undocumented group-list semantics.
    memberships = []
    for user in data["idc"]["users"]:
        response = mgmt.call([
            "identitystore", "list-group-memberships-for-member",
            "--identity-store-id", identity_store_id, "--member-id", f"UserId={user['UserId']}",
        ], region=used_region, allow_fail=True) or {}
        for membership in response.get("GroupMemberships", []):
            memberships.append({"UserId": user["UserId"], "GroupId": membership.get("GroupId")})
    data["idc"]["group_memberships"] = memberships
    write_json(raw / "identity_center_group_memberships.json", memberships)

    ps_response = mgmt.call(["sso-admin", "list-permission-sets", "--instance-arn", instance_arn],
                            region=used_region, allow_fail=True) or {}
    permission_sets = []
    for arn in ps_response.get("PermissionSets", []):
        detail = mgmt.call(["sso-admin", "describe-permission-set", "--instance-arn", instance_arn,
                            "--permission-set-arn", arn], region=used_region, allow_fail=True) or {}
        ps = detail.get("PermissionSet", {})
        ps["Arn"] = arn
        permission_sets.append(ps)
    data["idc"]["permission_sets"] = permission_sets
    write_json(raw / "identity_center_permission_sets.json", permission_sets)

    assignments = []
    for account in [mgmt_account, prod_account]:
        for ps in permission_sets:
            response = mgmt.call([
                "sso-admin", "list-account-assignments", "--instance-arn", instance_arn,
                "--account-id", account, "--permission-set-arn", ps["Arn"],
            ], region=used_region, allow_fail=True) or {}
            for item in response.get("AccountAssignments", []):
                item["PermissionSetName"] = ps.get("Name", "")
                item["AccountId"] = account
                assignments.append(item)
    data["idc"]["assignments"] = assignments
    write_json(raw / "identity_center_assignments.json", assignments)
    return data


def collect_credential_report(client: AwsClient, raw: Path, errors: list) -> list[dict]:
    client.call(["iam", "generate-credential-report"], allow_fail=True)
    content = None
    for _ in range(30):
        response = client.call(["iam", "get-credential-report"], allow_fail=True)
        if response and response.get("State") == "COMPLETE" and response.get("Content"):
            content = response["Content"]
            break
        time.sleep(2)
    if not content:
        errors.append({"account": client.label, "region": "", "command": "iam get-credential-report",
                       "error": "Credential report unavailable; IAM console-login status will be unknown."})
        return []
    try:
        text = base64.b64decode(content).decode("utf-8")
        path = raw / "iam_credential_report.csv"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return list(csv.DictReader(text.splitlines()))
    except Exception as exc:
        errors.append({"account": client.label, "region": "", "command": "decode-credential-report",
                       "error": str(exc)})
        return []


def collect_containers(client: AwsClient, raw: Path, region: str, errors: list) -> dict:
    out = {"ecs": [], "eks": []}
    ecs_clusters = client.call(["ecs", "list-clusters"], region=region, allow_fail=True) or {}
    for arn in ecs_clusters.get("clusterArns", []):
        cluster_detail = client.call(["ecs", "describe-clusters", "--clusters", arn],
                                     region=region, allow_fail=True) or {}
        clusters = cluster_detail.get("clusters", [])
        if not clusters:
            continue
        cluster_name = clusters[0].get("clusterName", arn)
        services_resp = client.call(["ecs", "list-services", "--cluster", arn],
                                    region=region, allow_fail=True) or {}
        service_arns = services_resp.get("serviceArns", [])
        for i in range(0, len(service_arns), 10):
            detail = client.call(["ecs", "describe-services", "--cluster", arn,
                                  "--services", *service_arns[i:i + 10]],
                                 region=region, allow_fail=True) or {}
            for svc in detail.get("services", []):
                out["ecs"].append({
                    "Region": region,
                    "Cluster": cluster_name,
                    "Service": svc.get("serviceName"),
                    "Status": svc.get("status"),
                    "EnableExecuteCommand": bool(svc.get("enableExecuteCommand")),
                    "DesiredCount": svc.get("desiredCount"),
                    "LaunchType": svc.get("launchType"),
                })

    eks_clusters = client.call(["eks", "list-clusters"], region=region, allow_fail=True) or {}
    for name in eks_clusters.get("clusters", []):
        cluster = client.call(["eks", "describe-cluster", "--name", name],
                              region=region, allow_fail=True) or {}
        item = {"Region": region, "Cluster": name,
                "Version": cluster.get("cluster", {}).get("version"),
                "EndpointPublicAccess": cluster.get("cluster", {}).get("resourcesVpcConfig", {}).get("endpointPublicAccess"),
                "AccessEntries": []}
        entries = client.call(["eks", "list-access-entries", "--cluster-name", name],
                              region=region, allow_fail=True) or {}
        for principal in entries.get("accessEntries", []):
            detail = client.call(["eks", "describe-access-entry", "--cluster-name", name,
                                  "--principal-arn", principal], region=region, allow_fail=True) or {}
            policies = client.call(["eks", "list-associated-access-policies", "--cluster-name", name,
                                    "--principal-arn", principal], region=region, allow_fail=True) or {}
            item["AccessEntries"].append({
                "PrincipalArn": principal,
                "Entry": detail.get("accessEntry", {}),
                "AccessPolicies": policies.get("associatedAccessPolicies", []),
            })
        out["eks"].append(item)
    write_json(raw / f"containers_{region}.json", out)
    return out


def collect_cloudtrail(client: AwsClient, raw: Path, regions: list[str], days: int, errors: list) -> list[dict]:
    if days <= 0:
        return []
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=min(days, 90))
    events = []
    search_regions = sorted(set(regions + ["us-east-1"]))
    for region in search_regions:
        for name in CLOUDTRAIL_EVENTS:
            response = client.call([
                "cloudtrail", "lookup-events",
                "--start-time", start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "--end-time", end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "--lookup-attributes", f"AttributeKey=EventName,AttributeValue={name}",
                "--max-items", "200",
            ], region=region, allow_fail=True)
            if not response:
                continue
            for event in response.get("Events", []):
                record = dict(event)
                record["_region"] = region
                events.append(record)
    # De-duplicate by EventId.
    unique = {}
    for event in events:
        key = event.get("EventId") or json.dumps(event, sort_keys=True, default=str)
        unique[key] = event
    events = list(unique.values())
    write_json(raw / "cloudtrail_events.json", events)
    return events


def collect_account(account_label: str, client: AwsClient, account_id: str, regions: list[str],
                    root: Path, errors: list, skip_cloudtrail: bool = False,
                    skip_containers: bool = False, lookback_days: int = 30) -> dict:
    raw = root / "raw" / account_label
    raw.mkdir(parents=True, exist_ok=True)
    bundle = {
        "label": account_label, "account_id": account_id, "identity": None, "auth": {},
        "credential_report": [], "summary": {}, "password_policy": {},
        "regions": {}, "containers": {}, "cloudtrail": [],
    }
    bundle["identity"] = client.call(["sts", "get-caller-identity"], allow_fail=True)
    if not bundle["identity"]:
        raise RuntimeError(f"Unable to resolve identity for {account_label}.")
    actual_id = bundle["identity"].get("Account")
    if actual_id != account_id:
        raise RuntimeError(
            f"{account_label} profile resolves to account {actual_id}, expected {account_id}. "
            "Correct the role/profile or account ID before collecting evidence."
        )
    bundle["auth"] = save_call(client, raw, "iam_authorization_details.json",
                               ["iam", "get-account-authorization-details"]) or {}
    # Cache every attached policy document so the bundle can be analyzed offline after
    # the two account-specific collection runs are merged.
    bundle["policy_cache"] = collect_policy_cache(client, bundle["auth"], errors)
    bundle["summary"] = save_call(client, raw, "iam_account_summary.json",
                                  ["iam", "get-account-summary"]) or {}
    bundle["password_policy"] = save_call(client, raw, "iam_password_policy.json",
                                          ["iam", "get-account-password-policy"]) or {}
    bundle["credential_report"] = collect_credential_report(client, raw, errors)

    for region in regions:
        rid = raw / "regions" / region
        rid.mkdir(parents=True, exist_ok=True)
        instances = save_call(client, rid, "instances.json",
                              ["ec2", "describe-instances", "--filters",
                               "Name=instance-state-name,Values=pending,running,stopping,stopped"], region=region)
        groups = save_call(client, rid, "security_groups.json",
                           ["ec2", "describe-security-groups"], region=region)
        nacls = save_call(client, rid, "network_acls.json",
                          ["ec2", "describe-network-acls"], region=region)
        subnets = save_call(client, rid, "subnets.json",
                            ["ec2", "describe-subnets"], region=region)
        keypairs = save_call(client, rid, "key_pairs.json",
                             ["ec2", "describe-key-pairs"], region=region)
        eice = save_call(client, rid, "instance_connect_endpoints.json",
                         ["ec2", "describe-instance-connect-endpoints"], region=region)
        serial = save_call(client, rid, "serial_console_status.json",
                           ["ec2", "get-serial-console-access-status"], region=region)
        ssm = save_call(client, rid, "ssm_instance_information.json",
                        ["ssm", "describe-instance-information"], region=region)
        sessions = save_call(client, rid, "ssm_sessions.json",
                             ["ssm", "describe-sessions", "--state", "History"], region=region)
        containers = {} if skip_containers else collect_containers(client, rid, region, errors)
        bundle["regions"][region] = {
            "instances": instances or {}, "security_groups": groups or {},
            "network_acls": nacls or {}, "subnets": subnets or {},
            "keypairs": keypairs or {}, "eice": eice or {}, "serial": serial or {},
            "ssm": ssm or {}, "ssm_sessions": sessions or {}, "containers": containers,
        }

    if not skip_cloudtrail:
        bundle["cloudtrail"] = collect_cloudtrail(client, raw, regions, lookback_days, errors)
    return bundle


def report_csv(path: Path, headers: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    try:
        path.chmod(0o600)
    except OSError:
        pass


ADMIN_PORTS = [(22, "SSH"), (3389, "RDP"), (5985, "WinRM HTTP"), (5986, "WinRM HTTPS")]


def parse_source_ips(values: list[str] | str | None) -> list[str]:
    if not values:
        return []
    items = values if isinstance(values, list) else [values]
    result = []
    for item in items:
        for value in str(item).split(","):
            value = value.strip()
            if not value:
                continue
            try:
                ipaddress.ip_address(value)
            except ValueError:
                raise RuntimeError(f"Invalid source IP: {value}")
            if value not in result:
                result.append(value)
    return result


def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def permission_covers_port(permission: dict, port: int) -> bool:
    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":
        return True
    if protocol not in ("6", "tcp"):
        return False
    start = permission.get("FromPort")
    end = permission.get("ToPort")
    if start is None or end is None:
        return False
    return start <= port <= end


def permission_sources(permission: dict) -> list[tuple[str, str]]:
    sources = []
    for item in permission.get("IpRanges", []) or []:
        if item.get("CidrIp"):
            sources.append(("cidr", item["CidrIp"]))
    for item in permission.get("Ipv6Ranges", []) or []:
        if item.get("CidrIpv6"):
            sources.append(("cidr", item["CidrIpv6"]))
    for item in permission.get("UserIdGroupPairs", []) or []:
        if item.get("GroupId"):
            sources.append(("sg", item["GroupId"]))
    for item in permission.get("PrefixListIds", []) or []:
        if item.get("PrefixListId"):
            sources.append(("prefix", item["PrefixListId"]))
    return sources


def nacl_for_subnet(data: dict, subnet_id: str) -> dict | None:
    for acl in (data.get("network_acls", {}) or {}).get("NetworkAcls", []) or []:
        for association in acl.get("Associations", []) or []:
            if association.get("SubnetId") == subnet_id:
                return acl
    return None


def nacl_decision(acl: dict | None, ip: str, port: int) -> str:
    if not acl:
        return "Unknown"
    matches = []
    for entry in acl.get("Entries", []) or []:
        if entry.get("Egress"):
            continue
        protocol = str(entry.get("Protocol", ""))
        if protocol not in ("-1", "6", "tcp"):
            continue
        if protocol != "-1":
            port_range = entry.get("PortRange") or {}
            start = port_range.get("From", 0)
            end = port_range.get("To", 65535)
            if not (start <= port <= end):
                continue
        cidr = entry.get("CidrBlock") or entry.get("Ipv6CidrBlock")
        if not cidr or not ip_in_cidr(ip, cidr):
            continue
        matches.append(entry)
    if not matches:
        return "Deny"
    first = sorted(matches, key=lambda x: int(x.get("RuleNumber", 32767)))[0]
    return "Allow" if str(first.get("RuleAction", "")).lower() == "allow" else "Deny"


def role_stem(role_name: str) -> str:
    value = re.sub(r"^AWSReservedSSO_", "", role_name)
    return re.sub(r"_[0-9a-f]{8,}$", "", value, flags=re.I)


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def action_matches(action: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def statement_matches_action(statement: dict, action: str) -> bool:
    patterns = statement.get("Action")
    if isinstance(patterns, str):
        patterns = [patterns]
    if patterns and any(action_matches(action, p) for p in patterns):
        return True
    not_patterns = statement.get("NotAction")
    if isinstance(not_patterns, str):
        not_patterns = [not_patterns]
    if not_patterns and not any(action_matches(action, p) for p in not_patterns):
        return True
    return False


def conditions_summary(statement: dict) -> str:
    condition = statement.get("Condition") or {}
    if not condition:
        return ""
    return json.dumps(condition, sort_keys=True, default=str)[:500]


def evaluate_documents(documents: list[dict]) -> tuple[dict, list[dict]]:
    capabilities = {}
    evidence = []
    for cap, label, actions in CAPABILITIES:
        allow, deny = [], []
        for doc in documents:
            policy = doc.get("document") or {}
            for statement in policy.get("Statement", []) if isinstance(policy, dict) else []:
                effect = str(statement.get("Effect", "")).lower()
                matched = [a for a in actions if statement_matches_action(statement, a)]
                if not matched:
                    continue
                item = {
                    "capability": cap,
                    "effect": effect,
                    "actions": matched,
                    "source": doc.get("source", ""),
                    "conditions": conditions_summary(statement),
                    "resources": statement.get("Resource"),
                }
                evidence.append(item)
                if effect == "deny":
                    deny.append(item)
                elif effect == "allow":
                    allow.append(item)
        if deny:
            # A conditional deny is not automatically an absolute deny; surface that nuance.
            status = "Denied (conditional)" if all(x.get("conditions") for x in deny) else "Denied"
        elif allow:
            # One unconditional allow is enough to make the entitlement unconditional.
            status = "Conditional" if all(x.get("conditions") for x in allow) else "Allow"
        else:
            status = "No"
        capabilities[cap] = {"status": status, "label": label}
    return capabilities, evidence


def policy_document(client: AwsClient, arn: str, cache: dict, errors: list, local_docs: dict | None = None):
    if arn in cache:
        return cache[arn]
    if local_docs and arn in local_docs:
        cache[arn] = local_docs[arn]
        return cache[arn]
    if client is None:
        errors.append({"account": "offline-merge", "region": "", "command": f"iam get-policy {arn}",
                       "error": "Policy document was not cached in the collection bundle."})
        cache[arn] = None
        return None
    info = client.call(["iam", "get-policy", "--policy-arn", arn], allow_fail=True)
    if not info:
        errors.append({"account": client.label, "region": "", "command": f"iam get-policy {arn}",
                       "error": "Unable to retrieve attached managed policy."})
        cache[arn] = None
        return None
    version = info.get("Policy", {}).get("DefaultVersionId")
    response = client.call(["iam", "get-policy-version", "--policy-arn", arn, "--version-id", version],
                           allow_fail=True)
    doc = ((response or {}).get("PolicyVersion") or {}).get("Document")
    cache[arn] = doc
    return doc


def docs_for_attached(client: AwsClient, attached: list[dict], inline: list[dict], cache: dict,
                      errors: list, local_docs: dict | None = None) -> list[dict]:
    documents = []
    for entry in attached or []:
        arn = entry.get("PolicyArn")
        if not arn:
            continue
        doc = policy_document(client, arn, cache, errors, local_docs)
        if doc:
            documents.append({"source": f"policy:{entry.get('PolicyName', arn)}", "document": doc})
    for entry in inline or []:
        doc = decode_policy(entry.get("PolicyDocument"))
        if doc:
            documents.append({"source": f"inline:{entry.get('PolicyName', 'inline')}", "document": doc})
    return documents


def collect_policy_cache(client: AwsClient, auth: dict, errors: list) -> dict:
    """Resolve all attached managed-policy documents before producing an offline bundle."""
    users, groups, roles, local_docs = auth_index(auth)
    arns = set()
    for collection in (users.values(), groups.values(), roles.values()):
        for principal in collection:
            for attached in principal.get("AttachedManagedPolicies", []) or []:
                if attached.get("PolicyArn"):
                    arns.add(attached["PolicyArn"])
    cache = {}
    for arn in sorted(arns):
        policy_document(client, arn, cache, errors, local_docs)
    return cache


def auth_index(auth: dict):
    users = {u.get("UserName"): u for u in auth.get("UserDetailList", [])}
    groups = {g.get("GroupName"): g for g in auth.get("GroupDetailList", [])}
    roles = {r.get("RoleName"): r for r in auth.get("RoleDetailList", [])}
    local_docs = {}
    for policy in auth.get("Policies", []):
        arn = policy.get("Arn")
        for version in policy.get("PolicyVersionList", []):
            if version.get("IsDefaultVersion") and arn:
                local_docs[arn] = decode_policy(version.get("Document"))
    return users, groups, roles, local_docs


def user_documents(client: AwsClient, user: dict, groups: dict, cache: dict, errors: list,
                   local_docs: dict) -> list[dict]:
    docs = docs_for_attached(client, user.get("AttachedManagedPolicies", []),
                             user.get("UserPolicyList", []), cache, errors, local_docs)
    for group_name in user.get("GroupList", []) or []:
        group = groups.get(group_name, {})
        docs += docs_for_attached(client, group.get("AttachedManagedPolicies", []),
                                  group.get("GroupPolicyList", []), cache, errors, local_docs)
    return docs


def role_documents(client: AwsClient, role: dict, cache: dict, errors: list, local_docs: dict) -> list[dict]:
    return docs_for_attached(client, role.get("AttachedManagedPolicies", []),
                             role.get("RolePolicyList", []), cache, errors, local_docs)


def trust_details(role: dict) -> tuple[str, list[str]]:
    trust = role.get("AssumeRolePolicyDocument") or {}
    humans, services = [], []
    for statement in trust.get("Statement", []) if isinstance(trust, dict) else []:
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        principal = statement.get("Principal", {})
        if isinstance(principal, str):
            principal = {"AWS": principal}
        for key in ("AWS", "Federated", "Service"):
            values = principal.get(key) if isinstance(principal, dict) else None
            if isinstance(values, str):
                values = [values]
            for value in values or []:
                if key == "Service":
                    services.append(value)
                else:
                    humans.append(value)
    labels = []
    if any(":saml-provider/" in x or ":oidc-provider/" in x for x in humans):
        labels.append("federated identity")
    if any(x.endswith(":root") for x in humans):
        labels.append("account principal (cross-account or switch-role)")
    if any(":user/" in x or ":role/" in x for x in humans):
        labels.append("named IAM principal")
    if services and not humans:
        labels.append("AWS service only")
    elif services:
        labels.append("also trusted by AWS service")
    if not labels:
        labels.append("other/none")
    return "; ".join(labels), humans + services


def trust_is_human(role: dict) -> bool:
    label, _ = trust_details(role)
    return "service only" not in label


def get_credential_map(report: list[dict]) -> dict:
    return {(row.get("arn") or row.get("user")): row for row in report}


def parse_status(report: list[dict]) -> dict:
    return {row.get("user"): row for row in report}


def load_roster(path: str | None) -> set[str]:
    if not path:
        return set()
    aliases = set()
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.reader(handle)
        for row in reader:
            for value in row:
                value = (value or "").strip()
                if not value:
                    continue
                aliases.add(normalize(value))
                if "@" in value:
                    aliases.add(normalize(value.split("@", 1)[0]))
    return aliases


def load_credential_reports(paths: list[str] | None) -> dict[str, list[dict]]:
    result = {}
    for value in paths or []:
        path = Path(value).expanduser()
        if not path.is_file():
            raise RuntimeError(f"Credential report not found: {path}")
        with path.open(newline="", encoding="utf-8-sig") as handle:
            rows = list(csv.DictReader(handle))
        account_id = None
        for row in rows:
            match = re.search(r"arn:aws:iam::(\d{12}):", row.get("arn", ""))
            if match:
                account_id = match.group(1)
                break
        if not account_id:
            raise RuntimeError(f"Could not determine AWS account from credential report: {path}")
        previous = result.get(account_id)
        if not previous or path.stat().st_mtime >= previous[0]:
            result[account_id] = (path.stat().st_mtime, rows, str(path))
    return {account: value[1] for account, value in result.items()}


def attach_credential_reports(accounts: dict, reports: dict[str, list[dict]], errors: list) -> list[dict]:
    remaining = []
    for error in errors:
        if error.get("command") == "iam get-credential-report":
            continue
        remaining.append(error)
    for label, bundle in accounts.items():
        rows = reports.get(bundle.get("account_id", ""))
        if rows:
            bundle["credential_report"] = rows
        else:
            remaining.append({"account": label, "region": "", "command": "credential-report",
                              "error": "No manual IAM credential report was supplied for this account."})
    return remaining


def person_aliases(person: dict) -> set[str]:
    values = set()
    for key in ("UserName", "DisplayName"):
        value = person.get(key)
        if isinstance(value, str) and value.strip():
            values.add(normalize(value))
    name = person.get("Name")
    if isinstance(name, dict):
        for key in ("Formatted", "GivenName", "FamilyName", "MiddleName"):
            value = name.get(key)
            if isinstance(value, str) and value.strip():
                values.add(normalize(value))
        combined = " ".join(
            str(name.get(k)) for k in ("GivenName", "MiddleName", "FamilyName")
            if isinstance(name.get(k), str) and name.get(k).strip()
        )
        if combined:
            values.add(normalize(combined))
    for email in person.get("Emails", []) or []:
        address = email.get("Value") if isinstance(email, dict) else str(email)
        if address:
            values.add(normalize(address))
            values.add(normalize(address.split("@", 1)[0]))
    return {x for x in values if x}


def in_roster(aliases: set[str], roster: set[str]) -> str:
    if not roster:
        return "Not checked"
    return "Yes" if aliases & roster else "No"


def merge_statuses(status_lists: list[dict]) -> dict:
    result = {}
    rank = {"Denied": 4, "Conditional": 3, "Allow": 2, "No": 1}
    for statuses in status_lists:
        for key, value in statuses.items():
            if key not in result or rank.get(value["status"], 0) > rank.get(result[key]["status"], 0):
                result[key] = value
    return result


def build_identity_rows(accounts: dict, idc: dict | None, roster: set[str], errors: list) -> tuple[list[dict], dict]:
    rows = []
    evidence_bank = []
    idc_user_map = {}
    idc_group_map = {}
    group_members = defaultdict(list)
    if idc:
        idc_user_map = {u["UserId"]: u for u in idc.get("users", [])}
        idc_group_map = {g["GroupId"]: g for g in idc.get("groups", [])}
        for membership in idc.get("group_memberships", []):
            group_members[membership["GroupId"]].append(membership["UserId"])

    # IAM users.
    for label, bundle in accounts.items():
        client = bundle.get("client")
        users, groups, roles, local_docs = auth_index(bundle.get("auth", {}))
        creds = parse_status(bundle.get("credential_report", []))
        cache = dict(bundle.get("policy_cache") or {})
        for name, user in users.items():
            docs = user_documents(client, user, groups, cache, errors, local_docs)
            statuses, evidence = evaluate_documents(docs)
            evidence_bank.extend({**e, "account": label, "identity": name, "source": "IAM user"} for e in evidence)
            cr = creds.get(name, {})
            last_used = max([x for x in [cr.get("password_last_used"), cr.get("access_key_1_last_used_date"),
                                         cr.get("access_key_2_last_used_date")] if x and x != "N/A"] or ["N/A"])
            rows.append({
                "account": label, "account_id": bundle["account_id"], "identity": name,
                "aliases": {normalize(name)}, "source": "IAM user",
                "role_or_pset": ", ".join(user.get("GroupList", [])), "console": cr.get("password_enabled", "unknown"),
                "mfa": cr.get("mfa_active", "unknown"), "last_used": last_used,
                "conditions": "Boundary present" if user.get("PermissionsBoundary") else "",
                "capabilities": statuses, "boundary": bool(user.get("PermissionsBoundary")),
            })

        # IAM roles that can be assumed by people, federated identities or another account.
        for name, role in roles.items():
            # When Identity Center metadata is unavailable, retain SSO roles as a fallback so
            # that AWSReservedSSO roles are not silently omitted from the review.
            if name.startswith("AWSReservedSSO_") and idc:
                continue
            label_trust, principals = trust_details(role)
            if not trust_is_human(role):
                continue
            docs = role_documents(client, role, cache, errors, local_docs)
            statuses, evidence = evaluate_documents(docs)
            evidence_bank.extend({**e, "account": label, "identity": name, "source": "IAM role"} for e in evidence)
            rows.append({
                "account": label, "account_id": bundle["account_id"], "identity": name,
                "aliases": {normalize(name)}, "source": f"IAM role ({label_trust})",
                "role_or_pset": name, "console": "Assume role", "mfa": "N/A",
                "last_used": (role.get("RoleLastUsed") or {}).get("LastUsedDate", "N/A"),
                "conditions": label_trust,
                "capabilities": statuses, "boundary": bool(role.get("PermissionsBoundary")),
            })

        # Identity Center assignments: resolve permission-set role in the assigned account.
        if idc:
            role_by_norm = defaultdict(list)
            for role_name, role in roles.items():
                if role_name.startswith("AWSReservedSSO_"):
                    role_by_norm[normalize(role_stem(role_name))].append((role_name, role))
            assigned = [x for x in idc.get("assignments", []) if x.get("AccountId") == bundle["account_id"]]
            for assignment in assigned:
                pset_name = assignment.get("PermissionSetName", "")
                matches = role_by_norm.get(normalize(pset_name), [])
                if matches:
                    role_name, role = matches[0]
                    docs = role_documents(client, role, cache, errors, local_docs)
                else:
                    role_name, role = "", {}
                    docs = []
                    errors.append({"account": label, "region": "",
                                   "command": "identity-center role mapping",
                                   "error": f"No provisioned IAM role found for permission set {pset_name}."})
                statuses, evidence = evaluate_documents(docs)
                evidence_bank.extend({**e, "account": label, "identity": pset_name,
                                      "source": "Identity Center"} for e in evidence)
                principal_id = assignment.get("PrincipalId")
                if assignment.get("PrincipalType") == "USER":
                    members = [principal_id] if principal_id in idc_user_map else []
                    group_name = ""
                else:
                    members = group_members.get(principal_id, [])
                    group_name = (idc_group_map.get(principal_id) or {}).get("DisplayName", principal_id)
                if not members:
                    if assignment.get("PrincipalType") == "GROUP":
                        # An empty group assignment grants access to no resolved user.
                        continue
                    else:
                        short_id = str(principal_id)[:8]
                        rows.append({
                            "account": label, "account_id": bundle["account_id"],
                            "identity": f"Identity Center user record unavailable ({short_id}…)",
                            "aliases": set(), "source": f"Identity Center / {pset_name}",
                            "role_or_pset": role_name or pset_name, "console": "Yes", "mfa": "Identity Center",
                            "last_used": "N/A", "conditions": "Assignment exists but identity record was not returned",
                            "capabilities": statuses, "boundary": False,
                        })
                for user_id in members:
                    user = idc_user_map.get(user_id, {"UserId": user_id, "UserName": user_id})
                    display = user.get("DisplayName") or user.get("UserName") or user_id
                    rows.append({
                        "account": label, "account_id": bundle["account_id"], "identity": display,
                        "aliases": person_aliases(user), "source": f"Identity Center / {pset_name}" + (f" / group {group_name}" if group_name else ""),
                        "role_or_pset": role_name or pset_name, "console": "Yes", "mfa": "Identity Center",
                        "last_used": "N/A", "conditions": "Permission-set role",
                        "capabilities": statuses, "boundary": False,
                    })

    for row in rows:
        row["arcon"] = in_roster(row.get("aliases", set()), roster)
    return rows, {"evidence": evidence_bank}


def analyze_instances(accounts: dict, source_ips: list[str] | None = None) -> tuple[list[dict], list[dict]]:
    source_ips = source_ips or []
    instances_out = []
    exposure = []
    for label, bundle in accounts.items():
        for region, data in bundle.get("regions", {}).items():
            sg_map = {g.get("GroupId"): g for g in (data.get("security_groups", {}).get("SecurityGroups", []) or [])}
            ssm_info = {i.get("InstanceId"): i for i in (data.get("ssm", {}).get("InstanceInformationList", []) or [])}
            eice_vpcs = {x.get("VpcId") for x in (data.get("eice", {}).get("InstanceConnectEndpoints", []) or []) if x.get("VpcId")}
            serial_enabled = bool((data.get("serial") or {}).get("SerialConsoleAccessEnabled"))
            for reservation in (data.get("instances", {}).get("Reservations", []) or []):
                for instance in reservation.get("Instances", []) or []:
                    state = (instance.get("State") or {}).get("Name", "")
                    if state == "terminated":
                        continue
                    iid = instance.get("InstanceId")
                    name = next((t.get("Value") for t in instance.get("Tags", []) if t.get("Key") == "Name"), "")
                    world_rules = []
                    world_admin = False
                    world_any = False
                    admin_sources = {label: [] for _, label in ADMIN_PORTS}
                    admin_unknown = {label: [] for _, label in ADMIN_PORTS}
                    admin_prefix = {label: [] for _, label in ADMIN_PORTS}
                    admin_ingress = []
                    admin_rules = []
                    for sg in instance.get("SecurityGroups", []) or []:
                        group = sg_map.get(sg.get("GroupId"), {})
                        sg_id = sg.get("GroupId", "")
                        for permission in group.get("IpPermissions", []) or []:
                            sources = permission_sources(permission)
                            protocol = str(permission.get("IpProtocol", ""))
                            from_port = permission.get("FromPort")
                            to_port = permission.get("ToPort")
                            any_port = protocol == "-1" or (from_port in (0, None) and to_port in (65535, None))
                            label_ports = "ALL" if any_port else f"{from_port}-{to_port}"
                            cidrs = [v for kind, v in sources if kind == "cidr"]
                            for cidr in cidrs:
                                if cidr in ("0.0.0.0/0", "::/0"):
                                    world_rules.append(f"{sg_id} {protocol}/{label_ports} from {cidr}")
                                    world_any = True
                            for port, service in ADMIN_PORTS:
                                if not permission_covers_port(permission, port):
                                    continue
                                for kind, value in sources:
                                    if kind == "cidr":
                                        admin_sources[service].append(value)
                                        admin_ingress.append(f"{service}:{value} via {sg_id}")
                                        admin_rules.append({"AdministrativeService": service, "Port": port,
                                                            "AllowedSource": value, "SourceType": "CIDR",
                                                            "SecurityGroupId": sg_id})
                                        if value in ("0.0.0.0/0", "::/0"):
                                            world_admin = True
                                    else:
                                        ref = f"{kind}:{value}"
                                        admin_unknown[service].append(ref)
                                        if kind == "prefix":
                                            admin_prefix[service].append(ref)
                                        admin_ingress.append(f"{service}:{ref} via {sg_id}")
                                        admin_rules.append({"AdministrativeService": service, "Port": port,
                                                            "AllowedSource": value, "SourceType": kind,
                                                            "SecurityGroupId": sg_id})
                    ssm = ssm_info.get(iid, {})
                    has_public = bool(instance.get("PublicIpAddress"))
                    eice = instance.get("VpcId") in eice_vpcs
                    subnet_id = instance.get("SubnetId", "")
                    acl = nacl_for_subnet(data, subnet_id)
                    source_verdicts = []
                    for source_ip in source_ips:
                        verdicts = []
                        for port, service in ADMIN_PORTS:
                            sg_allowed = any(ip_in_cidr(source_ip, cidr) for cidr in admin_sources[service])
                            unknown = bool(admin_unknown[service])
                            if sg_allowed:
                                acl_result = nacl_decision(acl, source_ip, port)
                                verdicts.append(f"{service}={'ALLOW' if acl_result == 'Allow' else 'DENY (' + acl_result + ' NACL)'}")
                            elif admin_prefix[service]:
                                verdicts.append(f"{service}=UNKNOWN (prefix-list reference)")
                            elif unknown and not ipaddress.ip_address(source_ip).is_global:
                                verdicts.append(f"{service}=UNKNOWN (SG-reference path)")
                            else:
                                verdicts.append(f"{service}=DENY (SG)")
                        source_verdicts.append(f"{source_ip}: " + ", ".join(verdicts))
                    flags = []
                    if has_public:
                        flags.append("public IP")
                    if world_admin:
                        flags.append("world-open admin port")
                    elif world_any:
                        flags.append("world-open port")
                    if any(admin_sources[s] for _, s in ADMIN_PORTS):
                        flags.append("admin ingress configured")
                    for source_ip in source_ips:
                        matching = [v for v in source_verdicts if v.startswith(source_ip + ":") and "SSH=ALLOW" in v]
                        if matching:
                            flags.append(f"SSH allowed from {source_ip}")
                    if ssm.get("PingStatus") == "Online":
                        flags.append("SSM online")
                    if serial_enabled:
                        flags.append("serial console account-enabled")
                    if eice:
                        flags.append("Instance Connect endpoint")
                    if instance.get("KeyName"):
                        flags.append("key pair attached")
                    row = {
                        "Account": label, "Region": region, "InstanceId": iid, "Name": name,
                        "State": state, "Type": instance.get("InstanceType"),
                        "Platform": instance.get("PlatformDetails") or instance.get("Platform", "Linux/UNIX"),
                        "PrivateIP": instance.get("PrivateIpAddress", ""), "PublicIP": instance.get("PublicIpAddress", ""),
                        "VpcId": instance.get("VpcId", ""), "SubnetId": subnet_id,
                        "IAMInstanceProfile": (instance.get("IamInstanceProfile") or {}).get("Arn", ""),
                        "KeyName": instance.get("KeyName", ""), "SSMManaged": bool(ssm), "SSMStatus": ssm.get("PingStatus", ""),
                        "EICEndpointInVpc": eice, "SerialConsoleAccountEnabled": serial_enabled,
                        "SecurityGroups": ", ".join(x.get("GroupId", "") for x in instance.get("SecurityGroups", []) or []),
                        "SSHSources": ", ".join(sorted(set(admin_sources["SSH"] + admin_unknown["SSH"]))) or "None",
                        "RDPSources": ", ".join(sorted(set(admin_sources["RDP"] + admin_unknown["RDP"]))) or "None",
                        "WinRMSources": ", ".join(sorted(set(admin_sources["WinRM HTTP"] + admin_sources["WinRM HTTPS"] + admin_unknown["WinRM HTTP"] + admin_unknown["WinRM HTTPS"]))) or "None",
                        "AdminIngress": "; ".join(admin_ingress) or "None",
                        "AdminRules": admin_rules,
                        "SourceIPAccess": "; ".join(source_verdicts),
                        "NACLId": (acl or {}).get("NetworkAclId", "Unknown"),
                        "WorldOpenRules": "; ".join(world_rules), "RiskFlags": ", ".join(flags),
                        "Environment": next((t.get("Value") for t in instance.get("Tags", []) if t.get("Key") in ("Environment", "environment")), ""),
                    }
                    instances_out.append(row)
                    if world_any:
                        exposure.append(row)
    return instances_out, exposure


def analyze_observed(accounts: dict) -> list[dict]:
    rows = []
    for label, bundle in accounts.items():
        for region, data in bundle.get("regions", {}).items():
            for session in (data.get("ssm_sessions", {}).get("Sessions", []) or []):
                rows.append({
                    "Account": label, "Region": region, "Time": str(session.get("StartDate", "")),
                    "AccessType": "SSM session history", "Event": "StartSession",
                    "Actor": session.get("Owner", ""), "ActorType": "SSM owner",
                    "SourceIP": "", "Target": session.get("Target", ""),
                    "Status": session.get("Status", ""), "Evidence": session.get("SessionId", ""),
                })
        for event in bundle.get("cloudtrail", []) or []:
            detail = json_load(event.get("CloudTrailEvent"), {}) or {}
            identity = detail.get("userIdentity") or {}
            actor = identity.get("arn") or identity.get("userName") or identity.get("principalId", "")
            actor_type = identity.get("type", "")
            resources = "; ".join((r.get("ARN") or r.get("type", "")) for r in detail.get("resources", []) or [])
            rows.append({
                "Account": label, "Region": event.get("_region", ""), "Time": str(event.get("EventTime", "")),
                "AccessType": "CloudTrail event history", "Event": event.get("EventName", ""),
                "Actor": actor, "ActorType": actor_type, "SourceIP": detail.get("sourceIPAddress", ""),
                "Target": resources, "Status": detail.get("errorCode") or "Success",
                "Evidence": event.get("EventId", ""),
            })
    rows.sort(key=lambda x: x.get("Time", ""), reverse=True)
    return rows


def build_findings(rows: list[dict], instances: list[dict], exposure: list[dict],
                   observed: list[dict], idc: dict | None, accounts: dict, roster: set[str]) -> list[str]:
    def count_cap(cap):
        return sum(1 for r in rows if r["capabilities"].get(cap, {}).get("status") in ("Allow", "Conditional"))
    findings = []
    findings.append(
        f"{count_cap('launch')} principal/account entitlements can launch EC2 instances through policy; "
        f"{count_cap('ssm_shell')} can open SSM sessions; {count_cap('ssm_run')} can execute SSM commands; "
        f"{count_cap('eic')} can use EC2 Instance Connect."
    )
    findings.append(
        f"{len(exposure)} running/stopped instances have at least one security-group rule open to 0.0.0.0/0 or ::/0; "
        f"{sum(1 for x in exposure if 'world-open admin port' in x['RiskFlags'])} expose SSH, RDP, WinRM or all ports to the internet."
    )
    ssh_configured = [x for x in instances if x.get("SSHSources") and x["SSHSources"] != "None"]
    ssh_world = [x for x in ssh_configured if "0.0.0.0/0" in x["SSHSources"] or "::/0" in x["SSHSources"]]
    findings.append(
        f"{len(ssh_configured)} instances have SSH ingress configured in an attached security group; "
        f"{len(ssh_world)} permit SSH from 0.0.0.0/0 or ::/0. "
        "Named CIDRs and SG/prefix-list references are listed in the instance table."
    )
    source_hits = []
    for instance in instances:
        for verdict in (instance.get("SourceIPAccess") or "").split("; "):
            if verdict and "SSH=ALLOW" in verdict:
                source_hits.append(verdict.split(":", 1)[0])
    if source_hits:
        findings.append(
            f"SSH was permitted by both the attached security group and subnet NACL from the supplied endpoint(s) "
            f"to {len(set(source_hits))} source address(es). Review the per-instance SourceIPAccess column."
        )
    if idc:
        unique = {(r['identity'], r['account']) for r in rows if r['source'].startswith('Identity Center')}
        findings.append(f"IAM Identity Center assignments account for {len(unique)} user-account entitlements across the reviewed accounts.")
    direct_users = [r for r in rows if r['source'] == 'IAM user' and any(v['status'] in ('Allow','Conditional') for v in r['capabilities'].values())]
    if direct_users:
        findings.append(f"{len(direct_users)} direct IAM user-account entitlements have at least one alternate server-access capability; these bypass Identity Center and require individual validation.")
    roles = [r for r in rows if r['source'].startswith('IAM role') and any(v['status'] in ('Allow','Conditional') for v in r['capabilities'].values())]
    if roles:
        findings.append(f"{len(roles)} non-Identity-Center IAM roles are human/federated/cross-account assumable and carry at least one server-access capability.")
    if roster:
        outside = [r for r in rows if r.get('arcon') == 'No' and any(v['status'] in ('Allow','Conditional') for v in r['capabilities'].values())]
        findings.append(f"{len(outside)} entitlements were not matched to the supplied Arcon roster and require reconciliation.")
    else:
        findings.append("No Arcon roster was supplied; the report identifies alternate AWS access but cannot determine whether each person is an approved Arcon user.")
    online = sum(1 for i in instances if i.get('SSMStatus') == 'Online')
    findings.append(f"{online} EC2 instances are currently online in Systems Manager; these are reachable through SSM if a principal holds the corresponding action.")
    root_notes = []
    for label, bundle in accounts.items():
        summary = (bundle.get('summary') or {}).get('SummaryMap', {})
        mfa = summary.get('AccountMFAEnabled')
        password = summary.get('AccountPasswordPresent')
        access_keys = summary.get('AccountAccessKeysPresent')
        root_notes.append(
            f"{label}: root console password {'present' if password == 1 else 'not present'}, "
            f"root access keys {'present' if access_keys == 1 else 'not present'}, "
            f"MFA {'enabled' if mfa == 1 else 'disabled'}"
        )
    findings.append("AWS account root credentials exist independently of Identity Center and Arcon. " + "; ".join(root_notes) + ".")
    if observed:
        findings.append(f"{len(observed)} recent server-access events or SSM sessions were observed in CloudTrail/SSM history; use the Observed Access sheet to reconcile actual use.")
    return findings


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def badge(status: str) -> str:
    if status.startswith("Denied"):
        css = "bad"
    else:
        css = {"Allow": "ok", "Conditional": "warn", "No": "muted"}.get(status, "muted")
    return f'<span class="badge {css}">{esc(status)}</span>'


def html_table(headers, rows, empty="No records."):
    if not rows:
        return f'<p class="empty">{esc(empty)}</p>'
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for row in rows:
        cells = "".join(f"<td>{c if isinstance(c, str) and c.startswith('<span class=\"badge') else esc(c)}</td>" for c in row)
        body.append(f"<tr>{cells}</tr>")
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


def render_html(meta, findings, rows, instances, exposure, observed, errors, containers, accounts, roster_count, include_cloudtrail=False):
    cap_keys = [k for k, _, _ in CAPABILITIES]
    cap_headers = [CAP_LABEL[k] for k in cap_keys]
    identity_table = []
    for r in sorted(rows, key=lambda x: (x['account'], x['source'], x['identity'])):
        cap_cells = [badge(r['capabilities'].get(k, {}).get('status', 'No')) for k in cap_keys]
        identity_table.append([
            r['identity'], r['source'], r['account'], r['console'], r['mfa'], r['last_used'],
            *cap_cells, r['conditions'], r['arcon']
        ])
    inst_rows = [[i[h] for h in ['Account','Region','InstanceId','Name','State','PrivateIP','PublicIP','SSMManaged','SSMStatus','KeyName','IAMInstanceProfile','RiskFlags']] for i in instances]
    observed_rows = [[o[h] for h in ['Account','Region','Time','AccessType','Event','Actor','ActorType','SourceIP','Target']] for o in observed[:500]]
    admin_rows = [i for i in instances if i.get('SSHSources', 'None') != 'None' or i.get('RDPSources', 'None') != 'None' or i.get('WinRMSources', 'None') != 'None' or i.get('SourceIPAccess')]
    ssh_configured = sum(1 for i in instances if i.get('SSHSources', 'None') != 'None')
    err_rows = [[e.get('account',''),e.get('region',''),e.get('command',''),e.get('error','')] for e in errors]
    container_rows = []
    for c in containers.get('ecs', []):
        container_rows.append([c.get('Region'), 'ECS service', c.get('Service'), c.get('Status'), 'ExecuteCommand enabled' if c.get('EnableExecuteCommand') else 'ExecuteCommand not enabled', c.get('Cluster')])
    for c in containers.get('eks', []):
        container_rows.append([c.get('Region'), 'EKS cluster', c.get('Cluster'), c.get('Version'), f"Public endpoint: {c.get('EndpointPublicAccess')}", f"Access entries: {len(c.get('AccessEntries', []))}"])
    kpis = [
        ('Human/role entitlements', len(rows)),
        ('Can launch EC2', sum(1 for r in rows if r['capabilities'].get('launch',{}).get('status') in ('Allow','Conditional'))),
        ('Can open SSM shell', sum(1 for r in rows if r['capabilities'].get('ssm_shell',{}).get('status') in ('Allow','Conditional'))),
        ('Can run SSM commands', sum(1 for r in rows if r['capabilities'].get('ssm_run',{}).get('status') in ('Allow','Conditional'))),
        ('World-open instances', len(exposure)),
        ('Instances with SSH ingress', ssh_configured),
    ]
    kpi_html = "".join(f'<div class="kpi"><div class="num">{n}</div><div class="label">{esc(label)}</div></div>' for label,n in kpis)
    findings_html = "".join(f"<li>{esc(x)}</li>" for x in findings)
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AWS Alternate Server Access Review</title>
<style>
:root {{ --ink:#17212b; --muted:#657487; --line:#dce3ea; --soft:#f5f7f9; --brand:#123b5d; --accent:#c79a18; }}
* {{ box-sizing:border-box; }} body {{ margin:0; font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; color:var(--ink); background:#fff; }}
header {{ background:linear-gradient(135deg,#102f4b,#1f5d83); color:#fff; padding:34px 42px 28px; }}
header .kicker {{ text-transform:uppercase; letter-spacing:.13em; font-size:11px; opacity:.78; }} h1 {{ margin:7px 0 8px; font-size:29px; }}
header p {{ margin:5px 0; color:#dceaf2; }} main {{ max-width:1500px; margin:auto; padding:28px 42px 50px; }}
h2 {{ font-size:20px; margin:34px 0 10px; color:var(--brand); border-bottom:2px solid var(--line); padding-bottom:7px; }}
h3 {{ font-size:16px; margin:22px 0 8px; }} .muted {{ color:var(--muted); }} .kpis {{ display:grid; grid-template-columns:repeat(6,minmax(150px,1fr)); gap:12px; margin:24px 0; }}
.kpi {{ border:1px solid var(--line); background:var(--soft); border-radius:8px; padding:15px; }} .kpi .num {{ font-size:27px; font-weight:700; color:var(--brand); }} .kpi .label {{ font-size:12px; color:var(--muted); }}
.alert {{ border-left:4px solid var(--accent); background:#fffbf0; padding:14px 18px; margin:16px 0; }} .alert strong {{ color:#785a00; }}
.badge {{ display:inline-block; border-radius:10px; padding:2px 7px; font-size:10px; font-weight:600; white-space:nowrap; }} .ok {{ background:#d9f1e2;color:#146b3a; }} .warn {{ background:#fff0c2;color:#765600; }} .bad {{ background:#f9d9dc;color:#9b1c2c; }} .muted {{ background:#edf0f3;color:#657487; }}
.table-wrap {{ overflow:auto; border:1px solid var(--line); border-radius:7px; margin:12px 0 22px; }}
table {{ border-collapse:collapse; width:100%; min-width:900px; font-size:12px; }} th {{ position:sticky; top:0; background:#e9eff4; color:#173a55; text-align:left; padding:9px 8px; border-bottom:1px solid var(--line); white-space:nowrap; }}
td {{ padding:8px; border-bottom:1px solid #edf0f3; vertical-align:top; }} tr:nth-child(even) td {{ background:#fbfcfd; }} code {{ background:#eef2f5; padding:1px 4px; border-radius:3px; }}
ul {{ padding-left:22px; }} li {{ margin:6px 0; }} .small {{ font-size:12px; }} .note {{ background:var(--soft); border:1px solid var(--line); border-radius:7px; padding:16px; }} footer {{ border-top:1px solid var(--line); margin-top:36px; padding-top:14px; color:var(--muted); font-size:11px; }}
@media(max-width:1000px) {{ .kpis {{ grid-template-columns:repeat(2,1fr); }} main,header {{ padding-left:20px; padding-right:20px; }} }}
@media print {{ header {{ background:#123b5d !important; -webkit-print-color-adjust:exact; }} .table-wrap {{ overflow:visible; }} th {{ position:static; }} body {{ font-size:10px; }} }}
</style></head><body>
<header><div class="kicker">Internal Audit · Cloud Security</div><h1>AWS Alternate Server Access Review</h1>
<p>Production and management accounts · Generated {esc(meta['generated'])}</p><p>Regions: {esc(', '.join(meta['regions']))} · {'CloudTrail lookback: ' + str(meta['lookback']) + ' days' if include_cloudtrail else 'Configuration-only review · CloudTrail disabled'}{(' · Endpoint IPs: ' + ', '.join(meta.get('source_ips') or [])) if meta.get('source_ips') else ''}</p></header>
<main>
<div class="alert"><strong>Scope note:</strong> Arcon is the client's approved access method, but Arcon activity is outside AWS IAM visibility. This review identifies the technical AWS paths that could bypass Arcon. It evaluates IAM policy entitlements, Identity Center assignments and instance-level security-group/NACL ingress. IAM permission does not by itself establish SSH connectivity: the source IP must also be permitted by the instance security group and subnet NACL.</div>
<div class="kpis">{kpi_html}</div>
<h2>Executive findings</h2><ul>{findings_html}</ul>
<h2>Human and role entitlements</h2>
<p class="muted">Only principals with at least one alternate server-access capability are shown. “Allow” means an IAM policy statement permits the action. “Conditional” indicates a condition is present; the condition and resource scope must still be validated. Service control policies, permissions boundaries and resource policies may further restrict access.</p>
{html_table(['Identity','Source','Account','Console','MFA','Last used',*cap_headers,'Conditions','Arcon'],identity_table,'No human identities were resolved.')}
<h2>EC2 exposure and connectability</h2>
{html_table(['Account','Region','Instance','Name','State','Private IP','Public IP','SSM status','Key pair','Instance profile','Risk flags'],inst_rows,'No EC2 instances found.')}
<h2>Administrative port reachability</h2>
<p class="muted">The SSH, RDP and WinRM sources below come from security groups attached to each instance. Where an endpoint IP was supplied, the Source IP result also evaluates the subnet NACL. “DENY (SG)” means the endpoint is not permitted by the instance security group. Prefix-list and SG-reference rules are marked unknown because they cannot be resolved from the collected data.</p>
{html_table(['Account','Region','Instance','Name','Public IP','SSH sources','RDP sources','WinRM sources','NACL','Source IP result'],[[i[h] for h in ['Account','Region','InstanceId','Name','PublicIP','SSHSources','RDPSources','WinRMSources','NACLId','SourceIPAccess']] for i in admin_rows],'No SSH/RDP/WinRM ingress rules are attached to the discovered instances.')}
<h2>World-open security-group exposure</h2>
<p class="muted">Instances below have any security-group ingress from 0.0.0.0/0 or ::/0. A public IP is not required for a route/NAT path; routing should be confirmed with the VPC owner.</p>
{html_table(['Account','Region','Instance','Name','State','Private IP','Public IP','SSM status','Key pair','Instance profile','Risk flags'],[[i[h] for h in ['Account','Region','InstanceId','Name','State','PrivateIP','PublicIP','SSMStatus','KeyName','IAMInstanceProfile','RiskFlags']] for i in exposure],'No world-open security-group ingress found.')}
{('<h2>Observed access</h2><p class="muted">Recent CloudTrail events and SSM session history. Actual use may be incomplete because CloudTrail event history is limited.</p>' + html_table(['Account','Region','Time','Source','Event','Actor','Actor type','Source IP','Target'],observed_rows,'No recent server-access activity found.')) if include_cloudtrail else ''}
<h2>Container and Kubernetes access</h2>
{html_table(['Region','Resource type','Resource','State/version','Execute/endpoint','Context'],container_rows,'Container collection was skipped or returned no resources.')}
<h2>Detailed CSV outputs</h2>
<ul>
<li><a href="ssm_access.csv">ssm_access.csv</a> — identities with SSM Session Manager or Run Command permissions and their online managed-instance targets.</li>
<li><a href="ec2_ssh_access.csv">ec2_ssh_access.csv</a> — instances with SSH ingress, allowed source CIDRs, NACL, and IAM Instance Connect principals.</li>
<li><a href="ssh_rules.csv">ssh_rules.csv</a> — every SSH rule attached to an instance, with source and security group.</li>
<li><a href="identity_access.csv">identity_access.csv</a> — full IAM/Identity Center capability matrix.</li>
<li><a href="instances.csv">instances.csv</a> — full EC2 inventory and administrative-port source detail.</li>
</ul>
<h2>Collection gaps</h2>
{html_table(['Account','Region','Command','Error'],err_rows,'No collection errors.')}
<div class="note"><strong>How to reconcile with Arcon</strong><br>
The report lists every principal with an alternate technical server-access capability. Export the approved Arcon user list to CSV and pass it with <code>--arcon-roster</code> to mark identities not present in the approved population. Any “No” in the Arcon column, any direct IAM user, and any non-Identity-Center assumable role should be reviewed before closure.</div>
<footer>Read-only assessment · IAM policy results are entitlement indicators, not an exploit test · Secret values and temporary credentials are not written to the report.</footer>
</main></body></html>"""
    return document


def render_markdown(meta, findings, rows, instances, exposure, observed, errors, include_cloudtrail=False):
    lines = [
        "# AWS Alternate Server Access Review", "",
        f"Generated: {meta['generated']}  ",
        f"Accounts: {', '.join(meta['accounts'])}  ",
        f"Regions: {', '.join(meta['regions'])}  ",
        "CloudTrail lookback: " + (str(meta['lookback']) + " days" if include_cloudtrail else "disabled — configuration-only review"),
        *( ["Endpoint IPs: " + ", ".join(meta.get("source_ips") or []) ] if meta.get("source_ips") else [] ), "",
        "> Arcon is the approved access method. This review identifies AWS technical paths that could bypass it. "
        "Policy Allow means an action is permitted by identity policy; conditions, SCPs and resource policies must be validated.", "",
        "## Executive findings", "",
    ]
    lines += [f"- {x}" for x in findings]
    lines += ["", "## Human and role entitlements", "",
              "| Identity | Source | Account | Console | MFA | Launch | SSM shell | SSM run | EIC | Reconfig | Arcon |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        c = r['capabilities']
        def st(k): return c.get(k, {}).get('status', 'No')
        lines.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r['identity'].replace('|','\\|'), r['source'].replace('|','\\|'), r['account'], r['console'], r['mfa'],
            st('launch'), st('ssm_shell'), st('ssm_run'), st('eic'), st('reconfig'), r['arcon']))
    lines += ["", "## EC2 exposure", "", "| Account | Region | Instance | Name | Public IP | SSH sources | RDP sources | Source IP result | SSM | Risk flags |", "|---|---|---|---|---|---|---|---|---|---|"]
    for i in instances:
        lines.append(f"| {i['Account']} | {i['Region']} | {i['InstanceId']} | {i['Name']} | {i['PublicIP']} | {i['SSHSources']} | {i['RDPSources']} | {i['SourceIPAccess']} | {i['SSMStatus']} | {i['RiskFlags']} |")
    if include_cloudtrail:
        lines += ["", "## Observed access", "", "| Account | Region | Time | Event | Actor | Source IP | Target |", "|---|---|---|---|---|---|---|"]
        for o in observed[:300]:
            lines.append(f"| {o['Account']} | {o['Region']} | {o['Time']} | {o['Event']} | {o['Actor']} | {o['SourceIP']} | {o['Target']} |")
    lines += ["", "## Detailed CSV outputs", "",
              "- `ssm_access.csv` — identities with SSM shell/Run Command access and online targets.",
              "- `ec2_ssh_access.csv` — SSH-enabled instances, allowed source CIDRs, NACL and EIC principals.",
              "- `ssh_rules.csv` — one row per SSH security-group rule.",
              "- `identity_access.csv` — full IAM and Identity Center entitlement matrix.",
              "- `instances.csv` — full EC2 inventory with SG/NACL details.",
              "", "## Collection gaps", ""]
    if errors:
        lines += [f"- {e.get('account')} / {e.get('region')}: {e.get('command')} — {e.get('error','')[:300]}" for e in errors]
    else:
        lines.append("No collection errors recorded.")
    lines += ["", "## Interpretation", "",
              "- Identity Center assignments are evaluated through the permission-set IAM role provisioned in each target account.",
              "- IAM users and human/cross-account assumable IAM roles are evaluated from attached, inline and group policies.",
              "- Service-only roles are excluded from the human entitlement table; instance-profile roles remain visible in the EC2 inventory.",
              "- SSH/RDP reachability is based on security groups attached to each instance and, where an endpoint IP is supplied, the subnet NACL. AWS route tables and public/private pathing should be validated.",
              "- ECS/EKS access is shown as platform inventory; Kubernetes audit logs are outside CloudTrail.",
              "- No credentials, passwords, API tokens or temporary session credentials are included in the report."]
    return "\n".join(lines) + "\n"



def bundle_payload(accounts: dict, management: dict | None, args, errors: list, commands: list) -> dict:
    clean_accounts = {}
    for label, bundle in accounts.items():
        clean_accounts[label] = {k: v for k, v in bundle.items() if k != "client"}
    return {
        "bundle_format": "aws-server-access-review/1",
        "version": VERSION,
        "generated": utcnow(),
        "management_account_id": args.management_account_id,
        "prod_account_id": args.prod_account_id,
        "regions": parse_accounts(args.regions),
        "cloudtrail_lookback_days": args.cloudtrail_lookback_days,
        "identity_center": (management or {}).get("idc") if management else None,
        "organization": (management or {}).get("organization") if management else None,
        "organization_accounts": (management or {}).get("accounts") if management else None,
        "accounts": clean_accounts,
        "errors": errors,
        "commands": commands,
    }


def write_bundle(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, default=str)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def read_bundle(path: str) -> dict:
    bundle_path = Path(path).expanduser()
    if not bundle_path.is_file():
        raise RuntimeError(f"Bundle not found: {bundle_path}")
    if bundle_path.suffix == ".gz":
        with gzip.open(bundle_path, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
    else:
        payload = json.loads(bundle_path.read_text(encoding="utf-8"))
    if payload.get("bundle_format") != "aws-server-access-review/1":
        raise RuntimeError(f"Unsupported bundle format: {bundle_path}")
    return payload



def current_account(client: AwsClient) -> str:
    identity = client.call(["sts", "get-caller-identity"], allow_fail=True)
    if not identity or not identity.get("Account"):
        raise RuntimeError("Unable to resolve the current AWS account. Check CloudShell credentials.")
    return identity["Account"]


def idc_instance_owner(client: AwsClient, regions: list[str], preferred: str) -> tuple[str | None, str | None]:
    candidates = []
    for region in [preferred, "ap-south-1", "us-east-1", *regions]:
        if region and region not in candidates:
            candidates.append(region)
    for region in candidates:
        response = client.call(["sso-admin", "list-instances"], region=region, allow_fail=True)
        instances = (response or {}).get("Instances") or []
        if instances:
            return instances[0].get("OwnerAccountId"), region
    return None, None


def detect_mode(session: AwsClient, args, regions: list[str]) -> tuple[str, str, str | None]:
    account = current_account(session)
    org = session.call(["organizations", "describe-organization"], allow_fail=True) or {}
    master = ((org.get("Organization") or {}).get("MasterAccountId"))
    if args.mode != "auto":
        return args.mode, account, master
    if master:
        return ("collect-management" if account == master else "collect-prod"), account, master
    owner, _ = idc_instance_owner(session, regions, args.idc_region)
    if owner:
        return ("collect-management" if account == owner else "collect-prod"), account, owner
    if args.management_account_id and account == args.management_account_id:
        return "collect-management", account, master
    if args.prod_account_id and account == args.prod_account_id:
        return "collect-prod", account, master
    aliases = session.call(["iam", "list-account-aliases"], allow_fail=True) or {}
    alias_text = " ".join(aliases.get("AccountAliases") or []).casefold()
    if "prod" in alias_text:
        return "collect-prod", account, master
    # Last-resort interactive check rather than silently misclassifying an account.
    if sys.stdin.isatty():
        answer = input(
            f"\nCould not auto-detect whether account {account} is Prod or Management.\n"
            "Is this the production/member account? [Y/n]: "
        ).strip().lower()
        return ("collect-prod" if answer in ("", "y", "yes") else "collect-management"), account, master
    raise RuntimeError(
        "Could not auto-detect the account role. Run with --mode collect-management or --mode collect-prod, "
        "or set MGMT_ACCOUNT_ID / PROD_ACCOUNT_ID."
    )


def discover_prod_account(session: AwsClient, current: str, args) -> str:
    if args.prod_account_id:
        return args.prod_account_id
    raise RuntimeError(
        "The production account ID must be supplied explicitly in management mode. "
        "Use --prod-account-id <id> or set PROD_ACCOUNT_ID. Account-name discovery is intentionally disabled."
    )


def find_bundle(explicit: str | None, filename: str, default_dir: str) -> str:
    if explicit:
        return explicit
    candidates = [Path.cwd() / filename, Path.cwd() / default_dir / filename]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise RuntimeError(
        f"Could not find {filename}. Place it in the current directory or pass its path explicitly."
    )


def resolve_default_roster(value: str | None) -> str | None:
    if value:
        return value
    local = Path.cwd() / "arcon-approved-users.csv"
    return str(local) if local.is_file() else None


def resolve_split_accounts(client: AwsClient, mode: str, current: str, master: str | None,
                           args, regions: list[str]) -> tuple[str, str]:
    if mode == "collect-prod":
        if args.prod_account_id and args.prod_account_id != current:
            raise RuntimeError(
                f"The active profile is account {current}, but --prod-account-id is {args.prod_account_id}. "
                "Run this mode from the Prod CloudShell or a Prod read-only profile."
            )
        prod_id = current
        management_id = master or args.management_account_id or ""
        return management_id, prod_id
    # Management collection or full mode.
    management_id = master or args.management_account_id or current
    if current != management_id:
        raise RuntimeError(
            f"{mode} must run in the management account, but the active account is {current}. "
            "Use the management CloudShell/profile."
        )
    prod_id = discover_prod_account(client, current, args)
    return management_id, prod_id



def build_ssm_access_rows(access_rows: list[dict], instances: list[dict]) -> list[dict]:
    online = defaultdict(list)
    managed = defaultdict(list)
    for instance in instances:
        if instance.get("SSMManaged"):
            managed[instance["Account"]].append(instance["InstanceId"])
        if instance.get("SSMStatus") == "Online":
            online[instance["Account"]].append(instance["InstanceId"])
    grouped = {}
    for row in access_rows:
        shell = row["capabilities"].get("ssm_shell", {}).get("status", "No")
        run = row["capabilities"].get("ssm_run", {}).get("status", "No")
        if shell not in ("Allow", "Conditional") and run not in ("Allow", "Conditional"):
            continue
        key = (row["account"], row["identity"])
        item = grouped.setdefault(key, {
            "Account": row["account"], "Identity": row["identity"], "Source": row["source"],
            "RoleOrPermissionSet": set(), "Conditions": set(), "Arcon": row.get("arcon", "Not checked"),
            "SSMShell": "No", "SSMRunCommand": "No", "Console": row.get("console", ""),
            "MFA": row.get("mfa", ""), "LastUsed": row.get("last_used", ""),
        })
        item["RoleOrPermissionSet"].add(row.get("role_or_pset", ""))
        if row.get("conditions"):
            item["Conditions"].add(row["conditions"])
        if shell in ("Allow", "Conditional"):
            item["SSMShell"] = shell
        if run in ("Allow", "Conditional"):
            item["SSMRunCommand"] = run
        if row.get("arcon") == "No":
            item["Arcon"] = "No"
    out = []
    for (account, identity), item in sorted(grouped.items()):
        targets = online.get(account, [])
        out.append({
            "Account": account, "Identity": identity, "Source": item["Source"],
            "RoleOrPermissionSet": "; ".join(sorted(x for x in item["RoleOrPermissionSet"] if x)),
            "Conditions": "; ".join(sorted(x for x in item["Conditions"] if x)),
            "Arcon": item["Arcon"], "SSMShell": item["SSMShell"],
            "SSMRunCommand": item["SSMRunCommand"], "Console": item["Console"], "MFA": item["MFA"],
            "LastUsed": item["LastUsed"], "ManagedInstanceCount": len(managed.get(account, [])),
            "OnlineInstanceCount": len(targets), "OnlineTargetInstances": ", ".join(targets),
            "Note": "Action-level IAM match. Resource restrictions and SCPs may limit which managed instances are reachable.",
        })
    return out


def build_ssh_instance_rows(instances: list[dict], access_rows: list[dict]) -> list[dict]:
    eic = defaultdict(list)
    for row in access_rows:
        if row["capabilities"].get("eic", {}).get("status") in ("Allow", "Conditional"):
            eic[row["account"]].append(row["identity"])
    out = []
    for instance in instances:
        rules = [r for r in instance.get("AdminRules", []) if r.get("AdministrativeService") == "SSH"]
        if not rules:
            continue
        cidrs = sorted({r["AllowedSource"] for r in rules if r.get("SourceType") == "CIDR"})
        refs = sorted({r["AllowedSource"] for r in rules if r.get("SourceType") != "CIDR"})
        tested = []
        for verdict in (instance.get("SourceIPAccess") or "").split("; "):
            if verdict and "SSH=ALLOW" in verdict:
                tested.append(verdict.split(":", 1)[0])
        out.append({
            "Account": instance["Account"], "Region": instance["Region"],
            "InstanceId": instance["InstanceId"], "Name": instance["Name"], "State": instance["State"],
            "PrivateIP": instance["PrivateIP"], "PublicIP": instance["PublicIP"],
            "SSHAllowedCIDRs": ", ".join(cidrs) or "None",
            "SSHReferenceOnlySources": ", ".join(refs) or "None",
            "SSHWorldOpen": "Yes" if any(c in ("0.0.0.0/0", "::/0") for c in cidrs) else "No",
            "NACLId": instance.get("NACLId", ""), "SourceIPResult": instance.get("SourceIPAccess", ""),
            "SourceIPsAllowedSSH": ", ".join(tested) or "None",
            "KeyName": instance.get("KeyName", ""), "SSMManaged": "Yes" if instance.get("SSMManaged") else "No",
            "SSMStatus": instance.get("SSMStatus", ""),
            "EICEndpointInVpc": "Yes" if instance.get("EICEndpointInVpc") else "No",
            "IAMInstanceConnectPrincipals": "; ".join(sorted(set(eic.get(instance["Account"], [])))) or "None",
            "Note": "Direct SSH with a key cannot be attributed to an IAM identity from AWS configuration. Source CIDRs define network eligibility; IAM Instance Connect users are listed separately.",
        })
    return out


def build_ssh_rule_rows(instances: list[dict]) -> list[dict]:
    out = []
    for instance in instances:
        for rule in instance.get("AdminRules", []):
            if rule.get("AdministrativeService") != "SSH":
                continue
            out.append({
                "Account": instance["Account"], "Region": instance["Region"],
                "InstanceId": instance["InstanceId"], "Name": instance["Name"],
                "PublicIP": instance["PublicIP"], "Port": rule.get("Port", 22),
                "AllowedSource": rule.get("AllowedSource", ""), "SourceType": rule.get("SourceType", ""),
                "SecurityGroupId": rule.get("SecurityGroupId", ""), "NACLId": instance.get("NACLId", ""),
                "SourceIPResult": instance.get("SourceIPAccess", ""),
            })
    return out


def generate_report(out_root: Path, accounts: dict, idc_data: dict | None, regions: list[str],
                    lookback: int, errors: list, roster: set[str], commands: list,
                    source_ips: list[str] | None = None, include_cloudtrail: bool = False) -> int:
    print("[*] Evaluating IAM and Identity Center entitlements...")
    identity_rows, evidence = build_identity_rows(accounts, idc_data, roster, errors)
    access_rows = [
        r for r in identity_rows
        if any(v.get("status") in ("Allow", "Conditional") for v in r.get("capabilities", {}).values())
    ]
    instances, exposure = analyze_instances(accounts, source_ips or [])
    observed = analyze_observed(accounts) if include_cloudtrail else []
    containers = {"ecs": [], "eks": []}
    for bundle in accounts.values():
        for region in bundle.get("regions", {}).values():
            containers["ecs"] += region.get("containers", {}).get("ecs", [])
            containers["eks"] += region.get("containers", {}).get("eks", [])
    findings = build_findings(access_rows, instances, exposure, observed, idc_data, accounts, roster)

    headers = ["account", "account_id", "identity", "source", "role_or_pset", "console", "mfa", "last_used", "conditions", "arcon"]
    for key, label, _ in CAPABILITIES:
        headers.append(key)
    csv_rows = []
    for row in identity_rows:
        item = {k: row.get(k, "") for k in headers if k in row}
        for key, label, _ in CAPABILITIES:
            item[key] = row["capabilities"].get(key, {}).get("status", "No")
        csv_rows.append(item)
    report_csv(out_root / "identity_access.csv", headers, csv_rows)
    instance_headers = [
        "Account", "Region", "InstanceId", "Name", "State", "Type", "Platform", "PrivateIP", "PublicIP",
        "VpcId", "SubnetId", "IAMInstanceProfile", "KeyName", "SSMManaged", "SSMStatus",
        "EICEndpointInVpc", "SerialConsoleAccountEnabled", "SecurityGroups", "SSHSources", "RDPSources",
        "WinRMSources", "AdminIngress", "SourceIPAccess", "NACLId", "WorldOpenRules", "RiskFlags", "Environment",
    ]
    report_csv(out_root / "instances.csv", instance_headers, instances)
    report_csv(out_root / "direct_exposure.csv", instance_headers, exposure)
    report_csv(out_root / "observed_access.csv",
               ["Account", "Region", "Time", "AccessType", "Event", "Actor", "ActorType", "SourceIP", "Target", "Status", "Evidence"],
               observed)
    report_csv(out_root / "container_access.csv",
               ["Region", "Type", "Name", "Status", "Detail", "Cluster"],
               [{"Region": c.get("Region"), "Type": "ECS service", "Name": c.get("Service"), "Status": c.get("Status"),
                 "Detail": "ExecuteCommand enabled" if c.get("EnableExecuteCommand") else "ExecuteCommand not enabled",
                 "Cluster": c.get("Cluster")} for c in containers["ecs"]] +
               [{"Region": c.get("Region"), "Type": "EKS cluster", "Name": c.get("Cluster"), "Status": c.get("Version"),
                 "Detail": f"Public endpoint: {c.get('EndpointPublicAccess')}",
                 "Cluster": f"Access entries: {len(c.get('AccessEntries', []))}"} for c in containers["eks"]])
    report_csv(out_root / "collection_errors.csv", ["account", "region", "command", "error"], errors)
    ssm_rows = build_ssm_access_rows(access_rows, instances)
    ssh_rows = build_ssh_instance_rows(instances, access_rows)
    ssh_rule_rows = build_ssh_rule_rows(instances)
    report_csv(out_root / "ssm_access.csv",
               ["Account", "Identity", "Source", "RoleOrPermissionSet", "Conditions", "Arcon",
                "SSMShell", "SSMRunCommand", "Console", "MFA", "LastUsed", "ManagedInstanceCount",
                "OnlineInstanceCount", "OnlineTargetInstances", "Note"], ssm_rows)
    report_csv(out_root / "ec2_ssh_access.csv",
               ["Account", "Region", "InstanceId", "Name", "State", "PrivateIP", "PublicIP",
                "SSHAllowedCIDRs", "SSHReferenceOnlySources", "SSHWorldOpen", "NACLId",
                "SourceIPResult", "SourceIPsAllowedSSH", "KeyName", "SSMManaged", "SSMStatus",
                "EICEndpointInVpc", "IAMInstanceConnectPrincipals", "Note"], ssh_rows)
    report_csv(out_root / "ssh_rules.csv",
               ["Account", "Region", "InstanceId", "Name", "PublicIP", "Port", "AllowedSource",
                "SourceType", "SecurityGroupId", "NACLId", "SourceIPResult"], ssh_rule_rows)
    write_json(out_root / "policy_evidence.json", evidence)
    account_ids = {label: bundle.get("account_id", "") for label, bundle in accounts.items()}
    write_json(out_root / "report_data.json", {
        "metadata": {"version": VERSION, "generated": utcnow(), "accounts": sorted(accounts),
                     "account_ids": account_ids, "regions": regions, "idc": (idc_data or {}).get("instance", {}),
                     "cloudtrail_included": include_cloudtrail, "cloudtrail_lookback_days": lookback,
                     "source_ips": source_ips or [], "arcon_roster_supplied": bool(roster)},
        "findings": findings, "identities": identity_rows, "instances": instances,
        "direct_exposure": exposure, "observed": observed, "containers": containers, "errors": errors,
    })
    meta = {"generated": utcnow(), "regions": regions, "lookback": lookback,
            "accounts": ["production", "management"], "source_ips": source_ips or []}
    html_doc = render_html(meta, findings, access_rows, instances, exposure, observed, errors,
                           containers, accounts, len(roster), include_cloudtrail)
    (out_root / "server_access_report.html").write_text(html_doc, encoding="utf-8")
    md = render_markdown(meta, findings, access_rows, instances, exposure, observed, errors, include_cloudtrail)
    (out_root / "server_access_report.md").write_text(md, encoding="utf-8")
    raw = out_root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    write_json(raw / "collection_commands.json", commands)
    for produced in out_root.iterdir():
        if produced.is_file():
            try:
                produced.chmod(0o600)
            except OSError:
                pass
    print(f"[✓] Report: {out_root / 'server_access_report.html'}")
    print(f"[✓] Identity evidence: {out_root / 'identity_access.csv'}")
    print(f"[✓] Observed access: {out_root / 'observed_access.csv'}")
    print(f"[✓] Collection gaps: {len(errors)}")
    if errors:
        print("[!] Review collection_errors.csv before relying on the result.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only AWS alternate server access review. Default mode auto-collects the current account.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--mode", choices=["auto", "full", "collect-management", "collect-prod", "merge"], default="auto",
                        help="auto collects the current account; merge builds the report from two downloaded bundles.")
    parser.add_argument("--management-profile", default=None, help="Optional AWS CLI profile for the management account.")
    parser.add_argument("--prod-profile", default=None, help="Optional AWS CLI profile for the production account.")
    parser.add_argument("--prod-role-arn", default=None, help="Role for legacy full mode; not used by auto/split modes.")
    parser.add_argument("--management-account-id", default=DEFAULT_MGMT_ACCOUNT,
                        help="Optional; usually auto-detected from STS/Organizations.")
    parser.add_argument("--prod-account-id", default=DEFAULT_PROD_ACCOUNT,
                        help="Production account ID; required for collect-management and validated in collect-prod.")
    parser.add_argument("--regions", default=DEFAULT_REGIONS, help="Comma-separated workload regions.")
    parser.add_argument("--idc-region", default=DEFAULT_IDC_REGION,
                        help="Identity Center API region; discovery also tries ap-south-1 and us-east-1.")
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--bundle-out", default=None, help="Override the generated bundle path.")
    parser.add_argument("--management-bundle", default=None)
    parser.add_argument("--prod-bundle", default=None)
    parser.add_argument("--cloudtrail-lookback-days", type=int, default=30)
    parser.add_argument("--include-cloudtrail", action="store_true", default=DEFAULT_INCLUDE_CLOUDTRAIL,
                        help="Also collect CloudTrail activity; disabled by default for configuration-only review.")
    parser.add_argument("--source-ip", action="append", default=[],
                        help="Endpoint IP to test against instance SG/NACL rules; repeat or pass comma-separated values.")
    parser.add_argument("--skip-containers", action="store_true")
    parser.add_argument("--arcon-roster", default=DEFAULT_ARCON_ROSTER,
                        help="Optional approved-user CSV; defaults to ./arcon-approved-users.csv when present.")
    parser.add_argument("--credential-report", action="append", default=[],
                        help="Manual IAM credential-report CSV for offline merge; repeat for each account.")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args()

    regions = parse_accounts(args.regions)
    if not regions:
        parser.error("--regions must contain at least one region")
    args.arcon_roster = resolve_default_roster(args.arcon_roster)
    if args.arcon_roster and not Path(args.arcon_roster).expanduser().is_file():
        parser.error(f"Arcon roster not found: {args.arcon_roster}")
    roster = load_roster(args.arcon_roster)
    errors, commands = [], []

    if args.mode == "merge":
        out_root = Path(args.output_dir or "server-access-final").expanduser().resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        os.chmod(out_root, 0o700)
        print(f"[*] AWS alternate server access review v{VERSION} (offline merge)")
        print(f"[*] Output: {out_root}")
        mgmt_path = find_bundle(args.management_bundle, "management_bundle.json.gz", "server-access-management")
        prod_path = find_bundle(args.prod_bundle, "prod_bundle.json.gz", "server-access-prod")
        print(f"[*] Management bundle: {mgmt_path}")
        print(f"[*] Production bundle: {prod_path}")
        mgmt_payload = read_bundle(mgmt_path)
        prod_payload = read_bundle(prod_path)
        mgmt_id = mgmt_payload.get("management_account_id")
        prod_id = prod_payload.get("prod_account_id")
        mgmt_from_prod = prod_payload.get("management_account_id")
        if mgmt_id and mgmt_from_prod and mgmt_id != mgmt_from_prod:
            raise RuntimeError("The two bundles refer to different management account IDs.")
        if mgmt_payload.get("prod_account_id") and prod_id and mgmt_payload.get("prod_account_id") != prod_id:
            raise RuntimeError("The two bundles refer to different production account IDs.")
        accounts = {}
        accounts.update(prod_payload.get("accounts", {}))
        accounts.update(mgmt_payload.get("accounts", {}))
        if set(accounts) != {"prod", "management"}:
            raise RuntimeError(f"Expected prod and management bundles; got accounts: {sorted(accounts)}")
        errors = (mgmt_payload.get("errors") or []) + (prod_payload.get("errors") or [])
        commands = (mgmt_payload.get("commands") or []) + (prod_payload.get("commands") or [])
        credential_reports = load_credential_reports(args.credential_report)
        if credential_reports:
            errors = attach_credential_reports(accounts, credential_reports, errors)
            print(f"[*] Loaded manual credential reports for: {', '.join(sorted(credential_reports))}")
        merged_regions = sorted({r for b in accounts.values() for r in (b.get("regions") or {})})
        lookback = max(mgmt_payload.get("cloudtrail_lookback_days", 0), prod_payload.get("cloudtrail_lookback_days", 0))
        return generate_report(out_root, accounts, mgmt_payload.get("identity_center"), merged_regions or regions,
                               lookback, errors, roster, commands,
                               source_ips=parse_source_ips(args.source_ip),
                               include_cloudtrail=args.include_cloudtrail)

    # Resolve the current account and choose the appropriate split-collection mode.
    if args.mode == "collect-prod":
        session_profile = args.prod_profile
    elif args.mode in ("collect-management", "full"):
        session_profile = args.management_profile
    else:
        session_profile = None
    detection_errors = []
    session = AwsClient("detector", detection_errors, commands, profile=session_profile)
    mode, current, master = detect_mode(session, args, regions)
    args.mode = mode
    print(f"[*] AWS alternate server access review v{VERSION} ({mode})")
    print(f"[*] Current account: {current}")

    management_id, prod_id = resolve_split_accounts(session, mode, current, master, args, regions)
    args.management_account_id = management_id
    args.prod_account_id = prod_id
    if mode == "collect-prod":
        print(f"[*] Production account: {prod_id}")
    else:
        print(f"[*] Management account: {management_id}")
        print(f"[*] Production account: {prod_id}")

    if mode == "collect-management":
        out_root = Path(args.output_dir or "server-access-management").expanduser().resolve()
        raw = out_root / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        os.chmod(out_root, 0o700)
        print(f"[*] Output: {out_root}")
        mgmt = AwsClient("management", errors, commands, profile=args.management_profile)
        print("[*] Collecting management, organization and Identity Center data...")
        management = collect_management(mgmt, raw, prod_id, management_id,
                                        args.idc_region, regions, errors)
        print("[*] Collecting management account resources...")
        mgmt_bundle = collect_account("management", mgmt, management_id, regions, out_root, errors,
                                      skip_cloudtrail=not args.include_cloudtrail, skip_containers=args.skip_containers,
                                      lookback_days=args.cloudtrail_lookback_days)
        mgmt_bundle["idc"] = management.get("idc")
        payload = bundle_payload({"management": mgmt_bundle}, management, args, errors, commands)
        bundle_path = Path(args.bundle_out).expanduser() if args.bundle_out else out_root / "management_bundle.json.gz"
        write_bundle(bundle_path, payload)
        print(f"[✓] Management bundle: {bundle_path}")
        print("[*] Download it from CloudShell, then run `python3 sisyphus.py` in the Prod CloudShell.")
        if errors:
            print(f"[!] {len(errors)} collection gaps are recorded in the bundle.")
        return 0

    if mode == "collect-prod":
        out_root = Path(args.output_dir or "server-access-prod").expanduser().resolve()
        raw = out_root / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        os.chmod(out_root, 0o700)
        print(f"[*] Output: {out_root}")
        prod = AwsClient("prod", errors, commands, profile=args.prod_profile)
        print("[*] Collecting production account data (no cross-account role assumption)...")
        production = collect_account("prod", prod, prod_id, regions, out_root, errors,
                                     skip_cloudtrail=not args.include_cloudtrail, skip_containers=args.skip_containers,
                                     lookback_days=args.cloudtrail_lookback_days)
        payload = bundle_payload({"prod": production}, None, args, errors, commands)
        bundle_path = Path(args.bundle_out).expanduser() if args.bundle_out else out_root / "prod_bundle.json.gz"
        write_bundle(bundle_path, payload)
        print(f"[✓] Production bundle: {bundle_path}")
        print("[*] Download it, then run `python3 sisyphus.py --mode merge` locally.")
        if errors:
            print(f"[!] {len(errors)} collection gaps are recorded in the bundle.")
        return 0

    # Legacy full mode retained for organizations where cross-account role assumption works.
    out_root = Path(args.output_dir or "server-access-full").expanduser().resolve()
    raw = out_root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    os.chmod(out_root, 0o700)
    print(f"[*] Output: {out_root}")
    mgmt = AwsClient("management", errors, commands, profile=args.management_profile)
    prod_credentials = None
    if not args.prod_profile:
        role_arn = args.prod_role_arn or f"arn:aws:iam::{prod_id}:role/{DEFAULT_PROD_ROLE}"
        print(f"[*] Assuming production role: {role_arn}")
        prod_credentials = request_account_credentials(mgmt, role_arn, errors)
    prod = AwsClient("prod", errors, commands, profile=args.prod_profile, credentials=prod_credentials)
    print("[*] Collecting management, organization and Identity Center data...")
    management = collect_management(mgmt, raw, prod_id, management_id, args.idc_region, regions, errors)
    print("[*] Collecting production account data...")
    production = collect_account("prod", prod, prod_id, regions, out_root, errors,
                                 skip_cloudtrail=not args.include_cloudtrail, skip_containers=args.skip_containers,
                                 lookback_days=args.cloudtrail_lookback_days)
    print("[*] Collecting management account resources...")
    mgmt_bundle = collect_account("management", mgmt, management_id, regions, out_root, errors,
                                  skip_cloudtrail=not args.include_cloudtrail, skip_containers=args.skip_containers,
                                  lookback_days=args.cloudtrail_lookback_days)
    mgmt_bundle["idc"] = management.get("idc")
    accounts = {"prod": production, "management": mgmt_bundle}
    for bundle in accounts.values():
        bundle["client"] = prod if bundle is production else mgmt
    return generate_report(out_root, accounts, management.get("idc"), regions,
                           args.cloudtrail_lookback_days, errors, roster, commands,
                           source_ips=parse_source_ips(args.source_ip),
                           include_cloudtrail=args.include_cloudtrail)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
