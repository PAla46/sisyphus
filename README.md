# AWS Alternate Server Access Review

## Purpose

`sisyphus.py` is a read-only CloudShell assessment for an AWS Organization. It identifies **technical AWS paths that could bypass Arcon**, the client's approved server-access method.

It reviews both the management and production accounts and answers four questions:

1. **Who can reach a server indirectly through AWS control-plane permissions?**
   - Launch/reconfigure EC2, attach IAM roles, retrieve Windows passwords, access volume/snapshot data.
   - Open SSM Session Manager shells or run SSM commands.
   - Use EC2 Instance Connect or the EC2 serial console.
   - Use ECS Exec or the EKS Kubernetes API.
2. **Which humans hold those permissions?**
   - IAM Identity Center users and groups, via their account assignments and permission-set IAM roles.
   - Direct IAM users and their groups.
   - Human, federated or cross-account assumable IAM roles.
3. **Which servers are exposed or connectable?**
   - EC2 inventory, public IPs, IAM instance profiles, key pairs and SSM status.
   - Security-group ingress from `0.0.0.0/0` or `::/0`, especially SSH, RDP, WinRM or all ports.
   - EC2 Instance Connect endpoints and account-level serial-console enablement.
4. **Can a specific endpoint actually reach the instance?**
   - Security groups attached to each instance.
   - The subnet network ACL.
   - SSH, RDP and WinRM sources.
   - Whether a supplied endpoint IP is permitted end-to-end by SG and NACL.

CloudTrail is **not collected by default**. This is a configuration review. Use `--include-cloudtrail` only if activity history is explicitly required.

## Quick start (recommended)

No `chmod` is required. Prod is supplied explicitly; management account and Identity Center region are still auto-detected.

### Management CloudShell

```bash
python3 sisyphus.py \
  --mode collect-management \
  --prod-account-id <production-account-id>
```

This writes:

```text
server-access-management/management_bundle.json.gz
```

Download that file from CloudShell.

### Production CloudShell

Open CloudShell in the production account and run:

```bash
python3 sisyphus.py \
  --mode collect-prod \
  --prod-account-id <production-account-id>
```

The script verifies that the current account matches the supplied Prod account ID. It writes:

```text
server-access-prod/prod_bundle.json.gz
```

Download that file.

### Local workstation

Put both bundles in the current directory, then run:

```bash
python3 sisyphus.py --mode merge --source-ip <endpoint-ip>
```

The merge auto-finds `management_bundle.json.gz` and `prod_bundle.json.gz`, uses `./arcon-approved-users.csv` when present, and writes `server-access-final/server_access_report.html`.

If automatic credential-report collection failed, download the IAM credential report from each account console and pass both files during merge:

```bash
python3 sisyphus.py --mode merge \
  --source-ip <endpoint-ip> \
  --credential-report ./management-credentials.csv \
  --credential-report ./production-credentials.csv
```

The report accounts for each CSV by the AWS account ID in the ARN, regardless of order.

If you do not want to repeat the Prod ID, set it once:

```bash
export PROD_ACCOUNT_ID="<production-account-id>"
```

Then use `--mode collect-management` and `--mode collect-prod` without repeating the ID.

## Why Arcon is not queried directly

Arcon is a PAM layer outside AWS IAM. AWS APIs cannot determine whether a person used Arcon or was approved inside Arcon. The script therefore reports every alternate AWS technical path and, optionally, compares identities with an exported Arcon user roster.

Supply the roster using `--arcon-roster`. Any matched identity is marked `Yes`; an identity with server-access permissions that is not in the roster is marked `No` and needs review.

Example roster (`arcon-approved-users.csv`):

```csv
UserName,Email,Role
Deepak Sharma,deepak.sharma@example.com,Server Admin
john.doe,john.doe@example.com,Windows Admin
```

A template is included as `arcon-approved-users-template.csv`. Any cell containing a username, email, display name or email local-part can match. Column names are not mandatory.

## Prerequisites

Run the script from **CloudShell in the management account**:

- Management account: `<management-account-id>`
- Production account: `<production-account-id>`
- Identity Center home region: `ap-south-1` by default; the script also tries `us-east-1`
- Workload regions: `ap-south-1,ap-south-2`

The management identity needs read-only access to:

```text
sts:GetCallerIdentity
sts:AssumeRole                         (only for the production read role)
organizations:DescribeOrganization
organizations:ListAccounts
organizations:ListPolicies
sso-admin:ListInstances
sso-admin:ListPermissionSets
sso-admin:DescribePermissionSet
sso-admin:ListAccountAssignments
identitystore:ListUsers
identitystore:ListGroups
identitystore:ListGroupMembershipsForMember
iam:GetAccountAuthorizationDetails
iam:GetAccountSummary
iam:GetAccountPasswordPolicy
iam:GenerateCredentialReport
iam:GetCredentialReport
iam:GetPolicy
iam:GetPolicyVersion
ec2:DescribeInstances
ec2:DescribeSecurityGroups
ec2:DescribeNetworkAcls
ec2:DescribeSubnets
ec2:DescribeKeyPairs
ec2:DescribeInstanceConnectEndpoints
ec2:GetSerialConsoleAccessStatus
ssm:DescribeInstanceInformation
ssm:DescribeSessions
cloudtrail:LookupEvents
ecs:ListClusters
ecs:DescribeClusters
ecs:ListServices
ecs:DescribeServices
eks:ListClusters
eks:DescribeCluster
eks:ListAccessEntries
eks:DescribeAccessEntry
eks:ListAssociatedAccessPolicies
```

The production role/profile needs read access for IAM, EC2, SSM, ECS and EKS. CloudTrail is only needed when `--include-cloudtrail` is used.

Recommended managed policies for the audit role are `SecurityAudit` and `ReadOnlyAccess`, plus the explicit `sso-admin`/`identitystore` read permissions above. **Do not use write permissions for this assessment.**

## Advanced running options

### Option A: legacy single run using cross-account role assumption

```bash
python3 sisyphus.py \
  --mode full \
  --prod-role-arn arn:aws:iam::<production-account-id>:role/OrganizationAccountAccessRole \
  --management-account-id <management-account-id> \
  --prod-account-id <production-account-id> \
  --regions ap-south-1,ap-south-2 \
  --idc-region ap-south-1 \
  --cloudtrail-lookback-days 30 \
  --arcon-roster ./arcon-approved-users.csv
```

### Option B: single run with two existing AWS CLI profiles

If both accounts are configured as SSO profiles:

```bash
python3 sisyphus.py \
  --mode full \
  --management-profile management-readonly \
  --prod-profile production-readonly \
  --management-account-id <management-account-id> \
  --prod-account-id <production-account-id> \
  --regions ap-south-1,ap-south-2 \
  --idc-region ap-south-1 \
  --arcon-roster ./arcon-approved-users.csv
```

### Test one or more endpoint IPs against instance SGs and NACLs

The merge is offline. Pass the workstation, VPN, Arcon, or office egress IP:

```bash
python3 sisyphus.py --mode merge --source-ip 203.0.113.10
```

Multiple endpoints:

```bash
python3 sisyphus.py --mode merge \
  --source-ip 203.0.113.10,198.51.100.25
```

The report shows, per instance:

- SSH/RDP/WinRM source CIDRs configured in attached security groups
- Subnet NACL
- `ALLOW` only when both SG and NACL permit the source IP
- `DENY (SG)` when the endpoint is not in a matching security-group CIDR
- `UNKNOWN` when a prefix-list rule cannot be resolved

IAM permission alone does not establish direct SSH. The endpoint IP must be allowed by the SG/NACL, or the user must use SSM or an EC2 Instance Connect endpoint.

Useful options:

```text
--source-ip IP[,IP]          Test endpoint IPs against SG and NACL
--credential-report FILE     Manual IAM credential CSV; repeat for each account
--include-cloudtrail         Optional: also collect CloudTrail activity
--skip-containers            Skip ECS and EKS inventory
--output-dir PATH            Choose a specific output folder
```

## Output

Depending on the mode, results are written to `server-access-management/`, `server-access-prod/`, or `server-access-final/`:

```text
server-access-final/
├── server_access_report.html       Management-ready report
├── server_access_report.md         Markdown version
├── identity_access.csv             Full principal/account entitlement matrix
├── ssm_access.csv                  People/roles with SSM shell or Run Command access and targets
├── ec2_ssh_access.csv              SSH-enabled instances, allowed CIDRs and EIC principals
├── ssh_rules.csv                   One row per SSH security-group rule
├── instances.csv                   EC2 inventory with SG/NACL details
├── direct_exposure.csv             Instances with world-open security groups
├── observed_access.csv             Empty unless --include-cloudtrail is used
├── container_access.csv            ECS/EKS access inventory
├── collection_errors.csv           Permission or collection gaps
├── policy_evidence.json            Matching policy statements and actions
├── report_data.json                Structured report data
└── raw/                            Original AWS CLI responses
```

Output files are permission-restricted because they contain staff identities and security-sensitive configuration.

## How to read the result

- **Allow** — an identity-based policy statement permits the action.
- **Conditional** — a policy condition is present. The condition, resource scope and MFA context must be validated in IAM Policy Simulator or with the application owner.
- **Denied** — an explicit IAM deny matches the action. **Denied (conditional)** means the deny applies only when its condition is met; review the context. Service control policies can impose additional restrictions and are not fully evaluated.
- **No** — no matching allow was found in the retrieved identity policies.

The report is an **entitlement and exposure review**, not an exploitation test. It does not prove that a person used an alternate path. Confirm findings with:

- IAM Policy Simulator and the actual resource ARNs.
- AWS CloudTrail events and SSM session history, when `--include-cloudtrail` is enabled.
- Arcon session/approval records.
- VPC route tables, network ACLs and security groups.
- Business owners for legitimate administrative and automation use.

## Collection gaps to review

`collection_errors.csv` must be reviewed before issuing the report. Common expected causes are:

- CloudShell role lacks `sso-admin` or `identitystore` permissions.
- Production role name differs from `OrganizationAccountAccessRole`.
- The selected regions are not enabled in an account.
- EKS access-entry APIs are denied.
- CloudTrail event history is restricted or older than 90 days (only when `--include-cloudtrail` is used).

Do not treat an empty result as evidence of no access if collection errors are present.


## Workaround when `sts:AssumeRole` is unavailable

The script can run **without any cross-account role assumption** by collecting each account separately:

### Step 1 — Management CloudShell

```bash
python3 sisyphus.py \
  --mode collect-management \
  --management-account-id <management-account-id> \
  --prod-account-id <production-account-id> \
  --regions ap-south-1,ap-south-2 \
  --idc-region ap-south-1 \
  --output-dir ./server-access-management
```

Download:

```text
./server-access-management/management_bundle.json.gz
```

### Step 2 — Production CloudShell

Open CloudShell while signed into the production account. Do **not** pass `--prod-role-arn`:

```bash
python3 sisyphus.py \
  --mode collect-prod \
  --management-account-id <management-account-id> \
  --prod-account-id <production-account-id> \
  --regions ap-south-1,ap-south-2 \
  --output-dir ./server-access-prod
```

Download:

```text
./server-access-prod/prod_bundle.json.gz
```

### Step 3 — Merge locally, with no AWS credentials

```bash
python3 sisyphus.py \
  --mode merge \
  --management-bundle ./management_bundle.json.gz \
  --prod-bundle ./prod_bundle.json.gz \
  --arcon-roster ./arcon-approved-users.csv \
  --output-dir ./server-access-final
```

The merge is entirely offline and produces the same HTML/CSV report set. The bundles contain sensitive IAM, EC2 and identity data, so transfer and retain them securely.

## Troubleshooting: “Unable to assume Prod role”

Having read-only access **inside the production account** does not mean your management-account CloudShell role can assume the production role. Two permissions are required:

1. The management caller must have `sts:AssumeRole` for the production role ARN.
2. The production role trust policy must allow the management principal/account to assume it.

Get the actual AWS error without printing temporary credentials:

```bash
aws sts get-caller-identity

aws sts assume-role \
  --role-arn arn:aws:iam::<production-account-id>:role/OrganizationAccountAccessRole \
  --role-session-name server-access-diagnostic \
  --query 'Credentials.Expiration' --output text
```

- `AccessDenied` / `not authorized to perform sts:AssumeRole` means the management identity needs the assume-role permission, subject to any SCP.
- `is not authorized to perform sts:AssumeRole on resource` means the production role trust does not allow the management principal.
- `NoSuchEntity` means the role name is wrong. Common alternatives include `OrganizationAccountAccessRole` and `AWSControlTowerExecution`.

If Identity Center gives you separate management and production assignments, the simplest path is to configure two SSO profiles in CloudShell:

```bash
aws configure sso --profile management-readonly
aws configure sso --profile production-readonly

aws sso login --profile management-readonly --use-device-code
aws sso login --profile production-readonly --use-device-code

aws sts get-caller-identity --profile management-readonly
aws sts get-caller-identity --profile production-readonly
```

Then run **without** `--prod-role-arn`:

```bash
python3 sisyphus.py \
  --management-profile management-readonly \
  --prod-profile production-readonly \
  --management-account-id <management-account-id> \
  --prod-account-id <production-account-id> \
  --regions ap-south-1,ap-south-2 \
  --idc-region ap-south-1
```

CloudShell may not be able to open a browser. The `--use-device-code` option prints a URL and code that can be opened on your workstation.
