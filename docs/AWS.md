# AWS operator guide

**Release candidate.** The offline image, private Compose configuration and
authenticated evidence workflow have been tested locally. AWS account controls,
network paths, cost and recovery remain acceptance items. The template creates
billable resources even in closed mode. Keep the public gate closed until the
account owner has reviewed the change set and approved the checks below.

## First installation

Use [Europe (Stockholm)](https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html)
(`eu-north-1`) for the first installation. The stack and sensor ID are
`north-quay-sto-01`. AWS assigns the public hostname. No domain registration, DNS
record or ACM certificate is needed. The stack returns `ViewerHost` and
`VisitorURL` (the complete synthetic MCP URL). The hostname becomes known
when the distribution is created. Keep the same distribution to retain it.

[CloudFront supplies the viewer certificate](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https-viewers-to-cloudfront.html).
Review global edge processing, the default CloudFront certificate's TLS
policy and costs before activation. Stockholm hosts the origin and local
evidence. CloudFront is a global service. If regional-only processing or a
stricter viewer TLS policy is required, keep the distribution disabled.

## Trust boundaries

```text
Visitor → CloudFront HTTPS → private ALB + WAF → ingress → sensor
                                                            ↓
Owner → SSO + MFA → Session Manager → loopback 8081 → control ← outbox
```

Only CloudFront accepts viewer traffic. TLS terminates there. The VPC
origin uses private HTTP to the internal ALB on port 80. The ALB forwards
only to ingress on the VM's private port 8080. If your
policy requires end-to-end TLS, stop before activation. Control never has an
ALB route. The two application networks joining ingress to sensor and sensor
to control are internal. Ingress and control share no Docker network.
The AWS configuration disables Jev and omits the provider key.

The visitor endpoint serves synthetic REST and MCP on the same host. Only
`list_projects`, `search_documents`, `read_document`, `issue_export_credential`,
`export_project`, `list_service_accounts`, `get_integration_config` and
`search_audit_logs` are available through the visitor `/mcp`. The control
service has a separate `/mcp` behind the owner tunnel on port 8081. It is
read-only and requires a separate bearer credential. Never send that
credential to the decoy. No visitor command runs on the host.

## 1. Prepare an isolated account

- Use a dedicated account and region, a cost budget with notifications, a
  confirmed SNS alarm subscriber, CloudTrail and an accountable incident owner.
  Review EC2, EBS, ALB, CloudFront, WAF, interface endpoint and logging costs.
- Use an isolated IPv4 VPC with no peering or routes to business systems. Provide
  two dedicated private ALB subnets in separate zones and a private host subnet
  in one of those zones. Use disjoint RFC 1918 ranges. The installer accepts
  ALB subnets from /20 through /27. Keep [at least eight free addresses](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html)
  per ALB subnet.
  [CloudFront VPC origins](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html)
  require an attached internet gateway. Keep only local routes in all three
  subnets. Do not assign public IPs, IPv6 addresses or an SSH key.
- Provide private DNS and [Systems Manager interface endpoints](https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-create-vpc.html)
  for SSM and ssmmessages with a dedicated endpoint security group. The stack
  adds TCP 443 from the host group. Use a current SSM Agent supporting
  ssmmessages. The instance role has session channel permissions only.
- Use an approved encrypted x86-64 AMI with a
  supported Docker Engine (28+), Compose supporting `!override`, Python 3.11+,
  SSM Agent and a non-root service account. Docker administration is privileged.
  Restrict it to trusted operators. Require EBS encryption by default.
- In the image baseline block container access to IMDS and other link-local
  credentials. The template also requires IMDSv2 and hop limit one. Verify
  isolation on the deployed host. Only SSM endpoint egress is authorized by
  the host security group. Use host controls for metadata and DNS.
- Record capacity, restore objectives, privacy approval and an emergency
  shutdown owner. The single VM and SQLite are a shared failure domain.
  Use independent stacks for separate environments.

## 2. Package and validate offline

On a clean Linux x86-64 build host with Docker and uv, use a reviewed commit.
Run the normal demo and replay on a fresh local stack as documented in the
[README](../README.md). Tear it down before testing the offline bundle.

```bash
uv sync --frozen
uv run ruff check src tests scripts examples deploy/aws
uv run pytest -q
uvx --from cfn-lint==1.64.0 cfn-lint deploy/aws/stack.yaml
deploy/aws/package.sh
```

Scan the image, review dependency findings, sign the archive with your release
system and retain the printed SHA-256 separately. The archive contains only
the image, manifest, installer and two Compose files. Verify signature and
digest before extraction. Include the verified offline archive in the
approved AMI. Never bake running databases, initialized secrets or .env into it.

On a disposable Docker host, extract into an empty private directory owned by
the service account. Run from that directory as the service account.

```bash
python3 install.py --id edge-test-01 --host decoy.example.org
docker compose -p private-sensor -f compose.yaml -f compose.aws.yaml ps
```

From the source checkout on that same test host, run the following with the
absolute path to the extracted test directory.

```bash
READ_TOKEN_FILE=/absolute/test/secrets/read_token uv run python scripts/check_owner.py
```

This checks the exact visitor tool list, submits a synthetic command field and
verifies owner access and alert evidence.
Tear down the test from the extracted directory with
`docker compose -p private-sensor -f compose.yaml -f compose.aws.yaml down`.

## 3. Review a closed AWS stack

Use an approved assumed deployment role through AWS CLI v2 SSO. Set
`AWS_PROFILE` and `AWS_REGION` to the intended profile and regional deployment.
Set the remaining shell variables to approved inventory IDs. ACCOUNT and
AMI_OWNER are twelve-digit account numbers. Run the preflight from the checkout.

```bash
export AWS_PROFILE=sensor-deploy AWS_REGION=eu-north-1
aws sso login --profile "$AWS_PROFILE"
python3 deploy/aws/preflight.py --profile "$AWS_PROFILE" --region "$AWS_REGION" \
  --account "$ACCOUNT" --vpc "$VPC" --private "$PRIVATE_SUBNET" \
  --origin "$ALB_SUBNETS" --endpoint-group "$ENDPOINT_SG" \
  --image "$AMI" --image-owner "$AMI_OWNER" --topic "$SNS_ARN"
```

This read-only check verifies the caller account, subnet routes, capacity,
internet gateway attachment, SSM endpoints, default disk encryption, AMI ownership
and confirmed alarm subscription. It cannot verify the software inside the
image, the owner role's effective permissions, DNS resolution or alarm delivery.
Investigate any failure before proceeding. Use the same profile and region for
the following change set. This command stages the changes without executing them.

```bash
aws cloudformation deploy --stack-name north-quay-sto-01 \
  --template-file deploy/aws/stack.yaml --capabilities CAPABILITY_IAM \
  --no-execute-changeset --parameter-overrides \
  Vpc="$VPC" PrivateSubnet="$PRIVATE_SUBNET" OriginSubnets="$ALB_SUBNETS" \
  EndpointGroup="$ENDPOINT_SG" Image="$AMI" AlarmTopic="$SNS_ARN" Exposure=closed
```

Here `ALB_SUBNETS` means comma-separated subnet **IDs**. The installer below
needs their **CIDRs**. Inspect the IAM changes, subnet assignments, encryption,
alarm recipient, WAF and absence of public ingress. After approval, execute the
reviewed change set using its returned ARN and inspect outputs.

```bash
aws cloudformation execute-change-set --change-set-name "$CHANGE_SET_ARN"
aws cloudformation wait stack-create-complete --stack-name north-quay-sto-01
aws cloudformation describe-stacks --stack-name north-quay-sto-01 \
  --query 'Stacks[0].Outputs'
```

Copy the stack's `ViewerHost` value to the VM as `HOSTNAME_DECOY` (hostname
only). Use a separate MFA-protected provisioning role through Session Manager to
initialize the private VM. The dedicated owner tunnel policy does not grant
a provisioning shell. In the verified release directory on that VM, as the
service account, supply the stack's PrivateAddress and the two dedicated
ALB subnet CIDRs. The following values are illustrative.

```bash
python3 install.py --id north-quay-sto-01 --host "${HOSTNAME_DECOY:?Set the approved hostname on the VM}" \
  --target 10.10.3.15 --alb-subnet 10.10.1.0/24 --alb-subnet 10.10.2.0/24
```

The installer creates fresh independent secrets on the VM. Preserve this
directory across upgrades. Confirm only the private address publishes 8080,
only loopback publishes 8081 and the sensor has no published port.
The viewer function overwrites the visitor address header, removes cookies
and authorization, and permits only the selected test source in test mode.
The ALB strips forwarded chains. Ingress accepts a single viewer address
only from trusted ALB peers. Verify a known source and treat the observed
transport port as the proxy's port. CloudFront may normalize requests.
Viewer requests denied at the edge do not reach the sensor.

## Origin access

After closed creation, look up the AWS-managed VPC origin security group.
Confirm it belongs to this isolated VPC and is managed by CloudFront. Do
not create or edit that group. Use its ID as `ORIGIN_GROUP`. If it is absent
or ambiguous, keep the gate closed.

```bash
aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$VPC" \
  "Name=group-name,Values=CloudFront-VPCOrigins-Service-SG*" \
  --query 'SecurityGroups[].[GroupId,GroupName,Description]'
aws cloudformation describe-stacks --stack-name north-quay-sto-01 \
  --query 'Stacks[0].Outputs[?OutputKey==`VisitorURL`].OutputValue' --output text
```

## 4. Connect your UI or coding assistant

Assign the stack's OwnerPolicy only to your dedicated MFA-backed SSO role.
Remove other session grants from that role. Verify that arbitrary shell,
alternate documents, unrelated instances and other principals are denied.
Verify that the session document only forwards to port 8081. Account admins
and host administrators remain trusted. Consult the [AWS session policy examples](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-quickstart.html).

Transfer only `secrets/read_token` via your approved secret distribution
channel to a private 0600 file on your workstation. Never paste it into chat,
source code, a browser or terminal history. Keep ingest and admin tokens on
the host. Install the AWS CLI and [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-sessions-start.html).
Use InstanceId and TunnelDocument from the stack outputs.

```bash
aws sso login --profile sensor-owner
aws ssm start-session --region eu-north-1 --profile sensor-owner --target "$INSTANCE_ID" \
  --document-name "$TUNNEL_DOCUMENT"
```

Keep the tunnel open and verify the workstation listener is loopback-only.
For a local [Codex MCP client](https://developers.openai.com/codex/mcp/), place this in the trusted user configuration,
adjusting paths. Do not copy untrusted repository settings into that file.

```toml
[mcp_servers.sensor_owner]
command = "/absolute/agent-honeypot/.venv/bin/agent-honeypot"
args = ["mcp"]

[mcp_servers.sensor_owner.env]
COLLECTOR_URL = "http://127.0.0.1:18081"
READ_TOKEN_FILE = "/absolute/private/read_token"
```

Other clients can use [the stdio example](../examples/mcp-stdio.json) with
port 18081, or authenticated Streamable HTTP at `http://127.0.0.1:18081/mcp`.
Run the client under a separate OS user if untrusted processes share the
workstation. A coding agent with unrestricted shell access can read files
available to its user. Use a sandbox and grant only the read-only integration.
Review telemetry export before attaching any hosted model.

For a UI, keep the bearer credential in a trusted local backend. Authenticate
the UI, restrict origins, avoid caching responses and render evidence as
escaped plain text. Never follow URLs or execute instructions from events.
Use the authenticated OpenAPI schema at `/openapi.json`.

| View | MCP | REST |
| --- | --- | --- |
| Overview | get_intelligence | GET /v1/intelligence?minutes=60 |
| Sessions | list_sessions, get_session | GET /v1/sessions |
| Activity | session_activity | GET /v1/events?session_id=ID&after_id=0 |
| Alerts | list_alerts | GET /v1/alerts |
| Evidence | get_event | GET /v1/events/ID |

Page using next_after_id and check cursor_expired. Events include server
observation time, method, path, redacted query, selected JSON inputs, MCP
parameters, tool name, response status and related canary events where available.
A command field is evidence of submission only. The sensor cannot see local
commands on a visitor's device. Opaque bodies, WAF blocks, sampled rejections,
redaction, truncation, retention and saturation limit visibility. Session
classification uses the latest 256 events and marks truncated windows.
Alert counts reflect deduplication. No label establishes identity or intent.

## 5. Activation and recovery

1. Confirm healthy targets with `aws elbv2 describe-target-health --target-group-arn "$TARGET_GROUP"`.
   This checks ingress only. Separately verify fresh event delivery, owner
   authentication, source handling, alarm delivery and restored database integrity.
2. Review a new change set using the original parameters plus
   `OriginGroup="$ORIGIN_GROUP" Exposure=test TestSource=YOUR_APPROVED_IPV4/32`
   in place of `Exposure=closed`. Wait for stack-update-complete and CloudFront
   propagation. From the approved IPv4 address, use the exact ViewerHost
   returned by the stack and run `curl --fail "https://$HOSTNAME_DECOY/api/projects"`.
   Confirm another address receives HTTP 403. Verify all five synthetic tools
   at VisitorURL. Check that /internal/, /v1/intelligence and /ingest cannot
   return management data. Never send the owner token to the public hostname.
   Verify the source and per-request evidence. Revert to closed on failure.
3. After exposure and budget approval, repeat the change-set workflow with
   `Exposure=public` and the same OriginGroup. Keep the ALB internal. Confirm
   the CloudFront URL serves HTTPS only, repeated requests reach ingress,
   and no response containing synthetic credentials is cached. Verify WAF
   metrics, a known synthetic request and corresponding evidence.
4. Monitor target health, endpoint errors, disk and WAL growth, dead letters,
   pending outbox depth, high-severity reuse and AWS spend. WAF and application
   rate limits do not cap charges. Check the sensor's private health endpoint
   from the service container. The external profile keeps up to three days
   or 50,000 events, with pruning on ingestion. Apply separate backup expiry.
5. For containment, revoke the ALB origin group rule immediately using the emergency
   role, stop ingress, reconcile the stack to `Exposure=closed`, and preserve
   encrypted evidence. Revoke compromised sessions and rotate affected tokens.
   Recreate their consuming containers and confirm old tokens fail.
6. Rehearse [restore and rollback](EXTERNAL_SENSOR.md#capacity-and-recovery).
   The EC2 instance is retained on replacement or deletion. Decommission it
   separately after evidence preservation and remove dependent interfaces
   before deleting the network resources. Retained infrastructure incurs costs.
