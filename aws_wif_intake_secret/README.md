# Datadog WIF-I Secrets Manager Seeder

Seeds and continuously refreshes a Datadog `managed_rotated` API key in AWS Secrets Manager using **Workload Identity Federation for Intake (WIF-I)** (`POST /api/v2/intake-key`).

## Why this exists

Many AWS onboarding CloudFormation stacks (Agentless Scanning, Lambda instrumentation, Observability Pipelines, legacy Forwarder stacks) embed a plaintext `DdApiKey` / `DatadogAPIKey` in launch URLs or ask customers to copy-paste static API keys into templates.

Most of those workloads already accept an AWS Secrets Manager ARN (`DatadogAPIKeySecretArn` / `DdApiKeySecretArn`). By nesting `wif_intake_secret.yaml`, those templates stop taking plaintext API keys **today** with zero workload client changes:

1. **Before launch**, the Datadog org has an AWS WIF intake mapping authorizing the seeder's fixed role name:
   `arn:aws:sts::<aws-account-id>:assumed-role/<SeederRoleName>/*`
   (Datadog's ARN pattern validator allows only a single trailing `/*`, so the role uses an explicit `RoleName`.)
2. **On stack creation**, the Custom Resource Lambda SigV4-signs `sts:GetCallerIdentity` with `X-Ddog-Org-Id: <DatadogOrgUUID>`, exchanges it at `POST /api/v2/intake-key`, and writes the returned `managed_rotated` API key into the stack's Secrets Manager secret.
3. **Every 24 hours** (configurable via `RefreshSchedule`), an EventBridge rule invokes the same Lambda to pick up ACE's weekly `managed_rotated` key rotation — skipping writes when the key is unchanged.
4. **Consumer workloads** receive `!GetAtt WifIntakeSecretStack.Outputs.SecretArn`.

## Boundaries & Caveats

- **Pre-integrated AWS account required:** Datadog's `/api/v2/wif/aws/intake_mapping` rejects accounts not yet integrated with Datadog (`ValidateARNIsValidIntegration`). Use this for downstream AWS workloads on already-integrated accounts, not initial `aws/add`.
- **Workload secret reload on weekly rotation:** Consumers must re-read Secrets Manager (or recycle containers) within the `managed_rotated` overlap window. For workloads that already support native WIF-I (e.g., Datadog Forwarder >= `5.4.21` via `DdOrgUuid`, Datadog Agent >= `7.83`), prefer native WIF-I directly.
- **Commercial & `aws-cn` only:** WIF is not available in GovCloud (`ddog-gov.com` / `us2.ddog-gov.com`).

## Universal Client Helper (`dd_wif_secret_helper.py`)

For workloads that don't yet implement native WIF-I or run outside CloudFormation (Agentless Scanner, Observability Pipelines Worker, GCP Cloud Shell, Terraform, CI/CD), `dd_wif_secret_helper.py` exchanges AWS SigV4 or Custom OIDC (file/env/GCP metadata) proofs and outputs credentials in the exact shape existing clients already consume:

```bash
# Datadog Agent / Agentless Scanner / OPW exec secret_backend_command
echo '{"version":"1.0","secrets":["dd_api_key"]}' | \
  ./dd_wif_secret_helper.py --site datadoghq.com --org-uuid <ORG_UUID> --mode secret-backend

# Container entrypoint / shell script (AWS or GCP Custom OIDC)
export DD_API_KEY="$(./dd_wif_secret_helper.py --site datadoghq.com --org-uuid <ORG_UUID> --mode intake-key)"
export DD_TOKEN="$(./dd_wif_secret_helper.py --provider oidc --gcp-metadata --org-uuid <ORG_UUID> --mode delegated-token)"
```

## Local tests

```bash
cd aws_wif_intake_secret
python3 -m unittest wif_secret_seeder_test.py dd_wif_secret_helper_test.py -v
```
