#!/usr/bin/env python3

import base64
import json
import logging
import os
import re
import signal
import uuid
from urllib.request import build_opener, HTTPHandler, HTTPError, HTTPRedirectHandler, Request
import urllib.parse

LOGGER = logging.getLogger()
IAM_ROLE_NAME_PATTERN = re.compile(r"[\w+=,.@-]{1,64}", re.ASCII)
WIF_SITES = frozenset({
    "datadoghq.com",
    "datadoghq.eu",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "uk1.datadoghq.com",
    "datad0g.com",
})
STS_GET_CALLER_IDENTITY_BODY = "Action=GetCallerIdentity&Version=2011-06-15"


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_wif_proof(org_uuid, region):
    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    creds = boto3.Session().get_credentials().get_frozen_credentials()
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    host = f"sts.{region}.{suffix}"
    url = f"https://{host}"
    req = AWSRequest(
        method="POST",
        url=url,
        data=STS_GET_CALLER_IDENTITY_BODY,
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": host,
            "X-Ddog-Org-Id": org_uuid,
        },
    )
    SigV4Auth(creds, "sts", region).add_auth(req)
    headers_json = json.dumps({k: [v] for k, v in req.headers.items()}, sort_keys=True)
    b64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")
    return "|".join((b64(STS_GET_CALLER_IDENTITY_BODY), b64(headers_json), "POST", b64(url)))


def fetch_wif_delegated_token(dd_site, org_uuid):
    if dd_site not in WIF_SITES:
        raise ValueError(f"Unsupported Datadog site for AWS WIF: {dd_site}")
    canonical = str(uuid.UUID(org_uuid))
    if canonical != org_uuid.lower():
        raise ValueError("DatadogOrgUUID must be a canonical UUID")
    region = os.environ.get("AWS_REGION", "us-east-1")
    proof = _build_wif_proof(canonical, region)
    req = Request(
        f"https://api.{dd_site}/api/v2/delegated-token",
        data=b"",
        headers={
            "Authorization": f"Delegated {proof}",
            "Accept": "application/vnd.api+json",
            "Dd-Call-Source": "cfn-agentless-wif",
        },
        method="POST",
    )
    with build_opener(_NoRedirectHandler()).open(req, timeout=15) as resp:
        payload = json.loads(resp.read() or b"{}")
    token = (payload.get("data", {}).get("attributes", {}).get("access_token") or "").strip()
    if not token:
        raise RuntimeError("Datadog WIF delegated-token exchange returned empty access_token")
    return token


def register_scanner_intake_mapping(dd_site, bearer_token, partition, account_id, scanner_role_name):
    if not scanner_role_name:
        return None
    arn_pattern = f"arn:{partition}:sts::{account_id}:assumed-role/{scanner_role_name}/*"
    body = json.dumps({
        "data": {
            "type": "aws_cloud_auth_intake_mapping",
            "attributes": {"arn_pattern": arn_pattern},
        }
    }).encode("utf-8")
    req = Request(
        f"https://api.{dd_site}/api/v2/wif/aws/intake_mapping",
        data=body,
        headers={
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/vnd.api+json",
            "Accept": "application/vnd.api+json",
            "Dd-Call-Source": "cfn-agentless-wif",
        },
        method="POST",
    )
    try:
        with build_opener(_NoRedirectHandler()).open(req, timeout=15) as resp:
            return json.loads(resp.read() or b"{}").get("data", {}).get("id")
    except HTTPError as e:
        if e.code == 409:
            LOGGER.info("Scanner AWS WIF intake mapping already exists.")
            return None
        raise


def delete_scanner_intake_mapping(dd_site, bearer_token, mapping_id):
    if not mapping_id or not mapping_id.startswith("wif-map:"):
        return
    raw_id = mapping_id.split("wif-map:", 1)[1]
    req = Request(
        f"https://api.{dd_site}/api/v2/wif/aws/intake_mapping/{raw_id}",
        headers={
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/vnd.api+json",
            "Dd-Call-Source": "cfn-agentless-wif",
        },
        method="DELETE",
    )
    try:
        with build_opener(_NoRedirectHandler()).open(req, timeout=15):
            pass
    except HTTPError as e:
        if e.code != 404:
            LOGGER.warning("Failed to delete scanner WIF intake mapping (HTTP %d).", e.code)


def safe_role_name(value):
    if isinstance(value, str) and IAM_ROLE_NAME_PATTERN.fullmatch(value):
        return value
    return "<invalid IAM role name>"


def _build_api_headers(props, template_version, bearer_token=None):
    auth_mode = props.get("AuthenticationMode", "api_keys")
    if auth_mode == "wif":
        token = bearer_token or fetch_wif_delegated_token(props["DatadogSite"], props["DatadogOrgUUID"])
        return {
            "Authorization": f"Bearer {token}",
            "Dd-Call-Source": "cfn-agentless-quick-start-wif",
            "Dd-Installation-Version": template_version,
        }
    return {
        "DD-API-KEY": props["APIKey"],
        "DD-APPLICATION-KEY": props["APPKey"],
        "Dd-Call-Source": "cfn-agentless-quick-start",
        "Dd-Installation-Version": template_version,
    }


def call_datadog_agentless_api(context, event, method, bearer_token=None):
    props = event["ResourceProperties"]
    template_version = props["TemplateVersion"]
    dd_site = props["DatadogSite"]
    account_id = props["AccountId"]
    vulnerability_scanning = props["VulnerabilityScanning"]
    sensitive_data = props["SensitiveData"]
    compliance_host = props["ComplianceHost"]
    # Optional parameters
    launch_template_id = props.get("LaunchTemplateId")
    asg_arn = props.get("AutoScalingGroupArn")
    delegate_role_arn = props.get("DelegateRoleArn")
    instance_role_arn = props.get("InstanceRoleArn")
    instance_profile_arn = props.get("InstanceProfileArn")
    scanner_policy_arn = props.get("ScannerPolicyArn")
    saas_scanning_policy_arn = props.get("SaaSScanningPolicyArn")
    orchestrator_policy_arn = props.get("OrchestratorPolicyArn")
    worker_policy_arn = props.get("WorkerPolicyArn")
    worker_dspm_policy_arn = props.get("WorkerDSPMPolicyArn")

    # Make the url Request
    url = f"https://api.{dd_site}/api/v2/agentless_scanning/accounts/aws"
    headers = _build_api_headers(props, template_version, bearer_token=bearer_token)

    if method == "DELETE":
        url = f"{url}/{account_id}"
        request = Request(url, headers=headers, method="DELETE")
        try:
            return urllib.request.urlopen(request)
        except HTTPError as e:
            if e.status < 500:
                # For most client errors, the best option is to continue with the
                # stack deletion, since users have no way to fix the request, and
                # at least this way they can clean up the scanner resources.
                return e
            else:
                raise

    elif method == "POST":
        values = {
            "meta": {
                "installation_mode": "cloudformation",
                "installation_version": template_version,
                "cloudformation_stack_id": event["StackId"],
                "resources": {
                    "launch_template_id": launch_template_id,
                    "asg_arn": asg_arn,
                    "delegate_role_arn": delegate_role_arn,
                    "instance_role_arn": instance_role_arn,
                    "instance_profile_arn": instance_profile_arn,
                    "scanner_policy_arn": scanner_policy_arn,
                    "saas_scanning_policy_arn": saas_scanning_policy_arn,
                    "orchestrator_policy_arn": orchestrator_policy_arn,
                    "worker_policy_arn": worker_policy_arn,
                    "worker_dspm_policy_arn": worker_dspm_policy_arn,
                    "invoked_function_arn": context.invoked_function_arn,
                },
            },
            "data": {
                "id": account_id,
                "type": "aws_scan_options",
                "attributes": {
                    "vuln_containers_os": vulnerability_scanning == "true",
                    "vuln_host_os": vulnerability_scanning == "true",
                    "lambda": vulnerability_scanning == "true",
                    "sensitive_data": sensitive_data == "true",
                    "compliance_host": compliance_host == "true",
                },
            },
        }
        data = json.dumps(values)
        data = data.encode("utf-8")  # data should be bytes
        url_account = f"{url}/{account_id}"
        if is_agentless_scanning_enabled(url_account, headers):
            request = Request(url_account, data=data, headers=headers, method="PATCH")
        else:
            request = Request(url, data=data, headers=headers, method="POST")
        request.add_header("Content-Type", "application/vnd.api+json; charset=utf-8")
        request.add_header("Content-Length", len(data))
        response = urllib.request.urlopen(request)
        return response
    else:
        LOGGER.error("Unsupported HTTP method.")
        return None


def is_agentless_scanning_enabled(url_account, headers):
    """Check if agentless scanning is already enabled for the account"""
    request = Request(url_account, headers=headers, method="GET")
    try:
        urllib.request.urlopen(request)
    except HTTPError as e:
        if e.status == 404:
            return False
        else:
            raise
    return True


def ensure_security_audit_policy(role_name, partition):
    """Ensure the SecurityAudit policy is attached to the integration role."""
    if not role_name:
        LOGGER.info("No integration role name provided, skipping SecurityAudit policy attachment.")
        return

    import boto3

    policy_arn = f"arn:{partition}:iam::aws:policy/SecurityAudit"
    iam = boto3.client("iam")

    paginator = iam.get_paginator("list_attached_role_policies")
    for page in paginator.paginate(RoleName=role_name):
        for policy in page["AttachedPolicies"]:
            if policy["PolicyArn"] == policy_arn:
                LOGGER.info(
                    "SecurityAudit policy is already attached to role %s.",
                    safe_role_name(role_name),
                )
                return

    LOGGER.info("Attaching SecurityAudit policy to role %s.", safe_role_name(role_name))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)


def handler(event, context):
    """Handle Lambda event from AWS"""
    try:
        if event["RequestType"] == "Create":
            LOGGER.info("Received Create request.")
            props = event["ResourceProperties"]
            role_name = props.get("IntegrationRoleName", "")
            partition = props.get("Partition", "aws")
            ensure_security_audit_policy(role_name, partition)
            bearer = None
            physical_id = None
            if props.get("AuthenticationMode") == "wif":
                bearer = fetch_wif_delegated_token(props["DatadogSite"], props["DatadogOrgUUID"])
                mapping_id = register_scanner_intake_mapping(
                    props["DatadogSite"],
                    bearer,
                    partition,
                    props["AccountId"],
                    props.get("ScannerInstanceRoleName", ""),
                )
                if mapping_id:
                    physical_id = f"wif-map:{mapping_id}"
            response = call_datadog_agentless_api(context, event, "POST", bearer_token=bearer)
            if physical_id:
                event = {**event, "PhysicalResourceId": physical_id}
            send_response(
                event,
                context,
                "SUCCESS",
                {
                    "Message": f"Datadog Agentless Scanning activated (status: {response.status}).",
                },
            )
        elif event["RequestType"] == "Update":
            LOGGER.info("Received Update request.")
            send_response(
                event,
                context,
                "SUCCESS",
                {"Message": "Update not supported, no operation performed."},
            )
        elif event["RequestType"] == "Delete":
            LOGGER.info("Received Delete request.")
            props = event.get("ResourceProperties", {})
            bearer = None
            if props.get("AuthenticationMode") == "wif":
                bearer = fetch_wif_delegated_token(props["DatadogSite"], props["DatadogOrgUUID"])
            response = call_datadog_agentless_api(context, event, "DELETE", bearer_token=bearer)
            if bearer:
                delete_scanner_intake_mapping(props["DatadogSite"], bearer, event.get("PhysicalResourceId", ""))
            send_response(
                event,
                context,
                "SUCCESS",
                {
                    "Message": f"Datadog Agentless Scanning deactivated (status: {response.status}).",
                },
            )
        else:
            LOGGER.error("Failed - received unexpected request type.")
            send_response(
                event,
                context,
                "FAILED",
                {"Message": "Unexpected event received from CloudFormation"},
            )
    except Exception as e:  # pylint: disable=W0702
        LOGGER.error("Failed - exception thrown during processing (%s).", type(e).__name__)
        send_response(
            event,
            context,
            "FAILED",
            {"Message": f"Exception during processing ({type(e).__name__})."},
        )


def send_response(event, context, response_status, response_data):
    """Send a resource manipulation status response to CloudFormation"""
    response_body = json.dumps(
        {
            "Status": response_status,
            "Reason": "See the details in CloudWatch Log Stream: "
            + context.log_stream_name,
            "PhysicalResourceId": event.get(
                "PhysicalResourceId", context.invoked_function_arn
            ),
            "StackId": event["StackId"],
            "RequestId": event["RequestId"],
            "LogicalResourceId": event["LogicalResourceId"],
            "Data": response_data,
        }
    )
    formatted_response = response_body.encode("utf-8")

    opener = build_opener(HTTPHandler)
    request = Request(event["ResponseURL"], data=formatted_response, method="PUT")
    request.add_header("Content-Type", "application/json; charset=utf-8")
    request.add_header("Content-Length", len(formatted_response))
    response = opener.open(request)
    if isinstance(response.status, int) and 100 <= response.status <= 599:
        LOGGER.info("CloudFormation response sent (HTTP %d)", response.status)
    else:
        LOGGER.info("CloudFormation response sent")


def timeout_handler(_signal, _frame):
    """Handle SIGALRM"""
    raise Exception("Time exceeded")


signal.signal(signal.SIGALRM, timeout_handler)
