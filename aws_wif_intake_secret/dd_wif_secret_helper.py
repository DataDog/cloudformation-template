#!/usr/bin/env python3
"""Universal Datadog WIF / WIF-I credential helper ("just make it work" bridge).

Exchanges a workload's native cloud identity (AWS SigV4 or Custom OIDC JWT,
including GCP metadata server) for either:
  - A WIF-I managed-rotation API key (POST /api/v2/intake-key), OR
  - A 15-minute WIF delegated token  (POST /api/v2/delegated-token).

Output modes let any existing Datadog client consume WIF today with zero client
code changes:
  - secret-backend: Datadog Agent / Agentless Scanner / OPW (Vector) exec
                    secrets protocol (stdin JSON -> stdout {"handle": {"value": ...}})
  - intake-key:     raw managed-rotation API key on stdout (shell / entrypoint)
  - delegated-token: raw 15m Bearer JWT on stdout (setup scripts / curl)
  - json:           JSON object (Terraform external data source / tooling)
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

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
STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
GCP_METADATA_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/identity"
)


class HelperError(RuntimeError):
    """Sanitized error suitable for CLI stderr or secret-backend error fields."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _validate(site, org_uuid):
    if site not in WIF_SITES:
        raise HelperError(f"Unsupported Datadog site for WIF: {site}")
    try:
        canon = str(uuid.UUID(org_uuid))
    except (ValueError, AttributeError, TypeError):
        raise HelperError("org_uuid must be a canonical UUID") from None
    if canon != org_uuid.lower():
        raise HelperError("org_uuid must be a canonical UUID")
    return site, canon


def build_aws_proof(region, org_uuid, profile=None, session=None):
    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    sess = session or boto3.Session(profile_name=profile, region_name=region)
    creds = sess.get_credentials()
    if creds is None:
        raise HelperError("No AWS credentials available in environment/profile")
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    host = f"sts.{region}.{suffix}"
    url = f"https://{host}"
    req = AWSRequest(
        method="POST",
        url=url,
        data=STS_BODY,
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": host,
            "X-Ddog-Org-Id": org_uuid,
        },
    )
    SigV4Auth(creds.get_frozen_credentials(), "sts", region).add_auth(req)
    hdrs = json.dumps({k: [v] for k, v in req.headers.items()}, sort_keys=True)
    b64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")
    return "|".join((b64(STS_BODY), b64(hdrs), "POST", b64(url)))


def read_oidc_jwt(org_uuid, token_file=None, token_env=None, gcp_metadata=False):
    if token_file:
        with open(token_file, "r", encoding="utf-8") as fh:
            jwt = fh.read().strip()
    elif token_env:
        jwt = os.environ.get(token_env, "").strip()
    elif gcp_metadata:
        aud = urllib.parse.quote(f"datadog/{org_uuid}", safe="")
        req = urllib.request.Request(
            f"{GCP_METADATA_URL}?audience={aud}&format=full",
            headers={"Metadata-Flavor": "Google"},
            method="GET",
        )
        try:
            with urllib.request.build_opener(_NoRedirect()).open(req, timeout=10) as resp:
                jwt = resp.read().decode("utf-8").strip()
        except Exception:
            raise HelperError("Failed to fetch identity token from GCP metadata server") from None
    else:
        raise HelperError("OIDC provider requires --oidc-token-file, --oidc-token-env, or --gcp-metadata")

    if not jwt or jwt.count(".") != 2:
        raise HelperError("OIDC token is empty or not a JWT")
    return f"oidc-{jwt}"


def exchange_wif(site, org_uuid, proof, kind):
    site, org_uuid = _validate(site, org_uuid)
    path = "/api/v2/intake-key" if kind == "intake-key" else "/api/v2/delegated-token"
    req = urllib.request.Request(
        f"https://api.{site}{path}",
        data=b"",
        method="POST",
        headers={
            "Authorization": f"Delegated {proof}",
            "Accept": "application/vnd.api+json",
            "Dd-Call-Source": "dd-wif-secret-helper",
        },
    )
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as resp:
            payload = json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        raise HelperError(f"Datadog rejected WIF {kind} exchange (HTTP {err.code})") from None
    except (OSError, urllib.error.URLError, ValueError):
        raise HelperError(f"Failed to reach Datadog WIF {kind} endpoint") from None

    attrs = payload.get("data", {}).get("attributes", {})
    if kind == "intake-key":
        key = (attrs.get("api_key") or "").strip()
        if not key:
            raise HelperError("Datadog returned empty api_key")
        return {"api_key": key}
    token = (attrs.get("access_token") or "").strip()
    if not token:
        raise HelperError("Datadog returned empty access_token")
    return {"access_token": token, "expires": str(attrs.get("expires", ""))}


def handle_secret_backend(stdin_text, fetch_key):
    """Implements Datadog Agent / Agentless Scanner / OPW exec secrets protocol."""
    try:
        req = json.loads(stdin_text or "{}")
    except ValueError as err:
        raise HelperError(f"Invalid secret-backend JSON input: {err}") from None
    handles = req.get("secrets") or []
    result = {}
    for handle in handles:
        try:
            if handle in ("dd_api_key", "DD_API_KEY", "wif_intake_key"):
                result[handle] = {"value": fetch_key()}
            else:
                result[handle] = {"error": f"unknown WIF secret handle: {handle}"}
        except Exception as exc:
            result[handle] = {"error": str(exc)}
    return result


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Datadog WIF / WIF-I universal credential helper")
    p.add_argument("--site", default=os.environ.get("DD_SITE", "datadoghq.com"))
    p.add_argument("--org-uuid", default=os.environ.get("DD_ORG_UUID", ""))
    p.add_argument("--provider", choices=("aws", "oidc"), default=os.environ.get("DD_WIF_PROVIDER", "aws"))
    p.add_argument("--region", default=os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1")))
    p.add_argument("--aws-profile", default=os.environ.get("AWS_PROFILE"))
    p.add_argument("--oidc-token-file", default=os.environ.get("DD_WIF_OIDC_TOKEN_FILE"))
    p.add_argument("--oidc-token-env", default=os.environ.get("DD_WIF_OIDC_TOKEN_ENV"))
    p.add_argument("--gcp-metadata", action="store_true")
    p.add_argument(
        "--mode",
        choices=("intake-key", "delegated-token", "secret-backend", "json"),
        default=os.environ.get("DD_WIF_MODE", "intake-key"),
    )
    p.add_argument("--kind", choices=("intake-key", "delegated-token"), default="intake-key")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        site, org_uuid = _validate(args.site, args.org_uuid)

        def make_proof():
            if args.provider == "aws":
                return build_aws_proof(args.region, org_uuid, profile=args.aws_profile)
            return read_oidc_jwt(
                org_uuid,
                token_file=args.oidc_token_file,
                token_env=args.oidc_token_env,
                gcp_metadata=args.gcp_metadata,
            )

        if args.mode == "secret-backend":
            cached = {}

            def fetch_key():
                if "k" not in cached:
                    cached["k"] = exchange_wif(site, org_uuid, make_proof(), "intake-key")["api_key"]
                return cached["k"]

            out = handle_secret_backend(sys.stdin.read(), fetch_key)
            sys.stdout.write(json.dumps(out))
            return 0

        kind = args.kind if args.mode == "json" else args.mode
        res = exchange_wif(site, org_uuid, make_proof(), kind)
        if args.mode == "json":
            sys.stdout.write(json.dumps(res))
        elif kind == "intake-key":
            sys.stdout.write(res["api_key"])
        else:
            sys.stdout.write(res["access_token"])
        return 0
    except HelperError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
