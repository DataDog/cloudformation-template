import base64, json, logging, os, urllib.error, urllib.request, uuid
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

try: import cfnresponse
except ImportError: cfnresponse = None

log = logging.getLogger()
log.setLevel(logging.INFO)
SITES = frozenset("datadoghq.com datadoghq.eu us3.datadoghq.com us5.datadoghq.com ap1.datadoghq.com ap2.datadoghq.com uk1.datadoghq.com datad0g.com".split())
STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"

class WifSeederError(RuntimeError): pass
class _NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self, *a, **kw): return None

def _validate(site, org_uuid):
  if site not in SITES: raise WifSeederError("Unsupported Datadog site")
  try: canon = str(uuid.UUID(org_uuid))
  except Exception: raise WifSeederError("Invalid DatadogOrgUUID") from None
  if canon != org_uuid.lower(): raise WifSeederError("Invalid DatadogOrgUUID")
  return site, canon

def build_aws_proof(creds, region, org_uuid):
  host = f"sts.{region}.{'amazonaws.com.cn' if region.startswith('cn-') else 'amazonaws.com'}"
  url = f"https://{host}"
  req = AWSRequest(method="POST", url=url, data=STS_BODY, headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Host": host, "X-Ddog-Org-Id": org_uuid})
  SigV4Auth(creds, "sts", region).add_auth(req)
  hdrs = json.dumps({k: [v] for k, v in req.headers.items()}, sort_keys=True)
  b64 = lambda s: base64.b64encode(s.encode()).decode("ascii")
  return "|".join((b64(STS_BODY), b64(hdrs), "POST", b64(url)))

def fetch_intake_key(site, org_uuid, region, session=None):
  site, org_uuid = _validate(site, org_uuid)
  creds = (session or boto3.Session()).get_credentials()
  if not creds: raise WifSeederError("No AWS credentials")
  proof = build_aws_proof(creds.get_frozen_credentials(), region, org_uuid)
  req = urllib.request.Request(f"https://api.{site}/api/v2/intake-key", data=b"", method="POST", headers={"Authorization": f"Delegated {proof}", "Accept": "application/vnd.api+json", "Dd-Call-Source": "cfn-wif-intake-seeder"})
  try:
    with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as r:
      data = json.loads(r.read() or b"{}")
  except urllib.error.HTTPError as e:
    raise WifSeederError(f"WIF exchange rejected (HTTP {e.code})") from None
  except (OSError, urllib.error.URLError, ValueError):
    raise WifSeederError("WIF exchange failed") from None
  key = (data.get("data", {}).get("attributes", {}).get("api_key") or "").strip()
  if not key: raise WifSeederError("Empty API key in WIF response")
  return key

def sync_secret(sm, secret_arn, site, org_uuid, region, session=None):
  key = fetch_intake_key(site, org_uuid, region, session=session)
  cur = None
  try: cur = sm.get_secret_value(SecretId=secret_arn).get("SecretString")
  except ClientError as e:
    if e.response.get("Error", {}).get("Code") != "ResourceNotFoundException": raise
  if cur == key:
    log.info("WIF intake key unchanged")
    return False
  sm.put_secret_value(SecretId=secret_arn, SecretString=key)
  log.info("Updated Secrets Manager secret")
  return True

def handler(event, ctx):
  region = os.environ.get("AWS_REGION", "us-east-1")
  sm = boto3.client("secretsmanager", region_name=region)
  if "RequestType" not in event:
    return {"updated": sync_secret(sm, os.environ["SECRET_ARN"], os.environ["DD_SITE"], os.environ["DD_ORG_UUID"], region)}
  pid = event.get("PhysicalResourceId") or f"wif-seed-{event.get('LogicalResourceId', 'init')}"
  if event["RequestType"] == "Delete":
    cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {}, pid)
    return
  p = event.get("ResourceProperties", {})
  try:
    upd = sync_secret(sm, p["SecretArn"], p["DatadogSite"], p["DatadogOrgUUID"], region)
    cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {"Updated": str(upd).lower()}, pid)
  except Exception as e:
    log.error("WIF seed failed: %s", e)
    cfnresponse.send(event, ctx, cfnresponse.FAILED, {"Error": str(e)}, pid)
