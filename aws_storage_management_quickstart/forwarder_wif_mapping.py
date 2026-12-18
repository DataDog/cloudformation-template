import base64, json, logging, os, urllib.error, urllib.request, uuid
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

try: import cfnresponse
except ImportError: cfnresponse = None

log = logging.getLogger()
log.setLevel(logging.INFO)
SITES = frozenset("datadoghq.com datadoghq.eu us3.datadoghq.com us5.datadoghq.com ap1.datadoghq.com ap2.datadoghq.com uk1.datadoghq.com datad0g.com".split())
STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"

class _NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self, *a, **kw): return None

def _open(req, timeout=15):
  return urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout)

def _wif_bearer(site, org_uuid):
  if site not in SITES: raise RuntimeError("Unsupported Datadog site for WIF")
  canon = str(uuid.UUID(org_uuid))
  if canon != org_uuid.lower(): raise RuntimeError("Invalid DatadogOrgUUID")
  region = os.environ.get("AWS_REGION", "us-east-1")
  creds = boto3.Session().get_credentials().get_frozen_credentials()
  host = f"sts.{region}.{'amazonaws.com.cn' if region.startswith('cn-') else 'amazonaws.com'}"
  url = f"https://{host}"
  sreq = AWSRequest(method="POST", url=url, data=STS_BODY, headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Host": host, "X-Ddog-Org-Id": canon})
  SigV4Auth(creds, "sts", region).add_auth(sreq)
  hdrs = json.dumps({k: [v] for k, v in sreq.headers.items()}, sort_keys=True)
  b64 = lambda s: base64.b64encode(s.encode()).decode("ascii")
  proof = "|".join((b64(STS_BODY), b64(hdrs), "POST", b64(url)))
  req = urllib.request.Request(f"https://api.{site}/api/v2/delegated-token", data=b"", method="POST", headers={"Authorization": f"Delegated {proof}", "Accept": "application/vnd.api+json", "Dd-Call-Source": "cfn-storage-mgmt-wif"})
  with _open(req) as r:
    tok = json.loads(r.read() or b"{}")["data"]["attributes"]["access_token"]
  return {"Authorization": f"Bearer {tok}", "Content-Type": "application/vnd.api+json", "Accept": "application/vnd.api+json"}

def handler(event, ctx):
  rt, p = event["RequestType"], event.get("ResourceProperties", {})
  site, org = p["DatadogSite"], p["DatadogOrgUUID"]
  pid = event.get("PhysicalResourceId") or ""
  try:
    hdrs = _wif_bearer(site, org)
    if rt == "Delete":
      if pid and not pid.startswith("noop-"):
        try: _open(urllib.request.Request(f"https://api.{site}/api/v2/wif/aws/intake_mapping/{pid}", headers=hdrs, method="DELETE"))
        except urllib.error.HTTPError as e:
          if e.code != 404: raise
      cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {}, pid or "noop-del")
      return
    arn = f"arn:{p['Partition']}:sts::{p['AccountId']}:assumed-role/{p['ForwarderRoleName']}/*"
    body = json.dumps({"data": {"type": "aws_cloud_auth_intake_mapping", "attributes": {"arn_pattern": arn}}}).encode()
    try:
      with _open(urllib.request.Request(f"https://api.{site}/api/v2/wif/aws/intake_mapping", data=body, headers=hdrs, method="POST")) as r:
        mid = json.loads(r.read() or b"{}")["data"]["id"]
    except urllib.error.HTTPError as e:
      if e.code == 409: mid = pid or "noop-existing"
      else: raise RuntimeError(f"Intake mapping failed (HTTP {e.code})") from None
    cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {"MappingId": mid, "ArnPattern": arn}, mid)
  except Exception as e:
    log.error("Forwarder WIF mapping failed: %s", e)
    cfnresponse.send(event, ctx, cfnresponse.FAILED, {"Error": str(e)}, pid or "noop-err")
