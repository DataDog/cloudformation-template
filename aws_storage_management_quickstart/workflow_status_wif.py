import base64, json, logging, os, time, urllib.request, uuid
from datetime import datetime, timezone
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

try: import cfnresponse
except ImportError: cfnresponse = None

log = logging.getLogger()
log.setLevel(logging.INFO)
SITES = frozenset("datadoghq.com datadoghq.eu us3.datadoghq.com us5.datadoghq.com ap1.datadoghq.com ap2.datadoghq.com uk1.datadoghq.com datad0g.com".split())
STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
_TOK = {}

class _NoRedir(urllib.request.HTTPRedirectHandler):
  def redirect_request(self, *a, **kw): return None

def _open(req, timeout=25):
  return urllib.request.build_opener(_NoRedir()).open(req, timeout=timeout)

def _wif_hdrs(site, org):
  if site not in SITES: raise RuntimeError("Unsupported Datadog site")
  canon = str(uuid.UUID(org))
  if canon != org.lower(): raise RuntimeError("Invalid DatadogOrgUUID")
  hit = _TOK.get((site, canon))
  if hit and hit[1] > time.time() + 60: return {"Authorization": f"Bearer {hit[0]}"}
  reg = os.environ.get("AWS_REGION", "us-east-1")
  creds = boto3.Session().get_credentials().get_frozen_credentials()
  host = f"sts.{reg}.{'amazonaws.com.cn' if reg.startswith('cn-') else 'amazonaws.com'}"
  url = f"https://{host}"
  sreq = AWSRequest(method="POST", url=url, data=STS_BODY, headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Host": host, "X-Ddog-Org-Id": canon})
  SigV4Auth(creds, "sts", reg).add_auth(sreq)
  hdrs = json.dumps({k: [v] for k, v in sreq.headers.items()}, sort_keys=True)
  b64 = lambda s: base64.b64encode(s.encode()).decode("ascii")
  proof = "|".join((b64(STS_BODY), b64(hdrs), "POST", b64(url)))
  req = urllib.request.Request(f"https://api.{site}/api/v2/delegated-token", data=b"", method="POST", headers={"Authorization": f"Delegated {proof}", "Accept": "application/vnd.api+json"})
  with _open(req, 15) as r:
    a = json.loads(r.read() or b"{}")["data"]["attributes"]
  tok, exp = a["access_token"], min(float(a["expires"]), time.time() + 840)
  _TOK[(site, canon)] = (tok, exp)
  return {"Authorization": f"Bearer {tok}"}

def _auth(p, site):
  if os.environ.get("AUTH_MODE", "api_keys") == "wif": return _wif_hdrs(site, os.environ["DD_ORG_UUID"])
  return {"DD-API-KEY": p.get("ApiKey", ""), "DD-APPLICATION-KEY": p.get("AppKey", "")}

def send_status(p, dstep=None, dstat=None, dmsg=None, extra=None):
  wid = p.get("WorkflowId", "")
  if not wid: return False
  site = p.get("ApiURL", os.environ.get("DD_SITE", "datadoghq.com"))
  meta = {k: v for k, v in {**(p.get("Metadata") or {}), **(extra or {})}.items() if v}
  attrs = {"status": (p.get("Status") or dstat or "").lower(), "step": p.get("StepId") or dstep, "message": p.get("Message") or dmsg, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
  if meta: attrs["metadata"] = meta
  body = json.dumps({"data": {"id": wid, "type": "integration_setup_status", "attributes": attrs}}).encode()
  hdrs = {**_auth(p, site), "Content-Type": "application/json", "Accept": "application/json"}
  try:
    with _open(urllib.request.Request(f"https://api.{site}/api/unstable/integration/storage-management/workflow/setup", data=body, headers=hdrs, method="POST")) as r:
      log.info("Status sent: %s", r.getcode())
      return True
  except Exception as e:
    log.error("Status error: %s", type(e).__name__)
    return False

def handler(event, ctx):
  if "RequestType" not in event: return {"success": send_status(event)}
  rt, p = event["RequestType"], event.get("ResourceProperties", {})
  if rt == "Delete":
    send_status(p, "stack_deleted", "failed", "CloudFormation stack was deleted", {"stack_id": event.get("StackId", "")})
    cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {})
    return
  if rt != "Create":
    cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {})
    return
  ok = send_status(p)
  cfnresponse.send(event, ctx, cfnresponse.SUCCESS, {"Message": "ok" if ok else "failed_continuing"})
