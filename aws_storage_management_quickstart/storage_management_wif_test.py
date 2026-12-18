import json
import os
import pathlib
import time
import unittest
import urllib.error
import io
from unittest import mock

import yaml
from botocore.credentials import Credentials

import workflow_status_wif as ws
import forwarder_wif_mapping as fwm

HERE = pathlib.Path(__file__).resolve().parent
ORG_UUID = "11111111-2222-4333-8444-555555555555"


class _FakeCreds:
    def __init__(self, creds):
        self._creds = creds

    def get_frozen_credentials(self):
        return self._creds


class _FakeSession:
    def __init__(self, creds):
        self._creds = creds

    def get_credentials(self):
        return self._creds


class _FakeResp:
    def __init__(self, payload, status=200):
        self._raw = json.dumps(payload).encode("utf-8")
        self._status = status

    def read(self):
        return self._raw

    def getcode(self):
        return self._status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _CfnYamlLoader(yaml.SafeLoader):
    pass


for _tag in ("!Ref", "!Sub", "!GetAtt", "!If", "!Not", "!Equals", "!And", "!Or"):
    _CfnYamlLoader.add_constructor(_tag, lambda loader, node: node.value)


class StorageManagementWifTests(unittest.TestCase):
    def setUp(self):
        ws._TOK.clear()

    def test_embedded_zipfiles_match_sources_and_fit_cfn_limit(self):
        tpl = yaml.load((HERE / "storage-management-all-in-one.yaml").read_text(encoding="utf-8"), Loader=_CfnYamlLoader)

        ws_src = (HERE / "workflow_status_wif.py").read_text(encoding="utf-8")
        self.assertLessEqual(len(ws_src.encode("utf-8")), 4096)
        self.assertEqual(
            tpl["Resources"]["WorkflowStatusFunction"]["Properties"]["Code"]["ZipFile"].strip(),
            ws_src.strip(),
        )

        fwm_src = (HERE / "forwarder_wif_mapping.py").read_text(encoding="utf-8")
        self.assertLessEqual(len(fwm_src.encode("utf-8")), 4096)
        self.assertEqual(
            tpl["Resources"]["ForwarderWifMappingFunction"]["Properties"]["Code"]["ZipFile"].strip(),
            fwm_src.strip(),
        )

        # Verify backward-compatible defaults
        self.assertEqual(tpl["Parameters"]["AuthenticationMode"]["Default"], "api_keys")
        self.assertEqual(tpl["Parameters"]["DdApiKey"]["Default"], "")
        self.assertEqual(tpl["Parameters"]["DdAppKey"]["Default"], "")

    def test_workflow_status_uses_api_keys_by_default(self):
        seen = {}

        def fake_open(req, timeout=25):
            seen["url"] = req.full_url
            seen["headers"] = dict(req.header_items())
            return _FakeResp({}, 200)

        with (
            mock.patch.object(ws, "_open", side_effect=fake_open),
            mock.patch.dict(os.environ, {"AUTH_MODE": "api_keys"}, clear=False),
        ):
            ok = ws.send_status({
                "WorkflowId": "wf-123",
                "StepId": "stack_started",
                "Status": "finished",
                "Message": "started",
                "ApiKey": "api-key-val",
                "AppKey": "app-key-val",
                "ApiURL": "datadoghq.com",
            })
        self.assertTrue(ok)
        self.assertEqual(seen["headers"]["Dd-api-key"], "api-key-val")
        self.assertEqual(seen["headers"]["Dd-application-key"], "app-key-val")

    def test_workflow_status_uses_wif_delegated_token_and_caches(self):
        creds = _FakeCreds(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        calls = []

        def fake_open(req, timeout=25):
            calls.append((req.full_url, dict(req.header_items())))
            if req.full_url.endswith("/api/v2/delegated-token"):
                return _FakeResp({"data": {"attributes": {"access_token": "jwt-123", "expires": time.time() + 900}}})
            return _FakeResp({}, 200)

        with (
            mock.patch("boto3.Session", return_value=_FakeSession(creds)),
            mock.patch.object(ws, "_open", side_effect=fake_open),
            mock.patch.dict(os.environ, {"AUTH_MODE": "wif", "DD_ORG_UUID": ORG_UUID, "AWS_REGION": "us-east-1"}, clear=False),
        ):
            props = {"WorkflowId": "wf-123", "StepId": "stack_started", "Status": "finished", "Message": "hi", "ApiURL": "datadoghq.com"}
            self.assertTrue(ws.send_status(props))
            self.assertTrue(ws.send_status(props))

        # 1 token exchange + 2 status calls (second call hits token cache)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0][0], "https://api.datadoghq.com/api/v2/delegated-token")
        self.assertTrue(calls[0][1]["Authorization"].startswith("Delegated "))
        self.assertEqual(calls[1][1]["Authorization"], "Bearer jwt-123")
        self.assertEqual(calls[2][1]["Authorization"], "Bearer jwt-123")

    def test_forwarder_mapping_create_and_delete_lifecycle(self):
        creds = _FakeCreds(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        fake_cfn = mock.Mock(SUCCESS="SUCCESS", FAILED="FAILED")
        requests_seen = []

        def fake_open(req, timeout=15):
            requests_seen.append((req.get_method(), req.full_url, req.data, dict(req.header_items())))
            if req.full_url.endswith("/api/v2/delegated-token"):
                return _FakeResp({"data": {"attributes": {"access_token": "jwt-abc", "expires": time.time() + 900}}})
            if req.get_method() == "POST":
                return _FakeResp({"data": {"id": "map-uuid-999"}}, 201)
            return _FakeResp({}, 204)

        with (
            mock.patch("boto3.Session", return_value=_FakeSession(creds)),
            mock.patch.object(fwm, "_open", side_effect=fake_open),
            mock.patch.object(fwm, "cfnresponse", fake_cfn),
            mock.patch.dict(os.environ, {"AWS_REGION": "us-east-1"}, clear=False),
        ):
            # Create
            fwm.handler({
                "RequestType": "Create",
                "ResourceProperties": {
                    "DatadogSite": "datadoghq.com",
                    "DatadogOrgUUID": ORG_UUID,
                    "Partition": "aws",
                    "AccountId": "123456789012",
                    "ForwarderRoleName": "DatadogStorage-ForwarderStack-ForwarderRole-ABC123",
                },
            }, None)
            self.assertEqual(fake_cfn.send.call_args.args[2], "SUCCESS")
            self.assertEqual(fake_cfn.send.call_args.args[4], "map-uuid-999")
            post_body = json.loads(requests_seen[1][2].decode())
            self.assertEqual(
                post_body["data"]["attributes"]["arn_pattern"],
                "arn:aws:sts::123456789012:assumed-role/DatadogStorage-ForwarderStack-ForwarderRole-ABC123/*",
            )

            # Delete cleans up mapping ID
            fwm.handler({
                "RequestType": "Delete",
                "PhysicalResourceId": "map-uuid-999",
                "ResourceProperties": {
                    "DatadogSite": "datadoghq.com",
                    "DatadogOrgUUID": ORG_UUID,
                },
            }, None)
            self.assertEqual(fake_cfn.send.call_args.args[2], "SUCCESS")
            self.assertEqual(requests_seen[-1][0], "DELETE")
            self.assertTrue(requests_seen[-1][1].endswith("/api/v2/wif/aws/intake_mapping/map-uuid-999"))

    def test_forwarder_mapping_handles_409_conflict_idempotently(self):
        creds = _FakeCreds(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        fake_cfn = mock.Mock(SUCCESS="SUCCESS", FAILED="FAILED")

        def fake_open(req, timeout=15):
            if req.full_url.endswith("/api/v2/delegated-token"):
                return _FakeResp({"data": {"attributes": {"access_token": "jwt-abc", "expires": time.time() + 900}}})
            raise urllib.error.HTTPError(req.full_url, 409, "Conflict", {}, io.BytesIO(b"exists"))

        with (
            mock.patch("boto3.Session", return_value=_FakeSession(creds)),
            mock.patch.object(fwm, "_open", side_effect=fake_open),
            mock.patch.object(fwm, "cfnresponse", fake_cfn),
            mock.patch.dict(os.environ, {"AWS_REGION": "us-east-1"}, clear=False),
        ):
            fwm.handler({
                "RequestType": "Create",
                "ResourceProperties": {
                    "DatadogSite": "datadoghq.com",
                    "DatadogOrgUUID": ORG_UUID,
                    "Partition": "aws",
                    "AccountId": "123456789012",
                    "ForwarderRoleName": "RoleX",
                },
            }, None)
            self.assertEqual(fake_cfn.send.call_args.args[2], "SUCCESS")


if __name__ == "__main__":
    unittest.main()
