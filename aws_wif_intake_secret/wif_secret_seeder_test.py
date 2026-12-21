import base64
import io
import json
import os
import pathlib
import unittest
import urllib.error
from unittest import mock

import yaml
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

import wif_secret_seeder as seeder

HERE = pathlib.Path(__file__).resolve().parent
ORG_UUID = "11111111-2222-4333-8444-555555555555"
SECRET_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:dd-wif-test"


class _FakeSession:
    def __init__(self, creds):
        self._creds = creds

    def get_credentials(self):
        return self._creds


class _FakeCredsWrapper:
    def __init__(self, creds):
        self._creds = creds

    def get_frozen_credentials(self):
        return self._creds


class _FakeHttpResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _CfnYamlLoader(yaml.SafeLoader):
    pass


for _tag in ("!Ref", "!Sub", "!GetAtt", "!If", "!Not", "!Equals", "!And", "!Or"):
    _CfnYamlLoader.add_constructor(_tag, lambda loader, node: node.value)


class WifSecretSeederTests(unittest.TestCase):
    def test_embedded_zipfile_matches_source_and_fits_cfn_limit(self):
        source = (HERE / "wif_secret_seeder.py").read_text(encoding="utf-8")
        self.assertLessEqual(len(source.encode("utf-8")), 4096)
        tpl = yaml.load((HERE / "wif_intake_secret.yaml").read_text(encoding="utf-8"), Loader=_CfnYamlLoader)
        embedded = tpl["Resources"]["WifSecretSeederFunction"]["Properties"]["Code"]["ZipFile"]
        self.assertEqual(embedded.strip(), source.strip())

    def test_build_aws_proof_binds_org_uuid_in_signed_headers(self):
        creds = Credentials("AKIAEXAMPLE", "secret-example", "token-example")
        proof = seeder.build_aws_proof(creds, "us-east-1", ORG_UUID)
        parts = proof.split("|")
        self.assertEqual(len(parts), 4)
        body = base64.b64decode(parts[0]).decode()
        headers = json.loads(base64.b64decode(parts[1]).decode())
        method = parts[2]
        url = base64.b64decode(parts[3]).decode()

        self.assertEqual(body, "Action=GetCallerIdentity&Version=2011-06-15")
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://sts.us-east-1.amazonaws.com")
        self.assertEqual(headers["X-Ddog-Org-Id"], [ORG_UUID])
        auth_header = headers["Authorization"][0]
        self.assertIn("x-ddog-org-id", auth_header)

    def test_build_aws_proof_uses_china_partition_for_cn_regions(self):
        creds = Credentials("AKIAEXAMPLE", "secret-example", "token-example")
        proof = seeder.build_aws_proof(creds, "cn-north-1", ORG_UUID)
        url = base64.b64decode(proof.split("|")[3]).decode()
        self.assertEqual(url, "https://sts.cn-north-1.amazonaws.com.cn")

    def test_fetch_intake_key_happy_path(self):
        creds = _FakeCredsWrapper(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        captured = {}

        def fake_open(req, timeout=15):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            return _FakeHttpResponse({"data": {"attributes": {"api_key": "deadbeef" * 4}}})

        opener = mock.Mock(open=fake_open)
        with mock.patch("urllib.request.build_opener", return_value=opener):
            key = seeder.fetch_intake_key("datadoghq.com", ORG_UUID, "us-east-1", session=_FakeSession(creds))

        self.assertEqual(key, "deadbeef" * 4)
        self.assertEqual(captured["url"], "https://api.datadoghq.com/api/v2/intake-key")
        self.assertTrue(captured["auth"].startswith("Delegated "))

    def test_fetch_intake_key_rejects_bad_site_and_uuid(self):
        with self.assertRaises(seeder.WifSeederError):
            seeder.fetch_intake_key("evil.example.com", ORG_UUID, "us-east-1")
        with self.assertRaises(seeder.WifSeederError):
            seeder.fetch_intake_key("datadoghq.com", "not-a-uuid", "us-east-1")

    def test_fetch_intake_key_http_error_does_not_leak_proof_or_body(self):
        creds = _FakeCredsWrapper(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        http_err = urllib.error.HTTPError(
            "https://api.datadoghq.com/api/v2/intake-key",
            403,
            "Forbidden",
            hdrs={},
            fp=io.BytesIO(b"sensitive-internal-detail"),
        )
        opener = mock.Mock()
        opener.open.side_effect = http_err
        with mock.patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaises(seeder.WifSeederError) as ctx:
                seeder.fetch_intake_key("datadoghq.com", ORG_UUID, "us-east-1", session=_FakeSession(creds))
        self.assertIn("HTTP 403", str(ctx.exception))
        self.assertNotIn("sensitive-internal-detail", str(ctx.exception))
        self.assertNotIn("secret-example", str(ctx.exception))

    def test_sync_secret_initial_seed_noop_and_rotation(self):
        sm = mock.Mock()
        sm.get_secret_value.side_effect = ClientError(
            {"Error": {"Code": "ResourceNotFoundException", "Message": "empty"}},
            "GetSecretValue",
        )
        with mock.patch.object(seeder, "fetch_intake_key", return_value="key-v1"):
            self.assertTrue(seeder.sync_secret(sm, SECRET_ARN, "datadoghq.com", ORG_UUID, "us-east-1"))
        sm.put_secret_value.assert_called_once_with(SecretId=SECRET_ARN, SecretString="key-v1")

        # Unchanged key skips write
        sm.reset_mock()
        sm.get_secret_value.side_effect = None
        sm.get_secret_value.return_value = {"SecretString": "key-v1"}
        with mock.patch.object(seeder, "fetch_intake_key", return_value="key-v1"):
            self.assertFalse(seeder.sync_secret(sm, SECRET_ARN, "datadoghq.com", ORG_UUID, "us-east-1"))
        sm.put_secret_value.assert_not_called()

        # Rotated key updates secret
        with mock.patch.object(seeder, "fetch_intake_key", return_value="key-v2"):
            self.assertTrue(seeder.sync_secret(sm, SECRET_ARN, "datadoghq.com", ORG_UUID, "us-east-1"))
        sm.put_secret_value.assert_called_once_with(SecretId=SECRET_ARN, SecretString="key-v2")

    def test_handler_cfn_create_delete_and_scheduled_refresh(self):
        fake_cfn = mock.Mock(SUCCESS="SUCCESS", FAILED="FAILED")
        fake_sm = mock.Mock()
        with (
            mock.patch.object(seeder, "cfnresponse", fake_cfn),
            mock.patch("boto3.client", return_value=fake_sm),
            mock.patch.object(seeder, "sync_secret", return_value=True) as sync_mock,
            mock.patch.dict(os.environ, {
                "AWS_REGION": "us-east-1",
                "SECRET_ARN": SECRET_ARN,
                "DD_SITE": "datadoghq.com",
                "DD_ORG_UUID": ORG_UUID,
            }),
        ):
            # Scheduled EventBridge refresh
            res = seeder.handler({"source": "aws.events"}, None)
            self.assertEqual(res, {"updated": True})
            sync_mock.assert_called_once()

            # CFN Create
            seeder.handler({
                "RequestType": "Create",
                "LogicalResourceId": "SeedInitialApiKey",
                "ResourceProperties": {
                    "SecretArn": SECRET_ARN,
                    "DatadogSite": "datadoghq.com",
                    "DatadogOrgUUID": ORG_UUID,
                },
            }, None)
            self.assertEqual(fake_cfn.send.call_args.args[2], "SUCCESS")

            # CFN Delete does not call sync_secret
            sync_mock.reset_mock()
            seeder.handler({"RequestType": "Delete", "PhysicalResourceId": "wif-seed-init"}, None)
            sync_mock.assert_not_called()
            self.assertEqual(fake_cfn.send.call_args.args[2], "SUCCESS")


if __name__ == "__main__":
    unittest.main()
