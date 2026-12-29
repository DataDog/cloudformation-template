import io
import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

from botocore.credentials import Credentials

import dd_wif_secret_helper as helper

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
    def __init__(self, raw):
        self._raw = raw if isinstance(raw, bytes) else json.dumps(raw).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class DdWifSecretHelperTests(unittest.TestCase):
    def test_aws_proof_and_intake_key_exchange(self):
        creds = _FakeCreds(Credentials("AKIAEXAMPLE", "secret-example", "token-example"))
        proof = helper.build_aws_proof("us-east-1", ORG_UUID, session=_FakeSession(creds))
        self.assertEqual(len(proof.split("|")), 4)

        opener = mock.Mock()
        opener.open.return_value = _FakeResp({"data": {"attributes": {"api_key": "a" * 32}}})
        with mock.patch("urllib.request.build_opener", return_value=opener):
            res = helper.exchange_wif("datadoghq.com", ORG_UUID, proof, "intake-key")
        self.assertEqual(res, {"api_key": "a" * 32})

    def test_oidc_file_and_delegated_token_exchange(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("hdr.payload.sig\n")
            path = tf.name
        try:
            proof = helper.read_oidc_jwt(ORG_UUID, token_file=path)
            self.assertEqual(proof, "oidc-hdr.payload.sig")
        finally:
            os.unlink(path)

        opener = mock.Mock()
        opener.open.return_value = _FakeResp({"data": {"attributes": {"access_token": "jwt-tok", "expires": 1999999999}}})
        with mock.patch("urllib.request.build_opener", return_value=opener):
            res = helper.exchange_wif("datadoghq.com", ORG_UUID, proof, "delegated-token")
        self.assertEqual(res["access_token"], "jwt-tok")

    def test_gcp_metadata_uses_datadog_org_audience(self):
        captured = {}

        def fake_open(req, timeout=10):
            captured["url"] = req.full_url
            captured["flavor"] = req.get_header("Metadata-flavor")
            return _FakeResp(b"eyJ.eyJ.sig")

        opener = mock.Mock(open=fake_open)
        with mock.patch("urllib.request.build_opener", return_value=opener):
            proof = helper.read_oidc_jwt(ORG_UUID, gcp_metadata=True)
        self.assertEqual(proof, "oidc-eyJ.eyJ.sig")
        self.assertIn(f"audience=datadog%2F{ORG_UUID}", captured["url"])
        self.assertEqual(captured["flavor"], "Google")

    def test_secret_backend_protocol_handles_known_and_unknown_handles(self):
        stdin = json.dumps({"version": "1.0", "secrets": ["dd_api_key", "other_secret"]})
        out = helper.handle_secret_backend(stdin, lambda: "rotated-key-val")
        self.assertEqual(out["dd_api_key"], {"value": "rotated-key-val"})
        self.assertIn("error", out["other_secret"])

    def test_http_rejection_is_sanitized(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://api.datadoghq.com/api/v2/intake-key", 401, "Unauthorized", {}, io.BytesIO(b"secret-body")
        )
        with mock.patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaises(helper.HelperError) as ctx:
                helper.exchange_wif("datadoghq.com", ORG_UUID, "oidc-a.b.c", "intake-key")
        self.assertIn("HTTP 401", str(ctx.exception))
        self.assertNotIn("secret-body", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
