#!/usr/bin/env python3

import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch, Mock, MagicMock
from urllib.error import HTTPError

# boto3 is available in Lambda runtime but not necessarily in CI.
# Insert a mock module so the lazy import inside ensure_security_audit_policy works.
if "boto3" not in sys.modules:
    sys.modules["boto3"] = MagicMock()

# Import the functions to test
from datadog_agentless_api_call import (
    call_datadog_agentless_api,
    is_agentless_scanning_enabled,
    ensure_security_audit_policy,
    handler,
    send_response,
)


class TestCallDatadogAgentlessAPI(unittest.TestCase):
    """Test cases for call_datadog_agentless_api function"""

    def setUp(self):
        """Set up test fixtures"""
        self.context = SimpleNamespace(invoked_function_arn="arn:aws:lambda:us-east-1:012345678901:function:DatadogAgentlessAPICallFunction")
        self.base_event = {
            "ResourceProperties": {
                "TemplateVersion": "1.0.0",
                "APIKey": "0123456789abcdef0123456789abcdef",
                "APPKey": "0123456789abcdef0123456789abcdef12345678",
                "DatadogSite": "datadoghq.com",
                "AccountId": "123456789012",
                "VulnerabilityScanning": "true",
                "SensitiveData": "false",
                "ComplianceHost": "false",
            },
            "StackId": "arn:aws:cloudformation:us-east-1:358251252154:stack/DatadogAgentlessIntegration/22b23bca-de8b-451c-99e4-c69b9ad20ec7",
        }
        site = self.base_event["ResourceProperties"]["DatadogSite"]
        self.url = f"https://api.{site}/api/v2/agentless_scanning/accounts/aws"

    def create_mock_response(self, status_code, headers={}, data=b""):
        """Helper method to create a mock HTTP response"""
        response = Mock()
        response.status = status_code
        response.headers = headers
        response.read.return_value = data
        return response

    def create_mock_http_error(self, status_code, headers={}, data=b""):
        """Helper method to create a mock HTTPError"""
        response = self.create_mock_response(status_code, headers, data)
        return HTTPError(self.url, status_code, "Test Error", headers, response)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_success_200(self, mock_is_enabled, mock_urlopen):
        """Test successful POST request with 200 status code"""
        mock_is_enabled.return_value = False
        mock_response = self.create_mock_response(200)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "POST")

        self.assertEqual(result.status, 200)

        # Verify that the request was made with the POST method
        call_args = mock_urlopen.call_args[0][0]
        self.assertEqual(call_args.get_method(), "POST")

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_success_201(self, mock_is_enabled, mock_urlopen):
        """Test successful POST request with 201 status code"""
        mock_is_enabled.return_value = False
        mock_response = self.create_mock_response(201)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "POST")

        self.assertEqual(result.status, 201)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_success_204(self, mock_is_enabled, mock_urlopen):
        """Test successful POST request with 204 status code"""
        mock_is_enabled.return_value = False
        mock_response = self.create_mock_response(204)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "POST")

        self.assertEqual(result.status, 204)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_error_400(self, mock_is_enabled, mock_urlopen):
        """Test POST request with 400 error"""
        mock_is_enabled.return_value = False
        mock_error = self.create_mock_http_error(400)
        mock_urlopen.side_effect = mock_error

        with self.assertRaises(HTTPError):
            call_datadog_agentless_api(self.context, self.base_event, "POST")

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_error_404(self, mock_is_enabled, mock_urlopen):
        """Test POST request with 404 error"""
        mock_is_enabled.return_value = False
        mock_error = self.create_mock_http_error(404)
        mock_urlopen.side_effect = mock_error

        with self.assertRaises(HTTPError):
            call_datadog_agentless_api(self.context, self.base_event, "POST")

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_error_500(self, mock_is_enabled, mock_urlopen):
        """Test POST request with 500 error"""
        mock_is_enabled.return_value = False
        mock_error = self.create_mock_http_error(500)
        mock_urlopen.side_effect = mock_error

        with self.assertRaises(HTTPError):
            call_datadog_agentless_api(self.context, self.base_event, "POST")

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_patch_when_enabled(self, mock_is_enabled, mock_urlopen):
        """Test POST request uses PATCH when agentless scanning is already enabled"""
        mock_is_enabled.return_value = True
        mock_response = self.create_mock_response(200)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "POST")

        self.assertEqual(result.status, 200)

        # Verify that the request was made with the PATCH method
        call_args = mock_urlopen.call_args[0][0]
        self.assertEqual(call_args.get_method(), "PATCH")

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_delete_success_200(self, mock_urlopen):
        """Test successful DELETE request with 200 status code"""
        mock_response = self.create_mock_response(200)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "DELETE")

        self.assertEqual(result.status, 200)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_delete_success_204(self, mock_urlopen):
        """Test successful DELETE request with 204 status code"""
        mock_response = self.create_mock_response(204)
        mock_urlopen.return_value = mock_response

        result = call_datadog_agentless_api(self.context, self.base_event, "DELETE")

        self.assertEqual(result.status, 204)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_delete_error_404_returns_error(self, mock_urlopen):
        """Test DELETE request with 404 error returns the error instead of raising"""
        mock_error = self.create_mock_http_error(404)
        mock_urlopen.side_effect = mock_error

        result = call_datadog_agentless_api(self.context, self.base_event, "DELETE")

        self.assertEqual(result.status, 404)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_delete_error_500_raises_exception(self, mock_urlopen):
        """Test DELETE request with 500 error raises exception"""
        mock_error = self.create_mock_http_error(500)
        mock_urlopen.side_effect = mock_error

        with self.assertRaises(HTTPError):
            call_datadog_agentless_api(self.context, self.base_event, "DELETE")

    def test_unsupported_method_returns_none(self):
        """Test that unsupported HTTP methods return None"""
        result = call_datadog_agentless_api(self.context, self.base_event, "PUT")
        self.assertIsNone(result)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled")
    def test_post_request_payload_structure(self, mock_is_enabled, mock_urlopen):
        """Test that POST request payload has correct structure"""
        mock_is_enabled.return_value = False
        mock_response = self.create_mock_response(200)
        mock_urlopen.return_value = mock_response
        self.base_event["ResourceProperties"]["SaaSScanningPolicyArn"] = (
            "arn:aws:iam::123456789012:policy/datadog-agentless-saas-scanning"
        )

        call_datadog_agentless_api(self.context, self.base_event, "POST")

        # Get the request that was made
        call_args = mock_urlopen.call_args[0][0]
        request_data = call_args.data.decode("utf-8")
        payload = json.loads(request_data)

        # Verify payload structure
        self.assertIn("data", payload)
        self.assertIn("type", payload["data"])
        self.assertEqual(payload["data"]["type"], "aws_scan_options")
        self.assertEqual(
            payload["meta"]["resources"]["saas_scanning_policy_arn"],
            "arn:aws:iam::123456789012:policy/datadog-agentless-saas-scanning",
        )


class TestIsAgentlessScanningEnabled(unittest.TestCase):
    """Test cases for is_agentless_scanning_enabled function"""

    def setUp(self):
        """Set up test fixtures"""
        self.account_id = "123456789012"
        self.url = f"https://api.datadoghq.com/api/v2/agentless_scanning/accounts/aws/{self.account_id}"
        self.headers = {
            "DD-API-KEY": "0123456789abcdef0123456789abcdef",
            "DD-APPLICATION-KEY": "0123456789abcdef0123456789abcdef12345678",
        }

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_enabled_returns_true(self, mock_urlopen):
        """Test that function returns True when agentless scanning is enabled"""
        mock_response = Mock()
        mock_response.status = 200
        mock_urlopen.return_value = mock_response

        result = is_agentless_scanning_enabled(self.url, self.headers)

        self.assertTrue(result)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_disabled_returns_false(self, mock_urlopen):
        """Test that function returns False when agentless scanning is disabled (404)"""
        mock_error = HTTPError(self.url, 404, "Not Found", {}, Mock())
        mock_urlopen.side_effect = mock_error

        result = is_agentless_scanning_enabled(self.url, self.headers)

        self.assertFalse(result)

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    def test_other_error_raises_exception(self, mock_urlopen):
        """Test that function raises exception for non-404 errors"""
        mock_error = HTTPError(self.url, 500, "Internal Server Error", {}, Mock())
        mock_urlopen.side_effect = mock_error

        with self.assertRaises(HTTPError):
            is_agentless_scanning_enabled(self.url, self.headers)


class TestEnsureSecurityAuditPolicy(unittest.TestCase):
    """Test cases for ensure_security_audit_policy function"""

    def setUp(self):
        """Set up test fixtures"""
        self.role_name = "DatadogIntegrationRole"
        self.partition = "aws"
        self.policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"

    @patch("boto3.client")
    def test_policy_already_attached(self, mock_boto3_client):
        """Test that function skips attachment when SecurityAudit is already attached"""
        mock_iam = Mock()
        mock_boto3_client.return_value = mock_iam
        mock_paginator = Mock()
        mock_iam.get_paginator.return_value = mock_paginator
        mock_paginator.paginate.return_value = [
            {
                "AttachedPolicies": [
                    {"PolicyName": "SecurityAudit", "PolicyArn": self.policy_arn},
                ]
            }
        ]

        ensure_security_audit_policy(self.role_name, self.partition)

        mock_iam.attach_role_policy.assert_not_called()

    @patch("boto3.client")
    def test_policy_not_attached(self, mock_boto3_client):
        """Test that function attaches SecurityAudit when it is not present"""
        mock_iam = Mock()
        mock_boto3_client.return_value = mock_iam
        mock_paginator = Mock()
        mock_iam.get_paginator.return_value = mock_paginator
        mock_paginator.paginate.return_value = [
            {
                "AttachedPolicies": [
                    {"PolicyName": "OtherPolicy", "PolicyArn": "arn:aws:iam::aws:policy/OtherPolicy"},
                ]
            }
        ]

        ensure_security_audit_policy(self.role_name, self.partition)

        mock_iam.attach_role_policy.assert_called_once_with(
            RoleName=self.role_name,
            PolicyArn=self.policy_arn,
        )

    @patch("boto3.client")
    def test_empty_role_name_skips(self, mock_boto3_client):
        """Test that function skips when role name is empty"""
        ensure_security_audit_policy("", self.partition)

        mock_boto3_client.assert_not_called()

    @patch("boto3.client")
    def test_error_propagates(self, mock_boto3_client):
        """Test that IAM errors propagate to the caller"""
        mock_iam = Mock()
        mock_boto3_client.return_value = mock_iam
        mock_paginator = Mock()
        mock_iam.get_paginator.return_value = mock_paginator
        mock_paginator.paginate.side_effect = Exception("IAM error")

        with self.assertRaises(Exception):
            ensure_security_audit_policy(self.role_name, self.partition)

    @patch("boto3.client")
    def test_govcloud_partition(self, mock_boto3_client):
        """Test that function uses the correct partition for GovCloud"""
        mock_iam = Mock()
        mock_boto3_client.return_value = mock_iam
        mock_paginator = Mock()
        mock_iam.get_paginator.return_value = mock_paginator
        mock_paginator.paginate.return_value = [
            {"AttachedPolicies": []}
        ]

        ensure_security_audit_policy(self.role_name, "aws-us-gov")

        mock_iam.attach_role_policy.assert_called_once_with(
            RoleName=self.role_name,
            PolicyArn="arn:aws-us-gov:iam::aws:policy/SecurityAudit",
        )


class TestSafeLogging(unittest.TestCase):
    @patch("boto3.client")
    def test_role_name_is_logged_only_when_valid(self, mock_client):
        mock_client.return_value.get_paginator.return_value.paginate.return_value = [
            {"AttachedPolicies": []}
        ]
        for role_name, expected in (
            ("DatadogIntegrationRole", "DatadogIntegrationRole"),
            ("forged\r\nlog entry", "<invalid IAM role name>"),
        ):
            with self.subTest(role_name=repr(role_name)):
                with self.assertLogs(level="INFO") as logs:
                    ensure_security_audit_policy(role_name, "aws")
                self.assertIn(expected, "\n".join(logs.output))
                self.assertNotIn("forged", "\n".join(logs.output))

    @patch("datadog_agentless_api_call.send_response")
    def test_unexpected_request_type_is_not_logged(self, mock_send_response):
        marker = "forged\r\nlog entry fake-credential"
        event = {"RequestType": marker}

        with self.assertLogs(level="ERROR") as logs:
            handler(event, None)

        mock_send_response.assert_called_once_with(
            event, None, "FAILED", {"Message": "Unexpected event received from CloudFormation"}
        )
        self.assertNotIn("fake-credential", "\n".join(logs.output))

    @patch("datadog_agentless_api_call.call_datadog_agentless_api")
    @patch("datadog_agentless_api_call.send_response")
    def test_exception_message_is_not_logged_or_returned(self, mock_send_response, mock_api):
        marker = "forged\r\nlog entry fake-credential"
        mock_api.side_effect = RuntimeError(marker)
        event = {"RequestType": "Delete"}

        with self.assertLogs(level="ERROR") as logs:
            handler(event, None)

        self.assertNotIn("fake-credential", "\n".join(logs.output))
        self.assertNotIn("fake-credential", str(mock_send_response.call_args))
        self.assertEqual(mock_send_response.call_args.args[2], "FAILED")

    @patch("datadog_agentless_api_call.build_opener")
    def test_response_url_body_and_status_message_are_not_logged(self, mock_opener):
        marker = "forged\r\nlog entry fake-credential"
        event = {
            "ResponseURL": f"https://example.invalid/{marker}",
            "StackId": "stack-id",
            "RequestId": "request-id",
            "LogicalResourceId": "logical-id",
        }
        context = SimpleNamespace(invoked_function_arn="function-arn", log_stream_name="stream")
        mock_opener.return_value.open.return_value.status = 200
        mock_opener.return_value.open.return_value.msg = marker

        with self.assertLogs(level="INFO") as logs:
            send_response(event, context, "SUCCESS", {"Message": marker})

        request = mock_opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, event["ResponseURL"])
        self.assertEqual(json.loads(request.data)["Data"]["Message"], marker)
        self.assertIn("HTTP 200", "\n".join(logs.output))
        self.assertNotIn("fake-credential", "\n".join(logs.output))

        mock_opener.return_value.open.return_value.status = marker
        with self.assertLogs(level="INFO") as logs:
            send_response(event, context, "SUCCESS", {"Message": marker})
        self.assertIn("CloudFormation response sent", "\n".join(logs.output))
        self.assertNotIn("fake-credential", "\n".join(logs.output))


class TestAgentlessWifAuth(unittest.TestCase):
    """Tests for AuthenticationMode == 'wif' delegated token & scanner intake mapping."""

    def setUp(self):
        self.context = SimpleNamespace(
            invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:DatadogAgentlessAPICallFunction",
            log_stream_name="stream",
        )
        self.wif_event = {
            "RequestType": "Create",
            "RequestId": "req-1",
            "LogicalResourceId": "DatadogAgentlessAPICall",
            "ResponseURL": "https://example.invalid/cfn",
            "StackId": "arn:aws:cloudformation:us-east-1:123456789012:stack/DatadogAgentless/abc",
            "ResourceProperties": {
                "TemplateVersion": "1.0.0",
                "AuthenticationMode": "wif",
                "DatadogOrgUUID": "11111111-2222-4333-8444-555555555555",
                "ScannerInstanceRoleName": "DatadogAgentless-ScannerInstanceRole-XYZ",
                "DatadogSite": "datadoghq.com",
                "AccountId": "123456789012",
                "Partition": "aws",
                "VulnerabilityScanning": "true",
                "SensitiveData": "false",
                "ComplianceHost": "false",
            },
        }

    @patch("datadog_agentless_api_call.urllib.request.urlopen")
    @patch("datadog_agentless_api_call.is_agentless_scanning_enabled", return_value=False)
    @patch("datadog_agentless_api_call.fetch_wif_delegated_token", return_value="jwt-wif-123")
    def test_call_api_uses_bearer_token_in_wif_mode(self, mock_fetch, mock_enabled, mock_urlopen):
        resp = Mock(status=200)
        mock_urlopen.return_value = resp
        res = call_datadog_agentless_api(self.context, self.wif_event, "POST")
        self.assertEqual(res.status, 200)
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_header("Authorization"), "Bearer jwt-wif-123")
        self.assertIsNone(req.get_header("Dd-api-key"))
        self.assertIsNone(req.get_header("Dd-application-key"))

    @patch("datadog_agentless_api_call.send_response")
    @patch("datadog_agentless_api_call.call_datadog_agentless_api")
    @patch("datadog_agentless_api_call.register_scanner_intake_mapping", return_value="map-uuid-42")
    @patch("datadog_agentless_api_call.delete_scanner_intake_mapping")
    @patch("datadog_agentless_api_call.fetch_wif_delegated_token", return_value="jwt-wif-123")
    @patch("datadog_agentless_api_call.ensure_security_audit_policy")
    def test_handler_registers_and_deletes_scanner_intake_mapping(
        self, mock_audit, mock_tok, mock_del_map, mock_reg_map, mock_api, mock_send
    ):
        mock_api.return_value = Mock(status=200)
        handler(self.wif_event, self.context)
        mock_reg_map.assert_called_once_with(
            "datadoghq.com",
            "jwt-wif-123",
            "aws",
            "123456789012",
            "DatadogAgentless-ScannerInstanceRole-XYZ",
        )
        sent_event = mock_send.call_args.args[0]
        self.assertEqual(sent_event["PhysicalResourceId"], "wif-map:map-uuid-42")

        del_event = {**self.wif_event, "RequestType": "Delete", "PhysicalResourceId": "wif-map:map-uuid-42"}
        handler(del_event, self.context)
        mock_del_map.assert_called_once_with("datadoghq.com", "jwt-wif-123", "wif-map:map-uuid-42")


if __name__ == "__main__":
    unittest.main()
