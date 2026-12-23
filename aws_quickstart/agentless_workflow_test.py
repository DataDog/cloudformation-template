"""Check parameter wiring in the AWS account onboarding workflows.

main_workflow.yaml passes AgentlessScanning through datadog_integration_role.yaml
to the permissions Lambda custom resource in datadog_integration_permissions.yaml.
Both completion callbacks in main_workflow.yaml reference the same parameter in
their agentless_scanning metadata, with and without the log forwarder.

These tests inspect YAML references.
"""

from pathlib import Path
import unittest

import yaml


class TemplateLoader(yaml.BaseLoader):
    """Keep CloudFormation parameter values as strings and preserve intrinsics."""


def intrinsic(loader, tag, node):
    """Represent tags as dictionaries, e.g. !Ref Name becomes {"Ref": "Name"}.

    The tagged value can be a scalar, sequence, or mapping. Other intrinsic
    functions use their long-form keys, such as Fn::GetAtt.
    """
    value = getattr(loader, f"construct_{node.id}")(node)
    return {tag if tag in ("Ref", "Condition") else f"Fn::{tag}": value}


TemplateLoader.add_multi_constructor("!", intrinsic)


def template(name):
    """Load a template beside this test file, preserving its parameter references."""
    return yaml.load((Path(__file__).parent / name).read_text(), Loader=TemplateLoader)


class TestAgentlessWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = template("main_workflow.yaml")
        cls.role = template("datadog_integration_role.yaml")

    def test_agentless_setting_reaches_permissions_lambda(self):
        """Follow the setting from the role stack through the permissions substack
        to the custom resource that invokes the permissions Lambda.
        """
        permissions = template("datadog_integration_permissions.yaml")
        permissions_stack = self.role["Resources"]["DatadogIntegrationPermissionsStack"]
        parameters = permissions_stack["Properties"]["Parameters"]
        self.assertEqual(parameters["AgentlessScanning"], {"Ref": "AgentlessScanning"})
        trigger = permissions["Resources"]["DatadogAttachIntegrationPermissionsFunctionTrigger"]["Properties"]
        self.assertEqual(trigger["AgentlessScanning"], {"Ref": "AgentlessScanning"})

    def test_role_stack_and_completion_callbacks_receive_agentless_setting(self):
        """Use the stack parameter for both permissions and completion metadata.

        Check callbacks with and without the log forwarder so either path reports
        the customer's final selection, including an opt-out in CloudFormation.
        """
        resources = self.workflow["Resources"]
        role_parameters = resources["DatadogIntegrationRoleStack"]["Properties"]["Parameters"]
        self.assertEqual(role_parameters["AgentlessScanning"], {"Ref": "AgentlessScanning"})
        for name in ("NotifyStackCompleteWithForwarder", "NotifyStackCompleteWithoutForwarder"):
            with self.subTest(callback=name):
                metadata = resources[name]["Properties"]["Metadata"]
                self.assertEqual(metadata["agentless_scanning"], {"Ref": "AgentlessScanning"})


class TestIntegrationManagedTag(unittest.TestCase):
    def test_integration_resources_are_tagged_even_when_installed_standalone(self):
        # These resources appear on the cloud map or pass tags to nested stacks.
        types = {
            "AWS::CloudFormation::Stack",
            "AWS::CloudFormation::StackSet",
            "AWS::Lambda::Function",
            "AWS::S3::Bucket",
        }
        tag = {"Key": "datadog_cloud_integration", "Value": "aws"}
        for path in Path(__file__).resolve().parents[1].glob("aws*/*.yaml"):
            for name, resource in template(path)["Resources"].items():
                if resource["Type"] in types:
                    with self.subTest(template=path, resource=name):
                        self.assertIn(tag, resource["Properties"].get("Tags", []))

    def test_scanner_tags_the_resources_it_launches(self):
        scanner = template("datadog_agentless_scanning.yaml")
        launch = scanner["Resources"]["ScannerLaunchTemplate"]["Properties"]
        specs = launch["LaunchTemplateData"]["TagSpecifications"]
        for spec in specs:
            with self.subTest(resource=spec["ResourceType"]):
                self.assertIn({"Key": "datadog_cloud_integration", "Value": "aws"}, spec["Tags"])


class TestResourceUpdateForwardingContract(unittest.TestCase):
    def test_parent_parameters_exist_in_forwarding_template(self):
        child_parameters = template("datadog_agent_resource_update_forwarding.yaml")["Parameters"]
        for filename in (
            "main_workflow.yaml",
            "main_extended_workflow.yaml",
            "main_agent_installation.yaml",
        ):
            with self.subTest(parent=filename):
                parent = template(filename)
                forwarding = parent["Resources"]["DatadogAgentResourceUpdateForwardingStack"]
                supplied = forwarding["Properties"]["Parameters"]
                unknown = set(supplied) - set(child_parameters)
                self.assertFalse(
                    unknown,
                    f"{filename} passes unknown forwarding parameters: {sorted(unknown)}",
                )


if __name__ == "__main__":
    unittest.main()
