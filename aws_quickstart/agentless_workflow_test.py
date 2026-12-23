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
    def test_workflow_resources_share_the_management_tag(self):
        tag = {"Key": "datadog_integration_managed", "Value": "true"}
        for filename in ("main_workflow.yaml", "main_extended_workflow.yaml"):
            resources = template(filename)["Resources"]
            names = ["WorkflowStatusFunction", "DatadogIntegrationRoleStack", "ForwarderStack"]
            if filename == "main_extended_workflow.yaml":
                names.append("DatadogAgentlessScanning")
            for name in names:
                with self.subTest(template=filename, resource=name):
                    self.assertIn(tag, resources[name]["Properties"].get("Tags", []))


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
