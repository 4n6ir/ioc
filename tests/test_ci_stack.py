import json

import aws_cdk as cdk
from aws_cdk.assertions import Template

from ioc.ci_stack import IocCiStack


def test_github_runner_and_main_only_oidc_role():
    app = cdk.App()
    stack = IocCiStack(app, "Test", env=cdk.Environment(account="123456789012", region="us-east-2"))
    template = Template.from_stack(stack)
    template.has_resource_properties("AWS::CodeBuild::Project", {
        "Name": "ioc",
        "Source": {
            "Type": "GITHUB",
            "Location": "https://github.com/4n6ir/ioc.git",
            "Auth": {"Type": "CODECONNECTIONS", "Resource": {"Ref": "GitHubConnectionArn"}},
        },
        "Triggers": {"Webhook": True, "FilterGroups": [[{
            "Type": "EVENT", "Pattern": "WORKFLOW_JOB_QUEUED",
        }]]},
    })
    roles = template.find_resources("AWS::IAM::Role")
    role = next(resource for resource in roles.values()
                if "sts:AssumeRoleWithWebIdentity" in json.dumps(resource["Properties"]["AssumeRolePolicyDocument"]))
    statement = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert statement["Condition"]["StringEquals"] == {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:4n6ir@70550522/ioc@1194905948:ref:refs/heads/main",
    }
    policies = template.find_resources("AWS::IAM::Policy")
    bootstrap_policy = next(resource for resource in policies.values()
                            if "cdk-lukach-deploy-role" in json.dumps(resource))
    statements = bootstrap_policy["Properties"]["PolicyDocument"]["Statement"]
    assume = next(statement for statement in statements if "sts:AssumeRole" in statement["Action"])
    assert set(assume["Action"]) == {"sts:AssumeRole", "sts:TagSession"}
    assert len(assume["Resource"]) == 3
    for role_name in ("deploy", "file-publishing", "lookup"):
        assert f"cdk-lukach-{role_name}-role-123456789012-us-east-2" in json.dumps(assume["Resource"])
    assert "GitHubActionsRoleArn" in template.to_json()["Outputs"]
