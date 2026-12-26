import json

import aws_cdk as cdk
from aws_cdk.assertions import Template

from indicator.app import handler
from ioc.indicator_stack import IndicatorRegistryStack, IndicatorStack, IndicatorUrlStack


def test_indicator_stacks():
    app = cdk.App(analytics_reporting=True)
    env = cdk.Environment(account="123456789012", region="us-east-2")
    registry = IndicatorRegistryStack(app, "Registry", env=env)
    indicator = IndicatorStack(app, "Indicator", role_arn=registry.role_arn, env=env)
    url = IndicatorUrlStack(app, "Url", function_arn=indicator.function_arn, env=env)

    registry_template = Template.from_stack(registry)
    repo = next(iter(registry_template.find_resources("AWS::ECR::Repository").values()))
    assert repo["Properties"]["RepositoryName"] == "indicator"
    rules = json.loads(repo["Properties"]["LifecyclePolicy"]["LifecyclePolicyText"])["rules"]
    assert rules[0]["selection"] == {
        "tagStatus": "untagged", "countType": "sinceImagePushed",
        "countUnit": "days", "countNumber": 7,
    }

    indicator_template = Template.from_stack(indicator)
    resources = indicator_template.to_json()["Resources"]
    assert len(resources) == 1
    indicator_template.has_resource_properties("AWS::Lambda::Function", {
        "FunctionName": "indicator", "PackageType": "Image", "Architectures": ["x86_64"],
        "Code": {"ImageUri": {"Ref": "ImageUri"}},
    })

    url_template = Template.from_stack(url)
    url_template.has_resource_properties("AWS::Lambda::Url", {"AuthType": "NONE"})
    url_template.has_resource_properties("AWS::Lambda::Permission", {
        "Action": "lambda:InvokeFunctionUrl", "Principal": "*", "FunctionUrlAuthType": "NONE",
    })
    url_template.has_resource_properties("AWS::Lambda::Permission", {
        "Action": "lambda:InvokeFunction", "Principal": "*", "InvokedViaFunctionUrl": True,
    })
    url_template.has_resource_properties("AWS::SSM::Parameter", {
        "Name": "/ioc/indicator/function-url",
        "Value": {"Fn::GetAtt": ["Url", "FunctionUrl"]},
    })


def test_indicator_response():
    assert handler({}, None)["body"] == "Hello World!"
