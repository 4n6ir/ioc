import re

import aws_cdk as cdk
from aws_cdk.assertions import Template

from ioc.ioc_stack import IocStack


def test_download_resources():
    app = cdk.App()
    stack = IocStack(app, "Test", env=cdk.Environment(account="123456789012", region="us-east-2"))
    template = Template.from_stack(stack)
    template.resource_count_is("AWS::Lambda::Function", 3)
    template.has_resource_properties("AWS::Lambda::Function", {
        "FunctionName": "ioc-download", "Timeout": 900, "MemorySize": 10240,
        "EphemeralStorage": {"Size": 10240}, "ReservedConcurrentExecutions": 1,
        "Runtime": "python3.15", "Architectures": ["arm64"],
    })
    template.has_resource_properties("AWS::Scheduler::Schedule", {
        "ScheduleExpression": "cron(0 1 * * ? *)",
        "ScheduleExpressionTimezone": "Europe/Berlin",
        "State": {"Ref": "ScheduleState"},
        "Target": {"RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 3600}},
    })
    template.resource_count_is("AWS::StepFunctions::StateMachine", 0)
    template.resource_count_is("AWS::Scheduler::Schedule", 2)
    template.has_resource_properties("AWS::Scheduler::Schedule", {
        "Name": "ioc-watch",
        "ScheduleExpression": "cron(0 2 * * ? *)",
        "ScheduleExpressionTimezone": "Europe/Berlin",
        "State": {"Ref": "ScheduleState"},
        "Target": {"Input": '{"action":"monitor"}',
                   "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 3600}},
    })
    template.has_resource_properties("AWS::DynamoDB::Table", {
        "TableName": "ioc-watch",
        "KeySchema": [
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    })
    template.has_resource_properties("AWS::Lambda::EventSourceMapping", {
        "BatchSize": 1, "ScalingConfig": {"MaximumConcurrency": 2},
    })
    template.has_resource_properties("AWS::SecretsManager::Secret", {"SecretString": "{}"})
    layers = template.find_resources("AWS::Lambda::LayerVersion")
    assert layers
    assert all(
        layer["Properties"]["CompatibleRuntimes"] == ["python3.15"]
        and layer["Properties"]["CompatibleArchitectures"] == ["arm64"]
        and re.fullmatch(r"\d{4}-\d{2}-\d{2} deployment", layer["Properties"]["Description"])
        for layer in layers.values()
    )
    assert {
        layer["Properties"]["Content"]["S3Key"] for layer in layers.values()
    } == {"python3.15/duckdb.zip", "python3.15/PyJWT.zip"}
    parameters = template.to_json()["Parameters"]
    assert parameters["ScheduleState"]["Default"] == "ENABLED"
    assert any(value.get("Default") == "/account/osint" for value in parameters.values())
    policies = template.find_resources("AWS::IAM::Policy")
    statements = [
        statement
        for policy in policies.values()
        for statement in policy["Properties"]["PolicyDocument"]["Statement"]
    ]
    assert any(
        "dynamodb:GetItem" in statement.get("Action", [])
        and "table/tld" in str(statement.get("Resource"))
        for statement in statements
    )
    for feed in ("full", "quarterlyupdate", "quarterlyremove", "malware", "dailyupdate", "dailyremove"):
        assert any(
            "s3:PutObject" in statement.get("Action", [])
            and f"/{feed}.duckdb" in str(statement.get("Resource"))
            for statement in statements
        )
    watch_permissions = [statement for statement in statements
                         if "dynamodb:Query" in statement.get("Action", [])]
    assert watch_permissions
    assert all("dynamodb:Scan" not in statement["Action"] for statement in watch_permissions)
    assert any(value.get("Default") == "/account/notify" for value in parameters.values())
    template.has_resource_properties("AWS::S3::Bucket", {
        "LifecycleConfiguration": {
            "Rules": [
                {"Prefix": "downloads/", "ExpirationInDays": 7, "Status": "Enabled"},
            ],
        },
        "BucketEncryption": {"ServerSideEncryptionConfiguration": [
            {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}},
        ]},
    })
