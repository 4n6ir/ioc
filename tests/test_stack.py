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
        "Runtime": "python3.13", "Architectures": ["arm64"],
    })
    template.has_resource_properties("AWS::Lambda::Function", {
        "FunctionName": "local", "Timeout": 900, "MemorySize": 10240,
        "EphemeralStorage": {"Size": 10240},
        "Runtime": "python3.15", "Architectures": ["arm64"],
    })
    template.has_resource_properties("AWS::Lambda::LayerVersion", {
        "CompatibleRuntimes": ["python3.15"], "CompatibleArchitectures": ["arm64"],
    })
    template.has_resource_properties("AWS::Scheduler::Schedule", {
        "ScheduleExpression": "cron(0 1 * * ? *)",
        "ScheduleExpressionTimezone": "Europe/Berlin",
        "State": {"Ref": "ScheduleState"},
        "Target": {"RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 3600}},
    })
    template.has_resource_properties("AWS::SecretsManager::Secret", {"SecretString": "{}"})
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
    for feed in ("full", "quarterlyupdate", "quarterlyremove", "malware"):
        assert any(
            "s3:PutObject" in statement.get("Action", [])
            and f"/{feed}.duckdb" in str(statement.get("Resource"))
            for statement in statements
        )
    template.has_resource_properties("AWS::S3::Bucket", {
        "LifecycleConfiguration": {
            "Rules": [
                {"Prefix": "downloads/", "ExpirationInDays": 7, "Status": "Enabled"},
                {"Prefix": "temporary/", "ExpirationInDays": 7, "Status": "Enabled"},
            ],
        },
        "BucketEncryption": {"ServerSideEncryptionConfiguration": [
            {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}},
        ]},
    })
