from datetime import datetime, timezone

from aws_cdk import (
    ArnFormat,
    CfnOutput,
    Duration,
    Size,
    Stack,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
    aws_ssm as ssm,
)
from constructs import Construct


class Indicator(Construct):
    def __init__(self, scope: Construct, construct_id: str, *, bucket: s3.Bucket, packages: s3.IBucket) -> None:
        super().__init__(scope, construct_id)
        stack = Stack.of(self)
        date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        layers = [
            lambda_.LayerVersion(
                self, name,
                code=lambda_.Code.from_bucket(packages, f"python3.15/{package}.zip"),
                description=f"{date} deployment",
                compatible_runtimes=[lambda_.Runtime.PYTHON_3_15],
                compatible_architectures=[lambda_.Architecture.ARM_64],
            )
            for name, package in (("DuckDB", "duckdb"), ("PyJWT", "PyJWT"))
        ]
        role = iam.Role(
            self, "Role",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole",
                ),
            ],
        )
        cognito_account = ssm.StringParameter.value_for_string_parameter(stack, "/account/cognito")
        for region in ("us-east-1", "us-west-2"):
            role.add_to_policy(iam.PolicyStatement(
                actions=["ssm:GetParameter"],
                resources=[
                    stack.format_arn(
                        service="ssm", region=region, account=cognito_account,
                        resource="parameter", resource_name=f"cognito/{name}",
                    )
                    for name in ("issuer", "secret")
                ],
            ))
            secret_arn = stack.format_arn(
                service="secretsmanager", region=region, account=cognito_account,
                resource="secret", resource_name="credentials-*",
                arn_format=ArnFormat.COLON_RESOURCE_NAME,
            )
            role.add_to_policy(iam.PolicyStatement(
                actions=["secretsmanager:GetSecretValue"], resources=[secret_arn],
            ))
            role.add_to_policy(iam.PolicyStatement(
                actions=["kms:Decrypt"],
                resources=[stack.format_arn(
                    service="kms", region=region, account=cognito_account,
                    resource="key", resource_name="*",
                )],
                conditions={
                    "StringEquals": {"kms:ViaService": f"secretsmanager.{region}.amazonaws.com"},
                    "ArnLike": {"kms:EncryptionContext:SecretARN": secret_arn},
                },
            ))
        role.add_to_policy(iam.PolicyStatement(actions=["ssm:DescribeParameters"], resources=["*"]))
        osint_account = ssm.StringParameter.value_for_string_parameter(stack, "/account/osint")
        tld_table_arn = stack.format_arn(
            service="dynamodb", account=osint_account, resource="table", resource_name="tld",
        )
        role.add_to_policy(iam.PolicyStatement(actions=["dynamodb:GetItem"], resources=[tld_table_arn]))
        for feed in ("full", "quarterlyupdate", "quarterlyremove", "malware"):
            bucket.grant_read(role, f"{feed}.duckdb")
        bucket.grant_read_write(role, "temporary/*")

        function = lambda_.Function(
            self, "Function",
            function_name="indicator",
            runtime=lambda_.Runtime.PYTHON_3_15,
            architecture=lambda_.Architecture.ARM_64,
            code=lambda_.Code.from_asset("indicator", exclude=["__pycache__", "*.pyc"]),
            handler="app.handler",
            role=role,
            layers=layers,
            memory_size=10240,
            ephemeral_storage_size=Size.gibibytes(10),
            timeout=Duration.seconds(120),
            reserved_concurrent_executions=5,
            log_retention=logs.RetentionDays.ONE_WEEK,
            environment={
                "COGNITO_ACCOUNT": cognito_account,
                "BUCKET": bucket.bucket_name,
                "TLD_TABLE": tld_table_arn,
            },
        )
        domains_account = ssm.StringParameter.value_for_string_parameter(stack, "/account/domains")
        distribution_arn = stack.format_arn(
            service="cloudfront", region="", account=domains_account,
            resource="distribution", resource_name="EEMH064LJA6JG",
            arn_format=ArnFormat.SLASH_RESOURCE_NAME,
        )
        url = lambda_.CfnUrl(self, "Url", target_function_arn=function.function_arn, auth_type="AWS_IAM")
        lambda_.CfnPermission(
            self, "AllowCloudFrontUrl",
            action="lambda:InvokeFunctionUrl",
            function_name=function.function_arn,
            principal="cloudfront.amazonaws.com",
            source_arn=distribution_arn,
            function_url_auth_type="AWS_IAM",
        )
        lambda_.CfnPermission(
            self, "AllowCloudFrontInvoke",
            action="lambda:InvokeFunction",
            function_name=function.function_arn,
            principal="cloudfront.amazonaws.com",
            source_arn=distribution_arn,
            invoked_via_function_url=True,
        )
        ssm.StringParameter(
            self, "UrlParameter",
            parameter_name="/ioc/indicator/function-url",
            string_value=url.attr_function_url,
        )
        CfnOutput(stack, "IndicatorFunctionUrl", value=url.attr_function_url)
