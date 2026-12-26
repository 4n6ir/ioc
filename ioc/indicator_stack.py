from aws_cdk import (
    ArnFormat,
    CfnOutput,
    CfnParameter,
    Duration,
    RemovalPolicy,
    Stack,
    aws_ecr as ecr,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_ssm as ssm,
)
from constructs import Construct


class IndicatorRegistryStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        repository = ecr.Repository(
            self, "Repository",
            repository_name="indicator",
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[
                ecr.LifecycleRule(
                    tag_status=ecr.TagStatus.UNTAGGED,
                    max_image_age=Duration.days(7),
                ),
            ],
        )
        repository.add_to_resource_policy(iam.PolicyStatement(
            principals=[iam.ServicePrincipal("lambda.amazonaws.com")],
            actions=["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            conditions={"ArnLike": {
                "aws:sourceArn": self.format_arn(
                    service="lambda", resource="function", resource_name="indicator",
                    arn_format=ArnFormat.COLON_RESOURCE_NAME,
                ),
            }},
        ))
        role = iam.Role(
            self, "Role",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole",
                ),
            ],
        )
        cognito_account = ssm.StringParameter.value_for_string_parameter(self, "/account/cognito")
        for region in ("us-east-1", "us-west-2"):
            role.add_to_policy(iam.PolicyStatement(
                actions=["ssm:GetParameter"],
                resources=[
                    self.format_arn(
                        service="ssm", region=region, account=cognito_account,
                        resource="parameter", resource_name=f"cognito/{name}",
                    )
                    for name in ("issuer", "secret")
                ],
            ))
            secret_arn = self.format_arn(
                service="secretsmanager", region=region, account=cognito_account,
                resource="secret", resource_name="credentials-*",
                arn_format=ArnFormat.COLON_RESOURCE_NAME,
            )
            role.add_to_policy(iam.PolicyStatement(
                actions=["secretsmanager:GetSecretValue"], resources=[secret_arn],
            ))
            role.add_to_policy(iam.PolicyStatement(
                actions=["kms:Decrypt"],
                resources=[self.format_arn(
                    service="kms", region=region, account=cognito_account,
                    resource="key", resource_name="*",
                )],
                conditions={
                    "StringEquals": {"kms:ViaService": f"secretsmanager.{region}.amazonaws.com"},
                    "ArnLike": {"kms:EncryptionContext:SecretARN": secret_arn},
                },
            ))
        role.add_to_policy(iam.PolicyStatement(actions=["ssm:DescribeParameters"], resources=["*"]))
        self.role_arn = role.role_arn
        CfnOutput(self, "RepositoryUri", value=repository.repository_uri)


class IndicatorStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, role_arn: str, **kwargs) -> None:
        super().__init__(scope, construct_id, analytics_reporting=False, **kwargs)

        image_uri = CfnParameter(
            self, "ImageUri", type="String",
            description="Indicator ECR image URI including its sha256 digest",
            allowed_pattern=r".+\.dkr\.ecr\.us-east-2\.amazonaws\.com/indicator@sha256:[a-f0-9]{64}",
        )
        cognito_account = ssm.StringParameter.value_for_string_parameter(self, "/account/cognito")
        function = lambda_.CfnFunction(
            self, "Function",
            function_name="indicator",
            package_type="Image",
            code=lambda_.CfnFunction.CodeProperty(image_uri=image_uri.value_as_string),
            role=role_arn,
            architectures=["x86_64"],
            memory_size=512,
            timeout=30,
            environment=lambda_.CfnFunction.EnvironmentProperty(
                variables={"COGNITO_ACCOUNT": cognito_account},
            ),
        )
        self.function_arn = function.attr_arn


class IndicatorUrlStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, function_arn: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        domains_account = ssm.StringParameter.value_for_string_parameter(self, "/account/domains")
        distribution_arn = self.format_arn(
            service="cloudfront", region="", account=domains_account,
            resource="distribution", resource_name="EEMH064LJA6JG",
            arn_format=ArnFormat.SLASH_RESOURCE_NAME,
        )
        url = lambda_.CfnUrl(
            self, "Url", target_function_arn=function_arn, auth_type="AWS_IAM",
        )
        lambda_.CfnPermission(
            self, "AllowCloudFrontUrl",
            action="lambda:InvokeFunctionUrl",
            function_name=function_arn,
            principal="cloudfront.amazonaws.com",
            source_arn=distribution_arn,
            function_url_auth_type="AWS_IAM",
        )
        lambda_.CfnPermission(
            self, "AllowCloudFrontInvoke",
            action="lambda:InvokeFunction",
            function_name=function_arn,
            principal="cloudfront.amazonaws.com",
            source_arn=distribution_arn,
            invoked_via_function_url=True,
        )
        ssm.StringParameter(
            self, "UrlParameter",
            parameter_name="/ioc/indicator/function-url",
            string_value=url.attr_function_url,
        )
        CfnOutput(self, "FunctionUrl", value=url.attr_function_url)
