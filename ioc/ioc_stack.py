from aws_cdk import (
    CfnOutput,
    CfnParameter,
    Duration,
    RemovalPolicy,
    SecretValue,
    Size,
    Stack,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
    aws_scheduler as scheduler,
    aws_secretsmanager as secrets,
    aws_ssm as ssm,
)
from constructs import Construct


class IocStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        bucket = s3.Bucket(
            self, "Database",
            bucket_name=f"ioc-{self.account}-use2",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[
                s3.LifecycleRule(prefix="downloads/", expiration=Duration.days(7)),
                s3.LifecycleRule(prefix="temporary/", expiration=Duration.days(7)),
            ],
        )
        secret = secrets.Secret(
            self, "ApiKey",
            secret_name="ioc",
            secret_string_value=SecretValue.unsafe_plain_text("{}"),
            removal_policy=RemovalPolicy.RETAIN,
        )
        packages = s3.Bucket.from_bucket_name(
            self, "Packages", "packages-use2-lukach-io",
        )
        layer = lambda_.LayerVersion(
            self, "DuckDB",
            code=lambda_.Code.from_bucket(packages, "duckdb.zip"),
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_13],
            compatible_architectures=[lambda_.Architecture.ARM_64],
        )
        downloader = lambda_.Function(
            self, "Download",
            function_name="ioc-download",
            runtime=lambda_.Runtime.PYTHON_3_13,
            architecture=lambda_.Architecture.ARM_64,
            code=lambda_.Code.from_asset("download", exclude=["__pycache__", "*.pyc"]),
            handler="download.handler",
            layers=[layer],
            timeout=Duration.minutes(15),
            memory_size=10240,
            ephemeral_storage_size=Size.gibibytes(10),
            reserved_concurrent_executions=1,
            retry_attempts=0,
            log_retention=logs.RetentionDays.ONE_WEEK,
            environment={
                "BUCKET": bucket.bucket_name, "SECRET": secret.secret_arn,
            },
        )
        for feed in ("full", "quarterlyupdate", "quarterlyremove", "malware"):
            bucket.grant_put(downloader, f"{feed}.duckdb")
        bucket.grant_put(downloader, "downloads/*")
        bucket.grant_read(downloader, "downloads/*")
        secret.grant_read(downloader)
        search_layer = lambda_.LayerVersion(
            self, "DuckDB315",
            code=lambda_.Code.from_bucket(packages, "duckdb.zip"),
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_15],
            compatible_architectures=[lambda_.Architecture.ARM_64],
        )
        osint_account = ssm.StringParameter.value_for_string_parameter(self, "/account/osint")
        tld_table_arn = self.format_arn(
            service="dynamodb", account=osint_account, resource="table", resource_name="tld",
        )
        search = lambda_.Function(
            self, "Local",
            function_name="local",
            runtime=lambda_.Runtime.PYTHON_3_15,
            architecture=lambda_.Architecture.ARM_64,
            code=lambda_.Code.from_asset("search", exclude=["__pycache__", "*.pyc"]),
            handler="search.handler",
            layers=[search_layer],
            timeout=Duration.minutes(15),
            memory_size=10240,
            ephemeral_storage_size=Size.gibibytes(10),
            log_retention=logs.RetentionDays.ONE_WEEK,
            environment={"BUCKET": bucket.bucket_name, "TLD_TABLE": tld_table_arn},
        )
        for feed in ("full", "quarterlyupdate", "quarterlyremove", "malware"):
            bucket.grant_read(search, f"{feed}.duckdb")
        bucket.grant_put(search, "temporary/*")
        search.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem"], resources=[tld_table_arn],
        ))
        state = CfnParameter(
            self, "ScheduleState",
            type="String",
            default="ENABLED",
            allowed_values=["ENABLED", "DISABLED"],
            description="Disable until the API key is set in the ioc secret",
        )
        role = iam.Role(
            self, "SchedulerRole",
            assumed_by=iam.ServicePrincipal("scheduler.amazonaws.com"),
        )
        downloader.grant_invoke(role)
        scheduler.CfnSchedule(
            self, "Schedule",
            name="ioc-download",
            description="Downloads the four Domains Monitor feeds daily",
            schedule_expression="cron(0 1 * * ? *)",
            schedule_expression_timezone="Europe/Berlin",
            flexible_time_window=scheduler.CfnSchedule.FlexibleTimeWindowProperty(mode="OFF"),
            state=state.value_as_string,
            target=scheduler.CfnSchedule.TargetProperty(
                arn=downloader.function_arn,
                role_arn=role.role_arn,
                input="{}",
                retry_policy=scheduler.CfnSchedule.RetryPolicyProperty(
                    maximum_retry_attempts=0,
                    maximum_event_age_in_seconds=3600,
                ),
            ),
        )
        CfnOutput(self, "DatabaseBucket", value=bucket.bucket_name)
        CfnOutput(self, "DatabaseUri", value=f"s3://{bucket.bucket_name}/full.duckdb")
        CfnOutput(self, "QuarterlyUpdateDatabaseUri", value=f"s3://{bucket.bucket_name}/quarterlyupdate.duckdb")
        CfnOutput(self, "QuarterlyRemoveDatabaseUri", value=f"s3://{bucket.bucket_name}/quarterlyremove.duckdb")
        CfnOutput(self, "MalwareDatabaseUri", value=f"s3://{bucket.bucket_name}/malware.duckdb")
        CfnOutput(self, "SecretArn", value=secret.secret_arn)
        CfnOutput(self, "DownloadFunction", value=downloader.function_name)
        CfnOutput(self, "LocalFunction", value=search.function_name)
