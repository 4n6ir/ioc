from aws_cdk import (
    CfnOutput,
    CfnParameter,
    Stack,
    aws_codebuild as codebuild,
    aws_iam as iam,
)
from constructs import Construct


class IocCiStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        connection = CfnParameter(
            self, "GitHubConnectionArn",
            type="String",
            description="ARN of the existing GitHub CodeConnections connection",
        )
        runner_role = iam.Role(
            self, "GitHubRunnerRole",
            assumed_by=iam.ServicePrincipal("codebuild.amazonaws.com"),
            inline_policies={
                "Connection": iam.PolicyDocument(statements=[iam.PolicyStatement(
                    actions=[
                        "codeconnections:GetConnection",
                        "codeconnections:GetConnectionToken",
                        "codeconnections:UseConnection",
                    ],
                    resources=[connection.value_as_string],
                )]),
            },
        )
        runner = codebuild.Project(
            self, "GitHubRunner",
            project_name="ioc",
            role=runner_role,
            source=codebuild.Source.git_hub(
                owner="4n6ir",
                repo="ioc",
                webhook=True,
                report_build_status=False,
                webhook_filters=[codebuild.FilterGroup.in_event_of(codebuild.EventAction.WORKFLOW_JOB_QUEUED)],
            ),
            environment=codebuild.BuildEnvironment(
                build_image=codebuild.LinuxBuildImage.STANDARD_7_0,
            ),
        )
        project = runner.node.default_child
        if not isinstance(project, codebuild.CfnProject):
            raise TypeError("GitHubRunner must have a CodeBuild project resource")
        project.add_property_override("Source.Auth", {
            "Type": "CODECONNECTIONS",
            "Resource": connection.value_as_string,
        })

        provider = iam.OpenIdConnectProvider(
            self, "GitHubOidc",
            url="https://token.actions.githubusercontent.com",
            client_ids=["sts.amazonaws.com"],
        )
        github = iam.Role(
            self, "GitHubActionsRole",
            assumed_by=iam.OpenIdConnectPrincipal(provider).with_conditions({
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub":
                        "repo:4n6ir@70550522/ioc@1194905948:ref:refs/heads/main",
                },
            }),
        )
        github.add_to_policy(iam.PolicyStatement(
            actions=["sts:AssumeRole", "sts:TagSession"],
            resources=[
                self.format_arn(
                    service="iam", region="", resource="role",
                    resource_name=f"cdk-lukach-{name}-role-{self.account}-{self.region}",
                )
                for name in ("deploy", "file-publishing", "lookup")
            ],
        ))
        github.add_to_policy(iam.PolicyStatement(
            actions=["ssm:GetParameter"],
            resources=[self.format_arn(
                service="ssm", resource="parameter", resource_name="cdk-bootstrap/lukach/version",
            )],
        ))
        CfnOutput(self, "GitHubRunnerProjectName", value=runner.project_name)
        CfnOutput(self, "GitHubActionsRoleArn", value=github.role_arn)
