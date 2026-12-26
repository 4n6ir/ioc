#!/usr/bin/env python3
import os

os.environ.setdefault("JSII_RUNTIME_PACKAGE_CACHE_ROOT", os.path.expanduser("~/.jsii-package-cache"))

import aws_cdk as cdk

from ioc.ioc_stack import IocStack
from ioc.indicator_stack import IndicatorRegistryStack, IndicatorStack, IndicatorUrlStack


app = cdk.App()
env = cdk.Environment(account=os.getenv("CDK_DEFAULT_ACCOUNT"), region="us-east-2")


def stack_options():
    return {"env": env, "synthesizer": cdk.DefaultStackSynthesizer(qualifier="lukach")}


IocStack(app, "IocStack", **stack_options())
registry = IndicatorRegistryStack(app, "IndicatorRegistryStack", **stack_options())
indicator = IndicatorStack(app, "IndicatorStack", role_arn=registry.role_arn, **stack_options())
IndicatorUrlStack(app, "IndicatorUrlStack", function_arn=indicator.function_arn, **stack_options())

cdk.Tags.of(app).add("Alias", "ioc")
cdk.Tags.of(app).add("GitHub", "https://github.com/johnlukach/ioc")
cdk.Tags.of(app).add("Org", "lukach.io")
app.synth()
