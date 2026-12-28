#!/usr/bin/env python3
import os

os.environ.setdefault("JSII_RUNTIME_PACKAGE_CACHE_ROOT", os.path.expanduser("~/.jsii-package-cache"))

import aws_cdk as cdk

from ioc.ioc_stack import IocStack
from ioc.ci_stack import IocCiStack
app = cdk.App()
env = cdk.Environment(account=os.getenv("CDK_DEFAULT_ACCOUNT"), region="us-east-2")


def stack_options():
    return {"env": env, "synthesizer": cdk.DefaultStackSynthesizer(qualifier="lukach")}


IocStack(app, "IocStack", **stack_options())
IocCiStack(app, "IocCiStack", **stack_options())

cdk.Tags.of(app).add("Alias", "ioc")
cdk.Tags.of(app).add("GitHub", "https://github.com/johnlukach/ioc")
cdk.Tags.of(app).add("Org", "lukach.io")
app.synth()
