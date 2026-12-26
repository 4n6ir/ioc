#!/usr/bin/env python3
import os

os.environ.setdefault("JSII_RUNTIME_PACKAGE_CACHE_ROOT", os.path.expanduser("~/.jsii-package-cache"))

import aws_cdk as cdk

from ioc.ioc_stack import IocStack


app = cdk.App()
IocStack(app, "IocStack",
    env=cdk.Environment(account=os.getenv("CDK_DEFAULT_ACCOUNT"), region="us-east-2"),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier="lukach"),
)

cdk.Tags.of(app).add("Alias", "ioc")
cdk.Tags.of(app).add("GitHub", "https://github.com/johnlukach/ioc")
cdk.Tags.of(app).add("Org", "lukach.io")
app.synth()
