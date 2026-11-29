"""SAM templates: the roles SAM would create, reviewed like any other CloudFormation IAM.

When AWS's own aws-sam-translator is installed (it is not a dependency), the expansion is compared with the
real transform role by role: the same trust policy, the same managed policies and the same inline statements.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from iamtrace.catalog import default_catalog
from iamtrace.cfnyaml import loads
from iamtrace.cloudformation import review, to_plan
from iamtrace.sam import expand, is_sam

CAT = default_catalog()

SHOP = """\
AWSTemplateFormatVersion: "2010-09-09"
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Runtime: python3.12
    Tracing: Active
Parameters:
  Env: {Type: String, Default: prod}
Resources:
  Uploads:
    Type: AWS::S3::Bucket
    Properties: {BucketName: !Sub "shop-uploads-${Env}"}
  Orders:
    Type: AWS::Serverless::SimpleTable
    Properties: {TableName: orders}
  Jobs:
    Type: AWS::SQS::Queue
    Properties: {QueueName: jobs}
  Checkout:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.checkout
      CodeUri: src/
      VpcConfig: {SubnetIds: [subnet-1], SecurityGroupIds: [sg-1]}
      Policies:
        - S3ReadPolicy: {BucketName: !Ref Uploads}
        - DynamoDBCrudPolicy: {TableName: !Ref Orders}
        - AmazonSNSReadOnlyAccess
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: [iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction]
              Resource: "*"
      Events:
        Work: {Type: SQS, Properties: {Queue: !GetAtt Jobs.Arn}}
      DeadLetterQueue: {Type: SQS, TargetArn: !GetAtt Jobs.Arn}
      FunctionUrlConfig: {AuthType: NONE}
  Worker:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.work
      CodeUri: src/
      Role: arn:aws:iam::111122223333:role/existing
  Flow:
    Type: AWS::Serverless::StateMachine
    Properties:
      Definition: {StartAt: A, States: {A: {Type: Pass, End: true}}}
      Tracing: {Enabled: true}
      Policies:
        - LambdaInvokePolicy: {FunctionName: !Ref Checkout}
"""


def _after(plan: dict[str, Any], address: str) -> dict[str, Any]:
    return next(c["change"]["after"] for c in plan["resource_changes"] if c["address"] == address)


def test_the_role_sam_creates_for_a_function() -> None:
    plan, notes = to_plan(SHOP)
    role = _after(plan, "CheckoutRole")
    assert role["name"] == "stack-CheckoutRole"  # SAM names it <Function>Role; CloudFormation adds the rest
    assert json.loads(role["assume_role_policy"])["Statement"][0]["Principal"] == {"Service": ["lambda.amazonaws.com"]}
    assert role["managed_policy_arns"] == [
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess",  # Tracing from Globals
        "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
        "arn:aws:iam::aws:policy/AmazonSNSReadOnlyAccess",  # a managed policy by name
        "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",  # the SQS event, after Policies
    ]
    docs = {p["name"]: json.loads(p["policy"]) for p in role["inline_policy"]}
    # policy templates, filled in with the template's own bucket and table
    assert docs["CheckoutRolePolicy0"]["Statement"][0]["Resource"] == [
        "arn:aws:s3:::shop-uploads-prod",
        "arn:aws:s3:::shop-uploads-prod/*",
    ]
    assert "dynamodb:DeleteItem" in docs["CheckoutRolePolicy1"]["Statement"][0]["Action"]
    assert docs["CheckoutRolePolicy1"]["Statement"][0]["Resource"][0] == (
        "arn:aws:dynamodb:us-east-1:111122223333:table/orders"
    )
    assert docs["DeadLetterQueuePolicy"]["Statement"][0] == {
        "Action": "sqs:SendMessage",
        "Resource": "arn:aws:sqs:us-east-1:111122223333:jobs",
        "Effect": "Allow",
    }
    assert any("Checkout has a function URL with AuthType NONE" in n for n in notes)
    # a function with its own Role gets no new one; the state machine gets one trusted by Step Functions
    assert not any(c["address"] == "WorkerRole" for c in plan["resource_changes"])
    flow = _after(plan, "FlowRole")
    assert json.loads(flow["assume_role_policy"])["Statement"][0]["Principal"] == {"Service": ["states.amazonaws.com"]}
    assert flow["managed_policy_arns"] == ["arn:aws:iam::aws:policy/AWSXrayWriteOnlyAccess"]
    invoke = json.loads(flow["inline_policy"][0]["policy"])["Statement"][0]
    assert invoke["Action"] == ["lambda:InvokeFunction"]
    assert invoke["Resource"] == "arn:aws:lambda:us-east-1:111122223333:function:stack-Checkout*"


def test_the_review_finds_what_the_sam_policies_open() -> None:
    r = review(SHOP, CAT)
    found = {(d["address"], t["id"]) for d in r["documents"] for t in d["new_escalations"]}
    assert ("CheckoutRole", "lambda-001") in found  # iam:PassRole + lambda:CreateFunction and InvokeFunction on *
    assert any(f["rule"] == "passrole-any-role" for d in r["documents"] for f in d["new_checks"])
    # adding one SAM policy template to a function is reviewed as a change to its role
    before = SHOP.replace("        - S3ReadPolicy: {BucketName: !Ref Uploads}\n", "")
    docs = review(SHOP, CAT, before_text=before)["documents"]
    assert {d["address"] for d in docs} == {"CheckoutRole"}
    # SAM names inline policies by position, so the ones after the new template are renamed, as on deployment
    assert [(d["name"], d["action"]) for d in docs][:2] == [
        ("CheckoutRolePolicy0", "update"),
        ("CheckoutRolePolicy1", "create"),
    ]


def test_what_it_does_not_build_is_said() -> None:
    t = {
        "Transform": ["AWS::LanguageExtensions", "AWS::Serverless-2016-10-31"],
        "Resources": {
            "F": {
                "Type": "AWS::Serverless::Function",
                "Properties": {
                    "Policies": [{"NoSuchPolicy": {}}, {"SQSPollerPolicy": {}}],
                    "Events": {"Broker": {"Type": "MQ"}},
                    "Connectors": {"C": {}},
                },
            },
            "Link": {"Type": "AWS::Serverless::Connector", "Properties": {}},
            "Child": {"Type": "AWS::Serverless::Application", "Properties": {}},
        },
    }
    assert is_sam(t) and not is_sam({"Resources": {}})
    _, notes = expand(t)
    text = " ".join(notes)
    for part in (
        "AWS::LanguageExtensions is not applied",
        "NoSuchPolicy in Policies, which is not a SAM policy template",
        "SQSPollerPolicy without QueueName",
        "MQ event Broker adds an inline policy",
        "F has Connectors",
        "Link is a SAM connector",
        "Child is a nested application",
    ):
        assert part in text, part


def test_matches_aws_own_transform() -> None:
    pytest.importorskip("samtranslator")

    class _NoIam:  # the bundled managed policy names are enough; nothing is looked up
        def load(self) -> dict[str, str]:
            return {}

    tpl = loads(SHOP.replace("CodeUri: src/", "CodeUri: s3://code/app.zip"))  # the real transform wants it packaged
    import boto3

    session = boto3.session.Session(region_name="us-east-1")
    from samtranslator.parser.parser import Parser
    from samtranslator.translator.translator import Translator

    real = Translator(_NoIam().load(), Parser(), boto_session=session).translate(json.loads(json.dumps(tpl)), {})
    mine, _ = expand(tpl)
    for logical in ("CheckoutRole", "FlowRole"):
        a, b = real["Resources"][logical]["Properties"], mine["Resources"][logical]["Properties"]
        assert a["AssumeRolePolicyDocument"] == b["AssumeRolePolicyDocument"], logical
        real_arns = [x if isinstance(x, str) else x.get("Fn::Sub", x) for x in a.get("ManagedPolicyArns", [])]
        real_arns = [x.replace("${AWS::Partition}", "aws") if isinstance(x, str) else x for x in real_arns]
        assert real_arns == b["ManagedPolicyArns"], logical
        real_docs = {p["PolicyName"]: p["PolicyDocument"]["Statement"] for p in a.get("Policies", [])}
        my_docs = {p["PolicyName"]: p["PolicyDocument"]["Statement"] for p in b.get("Policies", [])}
        assert real_docs == my_docs, logical


def test_any_shape_gives_an_answer_or_a_clear_refusal() -> None:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    from iamtrace.cloudformation import TemplateError

    leaf = st.one_of(
        st.none(),
        st.booleans(),
        st.integers(),
        st.text(max_size=8),
        st.sampled_from(
            ["Allow", "*", "S3ReadPolicy", "AWS::Serverless::Function", "Ref", "Fn::If", "NONE", "SQS", "Statement"]
        ),
    )
    node = st.recursive(
        leaf,
        lambda c: st.one_of(
            st.lists(c, max_size=4),
            st.dictionaries(
                st.sampled_from(
                    [
                        "Type",
                        "Properties",
                        "Policies",
                        "Role",
                        "Events",
                        "Statement",
                        "Ref",
                        "Fn::If",
                        "BucketName",
                        "Globals",
                        "Function",
                        "Tracing",
                        "VpcConfig",
                        "DeadLetterQueue",
                        "FunctionUrlConfig",
                        "AuthType",
                        "TargetArn",
                    ]
                ),
                c,
                max_size=4,
            ),
        ),
        max_leaves=20,
    )

    @settings(max_examples=300, deadline=None)
    @given(node, node)
    def run(resources: Any, glob: Any) -> None:
        t = {
            "Transform": "AWS::Serverless-2016-10-31",
            "Globals": glob,
            "Resources": {"F": {"Type": "AWS::Serverless::Function", "Properties": resources}, "G": resources},
        }
        try:
            to_plan(json.dumps(t))
        except TemplateError:
            pass

    run()
