"""AWS SAM templates (Transform: AWS::Serverless-2016-10-31): the IAM that SAM would generate.

A SAM template does not say which roles it creates; the transform does, when the stack is deployed. This module
does the IAM part of that transform the way SAM does it, so the template can be reviewed before it is deployed:

- AWS::Serverless::Function with no Role gets the role SAM creates, named <Function>Role: trusted by
  lambda.amazonaws.com (or its AssumeRolePolicyDocument), with service-role/AWSLambdaBasicExecutionRole;
  AWSXrayWriteOnlyAccess when Tracing is on; service-role/AWSLambdaVPCAccessExecutionRole with a VpcConfig;
  the managed policy SAM adds for SQS, Kinesis, DynamoDB and MSK events; an inline policy for a DeadLetterQueue;
  and everything in Policies: AWS managed policy names (as SAM maps them), policy ARNs, inline statements and
  SAM policy templates (S3ReadPolicy, DynamoDBCrudPolicy and the rest, with their parameters filled in).
  RolePath, PermissionsBoundary and Globals.Function apply.
- AWS::Serverless::StateMachine likewise, trusted by states.amazonaws.com, with X-Ray when Tracing is enabled.
- The function, state machine and AWS::Serverless::SimpleTable become their CloudFormation types, so Ref and
  Fn::GetAtt to them resolve to the names and ARNs policies use.

What SAM builds that this does not (connectors, the inline policies of MQ, self-managed Kafka and DocumentDB
events, nested applications) is listed in the notes rather than guessed. The policy templates and managed policy
names come from AWS's aws-sam-translator (see NOTICE); scripts/sync_sam.py refreshes them.
"""

from __future__ import annotations

import copy
import json
from functools import cache
from importlib import resources
from typing import Any

SAM = "AWS::Serverless-2016-10-31"
EVENT_POLICIES = {
    "SQS": "service-role/AWSLambdaSQSQueueExecutionRole",
    "Kinesis": "service-role/AWSLambdaKinesisExecutionRole",
    "DynamoDB": "service-role/AWSLambdaDynamoDBExecutionRole",
    "MSK": "service-role/AWSLambdaMSKExecutionRole",
}
EVENT_INLINE = {"MQ", "SelfManagedKafka", "DocumentDB"}
INTRINSIC = {"Ref", "Fn::GetAtt", "Fn::Sub", "Fn::ImportValue", "Fn::Join", "Fn::FindInMap", "Fn::Select"}


def _aws(name: str) -> str:
    return "arn:aws:iam::aws:policy/" + name  # the aws partition, as the managed policy names are


@cache
def _data() -> tuple[dict[str, Any], dict[str, str]]:
    d = resources.files("iamtrace").joinpath("data")
    t = json.loads(d.joinpath("sam_policy_templates.json").read_text(encoding="utf-8"))["templates"]
    m = json.loads(d.joinpath("sam_managed_policies.json").read_text(encoding="utf-8"))["aws"]
    return t, m


def is_sam(tpl: Any) -> bool:
    if not isinstance(tpl, dict):
        return False
    t = tpl.get("Transform")
    return any(x == SAM for x in (t if isinstance(t, list) else [t]))


def _fill(node: Any, values: dict[str, Any]) -> Any:
    """A policy template's definition with its parameters (Ref: <Parameter>) replaced by the values given."""
    if isinstance(node, list):
        return [_fill(x, values) for x in node]
    if isinstance(node, dict):
        if len(node) == 1 and "Ref" in node and node["Ref"] in values:
            return copy.deepcopy(values[node["Ref"]])
        return {k: _fill(v, values) for k, v in node.items()}
    return node


def _managed(name: str) -> Any:
    if name.startswith("arn:"):
        return name
    return _data()[1].get(name, name)  # SAM, too, uses a name it does not know as it is


def _merge(glob: dict[str, Any], own: dict[str, Any]) -> dict[str, Any]:
    """Globals under a resource's own properties: the resource wins; maps are merged, lists are joined, as SAM does."""
    out = copy.deepcopy(glob)
    for k, v in own.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + v
        else:
            out[k] = v
    return out


def _policies(logical: str, entries: Any, notes: list[str], label: str) -> tuple[list[Any], list[Any]]:
    """SAM's Policies property -> (managed policy ARNs, inline policies)."""
    templates = _data()[0]
    managed: list[Any] = []
    inline: list[Any] = []
    role = logical + "Role"
    items = entries if isinstance(entries, list) else [] if entries is None else [entries]
    for i, p in enumerate(items):
        if isinstance(p, str):
            arn = _managed(p)
            if arn not in managed:
                managed.append(arn)
        elif isinstance(p, dict) and "Statement" in p:
            inline.append({"PolicyName": f"{role}Policy{i}", "PolicyDocument": p})
        elif isinstance(p, dict) and len(p) == 1:
            ((k, v),) = p.items()
            if k in templates:
                t = templates[k]
                values = v if isinstance(v, dict) else {}
                missing = [x for x in t["Parameters"] if x not in values]
                if missing:
                    notes.append(f"{label}: {logical} uses the SAM policy template {k} without {', '.join(missing)}.")
                doc = {"Version": "2012-10-17", **_fill(t["Definition"], values)}
                inline.append({"PolicyName": f"{role}Policy{i}", "PolicyDocument": doc})
            elif k == "Fn::If" and isinstance(v, list) and len(v) == 3:
                branches = []
                for b in v[1:]:
                    m, n = _policies(logical, [b], notes, label) if b != {"Ref": "AWS::NoValue"} else ([], [])
                    branches.append((m, n))
                if any(m for m, _ in branches):
                    managed.append({"Fn::If": [v[0], *(m[0] if m else {"Ref": "AWS::NoValue"} for m, _ in branches)]})
                if any(n for _, n in branches):
                    inline.append({"Fn::If": [v[0], *(n[0] if n else {"Ref": "AWS::NoValue"} for _, n in branches)]})
            elif k in INTRINSIC:
                managed.append(p)  # an intrinsic in Policies names a managed policy ARN
            else:
                notes.append(
                    f"{label}: {logical} uses {k} in Policies, which is not a SAM policy template iam-trace knows; "
                    "review the processed template for it (sam build, or "
                    "aws cloudformation get-template --template-stage Processed)."
                )
        else:
            notes.append(
                f"{label}: {logical} has a Policies entry that is not a name, an ARN, a statement or a template."
            )
    return managed, inline


def _role(
    res: dict[str, Any], trust: dict[str, Any], managed: list[Any], inline: list[Any], p: dict[str, Any]
) -> dict[str, Any]:
    props: dict[str, Any] = {"AssumeRolePolicyDocument": trust, "ManagedPolicyArns": managed}
    if inline:
        props["Policies"] = inline
    if p.get("RolePath"):
        props["Path"] = p["RolePath"]
    if p.get("PermissionsBoundary"):
        props["PermissionsBoundary"] = p["PermissionsBoundary"]
    out: dict[str, Any] = {"Type": "AWS::IAM::Role", "Properties": props}
    if "Condition" in res:
        out["Condition"] = res["Condition"]
    return out


def _trust(service: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Action": ["sts:AssumeRole"], "Effect": "Allow", "Principal": {"Service": [service]}}],
    }


def expand(tpl: dict[str, Any], label: str = "template") -> tuple[dict[str, Any], list[str]]:
    """The template with its SAM resources replaced by what SAM generates for IAM, and notes on what was left out."""
    tpl = copy.deepcopy(tpl)
    notes: list[str] = []
    t = tpl.get("Transform")
    others = [x for x in (t if isinstance(t, list) else [t]) if x != SAM]
    if others:
        notes.append(
            f"{label}: the transform {', '.join(map(str, others))} is not applied; review the processed template."
        )
    tpl.pop("Transform", None)
    globs = tpl.pop("Globals", None)
    globs = {k: v for k, v in globs.items() if isinstance(v, dict)} if isinstance(globs, dict) else {}
    out: dict[str, Any] = {}
    resources = tpl.get("Resources")
    for logical, res in (resources if isinstance(resources, dict) else {}).items():
        if not isinstance(res, dict) or not str(res.get("Type", "")).startswith("AWS::Serverless::"):
            out[logical] = res
            continue
        typ = res["Type"]
        own: dict[str, Any] = res["Properties"] if isinstance(res.get("Properties"), dict) else {}
        keep = {k: v for k, v in res.items() if k in ("Condition", "DependsOn", "Metadata")}
        if typ == "AWS::Serverless::Function":
            p = _merge(globs.get("Function") or {}, own)
            fn: dict[str, Any] = {k: p[k] for k in ("FunctionName",) if k in p}
            if p.get("Role"):
                fn["Role"] = p["Role"]
                if p.get("Policies"):
                    notes.append(f"{label}: {logical} sets Role, so SAM ignores its Policies.")
            else:
                fn["Role"] = {"Fn::GetAtt": [logical + "Role", "Arn"]}
                basic = "BasicDurableExecutionRolePolicy" if p.get("DurableConfig") else "BasicExecutionRole"
                managed: list[Any] = [_aws("service-role/AWSLambda" + basic)]
                tracing = p.get("Tracing")
                if tracing and tracing != "Disabled":
                    managed.append(_aws("AWSXrayWriteOnlyAccess"))
                if p.get("VpcConfig"):
                    managed.append(_aws("service-role/AWSLambdaVPCAccessExecutionRole"))
                m2, inline = _policies(logical, p.get("Policies"), notes, label)
                for a in m2:
                    if a not in managed:
                        managed.append(a)
                # the event sources add theirs after Policies, as SAM does
                events: dict[str, Any] = p["Events"] if isinstance(p.get("Events"), dict) else {}
                for name, e in events.items():
                    et = e.get("Type") if isinstance(e, dict) and isinstance(e.get("Type"), str) else None
                    if et in EVENT_POLICIES and _aws(EVENT_POLICIES[et]) not in managed:
                        managed.append(_aws(EVENT_POLICIES[et]))
                    elif et in EVENT_INLINE:
                        notes.append(
                            f"{label}: {logical}'s {et} event {name} adds an inline policy SAM builds; it is not shown."
                        )
                dlq = p.get("DeadLetterQueue")
                if isinstance(dlq, dict) and dlq.get("Type") in ("SQS", "SNS"):
                    action = "sqs:SendMessage" if dlq["Type"] == "SQS" else "sns:Publish"
                    statement = {"Action": action, "Resource": dlq.get("TargetArn"), "Effect": "Allow"}
                    inline.append(
                        {
                            "PolicyName": "DeadLetterQueuePolicy",
                            "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]},
                        }
                    )
                trust = p.get("AssumeRolePolicyDocument") or _trust("lambda.amazonaws.com")
                out[logical + "Role"] = _role(res, trust, managed, inline, p)
            url = p.get("FunctionUrlConfig")
            if isinstance(url, dict) and url.get("AuthType") == "NONE":
                notes.append(
                    f"{label}: {logical} has a function URL with AuthType NONE — anyone on the internet can call it."
                )
            if p.get("Connectors"):
                notes.append(f"{label}: {logical} has Connectors; the policies they add are not shown.")
            out[logical] = {"Type": "AWS::Lambda::Function", "Properties": fn, **keep}
        elif typ == "AWS::Serverless::StateMachine":
            p = _merge(globs.get("StateMachine") or {}, own)
            sm: dict[str, Any] = {k: p[k] for k in ("Name",) if k in p}
            if "Name" in sm:
                sm = {"StateMachineName": sm["Name"]}
            if p.get("Role"):
                sm["RoleArn"] = p["Role"]
            else:
                sm["RoleArn"] = {"Fn::GetAtt": [logical + "Role", "Arn"]}
                pol = p.get("Policies")
                pol = (pol if isinstance(pol, list) else [] if pol is None else [pol])[:]
                tr = p.get("Tracing")
                if isinstance(tr, dict) and tr.get("Enabled") is True:
                    pol.append("AWSXrayWriteOnlyAccess")
                managed, inline = _policies(logical, pol, notes, label)
                out[logical + "Role"] = _role(res, _trust("states.amazonaws.com"), managed, inline, p)
            out[logical] = {"Type": "AWS::StepFunctions::StateMachine", "Properties": sm, **keep}
        elif typ == "AWS::Serverless::SimpleTable":
            p = _merge(globs.get("SimpleTable") or {}, own)
            table = {k: p[k] for k in ("TableName",) if k in p}
            out[logical] = {"Type": "AWS::DynamoDB::Table", "Properties": table, **keep}
        elif typ == "AWS::Serverless::Connector":
            notes.append(f"{label}: {logical} is a SAM connector; the policies it adds are not shown.")
        elif typ == "AWS::Serverless::Application":
            notes.append(f"{label}: {logical} is a nested application; review its own template.")
        elif typ == "AWS::Serverless::GraphQLApi":
            notes.append(f"{label}: {logical} is a GraphQL API; the roles SAM creates for it are not shown.")
        else:
            out[logical] = res  # APIs and layers: nothing IAM to review here
    tpl["Resources"] = out
    return tpl, notes
