# iam-trace

[![ci](https://github.com/w3bcooki3/iam-trace/actions/workflows/ci.yml/badge.svg)](https://github.com/w3bcooki3/iam-trace/actions/workflows/ci.yml)
[![pages](https://github.com/w3bcooki3/iam-trace/actions/workflows/pages.yml/badge.svg)](https://w3bcooki3.github.io/iam-trace/)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
![python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)

iam-trace explains what AWS IAM policies allow. It answers six questions:

1. **Can principal P do action A on resource R?** Yes or no, with a trace of the evaluation step
   and the statement that decided it.
2. **What does this policy change actually grant?** A semantic diff: newly allowed and denied
   actions and resources, grouped by access level. Reordering statements is not a change.
3. **If this principal is compromised, what can an attacker do?** Known privilege-escalation
   techniques, multi-step paths to admin-equivalent principals, and the blast radius. Paths that
   need MFA or a network location are told apart from open ones.
   And **where would an attack start?** Roles that a GitHub workflow in someone else's
   repository, another AWS account or anyone can assume, ranked by what they reach.
4. **Who can do this?** Every principal that can perform an action on a resource, directly or
   by escalating to someone who can. And for any one request: what would change the answer.
5. **What in this policy is risky?** Patterns such as full admin, `iam:PassRole` on any role,
   public principals and actions that match nothing, each with the reason and a fix.
6. **What is the smallest change that stops it?** The fewest Deny statements that cut every
   path to admin, proven by analysing the changed account again.

The engine is a typed Python package with no dependencies. It makes no network calls when it
evaluates, so the same code runs in the CLI, in CI and in the browser.

**Beta.** iam-trace is tested against every worked example in AWS's documentation and hundreds of
other cases, but it has not yet been compared case by case with AWS's own policy simulator (see
"Differential testing"). Use it alongside your existing reviews, not instead of them.

Try it in the browser: <https://w3bcooki3.github.io/iam-trace/>. Nothing is uploaded.

![The Overview for the example account: user/dev reaches an admin-equivalent role in two steps](docs/images/overview.png)

## Who it is for

Developers and small teams who look after AWS accounts without a dedicated security engineer, and
security engineers who want a quick, explainable answer. iam-trace aims to be the tool you can
hand to someone who has never heard of "privilege escalation":

- No install, no AWS credentials and no upload: drop an export into the web app.
- Plain-language answers with the evidence: the path, the technique and the permission to remove.
- The same checks in CI, so a risky policy change is caught in the pull request that adds it.

## How it relates to other tools

iam-trace stands on other people's work and sits next to some good open-source tools. Pick the
one that fits the job; they combine well.

| Tool | What it is best at | How iam-trace differs |
|---|---|---|
| [pathfinding.cloud](https://pathfinding.cloud) (Datadog Security Labs) | The reference library of cloud privilege-escalation techniques, with labs. It documents techniques; it does not analyse your account. | iam-trace uses its 91 AWS techniques (Apache-2.0, see `NOTICE`) to check your policies, and links every finding back to it. |
| [PMapper](https://github.com/nccgroup/PMapper) (NCC Group) | Mapping who can become whom in an account or organization, with a local authorization simulator and queries. Command line, reads your account with AWS credentials. | iam-trace works from an exported file in the browser, explains each step in plain language, and adds policy diffs and pull-request reviews. |
| [Cloudsplaining](https://github.com/salesforce/cloudsplaining) (Salesforce) | Least-privilege findings across an account (unrestricted actions, resource exposure, data exfiltration, privilege escalation) in an HTML report with a triage sheet. | iam-trace chains techniques into multi-step paths to admin, traces individual decisions, and diffs policy changes. It does not yet flag general least-privilege issues (see the roadmap). |
| [iam-lens](https://github.com/cloud-copilot/iam-lens) (Cloud Copilot) | Simulating requests and answering "who can do this?" across many accounts and organizations. | iam-trace focuses on escalation paths and policy changes, in the browser, for one account at a time. |
| AWS IAM policy simulator and IAM Access Analyzer | AWS's own answers: the simulator for single requests, Access Analyzer for external access and unused permissions. | The simulator cannot model RCPs, session policies or role trust policies, and neither follows multi-step escalation paths. iam-trace will be measured against the simulator (see "Differential testing"). |

If iam-trace finds a technique or case that pathfinding.cloud does not describe, the right thing
to do is contribute it there too.

## Status

<!-- counts:start -->
Offline tests: **1196 passed**, 0 failed, 0 expected failures (open differential disagreements), 1 skipped.

Live differential run: **not run yet**. See "Differential testing" below.
<!-- counts:end -->

The skipped test is the placeholder for stored differential fixtures, which don't exist until the
first live run. The counts are written by `scripts/update_readme_counts.py`, and CI fails if they
are out of date.

## Install

Python 3.11 or newer.

    pip install git+https://github.com/w3bcooki3/iam-trace

The package includes the action catalog that `check`, `expand`, `diff` and
`escalate --blast-radius` use. A workflow refreshes it weekly. To update yours sooner (about
10 MB, from AWS's public endpoint):

    iam-trace catalog refresh
    iam-trace catalog info

## Usage

### What files iam-trace reads

Every command and the web app read input the same way (`src/iamtrace/documents.py`):

- Text in UTF-8, UTF-16 or UTF-32, with or without a byte order mark. The web app also unpacks
  `.gz` files. A binary file (a ZIP, an image) is refused with a message saying what it is.
- Strict JSON, as AWS uses: comments, trailing commas, single quotes, `NaN` and duplicate keys
  are reported (duplicates as a warning, since parsers silently keep the last one), with the line
  and column and a guess at what the text is (YAML, CSV, an HTML page).
- A policy can be the document itself or the output of the AWS CLI command that returns it:
  `get-policy-version`, `get-role-policy` and the user and group versions, `get-role` (its trust
  policy), `get-bucket-policy`, `get-key-policy`, Lambda `get-policy`, SQS and SNS
  `get-*-attributes`, ECR `get-repository-policy`, Secrets Manager `get-resource-policy`, and
  Organizations `describe-policy`. Documents may be objects, JSON strings, or the URL-encoded
  strings the raw IAM API returns.
- In an account export, a policy iam-trace cannot read is left out with a warning instead of
  stopping the whole analysis, and an export that is only the first page (`IsTruncated`) is
  flagged.
- Typed values are checked before anything runs: a principal ARN with a 12-digit account, one
  action (`s3:GetObject`, not a pattern), an ARN or `*` for the resource, and the global context
  keys that have a type (dates, IP addresses, true or false, numbers).

### can

    iam-trace can \
      --principal arn:aws:iam::111122223333:user/alice \
      --action s3:GetObject \
      --resource arn:aws:s3:::example-app/data.csv --resource-account 111122223333 \
      --identity examples/policies/developer.json \
      --resource-policy examples/policies/bucket-policy.json \
      --context aws:SecureTransport=true

Output:

    Decision: Allow  (stopped at: identity_policy)
    Request:  arn:aws:iam::111122223333:user/alice
              s3:GetObject on arn:aws:s3:::example-app/data.csv

    Trace:
      1. explicit_deny         pass            no applicable Deny statement
      2. resource_policy       no match        no resource-based policy allows the action
      3. identity_policy       pass            an identity-based policy allows the action
           - developer.json (identity): ReadAppBucket [Allow]

Inputs:

- Policies: `--identity`, `--resource-policy` and `--session-policy` can each be repeated, plus
  `--boundary`. `--scp` and `--rcp` take one organization level per flag, root first, with files
  comma-separated. A file can hold one policy or a JSON array of them.
- Principals: `--principal` accepts IAM users, roles, assumed-role sessions, federated users,
  account root, `service:lambda.amazonaws.com` or `anonymous`. A role ARN is evaluated as a
  session of that role, because roles act only through their sessions.
- S3 ARNs carry no account, so pass `--resource-account`. Without it, iam-trace assumes the
  principal's account and says so in the warnings.
- Context: give keys with `--context KEY=VALUE`. Repeat a key to give it several values;
  `KEY=[]` sets an empty set.

### check

    iam-trace check policy.json trust.json
    iam-trace check --auth-details auth.json --fail-on high --format sarif

Flags risky patterns in each policy on its own, with the reason and a fix for each finding.
Policy types are inferred: a policy that names principals is treated as resource-based (this
includes trust policies). With `--auth-details`, every customer managed policy, inline policy
and trust policy in the export is checked once, and each finding lists what the policy is
attached to. AWS managed policies are skipped unless you add `--include-aws-managed`.
A policy that can't be read is reported as an `invalid-policy` finding, so one bad file doesn't
stop the rest from being checked.

| Rule | Severity | Flags |
| --- | --- | --- |
| `invalid-policy` | high | a document AWS would reject |
| `full-admin` | high | `"Action": "*"` on `"Resource": "*"` |
| `allow-not-action` | high | Allow with NotAction (medium when Resource is not `*`) |
| `passrole-any-role` | high | `iam:PassRole` on all roles, with no `iam:PassedToService` |
| `privilege-escalation` | high or medium | every permission a pathfinding.cloud technique needs; high for self-escalation |
| `public-principal` | high | `"Principal": "*"` with no condition on who the caller is |
| `open-federated-trust` | high or medium | a trust policy any identity of an OIDC provider can use: GitHub Actions without a `sub` condition (high), or open to a whole organisation or every branch (medium) |
| `permissions-management` | medium | permissions-management actions on `"Resource": "*"` |
| `allow-not-resource` | medium | Allow with NotResource |
| `for-all-values-allow` | medium | `ForAllValues` in an Allow without a `Null` check |
| `duplicate-key` | medium | the same key twice; AWS keeps the last |
| `unknown-action` | low (medium in a Deny) | an action that matches nothing |
| `service-no-source` | low | a service principal in a resource policy without `aws:SourceAccount` or `aws:SourceArn` |
| `trust-whole-account` | low | a trust policy that trusts an account root without `sts:ExternalId` or a principal condition |
| `missing-version` | low | no `Version`, so policy variables are literal text |

A statement with a condition the rule doesn't look for is reported one level lower, and the
finding says so: the condition may or may not narrow it. `check` doesn't know what else is
attached to a principal, so it describes what a policy grants. Use `escalate` to find out what
an attacker can actually reach.

### expand

    iam-trace expand 's3:Put*' 'iam:*Policy*'
    iam-trace expand --policy examples/policies/developer.json

This lists the concrete actions each pattern covers, grouped by access level. For a `NotAction`
statement, it lists every action the statement covers.

### diff

    iam-trace diff old.json new.json
    iam-trace diff old.json new.json --format markdown --fail-on highlighted

The diff reports four kinds of change: newly allowed, no longer allowed, newly denied, and denies
removed. Within each kind, entries are grouped by access level.

A `!` marks permissions-management actions and actions that appear in known escalation paths.
This catches `iam:PassRole`, which AWS classifies as Write.

Widening a resource or dropping a condition counts as newly allowed. Statement order, Sids,
value order, splitting statements and writing out a wildcard do not count as changes.

Use `/dev/null` for a file that was added or deleted.

### can --what-if

Add `--what-if` to `can` to see what would change the answer. iam-trace changes one thing at a
time and evaluates again with the same engine, so every suggestion is checked:

- **Denied:** the smallest fix. The Deny to remove or narrow, a context value that stops it
  applying, or the missing Allow for each layer that refused (identity, boundary, session
  policy, SCPs, RCPs, resource policy), written out as JSON. A cross-account request gets both
  the identity statement and the resource policy statement naming the caller.
- **Allowed:** what the decision depends on. The statements without which it would be denied,
  or a note that several grants overlap, and the context keys (such as
  `aws:MultiFactorAuthPresent`) whose absence would deny it or start a Deny.
- **Near misses:** Allow statements that name the action but fail on the resource or a
  condition, with the reason. This is usually the typo.

With `--format json`, the result has a `what_if` object. Keys AWS sets itself
(`aws:PrincipalArn` and similar) are never suggested.

### who-can

    iam-trace who-can --auth-details auth.json --action s3:PutObject \
      --resource arn:aws:s3:::example-reports/out.csv [--resource-policy bucket.json] [--scp scp.json]

Every user and role in the export that can perform the action on the resource, in three groups:
**directly** (their own policies allow it, with the statements that grant it), **through
escalation** (a confirmed path to someone who can, shortest first) and **outside the export**
(principals the resource policy names that the export doesn't contain, such as another account
or `*`). Each principal is evaluated with the same engine as `can`.

### escalate

    aws iam get-account-authorization-details > auth.json
    iam-trace escalate --auth-details auth.json --principal arn:aws:iam::111122223333:user/dev --blast-radius

On the example account in `examples/account/`:

    Escalation paths
      1. user/dev --[sts-001]--> role/ops --[ec2-001]--> role/ec2-admin  [open]
         allowed every action on every resource
      2. user/dev --[sts-001]--> role/break-glass  [needs MFA]
         allowed every action on every resource
         only when the caller signed in with MFA

Conditions are taken into account. Each check carries the caller's tags and the target's tags
from the export. A check that fails is tried again with the values its conditions name: if
only values the attacker picks are needed (the region, request tags, an ExternalId), the step
is open; if it needs MFA, a network location (source IP, VPC, VPC endpoint) or a time window,
it is *gated*, and the path says so. Open paths are searched and listed first.
`--strict-context` turns this off and evaluates every check with no context.

Each technique cites its [pathfinding.cloud](https://pathfinding.cloud) page and the research
that first documented it.

Techniques that abuse an existing resource, such as editing the code of a Lambda function to act
as its role, need to know which resources exist and which role each one runs as. The IAM export
doesn't say, so without more data they're reported as "possible". A resource inventory supplies
it:

    iam-trace inventory collect --out inventory.json       # read-only, uses your AWS CLI
    iam-trace escalate --auth-details auth.json --inventory inventory.json

`inventory collect` runs only list, describe and get calls (ReadOnlyAccess or SecurityAudit is
enough) for Lambda functions, EC2 instances and launch templates, CodeBuild projects,
CloudFormation stacks, Glue dev endpoints, SageMaker notebooks, Step Functions state machines,
App Runner services, Batch job definitions, running ECS tasks and Bedrock AgentCore runtimes,
code interpreters and browsers, in every enabled region or the ones you pass with `--regions`.
For [data access](#data) it also records S3 buckets, KMS keys, Secrets Manager secrets, DynamoDB
tables, SNS topics and SQS queues, each with its resource policy and encryption key. Each finding then names the resource it
goes through, permissions are checked against that resource's ARN, and a technique with no
reachable resource is dropped. A kind whose collection failed in any region stays "possible";
it's never treated as empty. iam-trace itself still makes no network calls: it runs the `aws`
command you have configured.

To check a single policy without an account export:

    iam-trace escalate --policy new.json --baseline old.json --fail-on new

### entry-points

    iam-trace entry-points --auth-details auth.json [--fail-on high]

Where an attack could start, worst first. IAM users count (their keys or password can leak).
Each role's trust policy is tested with the evaluator rather than read as text: can a GitHub
workflow in a repository you don't own assume it, or one in another repository of the
organisation it names, or one on another branch or in a pull request? Any identity of an OIDC
provider, an unauthenticated Cognito identity, a principal in an unrelated AWS account, or the
named account without `sts:ExternalId`? Each exposure is combined with the escalation analysis:

    Critical  87  role/github-deploy
                  Reachable by any GitHub repository (a workflow anyone writes),
                  and reaches admin in 2 steps.
                  Path: role/github-deploy -> [sts-001] role/ops -> [ec2-001] role/ec2-admin
                  Fix: Add a StringEquals condition on "token.actions.githubusercontent.com:sub" ...

A trust policy that checks the token's audience (`aud`) but not its subject (`sub`) is the
common mistake this catches: every GitHub repository in the world gets the role. `check` reports
the same finding as `open-federated-trust`.

The account export doesn't say which users have access keys or a password, so by default every
user is listed. Add the IAM credential report to know:

    iam-trace credentials collect --out credentials.json      # read-only, uses your AWS CLI
    iam-trace entry-points --auth-details auth.json --credential-report credentials.json

Users with no password and no active key are then left out. Keys that are old or unused for more
than 90 days, and passwords without MFA, rank higher, with the dates. Root user access keys, or
a root password without MFA, are reported as critical. The report contains dates and flags, no
secrets; the CSV and the JSON that `aws iam get-credential-report` prints both work.

### fix

    iam-trace fix --auth-details auth.json [--principal ARN] [--out-dir fixes/] [--include-gated]

The smallest set of changes that removes every path to admin, from one principal or from all of
them. Each change is a Deny statement, scoped to the role, user or policy the step targets
wherever possible, because denying a permission everywhere breaks more of what the principal
legitimately does. Choosing them is a weighted minimum hitting set over the routes to admin,
solved exactly by branch and bound. The plan is then applied to a copy of the account and the
whole analysis runs again; only a plan that leaves no path is reported as verified.

    Verified: 1 change removes every path to admin from user/dev (1 before, 0 after, ...).
    Also removes the paths of: role/github-deploy, role/ops.

    1. Deny iam:PassRole for role/ops on role/ec2-admin
       role/ops can no longer call iam:PassRole on role/ec2-admin. Everything else it is allowed stays allowed.
       Breaks: role/ops -> role/ec2-admin (ec2-001)
       Or narrow where it is granted: role/ops inline deploy Statement[0]

Among equally small plans, the one that also fixes other principals wins.

A verified plan comes in three forms, each verified the same way:

- **Deny statements**, one inline policy per principal (above).
- **Narrowed Allow statements**: the statements that grant the permission, rewritten. An action
  denied everywhere is removed from the Action list (a short wildcard is listed out without
  it); an action denied on specific resources gets its own statement on what remains (exact ARNs
  removed, a wildcard replaced by the roles or users that exist today, `"*"` turned into
  `NotResource`). Anything else the edit stops allowing is named, for example "iam:PassRole on
  roles created later", and a managed or group policy says who else it affects.
- **One SCP** with every Deny, limited to its principal with `aws:PrincipalArn`, to attach next
  to `FullAWSAccess`.

`--out-dir` writes all three.
Paths that need MFA or a network location are left alone by default, since access like that is
usually intended (break-glass admin with MFA); `--include-gated` cuts them too. Exit code 1
means the plan could not be verified.

### terraform

    terraform plan -out plan.out && terraform show -json plan.out > plan.json
    iam-trace terraform plan.json --auth-details auth.json [--format markdown] [--fail-on new-path]

Reviews the IAM changes in a plan before it is applied: managed, inline and trust policies,
attachments, group membership, bucket policies and key policies. Each changed document gets a
semantic diff, the escalation techniques and risky patterns it introduces, and a note if
Terraform will only know it at apply time. With the account export, the plan is applied to a copy
of it (including policies created in the same plan and attached by reference) and both versions
are analysed:

    Account after the plan: 1 new path(s) to admin, 0 removed; 0 new admin-equivalent principal(s); 1 new or worse entry point(s).
      NEW PATH role/release -> [sts-001] role/ops -> [ec2-001] role/ec2-admin
      ENTRY Critical role/release: Reachable by any GitHub repository (a workflow anyone writes), and reaches admin in 2 steps.

`--format markdown` writes a pull-request comment. `examples/terraform/plan.json` is the plan above.

### cloudformation

    iam-trace cloudformation template.yaml [--previous current.yaml] [--parameter Env=prod] \
        [--auth-details auth.json] [--format markdown] [--fail-on new-path]

The same review for a CloudFormation template, in YAML or JSON: roles (trust policy, `Policies`,
`ManagedPolicyArns`), users, groups, managed and inline policies with what they are attached to,
`UserToGroupAddition`, bucket policies and key policies. Intrinsic functions are resolved the way
the stack would see them: `Ref` and `Fn::GetAtt` to the template's own resources (with the names
CloudFormation would give them), parameters from `--parameter` or their defaults, pseudo
parameters, `Fn::Sub`, `Fn::Join`, `Fn::Select`, `Fn::Split`, `Fn::FindInMap`, and `Fn::If` with the
template's Conditions; a resource whose Condition is false is left out. What cannot be known
before deployment, such as `Fn::ImportValue`, stays a visible placeholder and is listed in the
notes. With `--previous` (the template the stack runs now, from `aws cloudformation get-template`),
only what changes is reviewed.

SAM templates (`Transform: AWS::Serverless-2016-10-31`) are read directly, with no `sam build`:
each function and state machine without a `Role` gets the role SAM would create for it
(`<Function>Role`), with SAM's own defaults (basic execution, X-Ray when tracing is on, VPC access
with a `VpcConfig`, the SQS, Kinesis, DynamoDB and MSK event policies, a dead-letter queue policy),
`Globals`, and everything in `Policies`: AWS managed policy names, ARNs, inline statements and all
81 SAM policy templates (`S3ReadPolicy`, `DynamoDBCrudPolicy` and the rest) with their parameters
filled in. The test suite checks this against AWS's own transform. What SAM builds that iam-trace
does not (connectors, MQ, self-managed Kafka and DocumentDB event policies, nested applications)
is listed in the notes, and a function URL with `AuthType: NONE` is pointed out. The YAML reader is
built in (iam-trace has no dependencies) and refuses anchors, aliases and unknown tags rather
than half-reading them. `examples/sample/cloudformation-template.yaml` is a template to try it on.

### drift

    aws iam get-account-authorization-details > account-$(date +%F).json   # keep one each week
    iam-trace drift account-2026-10-30.json account-2026-11-27.json [--fail-on worse] [--format markdown]

What changed in the account between two exports. Both are analysed in full and compared: new and
closed paths to admin, new admin-equivalent principals, new or worse entry points, users and roles
added or removed. For every other user and role, all its identity policies are taken together and
compared semantically, so moving a statement between policies is not a change, and only access it
really gained or lost is listed, with its boundary, group membership and who can assume it:

    iam-trace drift: WORSE: someone can now reach admin, or a new way in opened.
      paths to admin: +1 -0   admins: +1 -1   entry points new or worse: 2

    New paths to admin
      user/ci-bot -> [lambda-001] role/lambda-admin

    user/ci-bot (user)
      ! iam:PassRole on arn:aws:iam::111122223333:role/lambda-admin

    user/bob (user)
      ~ 190 new permission(s) with no effect, the permission boundary does not allow them: iam 190

New access that a permission boundary blocks is listed but not counted. `--fail-on worse` exits 1
on a new path, admin or entry point; `sensitive` also on new access used in escalation techniques
or a wider trust policy; `any` on any change. The web app has the same comparison under Account
drift. `examples/sample/auth-details-previous.json` is the sample account a month earlier.

### data

    iam-trace data --auth-details auth.json --inventory inventory.json [--resource ARN] [--access read]

Who can read, write or delete the data in your S3 buckets, Secrets Manager secrets, DynamoDB
tables, SNS topics and SQS queues, or use your KMS keys: directly, by escalating, or from outside
the account. Without `--resource`, every one of them in the inventory is rated, worst first:

    Critical example-public-assets (S3 bucket)
             read: 6 directly, 0 through escalation; write: 2 + 3; outside: *
    High     example-reports (S3 bucket)
             read: 2 directly, 3 through escalation; write: 2 + 3; outside: arn:aws:iam::444455556666:root
             encrypted with arn:aws:kms:us-east-1:111122223333:key/0f1e...
    Medium   secret:example-db-password-Q1w2E3 (Secrets Manager secret)
             read: 2 directly, 3 through escalation; write: 2 + 3
             encrypted with alias/aws/secretsmanager
             The resource policy allows arn:aws:iam::444455556666:root, but the secret is encrypted
             with the AWS managed KMS key aws/secretsmanager, which cannot be used from another account.

Every permission involved counts: the service's own action, allowed by the principal's policies
and the resource policy, and the KMS permissions the service uses on the caller's behalf when the
data is encrypted, allowed by the key policy. Those differ by service:

| Resource | Read | Write | KMS for read | KMS for write |
|---|---|---|---|---|
| S3 bucket | `s3:GetObject` | `s3:PutObject` | `kms:Decrypt` | `kms:GenerateDataKey` |
| Secrets Manager secret | `GetSecretValue` | `PutSecretValue` or `UpdateSecret` | `kms:Decrypt` | `kms:GenerateDataKey` |
| DynamoDB table | `GetItem`, `BatchGetItem`, `Query` or `Scan` | `PutItem`, `UpdateItem` or `BatchWriteItem` | `kms:Decrypt` | `kms:Decrypt` |
| SNS topic | `Subscribe` | `Publish` | none | `kms:GenerateDataKey` and `kms:Decrypt` |
| SQS queue | `ReceiveMessage` | `SendMessage` | `kms:Decrypt` | `kms:GenerateDataKey` and `kms:Decrypt` |

A principal with the first permission but not the key is listed separately, with what it's
missing. The KMS requests are checked with `kms:ViaService` and `kms:CallerAccount` set, because
key policies often require them. An AWS managed key (`aws/secretsmanager`, `aws/sqs`, ...) can be
used by anyone in the account through its service and by nobody outside it, so a secret shared
with another account but left on the default key is reported as unreadable there. A resource
policy open to everyone counts as public only if outsiders can also use the key and, for a
bucket, S3 Block Public Access doesn't stop it.

### unused

    iam-trace usage collect --auth-details auth.json --out last-accessed.json   # read-only
    iam-trace unused --auth-details auth.json --usage last-accessed.json [--days 90] [--out-dir trimmed/]

IAM records when each user and role last used each service it is allowed, over the last 400
days. `usage collect` asks for that data for every user and role in the export; `unused` turns it
into policy edits and shows what they change:

    Used nothing in the period. Unless kept for emergencies, consider removing them:
      role/break-glass
      role/github-deploy

    policy/AdministratorAccess (aws-managed, 2 principal(s)): remove cloudformation, dynamodb, iam, ...
      AWS managed: attach a customer managed copy with the edit instead.
      iam:PassRole kept: AWS does not track it.
    role/github-deploy inline deploy (inline, 1 principal(s)): delete it (nothing left) sts

    Paths to admin: 3 before, 2 after. Admin principals: 2 before, 2 after.
      closes: role/github-deploy -> role/ec2-admin

The rules, so the edits are safe to apply:

- A service is removed from a policy only if everyone who has the policy, directly or through a
  group, has a report that lists the service and hasn't used it for `--days` days. If anyone
  sharing the policy has no report, the policy is left alone.
- Edits only take access away: patterns for unused services are dropped, and a statement that
  allows `*` (or uses `NotAction`) gets the unused services added to its `NotAction`, so services
  the report doesn't cover are never removed. A property test checks this on random statements.
- `iam:PassRole` is kept. AWS doesn't track it, so it would always look unused.
- Action-level data (some EC2, IAM, Lambda and S3 actions) is shown, not acted on.

The edited account is analysed again, so the output says which paths to admin the cleanup closes.
`--out-dir` writes each trimmed policy as JSON.

### Output formats and exit codes

Every command supports `--format text|json|sarif`; `diff` also supports `markdown`.

| Exit code | Meaning |
|---|---|
| 0 | Success. For `can`, the request is allowed. |
| 1 | For `can`, the request is denied. For `check`, `diff`, `escalate`, `entry-points`, `data`, `terraform`, `cloudformation` and `drift`, a `--fail-on` condition matched. For `fix`, the plan could not be verified. |
| 2 | A usage error, an unreadable file, or a policy AWS would reject. |

## GitHub Action

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  iam:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: w3bcooki3/iam-trace/action@main
        with:
          paths: "policies/**/*.json"
          fail-on-escalation: "true"   # fail if a changed identity policy allows a new technique
          fail-on-diff: "never"        # or any | new-allow | highlighted
          fail-on-check: "high"        # or never | medium | low
```

The action reviews policy files that changed between the PR's base and head. It posts or updates
one comment, and also writes the review to the job summary. The comment includes the risky
patterns `iam-trace check` finds that the change introduces; problems already present in the
base version are not repeated.

JSON files that aren't policy documents are ignored. For pull requests from forks, the token is
read-only, so the review goes to the job summary only.

With Terraform, give the action the plan in JSON, and the current account export if you have it
(an artifact from a scheduled job, for example):

```yaml
      - run: terraform plan -out plan.out && terraform show -json plan.out > plan.json
      - uses: w3bcooki3/iam-trace/action@main
        with:
          paths: "policies/**/*.json"
          terraform-plan: plan.json
          auth-details: auth-details.json   # optional
          fail-on-terraform: "new-path"     # or never | new-entry-point | escalation | check-high | any
```

The same comment then says whether the plan opens a path to admin, which entry points it adds,
and what each changed document now allows.

## Web app

`web/` is a single-page app that runs the same engine in the browser with
[Pyodide](https://pyodide.org) 0.29.3. The `pages` workflow publishes it to GitHub Pages.

- **Overview**: the verdict for the chosen starting principal, paths to admin, recommended fixes
  ordered by how many paths each breaks, technique categories, blast radius and every principal
  ranked by exposure.
- **Entry points**: where an attack could start, worst first, with "Analyse from here".
- **Fix plan**: the fewest Deny statements that cut every open path to admin, verified by
  analysing the changed account again, with downloads and "Show on graph".
- **Attack graph**: who the attacker can become, full screen, with details for every principal
  and technique. Steps that need MFA or a network location are dotted and labelled. Cut any
  step to see whether another route to admin remains.
- **Who can**: every principal that can perform an action on a resource, directly or through
  escalation, drawn as an access graph.
- **Data access**: every bucket, key, secret, table, topic and queue in the inventory rated by
  who can read and write it, public and shared ones first, with the routes.
- **Unused access**: with IAM's last accessed data loaded, the services each policy allows that
  nobody who has it used, the trimmed policies to copy, and the paths to admin that closes.
- **Terraform plan**: the IAM changes in a plan, and with an account loaded, the new paths to
  admin and entry points it would create. Copy the result as a pull-request comment.
- **Download report**: one HTML file with the verdict, paths, fixes and principals at risk. No
  scripts; prints to PDF.
- **Findings**: every technique for every principal, searchable, with text, SARIF and JSON
  downloads.
- **Policy check**: paste policies, drop files or use the loaded account export; every finding
  says where it is, why it matters and how to fix it. Text, SARIF and JSON downloads.
- **Data input**: drop an account export or a single policy, add organization SCPs, choose the
  starting principal. The input is validated before it runs.
- **Evaluate a request** and **Policy diff**: the `can` and `diff` commands with a full trace.
  Evaluate also shows what would change the answer, and can apply the change.
- **Search and commands** (Ctrl K, Cmd K or /): any screen, principal or documentation heading,
  and common commands.
- **Documentation**, **changelog** and **settings** (light, dark or system mode; three styles;
  brand colour), all inside the app.

| Attack graph | Who can | What would change this |
| --- | --- | --- |
| ![Attack graph with the path from dev to ec2-admin](docs/images/attack-graph.png) | ![Access graph for s3:PutObject on one object](docs/images/who-can.png) | ![A denied request with the missing Allow](docs/images/what-would-change.png) |

![Entry points: a GitHub Actions role any repository can assume, rated critical](docs/images/entry-points.png)

![Fix plan: one verified Deny statement removes every open path to admin](docs/images/fix-plan.png)

Your data is kept in the browser's IndexedDB, so a refresh, a closed tab or a later visit
(which opens the screen you were on) does not lose it. Settings, Saved data lists what is saved
and how much of the browser's space it uses, warns when space runs low, and can ask the browser
not to clear it when the disk fills up. Deleting moves data to a trash, where it can be restored
for 30 days or deleted for good. Turning saving off deletes everything, trash included.

**Load the sample account** on the Overview fills every screen with a made-up account
(`examples/sample`, written by `scripts/build_sample.py`): paths of one and two steps, an
MFA-gated path, a technique an SCP blocks, entry points from GitHub, SAML, a partner account and
old access keys, every kind of data resource, unused access and a Terraform plan that opens a
path. Remove it from the banner or Settings when you load your own data, and bring it back any
time. Loading it never loses your data: anything it replaces goes to the trash first.

Why Pyodide rather than a TypeScript port: the app runs the exact code the CLI and the tests run,
so the two can't drift apart. The cost is a one-time download of about 13 MB, which the browser
caches.

Nothing you load leaves the page. The published site bundles the Pyodide runtime, so the
Content-Security-Policy allows scripts, styles and network requests from the site itself and
nowhere else. Neither `eval` nor inline styles are allowed, and the page has no forms.

To build it locally:

    python scripts/build_web.py                       # loads Pyodide from cdn.jsdelivr.net
    python scripts/build_web.py --pyodide DIR         # bundles an unpacked pyodide@0.29.3 package
    python -m http.server -d web/dist

## Security

iam-trace reads policies; it never needs AWS credentials except for the optional differential run,
which needs only `iam:SimulateCustomPolicy`. Inputs are treated as hostile:

- Wildcard matching runs in linear time, so a crafted `Action` or `Resource` pattern cannot
  stall a CI job. A fuzz suite feeds malformed and deeply nested policies to every entry point
  and checks that each one fails with a clear error, never a traceback or a hang.
- Text that comes from a pull request (file names, action names, conditions, error messages) is
  escaped before it goes into the Action's Markdown comment.
- The workflows pin every third-party action to a commit SHA, pass inputs through environment
  variables rather than `${{ }}` interpolation in scripts, and do not keep the checkout token
  where it is not needed.
- `catalog refresh` only replaces a directory that contains nothing but catalog files, and only
  fetches from AWS's catalog host.

Report security problems through GitHub's private vulnerability reporting on the repository.

## How evaluation works

The steps are explicit deny, then RCPs, SCPs, resource-based policies, identity-based policies,
the permissions boundary and session policies. Cross-account requests need an Allow from both
accounts.

The detailed rules are in [docs/evaluation.md](docs/evaluation.md), with a link to the AWS page
behind each one. That page also covers which principal a resource policy names, and why that
decides whether boundaries limit the grant.

## Testing

| Suite | What it checks |
|---|---|
| `tests/unit` | Operators, matching, evaluation flow, catalog, diff, escalate, CLI, the Action's review step, the web API. |
| `tests/known_answer` | Every worked example in AWS's evaluation docs. See [SOURCES.md](tests/known_answer/SOURCES.md). |
| `tests/handwritten` | Cases the AWS simulator cannot model, each quoting the AWS docs. |
| `tests/differential` | 228 generated policy/request pairs. Offline they must evaluate; the live run compares them with AWS. |
| `tests/property` | Rules that must hold for every policy and account, checked on random ones: an explicit Deny always wins, an Allow never takes access away, boundaries and SCPs only restrict, export order changes nothing, a verified fix plan really leaves no path (re-applied independently), and the fix plan's solver matches brute force. |
| `tests/benchmark` | Every AWS path in pathfinding.cloud, built from its own description, plus near misses that must not be reported. Results in [docs/coverage.md](docs/coverage.md). |

CI (`ci.yml`) runs the offline suites, ruff and mypy on Python 3.11, 3.12 and 3.13 for every
push. Nothing in CI talks to AWS.

### Property tests

`tests/property` generates random policies, requests and small accounts with
[Hypothesis](https://hypothesis.readthedocs.io/) and checks rules taken from AWS's evaluation
logic and from what a fix plan promises. Normal runs use a fixed seed, so CI is repeatable. To
search for bugs with thousands of new random cases (about an hour):

    HYPOTHESIS_PROFILE=deep pytest tests/property

A failing case is shrunk to the smallest policy or account that still breaks the rule.

### Mutation testing

Mutation testing changes the engine's code one small step at a time (`>=` to `>`, `and` to
`or`, a dropped argument) and checks that some test fails. A change no test notices points at
behaviour nothing pins down.

    python3 -m venv /tmp/mut && /tmp/mut/bin/pip install pytest hypothesis mutmut
    /tmp/mut/bin/python -m mutmut run && /tmp/mut/bin/python -m mutmut results

The first partial run covered 405 of the 705 changes in the condition, matching, ARN, variable
and context code: 277 caught, 120 not, 8 in code no test reaches. The changes no test caught were
mostly in error-message wording and in code that runs only at import time (the operator table),
which mutmut can't switch on. The rest were real gaps, now covered by
`tests/unit/test_conditions_edges.py`: `...Equals` operators with equal values, dates with a
time zone offset or negative epoch seconds, invalid base64 and IP addresses, ARNs with colons in
the resource part, unresolved policy variables, and ForAnyValue with negated operators and
missing keys. The evaluator itself (`evaluate.py`) has not been through a mutation run yet.

### Escalation benchmark

`tests/benchmark/bench.py` checks the escalation engine against all 91 AWS paths in
pathfinding.cloud. For each path it builds a small account from pathfinding.cloud's description
(the required permissions, and the service a passed role must trust), not from iam-trace's own
tables, and expects a path to admin. It then tries near misses that must not be reported: each
permission removed, denied, denied by an SCP or left out of a permissions boundary; a target that
isn't admin; a passed role trusted by a different service; PassRole limited to another service or
role; and a Deny on the one existing resource. All 91 paths are confirmed (23 of them need a
resource inventory) with no false alarm in 1,136 near misses. The table is in
[docs/coverage.md](docs/coverage.md), and `tests/unit/test_benchmark.py` fails if any path gets
worse.

The benchmark measures iam-trace against a description of AWS, not AWS itself, and each account
holds a single path. To pick up new paths:

    git clone https://github.com/DataDog/pathfinding.cloud /tmp/pathfinding.cloud
    python3 scripts/sync_catalog.py /tmp/pathfinding.cloud
    python3 scripts/pathfinding_cases.py /tmp/pathfinding.cloud
    python3 tests/benchmark/bench.py --write

### Differential testing

The `differential` workflow is manual. It sends every generated case to
`iam:SimulateCustomPolicy` and compares AWS's answer with iam-trace. Every disagreement is
stored as a fixture in `tests/differential/fixtures/`, and the workflow opens a pull request with
the fixtures and the updated pass count.

The workflow needs an IAM user whose only permission is
[docs/differential-iam-policy.json](docs/differential-iam-policy.json):

```json
{"Effect": "Allow", "Action": "iam:SimulateCustomPolicy", "Resource": "*"}
```

Store that user's access keys as the repository secrets `AWS_DIFF_ACCESS_KEY_ID` and
`AWS_DIFF_SECRET_ACCESS_KEY`. The simulator API is free, and a run makes about 230 calls. To run
it locally instead:

    pip install -e '.[differential]'
    python -m tests.differential.runner

## Cost

Everything here uses free services:

- The AWS policy simulator API and AWS's public catalog endpoint.
- GitHub Actions and GitHub Pages, both free for public repositories.
- The Pyodide package from npm, fetched at build time.

No step creates AWS resources.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for what comes next and how to help.

## Limitations

The most important ones:

- **Not yet checked against AWS:** the live differential run hasn't been done yet. A few
  behaviours the docs don't settle are listed as unconfirmed, including how wildcards behave in
  the first five ARN components.
- **Service-specific rules:** only role trust policies and KMS key policies are modelled as
  needing an explicit allow. S3 ACLs, Block Public Access, VPC endpoint policies, KMS grants and
  similar are not modelled.
- **Request context:** for `can`, context keys other than the principal and account keys must
  be supplied; a key you don't supply is treated as missing. The escalation analysis fills in
  tags from the export and tries the values conditions name, but only for the keys listed in
  [docs/limitations.md](docs/limitations.md).
- **Entry points:** without a credential report every user is listed, since the export doesn't
  say who has access keys or a password. The export doesn't list identity providers either, so a
  trust policy naming a provider that was deleted is still reported.
- **Catalog access levels:** access levels are derived from AWS's annotation flags, because the
  JSON reference has no access-level field.
- **Diff conditions:** the diff compares conditions by equality.
- **Escalation analysis:** without a resource inventory, techniques that take over existing
  resources (Lambda functions, EC2 instances, ...) are reported as "possible". With one, every
  existing-resource technique can be confirmed; permissions are checked on the main resource
  only.
- **Unused access:** last accessed data covers the last 400 days, counts failed attempts as use,
  and doesn't record `iam:PassRole`. Roles kept for emergencies look unused by design.

The full list is in [docs/limitations.md](docs/limitations.md).

## Repository layout

    src/iamtrace/          the package
      model.py            policy parsing and validation
      conditions.py       condition operators
      arn.py, matching.py, wildcard.py, variables.py
      principals.py       principals and resource-policy grant kinds
      evaluate.py         the decision engine and traces
      servicerules.py     RCP service list, trust/key policy rules
      catalog/            action catalog loader and refresh
      expand.py, diff.py, escalate.py, check.py
      inventory.py, collect.py  resource inventory and its read-only collector
      output.py           text / JSON / SARIF
      cli.py, pr_review.py, web_api.py
      data/               escalation technique data (see NOTICE)
    tests/                unit, known_answer, handwritten, differential
    action/               GitHub Action
    web/                  static page
    scripts/              README counts, access-level check, web build
    docs/                 evaluation rules, limitations, differential IAM policy
    examples/             sample policies and an account export

## Licence

MIT; see [LICENSE](LICENSE). The escalation technique data comes from pathfinding.cloud under
Apache-2.0; see [NOTICE](NOTICE).
