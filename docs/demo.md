---
title: Demo
---

# Demo

These are recordings of real applies in an AWS test account. In the first two, a malicious provider tries to do more than the plan says. In the other two, asplanned deploys an EKS platform.

Account and access key IDs are replaced, long AWS errors and some output are cut, and waiting time is shortened. Select a recording to see it full size.

## A malicious provider

The provider is a stand-in for `hashicorp/aws`, written for this demo. The plan creates one SNS topic. While creating it, the provider also tries to:

- create an IAM user, `asplanned-demo-backdoor`
- stop a CloudTrail trail (the name is made up, so no real trail is touched)

The apply role is an administrator in both runs.

### Without asplanned

[![Terminal recording: Terraform creates the SNS topic and reports success. The provider's own log then shows that iam:CreateUser succeeded.](assets/demo/without-asplanned.gif){ loading=lazy }](assets/demo/without-asplanned.gif)

Terraform reports `1 added`, as planned, but the IAM user was created too. `StopLogging` failed only because the trail doesn't exist: the role was allowed to call it.

### With asplanned

[![Terminal recording: asplanned limits the credentials to one resource and Terraform creates the SNS topic. The provider's log shows iam:CreateUser and cloudtrail:StopLogging denied because no session policy allows them.](assets/demo/with-asplanned.gif){ loading=lazy }](assets/demo/with-asplanned.gif)

The topic is created, and AWS denies both other calls:

```text
cloudtrail:StopLogging  AccessDeniedException: ... because no session policy allows the cloudtrail:StopLogging action
iam:CreateUser          AccessDenied: ... because no session policy allows the iam:CreateUser action
```

The provider can still see the credentials (`sees_credentials: true`), but they only work for what the plan needs, and AWS refused them 9 seconds after asplanned revoked them. A malicious provider can still misuse the permissions the plan does need; see the [threat model](threat-model.md).

## An EKS platform

This plan has 39 resources: an EKS cluster and node group, a VPC with a NAT gateway, an ECR repository, and S3, SQS, Lambda, DynamoDB and SNS.

[![Terminal recording: asplanned limits 21 resources to exact ARNs and 18 by tag, Terraform creates all 39 resources, and the credentials are refused 7 seconds after they are revoked.](assets/demo/eks-apply.gif){ loading=lazy }](assets/demo/eks-apply.gif)

asplanned limited 21 resources to exact ARNs and 18 [by tag](tags.md). A few permissions for the node group can only be limited to the account and region, and asplanned lists them before the apply. The run took 11 minutes 24 seconds, mostly waiting for the EKS cluster.

Uploading a file to S3 afterwards shows that the platform works:

[![Terminal recording: a receipt goes from S3 through SQS and Lambda to DynamoDB in 3 seconds. The cluster, node group and add-on are active.](assets/demo/eks-check.gif){ loading=lazy }](assets/demo/eks-check.gif)

To try asplanned on your own plan, start with the [quickstart](quickstart.md).
