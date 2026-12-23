# Permissions asplanned needs

Two identities are involved on AWS. With `--github-oidc` or `--web-identity-token-file`, they are the same one: put both sets of permissions on the apply role.

For Azure, see [the two Azure identities](azure.md#set-up-two-identities).

## The identity that runs asplanned

This is you, or the role your CI job starts with. It creates and deletes the [temporary session policies](revocation.md), and assumes the apply role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:CreatePolicy", "iam:TagPolicy", "iam:DeletePolicy"],
      "Resource": "arn:aws:iam::111122223333:policy/asplanned/*"
    },
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::111122223333:role/apply"
    }
  ]
}
```

With OIDC, you don't need the second statement.

## The apply role

The apply role needs whatever your applies may need. asplanned narrows every session to the plan, so this role is the upper limit.

It also needs these reads for asplanned's own checks:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["iam:Get*", "iam:List*"],
    "Resource": "*"
  }]
}
```

`iam:List*` includes `iam:ListAccountAliases`, which `exec` uses to confirm the credentials are revoked. Without it, `exec` stops before the apply.

Add these if your plans use them:

| If you use | Add |
|---|---|
| `--verify-events` | `cloudtrail:LookupEvents` |
| `--tag`, with a plan that [creates a VPC and manages its defaults](tags.md#a-new-vpcs-default-resources) | `ec2:DescribeVpcs` |
| KMS keys | `kms:ListKeys`, `kms:DescribeKey`, `kms:ListResourceTags`, `kms:GetKeyPolicy` |
| CloudTrail trails | `cloudtrail:GetTrail`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` |
| GuardDuty | `guardduty:ListDetectors`, `guardduty:GetDetector` |
| AWS Config | `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`, `config:DescribeDeliveryChannels` |
| An OIDC provider for an EKS cluster | `eks:DescribeCluster` |

Its trust policy must allow the identity that runs asplanned, or [your CI's OIDC provider](github-actions.md#the-apply-role).
