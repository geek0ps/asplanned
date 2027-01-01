# Permissions asplanned needs

Two identities are involved on AWS. With `--github-oidc` or `--web-identity-token-file`, they are the same one: put both sets of permissions on the apply role.

For Azure, see [the two Azure identities](azure.md#set-up-two-identities).

## Create them with `asplanned setup`

`asplanned setup` prints the Terraform for everything on this page:

=== "GitHub Actions"

    ```bash
    asplanned setup --github OWNER/REPO --region eu-west-1 > setup.tf
    ```

=== "Anything else"

    ```bash
    asplanned setup --principal arn:aws:iam::111122223333:role/ci --region eu-west-1 > setup.tf
    ```

It changes nothing itself. Read the file, and apply it once with your own admin credentials. Terraform asks for `apply_policy_arns`: the managed policies for the apply role, which are the most any apply may do. There's no default, because asplanned can't know what you need. [All the flags](cli.md#asplanned-setup).

With `--github`, the plan role gets AWS's `ReadOnlyAccess`, which can also read data such as S3 objects. Replace it with something narrower if that matters to you.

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
| [State in S3](state.md) | Read and write on the state object, read, write and delete on `KEY.tflock`, and `s3:ListBucket` on the bucket |
| `--verify-events` | `cloudtrail:LookupEvents` |
| `--tag`, with a plan that [creates a VPC and manages its defaults](tags.md#a-new-vpcs-default-resources) | `ec2:DescribeVpcs` |
| KMS keys | `kms:ListKeys`, `kms:DescribeKey`, `kms:ListResourceTags`, `kms:GetKeyPolicy` |
| CloudTrail trails | `cloudtrail:GetTrail`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` |
| GuardDuty | `guardduty:ListDetectors`, `guardduty:GetDetector` |
| AWS Config | `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`, `config:DescribeDeliveryChannels` |
| An OIDC provider for an EKS cluster | `eks:DescribeCluster` |

Its trust policy must allow the identity that runs asplanned, or [your CI's OIDC provider](github-actions.md#the-apply-role).
