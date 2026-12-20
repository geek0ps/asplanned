# IAM users and groups, OIDC providers, KMS and audit logging

These types can change who has access or whether actions are logged. asplanned used to refuse them; it now limits them exactly and checks them after the apply.

## New exact types

| Type | How it is limited |
|---|---|
| `aws_iam_openid_connect_provider` | The provider's exact ARN, from `url`. An update gets only the actions for what it changes (adding or removing client IDs, the thumbprints). For an EKS cluster in the same plan (`url = aws_eks_cluster.x.identity[0].oidc[0].issuer`): only EKS issuers in this Region; after the apply the new provider must be the cluster's issuer. |
| `aws_iam_service_linked_role` | `iam:CreateServiceLinkedRole` only for the named service (`iam:AWSServiceName`). |
| `aws_iam_user`, `aws_iam_group` | The exact user or group ARN. With `--boundary`, a user must set `permissions_boundary` to it. A new user's tags are limited to the planned tags, and compared after the apply. |
| `aws_iam_user_policy`, `aws_iam_group_policy` | The exact user or group. The document is compared after the apply. A document that isn't known at plan time is refused unless the plan creates the user or group. |
| `aws_iam_user_policy_attachment`, `aws_iam_group_policy_attachment` | The exact user or group, and only the planned policy (`iam:PolicyARN`). |
| `aws_iam_user_group_membership`, `aws_iam_group_membership` | The exact groups, and only adding or removing as the plan does. IAM can't limit which user is added, so members are compared after the apply. |
| `aws_kms_key` | Updating and deleting: the exact key. Creating fails closed; see "KMS keys" below. |
| `aws_kms_alias` | The exact alias and the exact key, which must be known at plan time (a fixed key ID or ARN in this account and Region). The alias's target is checked after the apply. |
| `aws_cloudtrail`, `aws_guardduty_detector`, `aws_config_configuration_recorder`, `aws_config_configuration_recorder_status`, `aws_config_delivery_channel` | The exact trail or recorder. A detector or delivery channel has one per account and Region, so it is limited to that one. An update gets only the actions for the settings it changes (a plan that only changes tags gets no `UpdateTrail`). Settings are compared after the apply. |

For an IAM user, group or role that is named without a path, asplanned allows `KIND/NAME` and `KIND/*/NAME`. Names are unique in an account whatever the path, so these match exactly one entity.

Tag changes are limited to the exact tags the plan adds or removes, because tags can give access through tag-based policies.

## KMS keys

Updating a key grants only the actions for what the plan changes, on the key's ARN. `kms:PutKeyPolicy` requires the lockout safety check (`kms:BypassPolicyLockoutSafetyCheck` false). After the apply, the key policy is compared with the plan, and a restore command with the planned policy is written if it differs.

Creating a key fails closed. A new key's ID is random. KMS needs `kms:TagResource` and `kms:PutKeyPolicy` on the new key while creating it, and IAM can only tell the new key from existing ones by its tags. An existing key may already have the same tags (from `default_tags`) or be given them during the apply, and then its policy could be replaced. Create keys with a broader role, then manage them with asplanned.

All other `aws_kms_*` types fail closed. KMS writes are never granted on any key for other resources (previously `kms:*` writes from pike data were allowed on any key). A resource that uses a customer managed key (`kms_key_id` and similar) and needs KMS writes is refused before the apply, rather than failing part way. Apply those resources with a broader role for now.

## Turning off audit logging: `--allow-audit-off ADDRESS[,ADDRESS]`

These plans are refused unless every such resource is named in `--allow-audit-off`:

- deleting a trail, a detector, the Config recorder or the delivery channel;
- stopping a trail (`enable_logging = false`);
- turning off multi-Region or global service events;
- stopping management-event logging;
- turning a detector off, or turning off one of its data sources (S3 logs, EKS audit logs, malware protection);
- stopping the Config recorder, or changing what it records (`recording_group`, `recording_mode`).

If any of these settings isn't known at plan time, the plan is refused.

The actions that stop logging are only granted then. Example:

    asplanned exec ... --allow-audit-off aws_cloudtrail.main -- terraform apply plan.tfplan

## After the apply

As well as roles, asplanned now compares these with the plan and with a snapshot it takes before the apply:

- **Users the plan creates:** must have only the planned inline policies, attachments, groups and tags, and no credentials (access keys, console password, SSH keys, signing certificates, service credentials, MFA devices).
- **Existing users and groups:** may only gain what the plan adds, and their other inline policies must be unchanged. A renamed user or group is compared with what it had under its old name.
- **OIDC providers:** none may appear that the plan doesn't create, and the planned client IDs and thumbprints must match.
- **KMS keys:** the key policy of each updated key, and each alias's target.
- **Trails, the detector and Config:**
  - bucket, prefix, KMS key, log group and role, SNS topic, multi-Region, global events, log validation, logging on or off, and management events;
  - the detector's data sources; a GuardDuty feature that was on before the apply must still be on unless the plan turns it off;
  - what the Config recorder records.
- **Settings not known at plan time** (for example `kms_key_id = aws_kms_key.trail.arn`): an ARN must be in this account and Region, and logging must be on.

The snapshot and the check use a read-only session of their own, assumed from the same role before the apply and again after it. The session that runs Terraform can't change them, and its expiry doesn't stop the check.

The scoped credentials are revoked as soon as Terraform exits, before the check runs, and `--duration` defaults to 15 minutes. Something done with the credentials and undone before the check isn't seen by the check; `--verify-events` compares the session's CloudTrail events with the plan to catch that.

When the check finds unplanned changes it can undo, it writes `asplanned-restore-XXXX/restore.sh` in the current directory. The script has the commands to undo them (delete an access key, remove a user from a group, put back an inline or key policy), and the files hold the documents from before the apply. Read it before running it.

### `--allow-unchecked`

An inline policy, or a new user's or group's policy, that isn't known at plan time can't be compared after the apply. The check now fails in that case, rather than warning. Pass `--allow-unchecked` to `exec` to warn instead.

`asplanned policy` warns when the plan has any of these types. The policy it prints relies on the check that only `exec` runs.

`iam:CreateAccessKey`, `iam:CreateLoginProfile` and `sts:*` writes are never granted. `aws_iam_access_key`, `aws_iam_user_login_profile` and other credential types still fail closed.
