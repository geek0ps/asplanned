# State in S3

If Terraform keeps its state in S3, the apply reads and saves it with the same limited credentials. Tell asplanned where it is:

```toml title="asplanned.toml"
state = "s3://acme-terraform-state/network/prod.tfstate"
```

or pass `--state s3://acme-terraform-state/network/prod.tfstate`.

If you forget, asplanned stops before the apply and prints the lines to add.

## Settings

| Setting | When you need it |
|---|---|
| `state` | The bucket and the full key. For a workspace other than `default`, include its prefix: `s3://BUCKET/env:/WORKSPACE/KEY`. |
| `state-region` | The bucket is in another region than the one you apply to. |
| `state-lock-table` | The backend sets `dynamodb_table`. |
| `state-kms-key` | The state is encrypted with your own KMS key. Use the key's full ARN. |

Tested on AWS with a lock file and a lock table together. `state-kms-key` has unit tests only so far.

## What it allows

- `s3:ListBucket` on the bucket;
- read and write on that one state object;
- read, write and delete on its lock, `KEY.tflock`;
- with `state-lock-table`, this state's two items in the table, and no others;
- with `state-kms-key`, `kms:Decrypt` and `kms:GenerateDataKey` on that key, only through S3 and only for this bucket.

The apply role needs these permissions too. [`asplanned setup --state`](permissions.md#create-them-with-asplanned-setup) includes them.

`terraform plan` runs before asplanned, with your plan credentials. They need to read the state, and to write the lock unless you pass `-lock=false`.

!!! warning "Providers can reach this state too"
    Terraform and its providers share the limited credentials, so during an apply a malicious provider can read this stack's state, secrets included, and overwrite it. It can't delete it, or write to another stack's state. If the plan has S3 resources, it can also [read other objects](threat-model.md#what-it-doesnt-protect-against) the apply role can read. Turn on versioning for the bucket, so you can go back.

## Why you have to name it

Terraform records the backend in `.terraform/`, but providers run during `terraform plan` and may be able to change that file. If asplanned trusted it, a provider could get write access to another stack's state. So asplanned only compares the two, and stops if they differ.

## Other backends

- **HCP Terraform and HTTP backends** use their own token. [Name it in `--run-as-env`](run-as.md#what-terraform-gets).
- **An S3 backend with its own credentials**: set `state = "none"`.
- **An S3 backend with `assume_role`** isn't supported, because the limited credentials can't assume a role. Let the apply role reach the bucket, and remove `assume_role`.
