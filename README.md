# asplanned

**Terraform applies exactly as planned.**

asplanned limits the credentials used for `terraform apply` (or `tofu apply`) to the changes in the reviewed plan, on AWS and (in preview) Azure. Anything the plan didn't mention gets AccessDenied, even if a provider tries it.

**[Documentation](https://geek0ps.github.io/asplanned/)** · [Quickstart](https://geek0ps.github.io/asplanned/quickstart/) · [GitHub Actions](https://geek0ps.github.io/asplanned/github-actions/) · [Threat model](https://geek0ps.github.io/asplanned/threat-model/)

> **Status: beta on AWS, preview on Azure.** You can use it in any AWS environment, including production. A CI run applies, updates and destroys 12 `terraform-aws-modules` modules on real AWS. Flags and output may still change before v0.1, planned for January 2027, so pin the version you use.
>
> Missing something you need? [Open an issue](https://github.com/geek0ps/asplanned/issues) or [contribute it](CONTRIBUTING.md).

[![Terminal recording: a malicious provider runs under asplanned. Terraform creates the SNS topic in the plan, and AWS denies the provider's attempts to create an IAM user and stop CloudTrail.](docs/assets/demo/with-asplanned.gif)](https://geek0ps.github.io/asplanned/demo/)

*A malicious provider, written for this demo, tries to create an IAM user and stop CloudTrail while it creates the one SNS topic in the plan. AWS denies both. [See the same run without asplanned](https://geek0ps.github.io/asplanned/demo/#without-asplanned).*

## Why

Most Terraform pipelines apply with `AdministratorAccess` or something close to it, because nobody knows exactly which API calls a provider makes. Every provider then runs with the most powerful identity in the account, and providers are programs downloaded from a registry. A malicious or compromised one can create an IAM user or turn off CloudTrail, and the plan you reviewed never mentioned it.

The plan already says what should change. asplanned turns it into the permissions for that one run.

## Install

```bash
brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
brew trust --formula geek0ps/asplanned/asplanned   # Homebrew 7 asks you to trust third-party formulas
brew install asplanned
```

Or with Go:

```bash
go install github.com/geek0ps/asplanned/cmd/asplanned@latest
```

There are also [signed binaries and a GitHub Action](https://geek0ps.github.io/asplanned/install/).

## Try it

```bash
terraform plan -out=plan.tfplan

# See the permissions the plan needs. This changes nothing.
asplanned policy plan.tfplan

# Print the Terraform for an apply role. Apply it once.
asplanned setup --principal arn:aws:iam::111122223333:role/admin --region eu-west-1

# Apply with credentials limited to the plan
asplanned apply --role arn:aws:iam::111122223333:role/asplanned-apply --region eu-west-1 plan.tfplan
```

The role, the region and [where your state is](https://geek0ps.github.io/asplanned/state/) can go in [`asplanned.toml`](https://geek0ps.github.io/asplanned/settings/). In GitHub Actions, [one step](https://geek0ps.github.io/asplanned/github-actions/) plans and applies.

On Linux, `apply` also needs [`--run-as USER`](https://geek0ps.github.io/asplanned/run-as/), which runs Terraform as a separate OS user, or `--allow-same-user`. The role needs [a few permissions](https://geek0ps.github.io/asplanned/permissions/) for asplanned itself.

## How it works

1. asplanned reads the saved plan and works out the API actions and resources each change needs.
2. It assumes your apply role with session policies that allow only those writes, plus reads.
3. It runs Terraform with only those credentials.
4. When Terraform exits, it [revokes the credentials](https://geek0ps.github.io/asplanned/revocation/) and checks IAM against the plan.

It works with about 1,560 AWS resource types. About 100 are always limited to exact ARNs, and the rest [as tightly as the plan and AWS allow](https://geek0ps.github.io/asplanned/limits/). A type it doesn't know stops the run.

It protects against a malicious or compromised provider. It doesn't protect against a compromised CI runner or a bad plan, and reads stay broad: see the [threat model](https://geek0ps.github.io/asplanned/threat-model/).

## Contributing

If a resource type or feature you need isn't supported, a plan is refused, or an apply gets AccessDenied for something the plan includes, please [open an issue](https://github.com/geek0ps/asplanned/issues). Pull requests are welcome too.

To change the code or the docs, see [CONTRIBUTING.md](CONTRIBUTING.md). Questions and ideas are welcome in [Discussions](https://github.com/geek0ps/asplanned/discussions).

## Credits

The actions-only tier uses resource mappings from [pike](https://github.com/JamesWoolfenden/pike) by James Woolfenden (Apache-2.0). See [`third_party/pike`](third_party/pike) for the version and changes. asplanned adds a few fixes of its own on top (in `internal/awsmap/pike.go`), found by testing real applies.

The tag tier uses AWS's [Service Authorization Reference](https://servicereference.us-east-1.amazonaws.com/) (which actions support which resources and condition keys), converted by `tools/gensar`.

## Licence

Apache-2.0
