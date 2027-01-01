# Threat model

asplanned protects against **a malicious or compromised provider**: one that runs during your apply and tries to do something the plan didn't show. The provider only ever gets credentials limited to the plan.

This isn't theoretical. In September 2026, malicious look-alike providers were published to the public Terraform Registry. In December 2026, HashiCorp reported malicious activity in its CI systems and suspended HCP Terraform after unauthorised access.

## What it doesn't protect against

**A compromised CI runner.** An attacker who controls the runner can skip asplanned and use the runner's own credentials. Stopping that needs a separate broker, which is future work.

**A bad plan.** asplanned trusts the plan it's given. If the plan creates an administrator, so will the apply. Review plans as you do now.

**Reading data.** Reads stay broad, so a provider can read secrets in the resources it manages.

**This stack's own state,** when it's [in S3](state.md). Terraform saves it with the same credentials its providers get, so a provider can read it and overwrite it.

**What a planned IAM role or policy says.** IAM can limit *which* role a session writes, but not the contents of its policy. asplanned compares the contents with the plan after the apply and fails the run on a difference, but by then it has happened. A [permissions boundary](iam.md#permissions-boundary) caps what any planned role can do.

**Other resources of the same kind,** when a resource is limited to [actions only](limits.md). A plan with an EKS node group allows `ec2:RunInstances`, so a provider could start extra instances, though not with a role the plan doesn't name. [Limit by tag](tags.md) to close most of this.

**Terraform running as your own user on Linux.** With `--allow-same-user`, a provider can read asplanned's environment and stop asplanned before it revokes the credentials. [Use `--run-as`](run-as.md).

**The instance metadata service.** On an EC2 runner, a provider could ask it for the instance's credentials. [`run-as-setup.sh`](run-as.md) and the GitHub Action block it for the user Terraform runs as. Otherwise, block it for the job. asplanned warns when Terraform could reach it.

## When it can't be sure

asplanned stops before Terraform starts when it meets a resource type it doesn't know, or a security-sensitive resource whose ARN it can't work out. It never falls back to broader permissions without telling you.
