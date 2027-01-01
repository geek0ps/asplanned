---
title: Overview
hide: [toc]
---

# Terraform applies exactly as planned

<p class="ap-lead" markdown>
asplanned limits the credentials `terraform apply` runs with to the changes in the plan you reviewed. If a provider tries anything else, the cloud refuses it.
</p>

<div class="ap-actions" markdown>
[Quickstart](quickstart.md){ .md-button .md-button--primary }
[Use it in GitHub Actions](github-actions.md){ .md-button }
[Watch the demo](demo.md){ .md-button }
</div>

<div class="ap-run">
<div>
<h3>The plan you reviewed</h3>
<ul>
<li><code class="add">+ aws_s3_bucket.reports</code></li>
<li><code class="add">+ aws_sqs_queue.jobs</code></li>
</ul>
</div>
<div>
<h3>What the apply can do</h3>
<ul>
<li class="call"><code>s3:CreateBucket acme-reports</code> <span class="ok">allowed</span></li>
<li class="call"><code>sqs:CreateQueue report-jobs</code> <span class="ok">allowed</span></li>
<li class="call"><code>s3:DeleteBucket customer-data</code> <span class="no">AccessDenied</span></li>
<li class="call"><code>iam:CreateUser backdoor</code> <span class="no">AccessDenied</span></li>
<li class="call"><code>cloudtrail:StopLogging</code> <span class="no">AccessDenied</span></li>
</ul>
</div>
</div>

Works with Terraform and OpenTofu, on AWS and, in preview, Azure. You don't change your Terraform code or your providers: you put `asplanned exec` in front of the apply.

!!! note "Beta"
    asplanned is in beta on AWS and a preview on Azure. Try it on a test or staging account first, and [tell us what doesn't work](https://github.com/geek0ps/asplanned/issues). Flags and output may still change before v0.1.

## Why

Most pipelines apply with `AdministratorAccess` or something close to it, because nobody knows exactly which API calls a provider makes. Every provider then runs with the most powerful identity in the account, and providers are programs downloaded from a registry. A malicious or compromised one could create an IAM user or turn off CloudTrail, and the plan you reviewed would never have mentioned it.

The plan already says what should change. asplanned turns it into the permissions for that one run.

## What it does

- **Limits writes to the plan.** Exact ARNs where they can be known, otherwise [your tag or the resource type](limits.md). Reads stay broad, because applies need them.
- **Revokes the credentials** [when Terraform exits](revocation.md), so nothing left running can use them.
- **Runs Terraform as [another OS user](run-as.md)** on Linux, so a provider can't read asplanned's own credentials.
- **Checks IAM afterwards** and [fails the run](iam.md) if roles or policies differ from the plan.
- **Stops when it isn't sure.** A resource type it doesn't know ends the run before Terraform starts.

It isn't a complete defence. The [threat model](threat-model.md) says what it doesn't protect against.
