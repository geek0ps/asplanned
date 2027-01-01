# Before you use it in production

asplanned works the same in every environment. These steps help you find a gap before it matters.

1. **Preview your real plans.** Run `asplanned policy plan.tfplan` on a production plan. It changes nothing. If asplanned can't limit something safely, it says so here.
2. **Apply the same code somewhere else first,** if you can. A preview can't show every call a provider makes. If asplanned misses one, AWS denies it and the apply stops part way, as with any missing permission. Terraform saves what it has done, and you can plan and apply again.
3. **Keep another way to apply.** If asplanned blocks an urgent change, you need a role you can use without it. Keep it behind an approval.
4. **Give the apply role only what you need.** asplanned narrows each run, but the role is the limit for anyone who uses it without asplanned. See [permissions](permissions.md).
5. **Turn on bucket versioning** if your [state is in S3](state.md).
6. **Set `--duration`** if your applies take longer than 15 minutes.
7. **Pin the version,** in the action and in your install script. Read the [release notes](https://github.com/geek0ps/asplanned/releases) before you upgrade: flags may still change before v0.1.

Read the [threat model](threat-model.md) too, for what asplanned doesn't protect against.

## Azure

Azure support is a preview, with [fewer resource types](azure-types.md) and less testing.

## If something is missing

[Open an issue](https://github.com/geek0ps/asplanned/issues) with the resource type and what you were doing, or [contribute it](https://github.com/geek0ps/asplanned/blob/main/CONTRIBUTING.md). Issues from real plans are the quickest way for asplanned to cover more.
