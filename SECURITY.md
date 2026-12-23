# Security policy

## Report a vulnerability

Please don't open a public issue. [Report it privately on GitHub](https://github.com/geek0ps/asplanned/security/advisories/new) instead.

Include the version (`asplanned version`), what you did, and what the run was able to do. Remove account IDs, credentials and state contents.

asplanned is maintained by one person. You can expect a first reply within a week. Once there's a fix, it goes into a new release, with an advisory that credits you unless you'd rather not be named.

## What counts

Reports like these are especially useful:

- Terraform or a provider does something the plan doesn't include and asplanned should have denied.
- asplanned grants more than it says it does.
- The credentials still work after asplanned reports them revoked.
- A provider gets asplanned's own credentials when `--run-as` is used.

The [threat model](https://geek0ps.github.io/asplanned/threat-model/) lists what asplanned doesn't protect against. If you think something on that list is worse than described, please report that too.

A plan that is refused, or an apply that is denied something it needs, is a bug: [open an issue](https://github.com/geek0ps/asplanned/issues).

## Supported versions

Only the latest release gets fixes. asplanned is in early development, so don't use it in production yet.
