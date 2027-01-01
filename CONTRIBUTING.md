# Contributing

## Ask for something that's missing

If a resource type, backend or CI system you need isn't supported, [open an issue](https://github.com/geek0ps/asplanned/issues) and say what you're trying to do. If you'd like to build it yourself, say so in the issue, so nobody does the same work twice. Small fixes can go straight to a pull request.

## Report a problem

The most useful report is a plan that asplanned refused, or an apply that got AccessDenied for something the plan includes. [Open an issue](https://github.com/geek0ps/asplanned/issues) with:

- the output of `asplanned version`
- the resource type, and whether it was being created, changed or destroyed
- the message from asplanned, or the denied action and resource from the AWS error
- whether you used `--tag`

Don't attach a whole plan or state file: they can contain secrets. Replace account IDs and names you don't want public.

For questions and ideas, use [Discussions](https://github.com/geek0ps/asplanned/discussions).

## Change the code

You need Go; the version is in [go.mod](go.mod). No cloud account is needed for the tests.

```bash
go vet ./...
go test ./...
```

Some tests compare against saved output. After a deliberate change, update it and read the diff before you commit:

```bash
# The permissions for real module plans
go test ./internal/awsmap -run TestModules -update

# The lists in docs/supported-types.md
go test ./cmd/asplanned -run TestDocsTypes -update-docs
```

A new command-line flag also needs an entry in [docs/cli.md](docs/cli.md); a test checks this.

| Directory | What it does |
|---|---|
| `internal/tfplan` | Reads the plan |
| `internal/awsmap`, `internal/azmap` | Turn planned changes into permissions |
| `internal/runner`, `internal/azrun` | Create the credentials, run Terraform and revoke them |
| `internal/verify` | Compares AWS with the plan after the apply |

For large changes, open an issue first.

### What a change must keep

- **Fail closed.** If asplanned can't work out what a resource needs, it stops with a clear message. It never falls back to broader permissions without telling the user.
- **Explain every wider permission.** If a change allows more than before, say in the pull request why it's needed and what it could be misused for. Add a test for what stays denied, as well as for what is now allowed.

### Test against a real account

The [coverage tests](https://geek0ps.github.io/asplanned/coverage/) apply, update and destroy real modules. They create resources in your account, so use one made for testing. This is optional: say in the pull request if you couldn't test a change this way.

## Change the docs

The pages are in [docs/](docs). To preview them:

```bash
pip install --require-hashes -r docs-requirements.txt
zensical serve
```

The published site also has the docs of earlier releases, built from their tags. `scripts/build-docs.py` builds all of them into `site/`.

## Licence

Contributions are accepted under the [Apache-2.0 licence](LICENSE).
