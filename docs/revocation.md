# Revoking credentials

Temporary AWS credentials normally work until they expire, even after the job that used them has finished. asplanned ends them when Terraform exits.

## How it works

AWS has no call to end a session. So asplanned scopes each session with temporary managed policies, and deletes them when the run is over. Without its policies, the session is refused everything.

asplanned doesn't take that on trust. Before the run it checks that a harmless call (`iam:ListAccountAliases`) works, and afterwards it waits until the same call is refused. In testing that took 6 to 13 seconds. The output shows how long it took:

```text
asplanned: deleted 1 temporary policies; the scoped credentials were refused 9s later
```

The check of IAM against the plan then runs with a separate read-only session. At the end, asplanned deletes the policies again in case something re-created one, and fails the run if it had to.

`--duration` is the upper limit if revoking fails. It's 15 minutes by default.

## If you cancel

On Ctrl-C or `SIGTERM`, Terraform gets 5 seconds to stop. asplanned then revokes the credentials whether or not it has. A second signal revokes them at once. On Azure, `exec` removes its role assignments in the same way.

If asplanned itself is killed with `SIGKILL`, it can't revoke anything, and the session lasts until it expires. The leftover policies under `/asplanned/` aren't attached to anything, so they grant nothing, and you can delete them.

## After an interrupted apply

Revoking can cut Terraform off before it has saved its state. If that happens:

1. Run `terraform plan` with read credentials, and compare it with what exists.
2. Import or delete anything the state is missing.
3. If the state is still locked, run `terraform force-unlock`.

## Large plans

An inline session policy holds 2,048 characters; a managed policy holds 6,144. asplanned splits bigger plans across up to 10 of them, which is the most AWS allows for a session.
