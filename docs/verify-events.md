# Comparing with CloudTrail

The check after an apply sees how things ended up. It can't see something a provider did and then undid, such as adding a user to a group and removing them again. CloudTrail can.

```bash
asplanned exec --verify-events --role ... --plan plan.tfplan -- terraform apply plan.tfplan
```

After the run, asplanned reads every CloudTrail event the session made. It fails if a write succeeded with an action, or on a resource, that the plan doesn't account for. Refused attempts are printed as warnings.

A resource the policy doesn't name still passes if the plan identifies it: the `id`, `arn` or `name` of a planned resource of the same service and kind, or an ID, ARN or name one of its attributes refers to. The user a group membership adds is an example. Tags and other free text don't count.

It's off by default because it's slow: CloudTrail usually delivers within 5 minutes, and asplanned waits up to 15, plus 2 more for late events. It reads all of the session's events or fails. If the events don't arrive, the run fails as unchecked.

The apply role needs `cloudtrail:LookupEvents`.

## What it can't see

- **Data events,** such as writes to S3 objects. CloudTrail's event history has management events only.
- **Tag limits.** It compares actions and resources, not policy conditions.
- **Other identities.** If the plan gives a role to a Lambda function, what that function does isn't part of this session. Neither is what an AWS service does by itself.
