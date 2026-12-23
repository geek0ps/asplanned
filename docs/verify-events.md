# Comparing with CloudTrail

The check after an apply sees how things ended up. It can't see something a provider did and then undid, such as adding a user to a group and removing them again. CloudTrail can.

```bash
asplanned exec --verify-events --role ... --plan plan.tfplan -- terraform apply plan.tfplan
```

After the run, asplanned reads every CloudTrail event the session made. It fails if a write succeeded with an action, or on a resource, that the plan doesn't account for. Refused attempts are printed as warnings.

It's off by default because it's slow: CloudTrail usually delivers within 5 minutes, and asplanned waits up to 15, plus 2 more for late events. If the events don't arrive, the run fails as unchecked.

The apply role needs `cloudtrail:LookupEvents`.

## What it can't see

- **Data events,** such as writes to S3 objects. CloudTrail's event history has management events only.
- **Tag limits.** It compares actions and resources, not policy conditions.
- **Other identities.** If the plan gives a role to a Lambda function, what that function does isn't part of this session.
