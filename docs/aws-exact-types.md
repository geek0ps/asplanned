# Exact AWS types added in v0.1.0-alpha.4

These 41 types are limited to exact ARNs, in addition to the earlier hand-mapped [types](supported-types.md). Notes on each:

- **S3 bucket settings:** replication (and passing only its role to S3), transfer acceleration, Object Lock, Intelligent-Tiering, inventory, analytics and metrics configurations; `aws_s3_bucket_object` (the old name of `aws_s3_object`).
- **Databases:** RDS DB subnet, parameter, cluster parameter and option groups; ElastiCache subnet and parameter groups; Redshift subnet and parameter groups. Names from `name_prefix` are matched as the prefix plus the 26 characters Terraform adds, which also matches other stacks' groups made from the same prefix: don't share a prefix between stacks.
- **Route 53 records:** limited to the hosted zone, and with Route 53's condition keys to the record's exact name and type and to the change it makes (CREATE for a new record, so it can't overwrite one unless `allow_overwrite` is set; DELETE for a deleted one), so a provider can't change the zone's other records, such as its NS records. The zone's id must be known at plan time (an existing zone), and its name must be in the plan (the zone as a resource or a data source) unless the record's name is fully qualified with a trailing dot; otherwise asplanned stops. Weighted and latency records that share a name and type can't be told apart.
- **Lambda:** aliases, async invoke configs, function URLs (also limited to the planned `authorization_type`, so a provider can't make the function public), recursion configs, provisioned concurrency, and layer versions. AWS checks alias changes on the function, so a plan that updates one alias of a function can update its other aliases too.
- **Secrets Manager:** secret versions, resource policies, and rotation (invoking only the rotation function). Reading a value back is allowed only for the version being changed (`secretsmanager:VersionId`), or, for a new version, only on a secret created in the same plan, which has no older values. Adding a version to an existing secret therefore can't read it back; if the provider needs to, the apply fails rather than exposing the secret's current value.
- **CloudWatch and EventBridge:** log streams, subscription filters (passing only their role to Logs; a Lambda destination in the same account isn't limited, as AWS checks the function's own resource policy instead), dashboards, event buses, archives, schedule groups and schedules (passing only the target's role to Scheduler). A KMS key used by an event bus, archive or schedule must be given as a key ARN, and is usable only through that service.
- **SNS and SQS:** subscriptions, limited with SNS's condition keys to the planned protocol and endpoint, so a provider can't send the topic's messages anywhere else. Updating a subscription can only be limited to its topic, so it can change any subscription of that topic (for example its filter or dead-letter queue). SQS redrive and redrive-allow policies: these use `sqs:SetQueueAttributes`, which also sets the queue's access policy, so a redrive change can change who can use that queue, as an `aws_sqs_queue_policy` change can.
- **ECS services:** limited to the service, and with ECS's condition keys to the planned task definition (any revision of its family when it's registered in the same plan) and `enable_execute_command`, so a provider can't run the service with another task definition and its role.
- **Others:** DynamoDB resource policies, ECS cluster capacity providers, EC2 key pairs and placement groups.

Values that would act as wildcards or policy variables in an ARN (`*`, `?`, `${`) are refused. S3 object keys are escaped instead.

Tested with Terraform 1.9 and AWS provider 6.74 in three stacks: created, updated and destroyed through `exec`. In the same runs, 22 unplanned changes were refused with the plan's credentials. They included:

- subscribing an email address or another queue to the planned topic;
- creating a public (`NONE`) URL for the planned function;
- changing other records, the NS record, or another type in the planned hosted zone;
- creating another key pair, ECS service or DB subnet group;
- reading another secret.

Not exact (still by tag or actions only), because AWS can't limit them to one resource: CloudWatch composite alarms (`PutCompositeAlarm` is checked on `alarm:*`), CloudFront functions and ECR pull-through cache rules (create takes no resource), MemoryDB groups (same), EventBridge bus permissions, ECS task definitions (deregistering takes no resource), and types whose ARN has an ID AWS chooses (VPC resources, load balancers, target groups, Auto Scaling groups, launch templates, ACM certificates, hosted zones, EFS, API Gateway).
