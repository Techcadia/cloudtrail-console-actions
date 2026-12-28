# CloudTrail Console Actions

> **Upgrading from v0.x?** v2 is a drop-in replacement. Deploy the new artifact with the same Terraform module; no filter, policy or Slack configuration changes are needed. See the [CHANGELOG](./CHANGELOG.md) for the details.

_**Problem:**_ CloudTrail's signal-to-noise ratio is too noisy for a human to follow. This Lambda finds actionable (console-originated) events and alerts them to CloudWatch Logs and, optionally, Slack.

Filtering is driven by a declarative policy: the rules live in a YAML document ([schema](./policy.schema.json)), a default ruleset is baked into the binary, and you can override it without recompiling.

## How it works

Every CloudTrail log file delivered to S3 (directly, or via SNS/SQS notification) is streamed through the policy engine. For each record:

1. **preprocess**: working values are computed (e.g. the normalized event name, the human `userName`) and exposed to rules as `preprocess.*`.
2. **decide**: the record is **emitted unless** a `skip` rule applies (`match` and not `exclude`) **and** no `keep` rule matches. `keep` beats `skip`; skip rules combine as a union.
3. **outputs**: emitted records are projected to the log/Slack schema defined in the policy's `outputs:` section.

Emitted records are grouped (deduplicated) by `(account, eventSource, userName, eventName, errorCode)` and flushed as one notification with a count and time window. Deduplication can be disabled (see below), or extended across log files with a [dedupe window](#dedupe-windows).

<img src="docs/assets/flow-diagram-2021-05-14.png" alt="flow-diagram-2021-05-14" width="50%" height="50%" />

## Installation

Every tagged release on [GitHub Releases](https://github.com/Techcadia/cloudtrail-console-actions/releases) has prebuilt `function_arm64.zip` and `function_amd64.zip` artifacts with a `sha256sums.txt`.

To build from source you need Go 1.27+. The Makefile builds a `provided.al2023`-compatible `bootstrap` binary (default `ARCH=arm64`; use `make zip ARCH=amd64` for x86_64):

```shell
git clone git@github.com:Techcadia/cloudtrail-console-actions.git
cd cloudtrail-console-actions
make zip
```

This outputs `dist/function_arm64.zip` plus a `sha256sums.txt`. Point the Terraform [S3 example](./terraform/example-com_s3) or [SNS example](./terraform/example-com_sns) at it.

## Configuration

Flags beat environment variables beat defaults:

| Flag | Env | Default | Purpose |
| --- | --- | --- | --- |
| `--config-file` | `CCA_POLICY_FILE` | embedded policy | Path to a FilterPolicy YAML overriding the embedded default ruleset |
| `--dedupe` | `CCA_DEDUPE` | `true` | Group identical `(account, source, user, event, error)` records into one `Nx` notification; `false` alerts per record |
| `--dedupe-table` | `CCA_DEDUPE_TABLE` | unset | DynamoDB table enabling [dedupe windows](#dedupe-windows) across log files |
| `--dedupe-window` | `CCA_DEDUPE_WINDOW` | `1h` | Maximum length of a dedupe window |
| `--dedupe-quiet` | `CCA_DEDUPE_QUIET` | `10m` | Close a dedupe window after this long without new events |
| `--log-level` | `LOG_LEVEL` | `info` | `debug` explains every rule decision per record |
| `--validate-only` | | | Parse + compile the policy, report, exit |
| `--dump-default-policy` | | | Print the embedded policy to stdout (a starting point for overrides) |

Slack delivery:

* `SLACK_BOT_TOKEN`: (Optional, preferred) Slack App bot token. Needs the `chat:write` scope and the bot invited to `SLACK_CHANNEL`. With a [dedupe window](#dedupe-windows) it edits one message as the count grows. Takes precedence over `SLACK_WEBHOOK`.
* `SLACK_WEBHOOK`: (Optional) incoming webhook URL, the fallback when no bot token is set. Unset both for logs only.
* `SLACK_CHANNEL`: channel to post to; required with `SLACK_BOT_TOKEN`, optional for a webhook.
* `SLACK_NAME`: (Optional) default display name for the account.
* `SLACK_NAME_${AWS_ACCOUNT_NUMBER}`: (Optional) per-account display name, keyed on the recipient account (`account_id` output). Emojis like `:maple_leaf:` work.

## Dedupe windows

By default dedupe covers one invocation, so an actor repeating an action across many log files (the S3 Console deleting objects, say) alerts once per file. A dedupe window extends the grouping across files:

1. The first group for an alert key posts to Slack immediately.
2. Later groups with the same key merge into the window's count without posting.
3. The count reaches Slack depending on how it is connected:
   * **Slack App** (`SLACK_BOT_TOKEN`): the first message is edited in place every minute while the count grows, and once more when the window closes. One message per window.
   * **Webhook** (`SLACK_WEBHOOK`): webhooks cannot edit, so when the window closes one summary posts the total, e.g. `401x *DeleteObject* (+400 since first alert)`.

A window closes after `quiet` without new events or `window` after it opened, whichever comes first; the next occurrence then starts a new message, which notifies again. A key seen only once sends nothing more.

Windows live in an on-demand DynamoDB table, updated and closed by a one-minute schedule. Counts are atomic and every message is claimed with a conditional write, so many concurrent invocations, versions mid-rollout and deployments sharing a table never double-send. Enable it in Terraform:

```hcl
dedupe_window = {
  window        = "1h"  # maximum window length
  quiet         = "10m" # close after this long without events
  # table_name  = "shared-dedupe" # share an existing table between deployments
  # alarm_actions = [aws_sns_topic.ops.arn]
}
```

Deployments sharing a table share windows only when they post with the same bot token or webhook and channel. If DynamoDB is unavailable the alert is sent anyway and its `Event` line is tagged `dedupe: failed_open`; with `logs.create = true` the module alarms on that. Every group is still logged, tagged `dedupe: sent|merged|updated|summary`, so `filter dedupe != "merged"` reproduces what Slack received. Turning the window off or rolling back drops the final counts of windows still open.

Known limits:

* `updated` and `summary` lines carry the window's running total, so to count events sum only the per-file lines: `filter dedupe in ["sent", "merged", "failed_open"] | stats sum(count)`.
* A window's time range uses its first group's start and its latest group's end, so a log file that arrives late can show a slightly narrower range.
* A retried invocation (Lambda timeout, duplicate S3 or SNS delivery) adds its file's events to the window again, so counts can run high, never low.
* If a final count cannot be delivered, it is logged at ERROR as `final count of a dedupe window not delivered` with the count.

## Writing a policy

Start from the embedded ruleset. From a checkout (the released `bootstrap` is a Linux binary, so run it from source on other platforms):

```shell
go run ./cmd/lambda --dump-default-policy > policy.yaml
# edit...
go run ./cmd/lambda --config-file policy.yaml --validate-only
```

Deploy it by passing the YAML to the Terraform module, which ships it to the Lambda as a layer and points `CCA_POLICY_FILE` at it:

```hcl
module "default" {
  source = "../modules/cloudtrailconsole/s3"
  # ...
  policy = file("${path.module}/policy.yaml")
}
```

Leave `policy` unset to use the embedded default.

A policy has four sections (see [policy.schema.json](./policy.schema.json) and the inline documentation in the [default policy](./internal/policy/default.yaml)):

```yaml
apiVersion: cca/v1
kind: FilterPolicy

preprocess:            # working values, addressed as preprocess.*
  eventName:
    - when:
        all:
          - { key: "{{ eventSource }}", operator: Equals, value: billingconsole.amazonaws.com }
      value: "{{ trimPrefix(eventName, 'AWSPaymentPortalService.') }}"
    - value: "{{ eventName }}"

keep:                  # global vetoes: an applicable keep forces EMIT
  - name: always-surface-security-writes
    match:
      any:
        - { key: "{{ preprocess.eventName }}", operator: AnyIn, value: [DeleteTrail, StopLogging] }

filters:               # skip rules: any applicable rule drops the record
  - name: drop-non-console-user-agent
    action: skip
    match:
      all:
        - { key: "{{ userAgent || '' }}", operator: NotEquals, value: "" }
    exclude:           # carve-out: matched records that also match this stay
      any:
        - { key: "{{ userAgent }}", operator: AnyIn, value: ["Mozilla/*", console.amazonaws.com] }

outputs:               # projection of emitted records to the log/Slack schema
  event_name: "{{ eventName }}"
  user_name:  "{{ preprocess.userName }}"
```

**Expressions** are `{{ ... }}` templates: dotted paths into the record (`"quoted"` names for fields like `requestParameters."x-amz-acl"`), `[n]` indexing, `|| ''` fallback for optional fields, and the functions `trimPrefix(s, prefix)`, `contains(s, substr)`, `split(s, sep)` and `keys(obj)`. This is a small custom language, **not JMESPath**. An unresolvable path evaluates to `null` (falsy) rather than erroring, so a typo reads as an always-false rule. See [docs/policy-language.md](./docs/policy-language.md) for the full grammar and falsy semantics.

**Operators:**

* `Equals` / `NotEquals`: exact, no wildcards
* `AnyIn` / `AllIn` / `AnyNotIn` / `AllNotIn`: set membership; values may use `*` and `?` (`Foo*` prefix, `*Foo` suffix, `*Foo*` contains)
* `GreaterThan(OrEquals)` / `LessThan(OrEquals)`: numeric
* `Matches` / `NotMatches`: RE2 regex list, any-of

Quote account IDs and other zero-padded values (`"012345670123"`); the loader rejects unquoted ones because YAML would read them as numbers.

**Outputs contract:** every `outputs:` field lands on the `Event` log line. Alerts are grouped by `preprocess.eventName`, `preprocess.userName` and the `account_id`, `event_source` and `error_code` outputs, and timed and linked by `event_time` and `event_id`, so every policy must define those; `--validate-only` reports any that are missing. The Slack notifier also reads `user_name` and `aws_region`; override any of them to change what notifications show. Its headline event name is `preprocess.eventName`, not the `event_name` output.

**Editor support:** the default policy starts with a `yaml-language-server` comment pointing at [policy.schema.json](./policy.schema.json), so editors with a YAML language server (the VS Code and JetBrains YAML plugins) autocomplete and check a policy dumped from it.

## Observability

CloudWatch search terms:

```
fields @timestamp, @message
| sort @timestamp desc
| filter msg == "Event"
```

Example `Event` line:

```json
{
  "time": "2026-07-07T19:18:19Z",
  "level": "INFO",
  "msg": "Event",
  "account_id": "123456789012",
  "aws_region": "us-east-1",
  "count": 1,
  "event_id": "ec20d295-2332-4871-9a0c-0f3193119eb6",
  "event_name": "PutUserPolicy",
  "event_source": "iam.amazonaws.com",
  "event_time": "2026-07-07T19:03:40Z",
  "principal": "AIDA123456789EXAMPLE:john.doe@example.com",
  "user_agent": "Mozilla/5.0 ...",
  "user_name": "john.doe@example.com",
  "s3_uri": "s3://my-trail-bucket/AWSLogs/.../x.json.gz"
}
```

With `LOG_LEVEL=debug`, every record additionally logs its decision with a full rule trace: which rule dropped it, why each other rule did not match (down to the first failing condition and the value it saw), and any keep veto:

```json
{
  "level": "DEBUG",
  "msg": "record dropped",
  "event_name": "GetObject",
  "dropped_by": "drop-read-prefixes-title",
  "trace": [
    "skip rule \"drop-aws-internal-invoked\" did not match: condition [{{ userIdentity.invokedBy || '' }} Equals AWS Internal] not satisfied (got \"\")",
    "skip rule \"drop-read-prefixes-title\" matched: [{{ preprocess.eventName }} Matches [^[Gg]et ^[Ll]ist ^[Vv]iew]] (got \"GetObject\")",
    "decision: DROP by rule \"drop-read-prefixes-title\""
  ]
}
```

## Default policy

The embedded [default policy](./internal/policy/default.yaml) keeps console and sign-in activity and drops read-only calls, service-to-service traffic and known noise. CloudTrail digest, Config and Insights files are ignored.

It also ships an **opt-in `keep` rule**, commented out, that alerts on writes disabling logging or detection (CloudTrail trails and event selectors, GuardDuty, Security Hub, AWS Config, VPC flow logs) and `PutUserPolicy` whatever tool made the call, CLI and Terraform included. It is off by default because it covers every account the trail does, so pipelines that manage those services will alert on each change. To enable it, dump the default policy, uncomment the block between the `opt-in keep` markers and deploy it as a [custom policy](#writing-a-policy).

A golden test runs ~715k records through the policy and a reference implementation of the v0.4.0 rules and requires identical decisions. The one intended difference: CloudShell lifecycle names such as `CreateEnvironment` are dropped only from CloudShell, where v0 dropped them from every service.

## Cost

This Lambda streams and filters in microseconds per record; the dominant cost is invocation volume. In an organization with 15 accounts and ~100 console users we see ~100 executions/minute at ~200ms average, roughly $8/month in `us-west-2`. Size memory at 256 to 512 MB to avoid timeouts (see below).

## Tips and Troubleshooting

### Processing Events

Depending on the size of your AWS organization you may receive a LOT of CloudTrail files. The examples in this repository set `reserved_concurrent_executions = 10`; check the Lambda's Throttling metrics and raise it if needed.

![](./docs/assets/lambda-throttle-2022-02-06.png?raw=true)

### Timeouts

The Terraform module defaults the Lambda timeout to 15 seconds and memory to 256 MB. If executions hit the timeout, raise memory to 512, since CPU scales with memory.

![](./docs/assets/lambda-timeout-2022-02-06.png?raw=true)

## License

[MIT](./LICENSE)
