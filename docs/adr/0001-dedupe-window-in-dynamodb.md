# Dedupe windows live in DynamoDB with a scheduled flush

Dedupe across log files keeps each open dedupe window as a DynamoDB item, updated with atomic `ADD` counters. A flush that the Lambda runs every minute from an EventBridge schedule rule updates the windows and closes finished ones. Conditional writes decide which Lambda sends each message, so it stays correct with many concurrent containers, with old and new versions running together during a rollout, and with several deployments sharing one table. It is opt-in, and on-demand billing costs cents to a few dollars a month at post-filter volume.

The Slack App is the preferred notifier: the window stores the first message's reference, and the flush edits that message as the count grows, so a window is one message. Incoming webhooks stay supported as the fallback; they cannot edit, so a window with repeats posts a second message, its summary, when it closes. Both share the same table, window rules and flush.

## Considered Options

- **SQS + a notifier Lambda with concurrency 1, state in memory** (`plan-two-funnel.md`): rejected. A version rollout or container recycle loses the counts, and separate deployments cannot share them.
- **Webhook only**: rejected as the default. A burst always costs two messages, and the summary waits for the window to go quiet.
- **DynamoDB Streams on TTL expiry as the flush trigger**: rejected. TTL deletion can lag by hours, so final counts would be late.
