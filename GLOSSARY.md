# CloudTrail Console Actions

Watches CloudTrail for manual (console and other human-driven) actions and alerts on them, so changes made outside infrastructure-as-code are seen.

## Language

### Alerting

**Alert key**:
The tuple (account, event source, user name, event name, error code) that decides whether two records describe the same activity.
_Avoid_: dedupe key, group key

**Group**:
The records sharing one alert key, reported as a single alert with a count and a time span.
_Avoid_: batch, bucket

**Dedupe**:
Merging records that share an alert key into one group instead of alerting on each record.
_Avoid_: throttle, suppression, rate limit

**Summary**:
The final count of a dedupe window, reported when the window closes.
_Avoid_: digest, rollup

**Dedupe window**:
The span during which repeats of an alert key merge into one group across log files; it closes when the key goes quiet or reaches its maximum length, and then its summary is sent.
_Avoid_: TTL, throttle window, bucket
