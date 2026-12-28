// Package collector aggregates emitted CloudTrail records between file reads
// and flushes them as alerts. With deduplication enabled (the default),
// records sharing an (account, eventSource, userName, eventName, errorCode)
// tuple collapse into one grouped alert with a count and a time window;
// disabled, every record alerts individually.
package collector

import (
	"fmt"
	"time"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/event"
)

// Entry is one emitted record with everything the sinks need. The grouping
// fields all come from the policy's results (see app.CheckPolicy).
type Entry struct {
	Record      map[string]any // the raw CloudTrail record
	Outputs     map[string]any // the policy's outputs projection
	AccountID   string         // the account_id output; part of the group key
	EventSource string         // the event_source output; part of the group key
	UserName    string         // preprocess.userName; part of the group key
	EventName   string         // preprocess.eventName; part of the group key
	ErrorCode   string         // the error_code output; part of the group key
	EventID     string         // the event_id output
	Time        time.Time      // the event_time output
	Source      event.Record   // the S3 object the record came from
}

// Output returns the named outputs field as text, "" when absent.
func (e *Entry) Output(name string) string { return Text(e.Outputs[name]) }

// Text renders a policy value as a string: strings as-is, nil as "", and
// anything else in fmt's default format.
func Text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

// Group is one alert: a single record, or several deduplicated ones.
type Group struct {
	Entry
	Count int
	// First and Last bound the group's event times. CloudTrail does not order
	// records within a file, so they are a running min and max.
	First time.Time
	Last  time.Time
	// Status is how a dedupe window handled the group; empty without one.
	Status string
	// Reported is how much of Count an earlier alert already reported.
	Reported int
}

// Group statuses under a dedupe window.
const (
	Sent       = "sent"
	Merged     = "merged"
	Updated    = "updated"
	Summary    = "summary"
	FailedOpen = "failed_open"
)

// key groups records. Account and source are part of it so the same session
// name acting in two accounts of an organization trail, or an eventName
// shared across services (TagResource), never collapse into one alert.
type key struct {
	accountID   string
	eventSource string
	userName    string
	eventName   string
	errorCode   string
	eventID     string // only set when deduplication is disabled
}

// Collector groups entries until Flush. Not safe for concurrent use; the
// Lambda handler is single-threaded per invocation.
type Collector struct {
	dedupe bool
	alert  func(*Group)
	groups map[key]*Group
	order  []key
}

// New returns a collector that hands each flushed group to alert.
func New(alert func(*Group), dedupe bool) *Collector {
	return &Collector{
		dedupe: dedupe,
		alert:  alert,
		groups: make(map[key]*Group),
	}
}

// Add records one emitted CloudTrail record.
func (c *Collector) Add(e Entry) {
	k := key{
		accountID:   e.AccountID,
		eventSource: e.EventSource,
		userName:    e.UserName,
		eventName:   e.EventName,
		errorCode:   e.ErrorCode,
	}
	if !c.dedupe {
		// A unique key per record disables grouping while keeping one code path.
		k.eventID = e.EventID
	}

	if g, ok := c.groups[k]; ok {
		g.Count++
		// A zero time (unparseable eventTime) never moves the window.
		if !e.Time.IsZero() {
			if g.First.IsZero() || e.Time.Before(g.First) {
				g.First = e.Time
			}
			if e.Time.After(g.Last) {
				g.Last = e.Time
			}
		}
		// The most recent record wins wholesale (record, outputs, event ID and
		// source file), so a group's fields always describe one record.
		g.Entry = e
		return
	}
	c.groups[k] = &Group{Entry: e, Count: 1, First: e.Time, Last: e.Time}
	c.order = append(c.order, k)
}

// Flush alerts every group in insertion order and resets the collector.
func (c *Collector) Flush() {
	for _, k := range c.order {
		c.alert(c.groups[k])
	}
	c.groups = make(map[key]*Group)
	c.order = nil
}
