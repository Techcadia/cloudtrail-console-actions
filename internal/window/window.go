// Package window extends dedupe across invocations. Groups sharing an alert
// key merge into one dedupe window held in a Store: the window's first group
// alerts at once and later ones are merged. A notifier that can edit keeps
// that alert's count current; one that cannot gets a summary when the window
// closes after going quiet or reaching its maximum length.
package window

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/collector"
)

// ErrClosed reports a window that has closed but not been flushed yet.
var ErrClosed = errors.New("dedupe window closed")

// Cutoffs decide whether a window is closed: its last arrival is at or before
// Quiet, or it opened at or before Max.
type Cutoffs struct{ Quiet, Max time.Time }

// Occurrence is one group merged into a window.
type Occurrence struct {
	Scope   string
	N       int
	First   time.Time
	Group   []byte
	Now     time.Time
	Expires time.Time
}

// Window is a stored window. Reported is the count its alert last showed and
// Ref the notifier's reference to that alert, empty if it cannot be edited.
type Window struct {
	Key             string
	Scope           string
	Count, Reported int
	Opened, Seen    time.Time
	First           time.Time
	Group           []byte
	Ref             string
}

func (w *Window) closed(c Cutoffs) bool {
	return !w.Seen.After(c.Quiet) || !w.Opened.After(c.Max)
}

type Store interface {
	// Add merges o into key's open window, opening one if none exists, and
	// returns the window's count afterwards; ErrClosed if it has closed.
	Add(ctx context.Context, key string, o Occurrence, c Cutoffs) (int, error)
	// SetRef records the reference to the window's alert.
	SetRef(ctx context.Context, key, ref string) error
	// SetReported raises the count the window's alert shows.
	SetReported(ctx context.Context, key string, n int) error
	// Unreport marks the window's alert as never delivered.
	Unreport(ctx context.Context, key string) error
	// Close removes and returns key's window if it is closed, else nil.
	Close(ctx context.Context, key string, c Cutoffs) (*Window, error)
	// Windows lists every stored window.
	Windows(ctx context.Context) ([]Window, error)
}

// Notifier delivers alerts. Post returns a reference for Edit, or "" when
// its messages cannot be edited.
type Notifier interface {
	Post(ctx context.Context, g *collector.Group) (string, error)
	Edit(ctx context.Context, ref string, g *collector.Group) error
}

const (
	storeTimeout = 2 * time.Second
	addAttempts  = 3
	// retention keeps an unflushed window around for a broken flusher to
	// recover before the TTL removes it.
	retention = 24 * time.Hour
)

type Deduper struct {
	Store Store
	Quiet time.Duration
	Max   time.Duration
	// Scope separates deployments alerting to different destinations.
	Scope string
	// Log records every group; Notifier, when set, alerts on them.
	Log      func(context.Context, *collector.Group)
	Notifier Notifier
	Logger   *slog.Logger
	Now      func() time.Time
}

// Alert merges g into its window, logs it with its status, and alerts unless
// it was merged.
func (d *Deduper) Alert(ctx context.Context, g *collector.Group) {
	key := d.key(g)
	g.Status = d.admit(ctx, key, g)
	d.Log(ctx, g)
	if g.Status == collector.Merged || d.Notifier == nil {
		return
	}
	ref, err := d.Notifier.Post(ctx, g)
	if err != nil {
		d.Logger.LogAttrs(ctx, slog.LevelError, "sending alert", slog.String("error", err.Error()),
			slog.String("event_name", g.EventName), slog.String("user_name", g.UserName))
		if g.Status == collector.Sent {
			// The window must not count an alert nobody saw: its close then
			// posts the full total.
			if err := d.store(ctx, func(ctx context.Context) error { return d.Store.Unreport(ctx, key) }); err != nil {
				d.Logger.LogAttrs(ctx, slog.LevelError, "resetting undelivered window", slog.String("error", err.Error()))
			}
		}
		return
	}
	if ref != "" && g.Status == collector.Sent {
		if err := d.store(ctx, func(ctx context.Context) error { return d.Store.SetRef(ctx, key, ref) }); err != nil {
			d.Logger.LogAttrs(ctx, slog.LevelWarn, "saving alert reference; its window will post a summary instead",
				slog.String("error", err.Error()))
		}
	}
}

func (d *Deduper) admit(ctx context.Context, key string, g *collector.Group) string {
	snap, err := json.Marshal(toSnapshot(g))
	if err != nil {
		return d.failOpen(ctx, g, err)
	}
	for range addAttempts {
		now := d.Now()
		c := d.cutoffs(now)
		var count int
		err := d.store(ctx, func(ctx context.Context) (err error) {
			count, err = d.Store.Add(ctx, key, Occurrence{
				Scope: d.scopeID(), N: g.Count, First: g.First, Group: snap, Now: now, Expires: now.Add(d.Max + retention),
			}, c)
			return err
		})
		switch {
		case err == nil && count == g.Count:
			return collector.Sent
		case err == nil:
			return collector.Merged
		case errors.Is(err, ErrClosed):
			if err := d.close(ctx, key, c); err != nil {
				return d.failOpen(ctx, g, err)
			}
		default:
			return d.failOpen(ctx, g, err)
		}
	}
	return d.failOpen(ctx, g, errors.New("window kept closing under concurrent writers"))
}

func (d *Deduper) store(ctx context.Context, op func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	return op(ctx)
}

func (d *Deduper) failOpen(ctx context.Context, g *collector.Group, err error) string {
	d.Logger.LogAttrs(ctx, slog.LevelWarn, "dedupe window unavailable; alerting anyway",
		slog.String("error", err.Error()),
		slog.String("event_name", g.EventName),
		slog.String("user_name", g.UserName))
	return collector.FailedOpen
}

// Flush closes every window past its cutoffs, delivering its final count,
// and brings the editable alerts of open windows up to date.
func (d *Deduper) Flush(ctx context.Context) error {
	c := d.cutoffs(d.Now())
	windows, err := d.Store.Windows(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, w := range windows {
		switch {
		case w.Scope != d.scopeID():
			// Another deployment's window: it closes and updates its own.
		case w.closed(c):
			errs = append(errs, d.close(ctx, w.Key, c))
		case w.Ref != "" && w.Count > w.Reported:
			errs = append(errs, d.update(ctx, &w))
		}
	}
	return errors.Join(errs...)
}

func (d *Deduper) update(ctx context.Context, w *Window) error {
	g, err := w.group(collector.Updated)
	if err != nil {
		return err
	}
	d.Log(ctx, g)
	if d.Notifier == nil {
		return nil
	}
	if err := d.Notifier.Edit(ctx, w.Ref, g); err != nil {
		return err
	}
	return d.store(ctx, func(ctx context.Context) error { return d.Store.SetReported(ctx, w.Key, w.Count) })
}

// close claims a closed window by removing it, so only one caller delivers
// its final count. A window whose alert already shows everything needs none.
func (d *Deduper) close(ctx context.Context, key string, c Cutoffs) error {
	var w *Window
	err := d.store(ctx, func(ctx context.Context) (err error) {
		w, err = d.Store.Close(ctx, key, c)
		return err
	})
	if err != nil || w == nil || w.Count <= w.Reported {
		return err
	}
	g, err := w.group(collector.Summary)
	if err != nil {
		return err
	}
	d.Log(ctx, g)
	if d.Notifier == nil {
		return nil
	}
	if w.Ref != "" {
		if err = d.Notifier.Edit(ctx, w.Ref, g); err == nil {
			return nil
		}
		d.Logger.LogAttrs(ctx, slog.LevelWarn, "editing alert failed; posting its final count instead",
			slog.String("error", err.Error()))
	}
	if _, err = d.Notifier.Post(ctx, g); err != nil {
		// The window is already gone: this line is the only record left.
		d.Logger.LogAttrs(ctx, slog.LevelError, "final count of a dedupe window not delivered",
			slog.String("error", err.Error()), slog.String("event_name", g.EventName),
			slog.String("user_name", g.UserName), slog.Int("count", g.Count), slog.Int("reported", g.Reported))
	}
	return err
}

// scopeID is stored on every window, so Scope itself (which can hold a
// webhook URL or bot token) is only ever hashed.
func (d *Deduper) scopeID() string {
	h := sha256.Sum256([]byte(d.Scope))
	return hex.EncodeToString(h[:8])
}

func (d *Deduper) cutoffs(now time.Time) Cutoffs {
	return Cutoffs{Quiet: now.Add(-d.Quiet), Max: now.Add(-d.Max)}
}

// key is versioned so a change to its derivation starts fresh windows
// instead of misreading old ones.
func (d *Deduper) key(g *collector.Group) string {
	h := sha256.New()
	for _, s := range []string{d.Scope, g.AccountID, g.EventSource, g.UserName, g.EventName, g.ErrorCode} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return "v1#" + hex.EncodeToString(h.Sum(nil)[:16])
}

func (w *Window) group(status string) (*collector.Group, error) {
	var s snapshot
	if err := json.Unmarshal(w.Group, &s); err != nil {
		return nil, err
	}
	g := s.group()
	g.Count, g.Reported, g.Status = w.Count, w.Reported, status
	if !w.First.IsZero() && (g.First.IsZero() || w.First.Before(g.First)) {
		g.First = w.First
	}
	return g, nil
}

// snapshot is the latest group of a window, enough to render its alert.
type snapshot struct {
	Outputs     map[string]any `json:"outputs"`
	AccountID   string         `json:"account_id"`
	EventSource string         `json:"event_source"`
	UserName    string         `json:"user_name"`
	EventName   string         `json:"event_name"`
	ErrorCode   string         `json:"error_code"`
	EventID     string         `json:"event_id"`
	First       time.Time      `json:"first"`
	Last        time.Time      `json:"last"`
	Bucket      string         `json:"bucket"`
	Key         string         `json:"key"`
}

func toSnapshot(g *collector.Group) snapshot {
	return snapshot{
		Outputs:     g.Outputs,
		AccountID:   g.AccountID,
		EventSource: g.EventSource,
		UserName:    g.UserName,
		EventName:   g.EventName,
		ErrorCode:   g.ErrorCode,
		EventID:     g.EventID,
		First:       g.First,
		Last:        g.Last,
		Bucket:      g.Source.S3.Bucket.Name,
		Key:         g.Source.ObjectKey(),
	}
}

func (s snapshot) group() *collector.Group {
	g := &collector.Group{
		Entry: collector.Entry{
			Outputs:     s.Outputs,
			AccountID:   s.AccountID,
			EventSource: s.EventSource,
			UserName:    s.UserName,
			EventName:   s.EventName,
			ErrorCode:   s.ErrorCode,
			EventID:     s.EventID,
			Time:        s.Last,
		},
		First: s.First,
		Last:  s.Last,
	}
	g.Source.S3.Bucket.Name = s.Bucket
	g.Source.S3.Object.Key = s.Key
	return g
}
