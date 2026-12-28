package window

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/collector"
)

// memStore mirrors the Dynamo item semantics in memory.
type memStore struct {
	mu    sync.Mutex
	items map[string]*Window
	err   error
}

func (m *memStore) Add(_ context.Context, key string, o Occurrence, c Cutoffs) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return 0, m.err
	}
	w, ok := m.items[key]
	if !ok {
		w = &Window{Key: key, Scope: o.Scope, Reported: o.N, Opened: o.Now, First: o.First}
		m.items[key] = w
	} else if w.closed(c) {
		return 0, ErrClosed
	}
	w.Count += o.N
	w.Seen = o.Now
	w.Group = o.Group
	return w.Count, nil
}

func (m *memStore) SetRef(_ context.Context, key, ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.items[key]; ok {
		w.Ref = ref
	}
	return nil
}

func (m *memStore) SetReported(_ context.Context, key string, n int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.items[key]; ok && w.Reported < n {
		w.Reported = n
	}
	return nil
}

func (m *memStore) Unreport(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.items[key]; ok {
		w.Reported = 0
	}
	return nil
}

func (m *memStore) Close(_ context.Context, key string, c Cutoffs) (*Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.items[key]
	if !ok || !w.closed(c) {
		return nil, nil
	}
	delete(m.items, key)
	return w, nil
}

func (m *memStore) Windows(context.Context) ([]Window, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Window
	for _, w := range m.items {
		out = append(out, *w)
	}
	return out, nil
}

// notifier records alerts; editable ones hand out references.
type notifier struct {
	mu       sync.Mutex
	editable bool
	postErr  error
	editErr  error
	posts    []string // "<status> <count>"
	edits    []string // "<ref> <status> <count>"
}

func (n *notifier) Post(_ context.Context, g *collector.Group) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.postErr != nil {
		return "", n.postErr
	}
	n.posts = append(n.posts, fmt.Sprintf("%s %d", g.Status, g.Count))
	if !n.editable {
		return "", nil
	}
	return fmt.Sprintf("m%d", len(n.posts)), nil
}

func (n *notifier) Edit(_ context.Context, ref string, g *collector.Group) error {
	if n.editErr != nil {
		return n.editErr
	}
	n.edits = append(n.edits, fmt.Sprintf("%s %s %d", ref, g.Status, g.Count))
	return nil
}

type harness struct {
	d      *Deduper
	store  *memStore
	notify *notifier
	now    time.Time
	logged []string
	logs   bytes.Buffer
}

func newHarness(editable bool) *harness {
	h := &harness{
		store:  &memStore{items: map[string]*Window{}},
		notify: &notifier{editable: editable},
		now:    time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC),
	}
	var mu sync.Mutex
	h.d = &Deduper{
		Store:    h.store,
		Quiet:    10 * time.Minute,
		Max:      time.Hour,
		Notifier: h.notify,
		Log: func(_ context.Context, g *collector.Group) {
			mu.Lock()
			h.logged = append(h.logged, g.Status)
			mu.Unlock()
		},
		Logger: slog.New(slog.NewTextHandler(&h.logs, nil)),
		Now:    func() time.Time { return h.now },
	}
	return h
}

func (h *harness) alert(user string, n int) {
	h.d.Alert(context.Background(), &collector.Group{
		Entry: collector.Entry{AccountID: "111111111111", EventSource: "s3.amazonaws.com", UserName: user, EventName: "DeleteObject"},
		Count: n, First: h.now, Last: h.now,
	})
}

func (h *harness) advance(d time.Duration) {
	h.now = h.now.Add(d)
}

func (h *harness) flush(t *testing.T) {
	t.Helper()
	if err := h.d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func check(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func TestWebhookFirstThenSummary(t *testing.T) {
	h := newHarness(false)
	h.alert("jane", 1)
	h.advance(5 * time.Minute)
	h.alert("jane", 40)
	h.flush(t) // open windows without a reference wait for close
	h.advance(5 * time.Minute)
	h.alert("jane", 360)
	h.advance(11 * time.Minute)
	h.flush(t)

	check(t, "logged", h.logged, "sent", "merged", "merged", "summary")
	check(t, "posts", h.notify.posts, "sent 1", "summary 401")
}

func TestSingleOccurrenceHasNoSummary(t *testing.T) {
	for _, editable := range []bool{false, true} {
		h := newHarness(editable)
		h.alert("jane", 3)
		h.advance(time.Hour)
		h.flush(t)
		check(t, "posts", h.notify.posts, "sent 3")
		check(t, "edits", h.notify.edits)
		if len(h.store.items) != 0 {
			t.Error("closed window not removed")
		}
	}
}

func TestMaxClosesABusyWindow(t *testing.T) {
	h := newHarness(false)
	for range 13 { // every 5 minutes for an hour, never quiet
		h.alert("jane", 10)
		h.advance(5 * time.Minute)
	}
	check(t, "posts", h.notify.posts, "sent 10", "summary 120", "sent 10")
}

func TestQuietClosesInlineBeforeFlush(t *testing.T) {
	h := newHarness(false)
	h.alert("jane", 1)
	h.alert("jane", 1)
	h.advance(15 * time.Minute)
	h.alert("jane", 1)
	check(t, "posts", h.notify.posts, "sent 1", "summary 2", "sent 1")
}

func TestAppEditsOneMessage(t *testing.T) {
	h := newHarness(true)
	h.alert("jane", 1)
	h.advance(time.Minute)
	h.alert("jane", 40)
	h.flush(t)
	h.flush(t) // nothing new: no edit
	h.advance(time.Minute)
	h.alert("jane", 360)
	h.flush(t)
	h.advance(11 * time.Minute)
	h.flush(t) // closes; the last edit already showed 401
	h.alert("jane", 2)

	check(t, "posts", h.notify.posts, "sent 1", "sent 2")
	check(t, "edits", h.notify.edits, "m1 updated 41", "m1 updated 401")
	check(t, "logged", h.logged, "sent", "merged", "updated", "merged", "updated", "sent")
}

func TestAppFinalEditOnClose(t *testing.T) {
	h := newHarness(true)
	h.alert("jane", 1)
	h.alert("jane", 5)
	h.advance(10 * time.Minute)
	h.flush(t)
	check(t, "edits", h.notify.edits, "m1 summary 6")
}

func TestAppWithoutReferencePostsSummary(t *testing.T) {
	h := newHarness(true)
	h.alert("jane", 1)
	for _, w := range h.store.items {
		w.Ref = "" // the reference never got saved
	}
	h.alert("jane", 5)
	h.advance(10 * time.Minute)
	h.flush(t)
	check(t, "posts", h.notify.posts, "sent 1", "summary 6")
}

func TestLogsOnlyWithoutNotifier(t *testing.T) {
	h := newHarness(false)
	h.d.Notifier = nil
	h.alert("jane", 1)
	h.alert("jane", 1)
	h.advance(10 * time.Minute)
	h.flush(t)
	check(t, "logged", h.logged, "sent", "merged", "summary")
}

func TestKeysSeparateUsersAndScopes(t *testing.T) {
	h := newHarness(false)
	h.alert("jane", 1)
	h.alert("john", 1)
	h.d.Scope = "other-channel"
	h.alert("jane", 1)
	check(t, "logged", h.logged, "sent", "sent", "sent")
}

func TestStoreFailureFailsOpen(t *testing.T) {
	h := newHarness(false)
	h.store.err = errors.New("throttled")
	h.alert("jane", 1)
	h.alert("jane", 1)
	check(t, "posts", h.notify.posts, "failed_open 1", "failed_open 1")
	if !bytes.Contains(h.logs.Bytes(), []byte("throttled")) {
		t.Errorf("failure not logged:\n%s", h.logs.String())
	}
}

func TestConcurrentWritersPostOnce(t *testing.T) {
	h := newHarness(true)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { h.alert("jane", 2) })
	}
	wg.Wait()
	check(t, "posts", h.notify.posts, "sent 2")
	if len(h.logged) != 50 {
		t.Errorf("logged %d groups, want 50", len(h.logged))
	}
}

func TestSharedTableKeepsDeploymentsApart(t *testing.T) {
	a, b := newHarness(true), newHarness(false)
	b.store = a.store
	b.d.Store = a.store
	b.d.Scope = "deployment-b"
	b.d.Quiet = 30 * time.Minute

	b.alert("jane", 1)
	b.alert("jane", 4)
	a.advance(11 * time.Minute)
	a.flush(t) // past A's quiet, not B's: A must leave B's window alone
	check(t, "a edits", a.notify.edits)
	check(t, "a posts", a.notify.posts)

	b.advance(31 * time.Minute)
	b.flush(t)
	check(t, "b posts", b.notify.posts, "sent 1", "summary 5")
}

func TestFailedEditPostsFinalCount(t *testing.T) {
	h := newHarness(true)
	h.alert("jane", 1)
	h.alert("jane", 5)
	h.notify.editErr = errors.New("message_not_found")
	h.advance(10 * time.Minute)
	h.flush(t)
	check(t, "posts", h.notify.posts, "sent 1", "summary 6")
}

func TestUndeliveredFinalCountIsLogged(t *testing.T) {
	h := newHarness(false)
	h.alert("jane", 1)
	h.alert("jane", 5)
	h.notify.postErr = errors.New("slack down")
	h.advance(10 * time.Minute)
	if err := h.d.Flush(context.Background()); err == nil {
		t.Fatal("Flush hid the delivery failure")
	}
	if !bytes.Contains(h.logs.Bytes(), []byte("final count of a dedupe window not delivered")) ||
		!bytes.Contains(h.logs.Bytes(), []byte("count=6")) {
		t.Errorf("lost count not logged:\n%s", h.logs.String())
	}
}

func TestFailedFirstPostIsNotCounted(t *testing.T) {
	h := newHarness(false)
	h.notify.postErr = errors.New("slack down")
	h.alert("jane", 1)
	h.notify.postErr = nil
	h.alert("jane", 2)
	h.advance(10 * time.Minute)
	h.flush(t)
	check(t, "posts", h.notify.posts, "summary 3")
}
