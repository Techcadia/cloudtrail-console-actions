package notify

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/collector"
)

// SlackApp posts through the Slack Web API with a bot token, so a dedupe
// window's alert is edited in place as its count grows instead of followed
// by a summary. The bot needs chat:write and must be in Channel.
type SlackApp struct {
	Token      string
	Channel    string
	HTTPClient *http.Client
	LookupEnv  func(string) (string, bool)
	// BaseURL overrides https://slack.com/api for tests.
	BaseURL string
}

type appMessage struct {
	payload
	TS string `json:"ts,omitempty"`
	// Only chat.postMessage takes these; chat.update does not. Pointers so
	// an explicit false is sent on post and nothing is sent on update.
	UnfurlLinks *bool `json:"unfurl_links,omitempty"`
	UnfurlMedia *bool `json:"unfurl_media,omitempty"`
}

type appReply struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
	Channel string `json:"channel"`
	TS      string `json:"ts"`
}

// Post sends g and returns the message's "channel ts" reference for Edit. A
// summary posted as its own message says how much it adds to the first alert.
func (s *SlackApp) Post(ctx context.Context, g *collector.Group) (string, error) {
	// Slack unfurls links in bot-token posts by default (webhooks never did);
	// the console deep link would expand into a preview card.
	off := false
	r, err := s.call(ctx, "chat.postMessage", appMessage{
		payload:     render(g, s.Channel, displayName(s.LookupEnv, g), true),
		UnfurlLinks: &off,
		UnfurlMedia: &off,
	})
	if err != nil {
		return "", err
	}
	return r.Channel + " " + r.TS, nil
}

// Edit replaces the message at ref with g.
func (s *SlackApp) Edit(ctx context.Context, ref string, g *collector.Group) error {
	channel, ts, ok := strings.Cut(ref, " ")
	if !ok {
		return fmt.Errorf("invalid slack message reference %q", ref)
	}
	_, err := s.call(ctx, "chat.update", appMessage{payload: render(g, channel, displayName(s.LookupEnv, g), false), TS: ts})
	return err
}

func (s *SlackApp) call(ctx context.Context, method string, msg appMessage) (*appReply, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshalling slack payload: %w", err)
	}
	endpoint := cmp.Or(s.BaseURL, "https://slack.com/api") + "/" + method
	var reply appReply
	err = retry(ctx, func() (time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Authorization", "Bearer "+s.Token)
		resp, err := s.HTTPClient.Do(req)
		if err != nil {
			return 0, fmt.Errorf("calling slack %s: %w", method, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return retryAfter(resp.Header.Get("Retry-After")),
				fmt.Errorf("%w: slack %s HTTP %d", errRetryable, method, resp.StatusCode)
		}
		reply = appReply{}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&reply); err != nil {
			return 0, fmt.Errorf("decoding slack %s reply (HTTP %d): %w", method, resp.StatusCode, err)
		}
		if !reply.OK {
			return 0, fmt.Errorf("slack %s: %s", method, reply.Error)
		}
		return 0, nil
	})
	return &reply, err
}
