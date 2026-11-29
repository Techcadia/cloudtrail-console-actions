// Command lambda is the CloudTrail Console Actions entrypoint: it filters
// CloudTrail log files through a declarative policy and alerts on the events
// a human performed.
//
// Configuration (flags beat env):
//
//	--config-file / CCA_POLICY_FILE   policy YAML overriding the embedded default
//	--dedupe      / CCA_DEDUPE        group identical events (default true)
//	--dedupe-table  / CCA_DEDUPE_TABLE   DynamoDB table enabling dedupe windows
//	--dedupe-window / CCA_DEDUPE_WINDOW  maximum window length (default 1h)
//	--dedupe-quiet  / CCA_DEDUPE_QUIET   close a quiet window after (default 10m)
//	--log-level   / LOG_LEVEL         debug logs explain every rule decision
//	--validate-only                   validate the policy and exit
//	--dump-default-policy             print the embedded policy and exit
//	SLACK_BOT_TOKEN (Slack App, preferred) or SLACK_WEBHOOK, SLACK_CHANNEL,
//	SLACK_NAME, SLACK_NAME_<accountId>
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/app"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/collector"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/engine"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/notify"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/policy"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/trail"
	"github.com/Techcadia/cloudtrail-console-actions/v2/internal/window"
)

// version is stamped at build time (make build sets -X main.version).
var version = "2.0.0-dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	opts, err := app.ParseOptions(os.Args[1:], os.LookupEnv)
	if err != nil {
		return err
	}

	if opts.DumpDefaultPolicy {
		_, err := os.Stdout.Write(policy.DefaultSource())
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: opts.LogLevel}))
	slog.SetDefault(logger)

	pol, source := policy.Default(), "embedded default"
	if opts.PolicyFile != "" {
		if pol, err = policy.LoadFile(opts.PolicyFile); err != nil {
			return err
		}
		source = opts.PolicyFile
	}
	if err := app.CheckPolicy(pol); err != nil {
		return fmt.Errorf("policy (%s): %w", source, err)
	}
	eng, err := engine.Compile(pol)
	if err != nil {
		return fmt.Errorf("compiling policy (%s): %w", source, err)
	}

	if opts.ValidateOnly {
		fmt.Printf("policy %s is valid: %d filter, %d keep rules\n", source, len(pol.Filters), len(pol.Keep))
		return nil
	}

	ctx := context.Background()
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}

	// One S3 client per log-file region, reused across invocations.
	clients := map[string]*s3.Client{}
	newObjectGetter := func(region string) trail.ObjectGetter {
		c, ok := clients[region]
		if !ok {
			c = s3.NewFromConfig(awsCfg, func(o *s3.Options) { o.Region = region })
			clients[region] = c
		}
		return c
	}

	slack, slackKind, scope, err := buildSlack()
	if err != nil {
		return err
	}
	logSink := &notify.LogSink{Logger: logger}
	a := &app.App{
		Engine:          eng,
		Logger:          logger,
		Dedupe:          opts.Dedupe,
		NewObjectGetter: newObjectGetter,
		Alert:           alertEach(logger, logSink, slack),
	}
	windows := opts.Dedupe && opts.DedupeTable != ""
	if opts.DedupeTable != "" && !opts.Dedupe {
		logger.Warn("CCA_DEDUPE_TABLE is ignored because dedupe is disabled; remove dedupe_window to stop its flush schedule")
	}
	if windows {
		d := &window.Deduper{
			Store:    &window.Dynamo{Client: dynamodb.NewFromConfig(awsCfg), Table: opts.DedupeTable},
			Quiet:    opts.DedupeQuiet,
			Max:      opts.DedupeWindow,
			Scope:    scope,
			Log:      logSink.Send,
			Notifier: slack,
			Logger:   logger,
			Now:      time.Now,
		}
		a.Alert, a.Flush = d.Alert, d.Flush
	}

	logger.Info("starting cloudtrail-console-actions",
		"version", version,
		"policy", source,
		"dedupe", opts.Dedupe,
		"dedupe_windows", windows,
		"dedupe_table", opts.DedupeTable,
		"slack", slackKind,
		"filter_rules", len(pol.Filters),
		"keep_rules", len(pol.Keep),
	)
	lambda.Start(a.Handle)
	return nil
}

// buildSlack picks the Slack App when a bot token is set, else the webhook,
// else none. scope identifies the destination so deployments sharing a
// dedupe table only share windows when they alert to the same place.
func buildSlack() (window.Notifier, string, string, error) {
	channel := os.Getenv("SLACK_CHANNEL")
	client := &http.Client{Timeout: 10 * time.Second}
	if token := os.Getenv("SLACK_BOT_TOKEN"); token != "" {
		if channel == "" {
			return nil, "", "", fmt.Errorf("SLACK_BOT_TOKEN needs SLACK_CHANNEL")
		}
		app := &notify.SlackApp{Token: token, Channel: channel, HTTPClient: client, LookupEnv: os.LookupEnv}
		return app, "app", token + "\x00" + channel, nil
	}
	if webhook := os.Getenv("SLACK_WEBHOOK"); webhook != "" {
		hook := &notify.Slack{WebhookURL: webhook, Channel: channel, HTTPClient: client, LookupEnv: os.LookupEnv}
		return hook, "webhook", webhook + "\x00" + channel, nil
	}
	return nil, "none", "", nil
}

// alertEach logs every group and posts it to Slack without a dedupe window.
// Slack failures are logged, not fatal: the log line has already preserved
// the event.
func alertEach(logger *slog.Logger, logSink *notify.LogSink, slack window.Notifier) func(context.Context, *collector.Group) {
	return func(ctx context.Context, g *collector.Group) {
		logSink.Send(ctx, g)
		if slack == nil {
			return
		}
		if _, err := slack.Post(ctx, g); err != nil {
			logger.Error("sending slack notification",
				"error", err,
				"event_name", g.EventName,
				"user_name", g.UserName,
			)
		}
	}
}
