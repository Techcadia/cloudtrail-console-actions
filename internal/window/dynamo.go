package window

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type DynamoAPI interface {
	UpdateItem(context.Context, *dynamodb.UpdateItemInput, ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
	DeleteItem(context.Context, *dynamodb.DeleteItemInput, ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error)
	Scan(context.Context, *dynamodb.ScanInput, ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error)
}

// Dynamo stores one item per open window. Concurrent writers stay correct
// because the count is an atomic ADD and closing is a conditional delete.
type Dynamo struct {
	Client DynamoAPI
	Table  string
}

const (
	openCond   = "attribute_not_exists(#pk) OR (#seen > :quiet AND #opened > :max)"
	closedCond = "#seen <= :quiet OR #opened <= :max"
)

var names = map[string]string{
	"#pk": "pk", "#n": "n", "#reported": "reported", "#opened": "opened", "#seen": "seen",
	"#first": "first", "#group": "group", "#expires": "expires", "#ref": "ref", "#scope": "scope",
}

func (d *Dynamo) Add(ctx context.Context, key string, o Occurrence, c Cutoffs) (int, error) {
	out, err := d.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: aws.String(d.Table),
		Key:       pk(key),
		UpdateExpression: aws.String("ADD #n :n SET #reported = if_not_exists(#reported, :n), " +
			"#opened = if_not_exists(#opened, :now), #seen = :now, #first = if_not_exists(#first, :first), " +
			"#group = :group, #expires = if_not_exists(#expires, :expires), #scope = :scope"),
		ConditionExpression:      aws.String(openCond),
		ExpressionAttributeNames: pick("#pk", "#n", "#reported", "#opened", "#seen", "#first", "#group", "#expires", "#scope"),
		ExpressionAttributeValues: withCutoffs(c, map[string]types.AttributeValue{
			":n":       num(int64(o.N)),
			":now":     unix(o.Now),
			":first":   unix(o.First),
			":group":   &types.AttributeValueMemberB{Value: o.Group},
			":expires": unix(o.Expires),
			":scope":   &types.AttributeValueMemberS{Value: o.Scope},
		}),
		ReturnValues: types.ReturnValueUpdatedNew,
	})
	if conditionFailed(err) {
		return 0, ErrClosed
	}
	if err != nil {
		return 0, err
	}
	return intAttr(out.Attributes, "n")
}

func (d *Dynamo) SetRef(ctx context.Context, key, ref string) error {
	_, err := d.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(d.Table),
		Key:                       pk(key),
		UpdateExpression:          aws.String("SET #ref = :ref"),
		ConditionExpression:       aws.String("attribute_exists(#pk)"),
		ExpressionAttributeNames:  pick("#pk", "#ref"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":ref": &types.AttributeValueMemberS{Value: ref}},
	})
	if conditionFailed(err) {
		return nil
	}
	return err
}

func (d *Dynamo) SetReported(ctx context.Context, key string, n int) error {
	_, err := d.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(d.Table),
		Key:                       pk(key),
		UpdateExpression:          aws.String("SET #reported = :n"),
		ConditionExpression:       aws.String("attribute_exists(#pk) AND #reported < :n"),
		ExpressionAttributeNames:  pick("#pk", "#reported"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":n": num(int64(n))},
	})
	if conditionFailed(err) {
		return nil
	}
	return err
}

func (d *Dynamo) Unreport(ctx context.Context, key string) error {
	_, err := d.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(d.Table),
		Key:                       pk(key),
		UpdateExpression:          aws.String("SET #reported = :zero"),
		ConditionExpression:       aws.String("attribute_exists(#pk)"),
		ExpressionAttributeNames:  pick("#pk", "#reported"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":zero": num(0)},
	})
	if conditionFailed(err) {
		return nil
	}
	return err
}

func (d *Dynamo) Close(ctx context.Context, key string, c Cutoffs) (*Window, error) {
	out, err := d.Client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:                 aws.String(d.Table),
		Key:                       pk(key),
		ConditionExpression:       aws.String(closedCond),
		ExpressionAttributeNames:  pick("#seen", "#opened"),
		ExpressionAttributeValues: withCutoffs(c, map[string]types.AttributeValue{}),
		ReturnValues:              types.ReturnValueAllOld,
	})
	if conditionFailed(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return toWindow(out.Attributes)
}

func (d *Dynamo) Windows(ctx context.Context) ([]Window, error) {
	p := dynamodb.NewScanPaginator(d.Client, &dynamodb.ScanInput{TableName: aws.String(d.Table)})
	var windows []Window
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			w, err := toWindow(item)
			if err != nil {
				return nil, err
			}
			windows = append(windows, *w)
		}
	}
	return windows, nil
}

func toWindow(a map[string]types.AttributeValue) (*Window, error) {
	w := &Window{}
	ints := map[string]*int{"n": &w.Count, "reported": &w.Reported}
	for name, dst := range ints {
		n, err := intAttr(a, name)
		if err != nil {
			return nil, err
		}
		*dst = n
	}
	times := map[string]*time.Time{"opened": &w.Opened, "seen": &w.Seen, "first": &w.First}
	for name, dst := range times {
		n, err := intAttr(a, name)
		if err != nil {
			return nil, err
		}
		*dst = time.Unix(int64(n), 0).UTC()
	}
	if s, ok := a["pk"].(*types.AttributeValueMemberS); ok {
		w.Key = s.Value
	}
	if s, ok := a["scope"].(*types.AttributeValueMemberS); ok {
		w.Scope = s.Value
	}
	if s, ok := a["ref"].(*types.AttributeValueMemberS); ok {
		w.Ref = s.Value
	}
	if b, ok := a["group"].(*types.AttributeValueMemberB); ok {
		w.Group = b.Value
	}
	return w, nil
}

func conditionFailed(err error) bool {
	var ccf *types.ConditionalCheckFailedException
	return errors.As(err, &ccf)
}

func pk(key string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{"pk": &types.AttributeValueMemberS{Value: key}}
}

func withCutoffs(c Cutoffs, v map[string]types.AttributeValue) map[string]types.AttributeValue {
	v[":quiet"] = unix(c.Quiet)
	v[":max"] = unix(c.Max)
	return v
}

func pick(keys ...string) map[string]string {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = names[k]
	}
	return out
}

func num(n int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(n, 10)}
}

func unix(t time.Time) types.AttributeValue { return num(t.Unix()) }

func intAttr(a map[string]types.AttributeValue, name string) (int, error) {
	v, ok := a[name].(*types.AttributeValueMemberN)
	if !ok {
		return 0, errors.New("dedupe window item missing " + name)
	}
	n, err := strconv.ParseInt(v.Value, 10, 64)
	return int(n), err
}
