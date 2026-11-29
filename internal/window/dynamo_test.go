package window

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type fakeDynamo struct {
	update *dynamodb.UpdateItemInput
	delete *dynamodb.DeleteItemInput
	scan   *dynamodb.ScanInput
	attrs  map[string]types.AttributeValue
	items  []map[string]types.AttributeValue
	err    error
}

func (f *fakeDynamo) UpdateItem(_ context.Context, in *dynamodb.UpdateItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error) {
	f.update = in
	return &dynamodb.UpdateItemOutput{Attributes: f.attrs}, f.err
}

func (f *fakeDynamo) DeleteItem(_ context.Context, in *dynamodb.DeleteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	f.delete = in
	return &dynamodb.DeleteItemOutput{Attributes: f.attrs}, f.err
}

func (f *fakeDynamo) Scan(_ context.Context, in *dynamodb.ScanInput, _ ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error) {
	f.scan = in
	return &dynamodb.ScanOutput{Items: f.items}, f.err
}

var ccf = &types.ConditionalCheckFailedException{Message: aws.String("condition failed")}

// usedNames fails when an expression attribute name or value is declared but
// unused, which DynamoDB rejects at runtime.
func usedNames(t *testing.T, names map[string]string, values map[string]types.AttributeValue, exprs ...*string) {
	t.Helper()
	var all strings.Builder
	for _, e := range exprs {
		all.WriteString(aws.ToString(e) + " ")
	}
	for k := range names {
		if !strings.Contains(all.String(), k) {
			t.Errorf("name %s unused", k)
		}
	}
	for k := range values {
		if !strings.Contains(all.String(), k) {
			t.Errorf("value %s unused", k)
		}
	}
}

func TestDynamoAdd(t *testing.T) {
	f := &fakeDynamo{attrs: map[string]types.AttributeValue{"n": num(7)}}
	d := &Dynamo{Client: f, Table: "t"}
	now := time.Unix(1_800_000_000, 0)
	n, err := d.Add(context.Background(), "v1#k", Occurrence{N: 2, Now: now, Expires: now}, Cutoffs{})
	if err != nil || n != 7 {
		t.Fatalf("Add = %d, %v", n, err)
	}
	in := f.update
	if in.ReturnValues != types.ReturnValueUpdatedNew || aws.ToString(in.ConditionExpression) != openCond {
		t.Errorf("update = %+v", in)
	}
	usedNames(t, in.ExpressionAttributeNames, in.ExpressionAttributeValues, in.UpdateExpression, in.ConditionExpression)

	f.err = ccf
	if _, err := d.Add(context.Background(), "v1#k", Occurrence{}, Cutoffs{}); !errors.Is(err, ErrClosed) {
		t.Errorf("conditional failure = %v, want ErrClosed", err)
	}
}

func TestDynamoRefAndReported(t *testing.T) {
	f := &fakeDynamo{}
	d := &Dynamo{Client: f, Table: "t"}
	if err := d.SetRef(context.Background(), "v1#k", "C1 1.2"); err != nil {
		t.Fatal(err)
	}
	usedNames(t, f.update.ExpressionAttributeNames, f.update.ExpressionAttributeValues, f.update.UpdateExpression, f.update.ConditionExpression)
	if err := d.SetReported(context.Background(), "v1#k", 9); err != nil {
		t.Fatal(err)
	}
	usedNames(t, f.update.ExpressionAttributeNames, f.update.ExpressionAttributeValues, f.update.UpdateExpression, f.update.ConditionExpression)

	if err := d.Unreport(context.Background(), "v1#k"); err != nil {
		t.Fatal(err)
	}
	usedNames(t, f.update.ExpressionAttributeNames, f.update.ExpressionAttributeValues, f.update.UpdateExpression, f.update.ConditionExpression)

	f.err = ccf
	if err := d.SetRef(context.Background(), "v1#k", "C1 1.2"); err != nil {
		t.Errorf("SetRef on a closed window = %v, want nil", err)
	}
	if err := d.SetReported(context.Background(), "v1#k", 9); err != nil {
		t.Errorf("stale SetReported = %v, want nil", err)
	}
}

func item(key string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		"pk": &types.AttributeValueMemberS{Value: key}, "n": num(9), "reported": num(1),
		"opened": num(1_800_000_000), "seen": num(1_800_000_060), "first": num(1_800_000_000),
		"group": &types.AttributeValueMemberB{Value: []byte(`{}`)}, "ref": &types.AttributeValueMemberS{Value: "C1 1.2"},
		"scope": &types.AttributeValueMemberS{Value: "abc"},
	}
}

func TestDynamoClose(t *testing.T) {
	f := &fakeDynamo{attrs: item("v1#k")}
	d := &Dynamo{Client: f, Table: "t"}
	w, err := d.Close(context.Background(), "v1#k", Cutoffs{})
	if err != nil || w.Count != 9 || w.Reported != 1 || w.First.Unix() != 1_800_000_000 || w.Ref != "C1 1.2" || w.Scope != "abc" || string(w.Group) != "{}" {
		t.Fatalf("Close = %+v, %v", w, err)
	}
	in := f.delete
	usedNames(t, in.ExpressionAttributeNames, in.ExpressionAttributeValues, in.ConditionExpression)

	f.err = ccf
	if w, err := d.Close(context.Background(), "v1#k", Cutoffs{}); w != nil || err != nil {
		t.Errorf("open window Close = %+v, %v, want nil, nil", w, err)
	}
}

func TestDynamoWindows(t *testing.T) {
	f := &fakeDynamo{items: []map[string]types.AttributeValue{item("v1#a"), item("v1#b")}}
	ws, err := (&Dynamo{Client: f, Table: "t"}).Windows(context.Background())
	if err != nil || len(ws) != 2 || ws[0].Key != "v1#a" || ws[1].Seen.Unix() != 1_800_000_060 {
		t.Fatalf("Windows = %+v, %v", ws, err)
	}
}
