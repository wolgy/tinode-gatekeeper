package plugin

import (
	"context"
	"errors"
	"testing"

	"github.com/tinode/chat/pbx"
)

// fakeStore: codes in `ok` redeem successfully; everything else fails.
type fakeStore struct {
	ok       map[string]bool
	redeemed []string
}

func (f *fakeStore) Redeem(code string) error {
	f.redeemed = append(f.redeemed, code)
	if f.ok[code] {
		return nil
	}
	return errors.New("invalid")
}

func accReq(userID string, tags []string) *pbx.ClientReq {
	return &pbx.ClientReq{
		Msg: &pbx.ClientMsg{
			Message: &pbx.ClientMsg_Acc{
				Acc: &pbx.ClientAcc{Id: "1", UserId: userID, Tags: tags},
			},
		},
		Sess: &pbx.Session{SessionId: "s1"},
	}
}

func TestFireHose_ValidCode_StripsTagAndAllows(t *testing.T) {
	fs := &fakeStore{ok: map[string]bool{"GOOD": true}}
	g := New(fs, "code:")

	resp, err := g.FireHose(context.Background(), accReq("new", []string{"code:GOOD", "keepme"}))
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if resp.Status != pbx.RespCode_REPLACE {
		t.Fatalf("want REPLACE, got %v", resp.Status)
	}
	tags := resp.GetClmsg().GetAcc().GetTags()
	if len(tags) != 1 || tags[0] != "keepme" {
		t.Fatalf("invite-code tag not stripped, remaining tags = %v", tags)
	}
	if len(fs.redeemed) != 1 || fs.redeemed[0] != "GOOD" {
		t.Fatalf("code not redeemed, got %v", fs.redeemed)
	}
}

func TestFireHose_InvalidCode_Rejects(t *testing.T) {
	g := New(&fakeStore{ok: map[string]bool{"GOOD": true}}, "code:")
	resp, _ := g.FireHose(context.Background(), accReq("new", []string{"code:BAD"}))
	if resp.Status != pbx.RespCode_RESPOND {
		t.Fatalf("want RESPOND(reject), got %v", resp.Status)
	}
	if c := resp.GetSrvmsg().GetCtrl().GetCode(); c != 403 {
		t.Fatalf("want ctrl code 403, got %d", c)
	}
}

func TestFireHose_MissingCode_Rejects(t *testing.T) {
	g := New(&fakeStore{}, "code:")
	resp, _ := g.FireHose(context.Background(), accReq("new", nil))
	if resp.Status != pbx.RespCode_RESPOND {
		t.Fatalf("want RESPOND(reject) when no code, got %v", resp.Status)
	}
}

func TestFireHose_ExistingUser_PassesThrough(t *testing.T) {
	g := New(&fakeStore{ok: map[string]bool{"GOOD": true}}, "code:")
	// user_id != "new" → account update, not creation → must not be gated.
	resp, _ := g.FireHose(context.Background(), accReq("usrABC123", []string{"code:GOOD"}))
	if resp.Status != pbx.RespCode_CONTINUE {
		t.Fatalf("want CONTINUE for existing-user acc, got %v", resp.Status)
	}
}

func TestFireHose_NonAccMessage_PassesThrough(t *testing.T) {
	g := New(&fakeStore{}, "code:")
	resp, _ := g.FireHose(context.Background(), &pbx.ClientReq{Msg: &pbx.ClientMsg{}})
	if resp.Status != pbx.RespCode_CONTINUE {
		t.Fatalf("want CONTINUE for non-acc message, got %v", resp.Status)
	}
}
