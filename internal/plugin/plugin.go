// Package plugin implements a Tinode gRPC plugin (the FireHose endpoint) that
// gates NEW account registration behind an invite code. Every other client
// message — including all existing functionality (login, email/tel validation,
// messaging) — passes through completely untouched.
//
// The invite code travels inside the {acc} packet as a tag of the form
// "<prefix><code>" (default prefix "code:"). On a valid code the plugin strips
// that tag (so Tinode never stores it) and lets registration proceed; on a
// missing/invalid code it responds with a {ctrl} error and registration is
// rejected before Tinode ever processes it.
package plugin

import (
	"context"
	"log"
	"strings"

	"github.com/tinode/chat/pbx"
)

// Store validates and consumes invite codes. Implementations decide everything
// else (persistence, single-use, expiry, usage limits, admin generation).
type Store interface {
	// Redeem checks the code and consumes one use atomically.
	Redeem(code string) error
	// RecordRedemption notes which login used which code (best-effort).
	RecordRedemption(login, code string) error
}

// Gatekeeper is the Tinode plugin. It acts ONLY on new-account creation.
type Gatekeeper struct {
	pbx.UnimplementedPluginServer
	store     Store
	tagPrefix string
}

// New returns a Gatekeeper backed by store. tagPrefix is the tag prefix that
// carries the invite code in {acc} packets (defaults to "code:").
func New(store Store, tagPrefix string) *Gatekeeper {
	if tagPrefix == "" {
		tagPrefix = "code:"
	}
	return &Gatekeeper{store: store, tagPrefix: tagPrefix}
}

// FireHose is called by Tinode for every inbound client message. We only care
// about account creation ({acc} with user "new"); everything else continues.
func (g *Gatekeeper) FireHose(_ context.Context, req *pbx.ClientReq) (*pbx.ServerResp, error) {
	acc := req.GetMsg().GetAcc()

	// Not a new-account request → default Tinode processing.
	if acc == nil || acc.GetUserId() != "new" {
		return cont(), nil
	}

	sid := req.GetSess().GetSessionId()
	code, rest := extractCode(acc.GetTags(), g.tagPrefix)
	if code == "" {
		log.Printf("gatekeeper: reject (no invite code) sid=%s", sid)
		return reject(acc.GetId(), "invite code required"), nil
	}
	if err := g.store.Redeem(code); err != nil {
		log.Printf("gatekeeper: reject (code=%q: %v) sid=%s", code, err, sid)
		return reject(acc.GetId(), "invalid or expired invite code"), nil
	}

	// Valid: drop the invite-code tag and let registration proceed.
	acc.Tags = rest
	if login := basicLogin(acc.GetScheme(), acc.GetSecret()); login != "" {
		if err := g.store.RecordRedemption(login, code); err != nil {
			log.Printf("gatekeeper: record redemption (login=%q code=%q): %v", login, code, err)
		}
	}
	log.Printf("gatekeeper: allow (code redeemed) sid=%s", sid)
	return &pbx.ServerResp{Status: pbx.RespCode_REPLACE, Clmsg: req.GetMsg()}, nil
}

// extractCode removes the first "<prefix><code>" tag and returns the code plus
// the remaining tags.
func extractCode(tags []string, prefix string) (string, []string) {
	var code string
	rest := make([]string, 0, len(tags))
	for _, t := range tags {
		if code == "" && strings.HasPrefix(t, prefix) {
			code = strings.TrimSpace(strings.TrimPrefix(t, prefix))
			continue
		}
		rest = append(rest, t)
	}
	return code, rest
}

func cont() *pbx.ServerResp {
	return &pbx.ServerResp{Status: pbx.RespCode_CONTINUE}
}

func reject(id, text string) *pbx.ServerResp {
	return &pbx.ServerResp{
		Status: pbx.RespCode_RESPOND,
		Srvmsg: &pbx.ServerMsg{
			Message: &pbx.ServerMsg_Ctrl{
				Ctrl: &pbx.ServerCtrl{
					Id:   id,
					Code: 403,
					Text: text,
				},
			},
		},
	}
}

// basicLogin extracts the normalized login from a basic-scheme {acc} secret
// ("login:password"). Returns "" for non-basic or unparseable secrets.
func basicLogin(scheme string, secret []byte) string {
	if scheme != "basic" {
		return ""
	}
	s := string(secret)
	i := strings.Index(s, ":")
	if i <= 0 {
		return ""
	}
	return strings.ToLower(s[:i])
}
