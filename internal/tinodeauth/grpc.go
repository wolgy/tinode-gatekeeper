package tinodeauth

import (
	"context"
	"fmt"
	"time"

	"github.com/tinode/chat/pbx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// GRPC validates against Tinode's client-facing Node gRPC API (grpc_listen).
type GRPC struct {
	addr   string
	apiKey string
}

// NewGRPC targets a Tinode Node gRPC endpoint, e.g. "tinode-srv:16060".
func NewGRPC(addr, apiKey string) *GRPC { return &GRPC{addr: addr, apiKey: apiKey} }

func (g *GRPC) Validate(ctx context.Context, user, pass string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Attach the API key as gRPC metadata (harmless if Tinode ignores it; some
	// configs require it). The live probe at deploy time confirms/corrects this.
	if g.apiKey != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "apikey", g.apiKey)
	}

	conn, err := grpc.NewClient(g.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return "", fmt.Errorf("dial tinode: %w", err)
	}
	defer conn.Close()

	stream, err := pbx.NewNodeClient(conn).MessageLoop(ctx)
	if err != nil {
		return "", fmt.Errorf("open stream: %w", err)
	}

	// Handshake.
	if err := stream.Send(&pbx.ClientMsg{Message: &pbx.ClientMsg_Hi{Hi: &pbx.ClientHi{
		Id: "hi", Ver: "0.22", UserAgent: "gatekeeper-admin", Lang: "en",
	}}}); err != nil {
		return "", fmt.Errorf("send hi: %w", err)
	}
	if _, err := stream.Recv(); err != nil { // {ctrl} reply to hi
		return "", fmt.Errorf("hi: %w", err)
	}

	// Basic login: secret = "user:pass".
	if err := stream.Send(&pbx.ClientMsg{Message: &pbx.ClientMsg_Login{Login: &pbx.ClientLogin{
		Id: "login", Scheme: "basic", Secret: []byte(user + ":" + pass),
	}}}); err != nil {
		return "", fmt.Errorf("send login: %w", err)
	}
	resp, err := stream.Recv()
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	ctrl := resp.GetCtrl()
	if ctrl == nil {
		return "", fmt.Errorf("unexpected tinode response (no ctrl)")
	}
	switch code := ctrl.GetCode(); {
	case code >= 200 && code < 300:
		return user, nil // Tinode authenticated this username/password.
	case code == 401 || code == 403:
		return "", ErrInvalidCredentials
	default:
		return "", fmt.Errorf("tinode login: %d %s", code, ctrl.GetText())
	}
}
