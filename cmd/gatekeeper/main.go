// Command gatekeeper runs the Tinode invite-code plugin:
//   - a gRPC server that Tinode consults (FireHose) to gate new-account
//     registration behind an invite code, and
//   - an HTTP API to generate/list/revoke codes and to log in (tinode account)
//     for the web admin panel.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/tinode/chat/pbx"
	"github.com/wolgy/tinode-gatekeeper/internal/admin"
	"github.com/wolgy/tinode-gatekeeper/internal/plugin"
	"github.com/wolgy/tinode-gatekeeper/internal/session"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodeauth"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodedb"
	"google.golang.org/grpc"
)

func main() {
	grpcListen := flag.String("listen", "0.0.0.0:40051", "gRPC address for the Tinode plugin API")
	adminListen := flag.String("admin-listen", "127.0.0.1:40052", "HTTP address for the admin API")
	dbPath := flag.String("db", "gatekeeper.db", "SQLite database file path")
	tagPrefix := flag.String("tag-prefix", "code:", "invite-code tag prefix in {acc} packets")
	token := flag.String("token", os.Getenv("GATEKEEPER_TOKEN"), "admin API bearer token / session-signing key (or env GATEKEEPER_TOKEN)")
	adminLogins := flag.String("admin-logins", envOr("ADMIN_LOGINS", "ken"), "comma-separated tinode logins allowed to manage codes")
	tinodeGRPC := flag.String("tinode-grpc", envOr("TINODE_GRPC", "tinode-srv:16060"), "tinode Node gRPC address (for login validation)")
	tinodeAPIKey := flag.String("tinode-apikey", envOr("TINODE_API_KEY", "AQEAAAABAAD_rAp4DJh05a1HAwFT3A6K"), "tinode API key")
	sessionTTL := flag.Duration("session-ttl", durationEnv("SESSION_TTL", 12*time.Hour), "admin session lifetime")
	cookiePath := flag.String("cookie-path", envOr("COOKIE_PATH", "/admin"), "admin session cookie Path")
	tinodePGDSN := flag.String("tinode-pg-dsn", os.Getenv("TINODE_PG_DSN"), "tinode PostgreSQL DSN (enables account management; empty disables)")
	flag.Parse()

	if *token == "" {
		log.Fatal("gatekeeper: admin token is required (--token or GATEKEEPER_TOKEN)")
	}

	st, err := store.NewSQLite(*dbPath)
	if err != nil {
		log.Fatalf("gatekeeper: open db %s: %v", *dbPath, err)
	}
	defer st.Close()

	var accounts tinodedb.AccountStore
	if *tinodePGDSN != "" {
		db, err := tinodedb.Open(context.Background(), *tinodePGDSN)
		if err != nil {
			log.Fatalf("gatekeeper: connect tinode pg: %v", err)
		}
		defer db.Close()
		accounts = db
		log.Printf("gatekeeper: account management enabled (tinode pg)")
	} else {
		log.Printf("gatekeeper: account management disabled (no TINODE_PG_DSN)")
	}

	adminSrv := &http.Server{
		Addr: *adminListen,
		Handler: admin.New(admin.Config{
			Store:       st,
			Token:       *token,
			Auth:        tinodeauth.NewGRPC(*tinodeGRPC, *tinodeAPIKey),
			Sessions:    session.New(*token, *sessionTTL),
			AdminLogins: strings.Split(*adminLogins, ","),
			CookiePath:  *cookiePath,
			Accounts:    accounts,
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("gatekeeper: admin HTTP API on %s (admins=%s, tinode=%s)", *adminListen, *adminLogins, *tinodeGRPC)
		if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gatekeeper: admin server: %v", err)
		}
	}()

	lis, err := net.Listen("tcp", *grpcListen)
	if err != nil {
		log.Fatalf("gatekeeper: listen %s: %v", *grpcListen, err)
	}
	grpcSrv := grpc.NewServer()
	pbx.RegisterPluginServer(grpcSrv, plugin.New(st, *tagPrefix))
	log.Printf("gatekeeper: plugin gRPC on %s (invite-code tag prefix %q, db %s)", *grpcListen, *tagPrefix, *dbPath)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Fatalf("gatekeeper: grpc serve: %v", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func durationEnv(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		log.Printf("gatekeeper: %s=%q is not a valid duration, using default %s", key, v, def)
	}
	return def
}
