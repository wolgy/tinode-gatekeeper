// Command gatekeeper runs the Tinode invite-code plugin:
//   - a gRPC server that Tinode connects to and consults (FireHose) to gate
//     new-account registration behind an invite code, and
//   - a small Bearer-token HTTP API to generate/list/revoke codes in real time.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/tinode/chat/pbx"
	"github.com/wolgy/tinode-gatekeeper/internal/admin"
	"github.com/wolgy/tinode-gatekeeper/internal/plugin"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"google.golang.org/grpc"
)

func main() {
	grpcListen := flag.String("listen", "0.0.0.0:40051", "gRPC address for the Tinode plugin API")
	adminListen := flag.String("admin-listen", "127.0.0.1:40052", "HTTP address for the admin API")
	dbPath := flag.String("db", "gatekeeper.db", "SQLite database file path")
	tagPrefix := flag.String("tag-prefix", "code:", "invite-code tag prefix in {acc} packets")
	token := flag.String("token", os.Getenv("GATEKEEPER_TOKEN"), "admin API bearer token (or env GATEKEEPER_TOKEN)")
	flag.Parse()

	if *token == "" {
		log.Fatal("gatekeeper: admin token is required (--token or GATEKEEPER_TOKEN)")
	}

	st, err := store.NewSQLite(*dbPath)
	if err != nil {
		log.Fatalf("gatekeeper: open db %s: %v", *dbPath, err)
	}
	defer st.Close()

	// Admin HTTP API.
	adminSrv := &http.Server{
		Addr:              *adminListen,
		Handler:           admin.New(st, *token).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("gatekeeper: admin HTTP API on %s", *adminListen)
		if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gatekeeper: admin server: %v", err)
		}
	}()

	// gRPC plugin server (Tinode connects here).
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
