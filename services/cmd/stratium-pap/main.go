// Command stratium-pap is the admin plane: the first component in this
// system that authenticates a human, and the only internet-facing one. It
// verifies an OIDC bearer token against the customer's IdP, resolves a role
// from a configured claim, and gates every route on it (Task 1); Task 3
// adds this binary's first database access, the stratium_pap_login
// connection Task 2's migration built the grants for, and the CRUD routes
// (policies.go, agents.go, tier_overrides.go) that use it -- every route is
// reachable only by a verified operator holding a sufficient role, so the
// security foundation Task 1 proved is what everything here depends on.
//
// The tenant (STRATIUM_PAP_TENANT_ID) is read once, here, at startup, and
// nowhere else in this binary -- see server.go's package doc for how the
// HTTP surface keeps that true, and internal/store.New, called once below
// with cfg.TenantID, for how it stays true all the way down to the write
// connection this binary now holds. config.go's own doc comment covers why
// it, like every other required value, has no default to guess.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/lib/pq" // registers the "postgres" database/sql driver

	"github.com/stratiumdata/stratium/internal/config"
	"github.com/stratiumdata/stratium/internal/principal"
	"github.com/stratiumdata/stratium/internal/store"
)

// shutdownTimeout bounds Shutdown -- the http.Server analogue of
// cmd/stratium-pdp/main.go's own shutdownTimeout for GracefulStop: a
// connection that never finishes must not prevent the process from
// exiting once a shutdown signal arrives.
const shutdownTimeout = 10 * time.Second

// readHeaderTimeout bounds how long ListenAndServe waits for a client to
// finish sending request headers -- the standard defense against a
// slow-headers client tying up a connection indefinitely, worth stating
// explicitly (net/http's own zero value is "no timeout") specifically
// because this is the one binary in this system reachable from the
// internet.
const readHeaderTimeout = 5 * time.Second

// The rest of the server's ceilings. readTimeout covers a whole request,
// body included; idleTimeout closes a kept-alive connection nobody is using.
// There is no write timeout: nothing here measures how long a handler may
// legitimately take to answer.
const (
	readTimeout = 30 * time.Second
	idleTimeout = 120 * time.Second
	// maxBodyBytes is far above any real request: the largest is a policy's
	// text.
	maxBodyBytes = 1 << 20
	// testEvalTimeout is the deadline on each evaluation the policy test
	// endpoint runs, the PDP's own default (STRATIUM_POLICY_EVAL_TIMEOUT).
	testEvalTimeout = 2 * time.Second
)

// limitBody refuses a request whose declared body is over maxBodyBytes with
// 413, and cuts off the read of an undeclared one at the same size, which the
// handler's own decoding then reports as a bad request.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBodyBytes {
			http.Error(w, fmt.Sprintf("request body is over the %d byte limit", maxBodyBytes),
				http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("stratium-pap exited with error", "error", err)
		os.Exit(1)
	}
}

// run does the real work and returns an error instead of calling os.Exit
// itself, matching cmd/stratium-pdp/main.go's own run -- so main's deferred
// cleanup (db.Close, added this task) has a single, testable place to live.
func run(logger *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// OIDC discovery is deliberately a separate, later step from
	// loadConfig above, not folded into it -- see config.go's own doc
	// comment: loadConfig checks presence and syntax only (pure, no
	// network), while discovery is real I/O against the configured
	// issuer and fails for a different reason (an unreachable or
	// non-conformant IdP, not a missing environment variable). The same
	// layering cmd/stratium-pdp/main.go uses for token.Load, called
	// separately after its own config.Load.
	oidcCtx, oidcCancel := context.WithTimeout(context.Background(), cfg.OIDCTimeout)
	defer oidcCancel()
	verifier, err := NewVerifier(oidcCtx, cfg.OIDCIssuer, cfg.OIDCAudience, cfg.OIDCTimeout, cfg.OIDCKeyRefresh)
	if err != nil {
		return fmt.Errorf("initialize OIDC verifier: %w", err)
	}

	// The database connection, opened here for the first time in this
	// binary's history (Task 1/2 had none -- see the package doc). This
	// process authenticates as stratium_pap_login (deploy/docker/
	// init-db.sql; migrations/000016_stratium_pap_role), the write role
	// Task 2 built, never stratium_app: STRATIUM_PAP_DATABASE_URL names
	// which identity connects, and CreatePolicy/CreateAgent/
	// CreateTierOverride succeeding at all depends on it naming the right
	// one -- a URL misconfigured to stratium_app would fail every write
	// closed with a permission-denied error, not silently reuse a
	// read-only grant, since stratium_app has no INSERT/UPDATE/DELETE on
	// any of these tables (N3).
	db, err := sql.Open("postgres", config.WithApplicationName(cfg.DatabaseURL, "stratium-pap"))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if cerr := db.Close(); cerr != nil {
			logger.Error("closing database", "error", cerr)
		}
	}()

	store.LimitPool(db, cfg.DBMaxOpenConns)

	pingCtx, pingCancel := context.WithTimeout(context.Background(), cfg.DBTimeout)
	defer pingCancel()
	if err := db.PingContext(pingCtx); err != nil {
		return fmt.Errorf("connect to database within %s: %w", cfg.DBTimeout, err)
	}
	if err := store.CheckServingRole(pingCtx, db); err != nil {
		return fmt.Errorf("database role startup check: %w", err)
	}

	repo := store.New(db, cfg.TenantID)
	registry := newPolicyRegistry()

	if principal.ChangeableClaim(cfg.ApproverClaim) {
		logger.Warn("STRATIUM_PAP_APPROVER_CLAIM names a claim that a person or their administrator can change; "+
			"use one the identity provider never reassigns, such as sub or oid", "claim", cfg.ApproverClaim)
	}

	srv := NewServer(verifier, cfg.RoleClaim, cfg.ApproverClaim, cfg.Roles, repo, registry, uiConfig{
		Issuer:   cfg.OIDCIssuer,
		ClientID: cfg.OIDCClientID,
		Audience: cfg.OIDCAudience,
		Scope:    cfg.OIDCScope,
		// From the discovery NewVerifier already performed above, not from
		// cfg: the authorization and token endpoints need not share the
		// issuer's origin, and the admin UI's connect-src has to name the
		// origins the browser actually reaches. See Verifier.BrowserEndpoints.
		IdPEndpoints: verifier.BrowserEndpoints(),
	})
	if cfg.MCPEnabled {
		srv.EnableMCP()
		logger.Info("serving the API's reads as MCP tools at /mcp (STRATIUM_PAP_MCP_ENABLED=true)")
	}
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           limitBody(srv),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
	}

	logger.Info("stratium-pap starting: administration API for agents, delegations, and policy", "tenant_id", cfg.TenantID, "listen_addr", cfg.ListenAddr,
		"oidc_issuer", cfg.OIDCIssuer)
	return serve(logger, httpServer)
}

// serve runs httpServer until it errors or a SIGINT/SIGTERM arrives, then
// shuts it down gracefully, forcing a close if shutdownTimeout elapses
// first. The http.Server analogue of cmd/stratium-pdp/main.go's own serve
// for a grpc.Server.
func serve(logger *slog.Logger, httpServer *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.ListenAndServe() }()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
	}

	logger.Info("shutdown signal received, stopping gracefully", "timeout", shutdownTimeout)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Warn("graceful shutdown did not complete cleanly", "error", err)
	}
	return nil
}
