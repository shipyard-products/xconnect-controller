package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/ai-workspace-services/xconnect-controller/internal/agentserver"
	"github.com/ai-workspace-services/xconnect-controller/internal/auth"
	"github.com/ai-workspace-services/xconnect-controller/internal/httpapi"
	"github.com/ai-workspace-services/xconnect-controller/internal/observability"
	"github.com/ai-workspace-services/xconnect-controller/internal/overlay"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tracingMgr, traceErr := observability.NewTracingManager(ctx, "web-saas-xconnect-controller")
	if traceErr != nil {
		logger.Warn("tracing disabled", "err", traceErr)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tracingMgr.Shutdown(shutdownCtx); err != nil {
			logger.Warn("tracing shutdown failed", "err", err)
		}
	}()
	tracingMgr.StartWatcher(ctx, 5*time.Second, func(provider string, reloadErr error) {
		if reloadErr != nil {
			logger.Warn("tracing reload error", "tracing_provider", provider, "err", reloadErr)
			return
		}
		logger.Info("tracing configuration reloaded", "tracing_provider", provider)
	})

	db, err := openDatabase()
	if err != nil {
		logger.Error("failed to initialize database", "err", err)
		os.Exit(1)
	}

	overlayCfg, err := overlay.ConfigFromEnv()
	if err != nil {
		logger.Error("invalid overlay configuration", "err", err)
		os.Exit(1)
	}
	overlayCfg.SchemaManaged = parseBool(os.Getenv("XCONNECT_SCHEMA_MANAGED"))
	overlayService, err := overlay.NewService(db, overlayCfg)
	if err != nil {
		logger.Error("failed to initialize overlay service", "err", err)
		os.Exit(1)
	}
	cleanupCfg, cleanupCfgErr := overlay.SessionCleanupConfigFromEnv()
	if cleanupCfgErr != nil {
		logger.Warn("invalid overlay enrollment session cleanup configuration; using defaults", "err", cleanupCfgErr)
		cleanupCfg = overlay.DefaultSessionCleanupConfig()
	}
	var cleanupDone <-chan struct{}
	if !cleanupCfg.Enabled {
		logger.Info("overlay enrollment session cleanup disabled")
	} else {
		logger.Info("starting overlay enrollment session cleanup",
			"interval", cleanupCfg.Interval.String(),
			"retention", cleanupCfg.Retention.String(),
			"batch_size", cleanupCfg.BatchSize,
		)
		cleanupDone = overlayService.StartSessionCleanupWithConfig(ctx, cleanupCfg, func(deleted int64, cleanupErr error) {
			if cleanupErr != nil {
				if errors.Is(cleanupErr, context.Canceled) && ctx.Err() != nil {
					return
				}
				logger.Warn("overlay enrollment session cleanup failed", "deleted", deleted, "err", cleanupErr)
				return
			}
			if deleted > 0 {
				logger.Info("pruned expired overlay enrollment sessions", "deleted", deleted)
			}
		})
	}

	var userReader auth.UserReader
	if db.Migrator().HasTable("users") {
		userReader = auth.NewGORMUserReader(db)
	}
	verifierCfg := auth.VerifierConfigFromEnv(userReader)
	verifierCfg.HTTPClient = tracingMgr.WrapHTTPClient(verifierCfg.HTTPClient)
	verifier := auth.NewVerifier(verifierCfg)

	agentStore := agentserver.NewGORMStore(db)
	agentCfg, err := agentserver.LoadConfigFromEnv()
	if err != nil {
		logger.Error("invalid agent server configuration", "err", err)
		os.Exit(1)
	}
	agentRegistry, err := agentserver.NewRegistry(agentCfg)
	if err != nil {
		logger.Error("failed to initialize agent registry", "err", err)
		os.Exit(1)
	}
	agentRegistry.SetStore(agentStore)
	agentRegistry.SetLogger(logger.With("component", "agent-registry"))
	if loadErr := agentRegistry.Load(ctx); loadErr != nil {
		logger.Warn("failed to preload agent registry from store", "err", loadErr)
	}
	agentServerSvc := agentserver.NewService(agentStore, agentRegistry, verifier, agentserver.ServiceConfigFromEnv())

	middlewares := []gin.HandlerFunc{tracingMgr.Middleware()}

	router := httpapi.NewRouter(httpapi.Server{
		Overlay:     overlayService,
		AgentServer: agentServerSvc,
		Verifier:    verifier,
		Middlewares: middlewares,
		DBHealth: func(probeCtx context.Context) error {
			sqlDB, sqlErr := db.DB()
			if sqlErr != nil {
				return sqlErr
			}
			return sqlDB.PingContext(probeCtx)
		},
	})

	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		port := strings.TrimSpace(os.Getenv("PORT"))
		if port == "" {
			port = "8080"
		}
		addr = ":" + port
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("xconnect-controller listening", "addr", addr, "schema_managed", overlayCfg.SchemaManaged, "tracing_provider", tracingMgr.Provider())
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("http server error", "err", serveErr)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("graceful shutdown timed out", "err", err)
	}
	if cleanupDone != nil {
		select {
		case <-cleanupDone:
		case <-shutdownCtx.Done():
			logger.Warn("overlay enrollment session cleanup shutdown timed out")
		}
	}
	agentRegistry.Close()
}

const (
	defaultDBMaxOpenConns    = 8
	defaultDBMaxIdleConns    = 2
	defaultDBConnMaxIdleTime = 2 * time.Minute
	defaultDBConnMaxLifetime = 15 * time.Minute
)

func configurePostgresPool(sqlDB *sql.DB) {
	sqlDB.SetMaxOpenConns(defaultDBMaxOpenConns)
	sqlDB.SetMaxIdleConns(defaultDBMaxIdleConns)
	sqlDB.SetConnMaxIdleTime(defaultDBConnMaxIdleTime)
	sqlDB.SetConnMaxLifetime(defaultDBConnMaxLifetime)
}

func openDatabase() (*gorm.DB, error) {
	if dsn := strings.TrimSpace(os.Getenv("DATABASE_URL")); dsn != "" {
		if strings.HasPrefix(dsn, "sqlite://") || strings.HasPrefix(dsn, "file:") || strings.HasSuffix(dsn, ".db") {
			return gorm.Open(sqlite.Open(strings.TrimPrefix(dsn, "sqlite://")), &gorm.Config{})
		}
		sqlDB, err := observability.OpenPostgres(dsn)
		if err != nil {
			return nil, err
		}
		configurePostgresPool(sqlDB)
		return gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{})
	}
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if host == "" {
		return gorm.Open(sqlite.Open("file:xconnect_controller.db?cache=shared"), &gorm.Config{})
	}
	port := strings.TrimSpace(os.Getenv("DB_PORT"))
	if port == "" {
		port = "5432"
	}
	user := firstNonEmpty(os.Getenv("POSTGRES_USER"), os.Getenv("DB_USER"), "postgres")
	pass := firstNonEmpty(os.Getenv("POSTGRES_PASSWORD"), os.Getenv("DB_PASSWORD"))
	name := firstNonEmpty(os.Getenv("DB_NAME"), "account")
	sslMode := firstNonEmpty(os.Getenv("DB_SSLMODE"), "disable")
	pgURL := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(user, pass),
		Host:   fmt.Sprintf("%s:%s", host, port),
		Path:   name,
	}
	q := pgURL.Query()
	q.Set("sslmode", sslMode)
	pgURL.RawQuery = q.Encode()
	sqlDB, err := observability.OpenPostgres(pgURL.String())
	if err != nil {
		return nil, err
	}
	configurePostgresPool(sqlDB)
	return gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func parseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
