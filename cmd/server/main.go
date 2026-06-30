package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"soc-platform/internal/alert"
	"soc-platform/internal/api"
	"soc-platform/internal/db"
	"soc-platform/internal/detect"
	"soc-platform/internal/models"
	"soc-platform/internal/parser"
)

func main() {
	dsn := getEnv("DATABASE_URL", "postgres://soc:soc@localhost:5432/soc?sslmode=disable")
	authLogPath := getEnv("AUTH_LOG_PATH", "/var/log/auth.log")
	nginxLogPath := getEnv("NGINX_LOG_PATH", "/var/log/nginx/access.log")
	httpPort := getEnv("HTTP_PORT", "8080")

	dbConn, err := db.Connect(dsn)
	if err != nil {
		log.Fatalf("failed to connect to db: %v", err)
	}
	defer dbConn.Close()

	if err := db.Migrate(dbConn); err != nil {
		log.Fatalf("failed to migrate db: %v", err)
	}
	log.Println("database ready")

	emailNotifier := alert.NewEmailNotifierFromEnv()

	engine := detect.NewEngine(dbConn, detect.DefaultConfig(), func(a models.Alert) {
		log.Printf("[ALERT][%s] %s: %s", a.Severity, a.RuleName, a.Title)
		emailNotifier.Notify(a)
	})

	// Tail auth.log: each line is parsed and, if recognized, written to log_events.
	go parser.TailFile(dbConn, authLogPath, func(line string) {
		ev, ok := parser.ParseAuthLine(line, time.Now().Year())
		if !ok {
			return
		}
		if err := db.InsertEvent(dbConn, ev); err != nil {
			log.Printf("insert auth event error: %v", err)
		}
	}, 3*time.Second)

	// Tail nginx access.log similarly.
	go parser.TailFile(dbConn, nginxLogPath, func(line string) {
		ev, ok := parser.ParseNginxLine(line)
		if !ok {
			return
		}
		if err := db.InsertEvent(dbConn, ev); err != nil {
			log.Printf("insert nginx event error: %v", err)
		}
	}, 3*time.Second)

	// Run detection rules on a fixed interval. 15s is frequent enough for a demo
	// without hammering Postgres with aggregate queries.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			engine.Run()
		}
	}()

	server := api.NewServer(dbConn)
	log.Printf("SOC dashboard listening on :%s", httpPort)
	if err := http.ListenAndServe(":"+httpPort, server.Routes()); err != nil {
		log.Fatalf("http server error: %v", err)
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
