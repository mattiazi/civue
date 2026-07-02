// Command civue is the composition root: it reads configuration from the
// environment, instantiates the adapters, wires them into the core service, and
// starts the inbound adapters. All dependency direction points inward
// (adapter -> core); this file is the only place that knows about every piece.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	anthropicadapter "github.com/mattiazi/civue/internal/adapter/outbound/anthropic"
	"github.com/mattiazi/civue/internal/adapter/inbound/discordbot"
	"github.com/mattiazi/civue/internal/adapter/inbound/httpapi"
	"github.com/mattiazi/civue/internal/adapter/outbound/circl"
	"github.com/mattiazi/civue/internal/adapter/outbound/stub"
	"github.com/mattiazi/civue/internal/core/port"
	"github.com/mattiazi/civue/internal/core/service"
)

func main() {
	// --- Outbound adapters (driven ports) ---
	provider := circl.New()

	var advisor port.RemediationAdvisor
	if os.Getenv("ANTHROPIC_API_KEY") != "" {
		advisor = anthropicadapter.New()
		log.Println("[civue] advisor: Anthropic Claude")
	} else {
		advisor = stub.New()
		log.Println("[civue] ANTHROPIC_API_KEY mancante: uso l'advisor statico di fallback")
	}

	// --- Core ---
	svc := service.New(provider, advisor)

	// --- Inbound adapters (driving ports) ---
	// Discord is optional: it only starts if a token is configured.
	var bot *discordbot.Bot
	if token := os.Getenv("DISCORD_BOT_TOKEN"); token != "" {
		b, err := discordbot.New(token, svc)
		if err != nil {
			log.Fatalf("[civue] errore creazione bot Discord: %v", err)
		}
		if err := b.Start(); err != nil {
			log.Fatalf("[civue] errore avvio bot Discord: %v", err)
		}
		bot = b
		defer bot.Stop()
	} else {
		log.Println("[civue] DISCORD_BOT_TOKEN mancante: avvio in modalità solo-HTTP")
	}

	// HTTP always starts.
	addr := ":" + port_or(os.Getenv("PORT"), "8080")
	server := &http.Server{Addr: addr, Handler: httpapi.New(svc).Routes()}

	go func() {
		log.Printf("[civue] HTTP in ascolto su %s", addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[civue] errore HTTP server: %v", err)
		}
	}()

	// --- Graceful shutdown ---
	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	<-stopCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	log.Println("[civue] arrestato")
}

func port_or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
