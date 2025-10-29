package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bwmarrin/discordgo"
)

var (
	appCommands = []*discordgo.ApplicationCommand{
		{
			Name:        "fix",
			Description: "Analizza una CVE e suggerisce fix pratici",
			Options: []*discordgo.ApplicationCommandOption{
				{
					Type:        discordgo.ApplicationCommandOptionString,
					Name:        "cve_id",
					Description: "Es. CVE-2024-12345",
					Required:    true,
				},
			},
		},
	}
)

func main() {
	token := os.Getenv("DISCORD_BOT_TOKEN")
	if token == "" {
		log.Fatal("DISCORD_BOT_TOKEN mancante")
	}

	dg, err := discordgo.New("Bot " + token)
	if err != nil {
		log.Fatalf("errore new session: %v", err)
	}
	dg.Identify.Intents = 0 // no privileged intents with slash cmds

	dg.AddHandler(onReady)
	dg.AddHandler(onInteraction)

	if err := dg.Open(); err != nil {
		log.Fatalf("errore open: %v", err)
	}
	defer dg.Close()

	appID := dg.State.User.ID
	for _, cmd := range appCommands {
		if _, err := dg.ApplicationCommandCreate(appID, "", cmd); err != nil {
			log.Fatalf("create command %s: %v", cmd.Name, err)
		}
	}
	log.Println("Comandi registrati, bot online.")

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	// cleanup
	for _, cmd := range appCommands {
		_ = dg.ApplicationCommandDelete(appID, "", cmd.ID)
	}
	log.Println("Bot arrestato.")
}

func onReady(s *discordgo.Session, r *discordgo.Ready) {
	log.Printf("Loggato come %s#%s", r.User.Username, r.User.Discriminator)
}

func onInteraction(s *discordgo.Session, i *discordgo.InteractionCreate) {
	if i.Type != discordgo.InteractionApplicationCommand {
		return
	}
	name := i.ApplicationCommandData().Name

	switch name {
	case "fix":
		cve := strings.TrimSpace(i.ApplicationCommandData().Options[0].StringValue())
		handleFix(s, i, cve)
	}
}

func handleFix(s *discordgo.Session, i *discordgo.InteractionCreate, cveID string) {
	_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
		Type: discordgo.InteractionResponseDeferredChannelMessageWithSource,
	})

	summary := fetchCVESummary(cveID) // best effort
	prompt := fmt.Sprintf(`Sei un DevSecOps engineer. Spiega in modo chiaro, ma conciso la CVE %s.
JSON con i dati della CVE: %s

Fornisci:
1) Rischio e impatto
2) Versioni affette / versioni sicure
3) Fix immediati (patch/upgrade)
4) Mitigazioni temporanee
5) Verifiche in CI/CD (test/controlli)
Rispondi conciso con bullet point e un frammento di codice o comando utile.`, cveID, summary)

	answer := askLLM(prompt)
	content := fmt.Sprintf("**Analisi %s**\n%s", cveID, answer)

	_, _ = s.FollowupMessageCreate(i.Interaction, true, &discordgo.WebhookParams{
		Content: content,
	})
}

/**
* Fetch CVE da cve.circl.lu API
 */
func fetchCVESummary(cveID string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	url := "https://cve.circl.lu/api/cve/" + cveID
	log.Printf("[CVE] GET %s", url)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	rt := time.Since(start)

	if err != nil {
		log.Printf("[CVE] ERRORE richiesta: %v (durata=%s)", err, rt)
		return "(errore durante il fetch, eseguo senza contesto aggiuntivo)"
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		log.Printf("[CVE] Status %d, body: %s (durata=%s)", resp.StatusCode, string(b), rt)
		return "(errore durante il fetch, eseguo senza contesto aggiuntivo)"
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("[CVE] Errore lettura body: %v (durata=%s)", err, rt)
		return "(errore durante il fetch, eseguo senza contesto aggiuntivo)"
	}

	return string(bodyBytes)
}

func askLLM(prompt string) string {
	apiKey := os.Getenv("OPENAI_API_KEY")
	model := "gpt-5-mini"

	if apiKey == "" {
		log.Printf("[LLM] Nessuna OPENAI_API_KEY trovata. Uso fallback statico.")
		return "- **Rischio**: potenziale RCE.\n- **Fix**: aggiorna alla versione più recente disponibile.\n- **Mitigazione**: disabilita feature vulnerabile, WAF, regole IDS.\n- **CI**: aggiungi uno scan SCA e un test che fallisce se la versione è affetta."
	}

	// Costruisci payload
	body := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": "Sei un DevSecOps engineer conciso e pratico."},
			{"role": "user", "content": prompt},
		},
	}

	b, _ := json.Marshal(body)
	endpoint := "https://api.openai.com/v1/chat/completions"

	reqPreview := string(b)
	log.Printf("[LLM] POST %s | model=%s | payload=%s", endpoint, model, reqPreview)

	req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req = req.WithContext(ctx)

	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	rt := time.Since(start)
	if err != nil {
		log.Printf("[LLM] ERRORE HTTP: %v (durata=%s)", err, rt)
		return "Errore chiamando il modello. Riprova più tardi. " + err.Error()
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	respPreview := string(respBytes)

	if resp.StatusCode != http.StatusOK {
		log.Printf("[LLM] Status %d. Body: %s (durata=%s)", resp.StatusCode, respPreview, rt)
		return fmt.Sprintf("LLM ha risposto con status %d. Controlla i log.", resp.StatusCode)
	}

	log.Printf("[LLM] 200 OK (durata=%s). Body: %s", rt, respPreview)

	// Parse JSON response
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		log.Printf("[LLM] JSON decode error: %v", err)
		return "Errore nel parsing della risposta del modello."
	}
	if len(out.Choices) == 0 {
		log.Printf("[LLM] Nessuna choice nella risposta.") // should not happen. But API changes happened here in the past
		return "Nessuna risposta dal modello."
	}
	return out.Choices[0].Message.Content
}
