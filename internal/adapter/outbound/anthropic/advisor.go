// Package anthropic is an outbound adapter implementing port.RemediationAdvisor
// using Anthropic's Claude models via the official Go SDK.
package anthropic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/mattiazi/civue/internal/core/domain"
)

const systemPrompt = `Sei un assistente che traduce vulnerabilità (CVE) in remediation pratiche.
Riceverai l'ID di una CVE e, se disponibile, dati JSON di contesto.

Regole:
- Scegli il destinatario ("audience") più adatto in base al TIPO di vulnerabilità:
  "developer" (fix nel codice/dipendenze), "devops" (patch di configurazione, pipeline, container,
  infrastruttura) oppure "it" (aggiornamenti di sistema, rete, workstation).
- Fornisci ESATTAMENTE 3 passi di remediation, concreti e azionabili.
- Il lettore NON è un esperto di security: usa linguaggio chiaro, niente gergo inutile.
- Rispondi SOLO con un oggetto JSON valido, senza testo attorno, in questa forma:
  {"audience":"developer|devops|it","steps":["passo 1","passo 2","passo 3"]}`

// Advisor generates remediation advice with Claude.
type Advisor struct {
	client anthropic.Client
	model  anthropic.Model
}

// New builds an Advisor. The Anthropic client reads ANTHROPIC_API_KEY (or an
// active `ant` profile) from the environment.
func New() *Advisor {
	return &Advisor{
		client: anthropic.NewClient(),
		model:  anthropic.ModelClaudeHaiku4_5_20251001,
	}
}

// Advise asks Claude for ~3 actionable remediation steps tailored to the right
// audience for the given CVE.
func (a *Advisor) Advise(ctx context.Context, cve domain.CVE) (domain.Remediation, error) {
	userPrompt := fmt.Sprintf("CVE: %s\nDati di contesto (JSON, può essere vuoto):\n%s", cve.ID, cve.Summary)

	resp, err := a.client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     a.model,
		MaxTokens: 512,
		System:    []anthropic.TextBlockParam{{Text: systemPrompt}},
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(userPrompt)),
		},
	})
	if err != nil {
		return domain.Remediation{}, err
	}

	text := extractText(resp)
	if strings.TrimSpace(text) == "" {
		return domain.Remediation{}, fmt.Errorf("empty response from model")
	}
	return parseRemediation(cve.ID, text), nil
}

func extractText(resp *anthropic.Message) string {
	var b strings.Builder
	for _, block := range resp.Content {
		if tb, ok := block.AsAny().(anthropic.TextBlock); ok {
			b.WriteString(tb.Text)
		}
	}
	return b.String()
}

// parseRemediation reads the model's JSON answer, falling back to splitting the
// text into lines if the model did not return clean JSON.
func parseRemediation(cveID, text string) domain.Remediation {
	var parsed struct {
		Audience string   `json:"audience"`
		Steps    []string `json:"steps"`
	}
	if raw := extractJSON(text); raw != "" {
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil && len(parsed.Steps) > 0 {
			return domain.Remediation{
				CVEID:    cveID,
				Audience: normalizeAudience(parsed.Audience),
				Steps:    parsed.Steps,
			}
		}
	}

	// Fallback: treat non-empty lines as steps.
	var steps []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			steps = append(steps, line)
		}
	}
	if len(steps) == 0 {
		steps = []string{strings.TrimSpace(text)}
	}
	return domain.Remediation{CVEID: cveID, Audience: domain.AudienceIT, Steps: steps}
}

// extractJSON returns the substring from the first '{' to the last '}', so the
// answer parses even if the model wrapped it in prose or a code fence.
func extractJSON(text string) string {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start == -1 || end == -1 || end < start {
		return ""
	}
	return text[start : end+1]
}

func normalizeAudience(a string) domain.Audience {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "developer", "dev":
		return domain.AudienceDeveloper
	case "devops":
		return domain.AudienceDevOps
	case "it":
		return domain.AudienceIT
	default:
		return domain.AudienceIT
	}
}
