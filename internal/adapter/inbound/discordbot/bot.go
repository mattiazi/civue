// Package discordbot is an inbound adapter exposing the RemediationService as a
// Discord slash command (/fix). It depends on the inbound port, not on the
// concrete service.
package discordbot

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/bwmarrin/discordgo"
	"github.com/mattiazi/civue/internal/core/domain"
	"github.com/mattiazi/civue/internal/core/port"
)

var fixCommand = &discordgo.ApplicationCommand{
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
}

// Bot wires a Discord session to the RemediationService.
type Bot struct {
	session    *discordgo.Session
	svc        port.RemediationService
	registered []*discordgo.ApplicationCommand
}

// New builds a Bot from a Discord bot token and the core service.
func New(token string, svc port.RemediationService) (*Bot, error) {
	session, err := discordgo.New("Bot " + token)
	if err != nil {
		return nil, err
	}
	return &Bot{session: session, svc: svc}, nil
}

// Start opens the Discord session and registers the slash command.
func (b *Bot) Start() error {
	b.session.Identify.Intents = 0 // no privileged intents needed for slash cmds
	b.session.AddHandler(b.onReady)
	b.session.AddHandler(b.onInteraction)

	if err := b.session.Open(); err != nil {
		return err
	}

	appID := b.session.State.User.ID
	cmd, err := b.session.ApplicationCommandCreate(appID, "", fixCommand)
	if err != nil {
		_ = b.session.Close()
		return fmt.Errorf("create command %s: %w", fixCommand.Name, err)
	}
	b.registered = append(b.registered, cmd)
	log.Println("[discord] comandi registrati, bot online")
	return nil
}

// Stop deregisters commands and closes the session.
func (b *Bot) Stop() {
	appID := b.session.State.User.ID
	for _, cmd := range b.registered {
		_ = b.session.ApplicationCommandDelete(appID, "", cmd.ID)
	}
	_ = b.session.Close()
}

func (b *Bot) onReady(_ *discordgo.Session, r *discordgo.Ready) {
	log.Printf("[discord] loggato come %s", r.User.Username)
}

func (b *Bot) onInteraction(s *discordgo.Session, i *discordgo.InteractionCreate) {
	if i.Type != discordgo.InteractionApplicationCommand {
		return
	}
	if i.ApplicationCommandData().Name != "fix" {
		return
	}

	cveID := strings.TrimSpace(i.ApplicationCommandData().Options[0].StringValue())

	_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
		Type: discordgo.InteractionResponseDeferredChannelMessageWithSource,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	remediations, err := b.svc.Remediate(ctx, []string{cveID})
	var content string
	if err != nil || len(remediations) == 0 {
		content = fmt.Sprintf("Impossibile generare la remediation per %s.", cveID)
	} else {
		content = formatRemediation(remediations[0])
	}

	_, _ = s.FollowupMessageCreate(i.Interaction, true, &discordgo.WebhookParams{Content: content})
}

func formatRemediation(r domain.Remediation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Remediation %s** _(destinatario: %s)_\n", r.CVEID, r.Audience)
	for _, step := range r.Steps {
		fmt.Fprintf(&b, "- %s\n", step)
	}
	return b.String()
}
