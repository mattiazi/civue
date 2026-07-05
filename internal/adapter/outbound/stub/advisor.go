// Package stub is an outbound adapter implementing port.RemediationAdvisor with
// static, generic advice. It lets civue run without an ANTHROPIC_API_KEY and
// demonstrates that advisors are swappable behind the port.
package stub

import (
	"context"

	"github.com/mattiazi/civue/internal/core/domain"
)

// Advisor returns fixed, generic remediation steps.
type Advisor struct{}

// New builds the stub advisor.
func New() *Advisor { return &Advisor{} }

// Advise ignores the CVE context and returns generic best-practice steps.
func (Advisor) Advise(_ context.Context, cve domain.CVE) (domain.Remediation, error) {
	return domain.Remediation{
		CVEID:    cve.ID,
		Audience: domain.AudienceIT,
		Steps: []string{
			"Aggiorna il componente affetto all'ultima versione disponibile.",
			"Se non puoi aggiornare subito, disabilita la funzionalità vulnerabile o applica una regola WAF/IDS.",
			"Aggiungi uno scan delle dipendenze (SCA) in CI che fallisca sulle versioni affette.",
		},
	}, nil
}
