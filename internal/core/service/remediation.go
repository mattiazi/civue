// Package service implements the core application logic: it wires the driven
// ports together to satisfy the driving port. It depends only on domain and
// port, never on concrete adapters.
package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/mattiazi/civue/internal/core/domain"
	"github.com/mattiazi/civue/internal/core/port"
)

// Remediation orchestrates a CVEProvider and a RemediationAdvisor to satisfy
// the RemediationService inbound port.
type Remediation struct {
	provider port.CVEProvider
	advisor  port.RemediationAdvisor
}

// New builds the core service from its driven-port dependencies.
func New(provider port.CVEProvider, advisor port.RemediationAdvisor) *Remediation {
	return &Remediation{provider: provider, advisor: advisor}
}

// Remediate resolves each CVE ID into a remediation. Per-CVE failures are
// degraded gracefully: an error becomes a single-step remediation explaining
// the failure, so one bad ID never hides advice for the others. An error is
// only returned when no usable CVE IDs were supplied.
func (r *Remediation) Remediate(ctx context.Context, cveIDs []string) ([]domain.Remediation, error) {
	normalized := make([]string, 0, len(cveIDs))
	for _, id := range cveIDs {
		if id = strings.TrimSpace(id); id != "" {
			normalized = append(normalized, id)
		}
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("no CVE IDs provided")
	}

	out := make([]domain.Remediation, 0, len(normalized))
	for _, id := range normalized {
		out = append(out, r.remediateOne(ctx, id))
	}
	return out, nil
}

func (r *Remediation) remediateOne(ctx context.Context, id string) domain.Remediation {
	cve, err := r.provider.Fetch(ctx, id)
	if err != nil {
		// Best effort: still ask the advisor with empty context rather than
		// giving up on this CVE.
		cve = domain.CVE{ID: id}
	}

	rem, err := r.advisor.Advise(ctx, cve)
	if err != nil {
		return domain.Remediation{
			CVEID:    id,
			Audience: domain.AudienceIT,
			Steps:    []string{fmt.Sprintf("Impossibile generare la remediation per %s: %v", id, err)},
		}
	}
	if rem.CVEID == "" {
		rem.CVEID = id
	}
	return rem
}
