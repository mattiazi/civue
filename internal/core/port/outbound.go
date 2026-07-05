package port

import (
	"context"

	"github.com/mattiazi/civue/internal/core/domain"
)

// CVEProvider is an outbound (driven) port: it fetches context about a CVE from
// some external source. Implemented by outbound adapters (e.g. circl).
type CVEProvider interface {
	Fetch(ctx context.Context, cveID string) (domain.CVE, error)
}

// RemediationAdvisor is an outbound (driven) port: given the context of a CVE,
// it produces actionable remediation advice. Implemented by outbound adapters
// (e.g. an AI advisor, or a static stub).
type RemediationAdvisor interface {
	Advise(ctx context.Context, cve domain.CVE) (domain.Remediation, error)
}
