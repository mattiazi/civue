// Package port declares the interfaces (ports) that connect the core to the
// outside world. Inbound (driving) ports are implemented by the core and called
// by inbound adapters; outbound (driven) ports are implemented by outbound
// adapters and called by the core.
package port

import (
	"context"

	"github.com/mattiazi/civue/internal/core/domain"
)

// RemediationService is the inbound (driving) port. Inbound adapters such as
// the HTTP API and the Discord bot depend on this interface, not on the
// concrete service implementation.
type RemediationService interface {
	// Remediate resolves one or more CVE IDs into actionable remediations.
	// A failure on a single CVE is degraded gracefully and does not abort the
	// remaining ones.
	Remediate(ctx context.Context, cveIDs []string) ([]domain.Remediation, error)
}
