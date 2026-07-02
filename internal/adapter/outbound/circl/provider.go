// Package circl is an outbound adapter implementing port.CVEProvider by
// fetching CVE data from the public cve.circl.lu API.
package circl

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/mattiazi/civue/internal/core/domain"
)

const baseURL = "https://cve.circl.lu/api/cve/"

// Provider fetches CVE context from cve.circl.lu.
type Provider struct {
	client *http.Client
}

// New builds a Provider with a sensible request timeout.
func New() *Provider {
	return &Provider{client: &http.Client{Timeout: 6 * time.Second}}
}

// Fetch retrieves the raw CVE summary. Errors are returned to the caller; the
// core decides how to degrade (it still asks the advisor with empty context).
func (p *Provider) Fetch(ctx context.Context, cveID string) (domain.CVE, error) {
	url := baseURL + cveID
	log.Printf("[circl] GET %s", url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return domain.CVE{ID: cveID}, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return domain.CVE{ID: cveID}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return domain.CVE{ID: cveID}, fmt.Errorf("circl status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return domain.CVE{ID: cveID}, err
	}
	return domain.CVE{ID: cveID, Summary: string(body)}, nil
}
