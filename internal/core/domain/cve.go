// Package domain contains the technology-agnostic core entities of civue.
// It must not import any adapter package, SDK, or framework.
package domain

// Audience identifies who should act on a remediation. The right audience
// depends on the nature of the vulnerability (e.g. a library upgrade is for a
// developer, a firewall rule for IT, a pipeline/scanner change for DevOps).
type Audience string

const (
	AudienceIT        Audience = "it"
	AudienceDeveloper Audience = "developer"
	AudienceDevOps    Audience = "devops"
)

// CVE holds the context gathered about a vulnerability. Summary is the raw
// context returned by a CVEProvider (typically JSON) and is passed as-is to a
// RemediationAdvisor.
type CVE struct {
	ID      string
	Summary string
}

// Remediation is the actionable advice produced for a single CVE: a handful of
// concrete steps, aimed at a specific Audience, understandable by someone who
// is not a security expert.
type Remediation struct {
	CVEID    string   `json:"cve_id"`
	Audience Audience `json:"audience"`
	Steps    []string `json:"steps"`
}
