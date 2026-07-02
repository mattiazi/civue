package service

import (
	"context"
	"errors"
	"testing"

	"github.com/mattiazi/civue/internal/core/domain"
)

// fakeProvider and fakeAdvisor are in-memory doubles for the driven ports. The
// hexagonal design is what makes the core testable without any network, SDK, or
// Discord client.
type fakeProvider struct {
	err error
}

func (f fakeProvider) Fetch(_ context.Context, id string) (domain.CVE, error) {
	if f.err != nil {
		return domain.CVE{}, f.err
	}
	return domain.CVE{ID: id, Summary: "summary of " + id}, nil
}

type fakeAdvisor struct {
	err error
}

func (f fakeAdvisor) Advise(_ context.Context, cve domain.CVE) (domain.Remediation, error) {
	if f.err != nil {
		return domain.Remediation{}, f.err
	}
	return domain.Remediation{
		CVEID:    cve.ID,
		Audience: domain.AudienceDeveloper,
		Steps:    []string{"step 1", "step 2", "step 3"},
	}, nil
}

func TestRemediate_MapsEachIDToARemediation(t *testing.T) {
	svc := New(fakeProvider{}, fakeAdvisor{})

	got, err := svc.Remediate(context.Background(), []string{"CVE-2021-44228", " CVE-2014-0160 ", ""})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 remediations (blank ID skipped), got %d", len(got))
	}
	if got[0].CVEID != "CVE-2021-44228" || got[1].CVEID != "CVE-2014-0160" {
		t.Fatalf("unexpected CVE IDs: %+v", got)
	}
	if len(got[0].Steps) != 3 {
		t.Fatalf("want 3 steps, got %d", len(got[0].Steps))
	}
}

func TestRemediate_NoIDs(t *testing.T) {
	svc := New(fakeProvider{}, fakeAdvisor{})
	if _, err := svc.Remediate(context.Background(), []string{"", "  "}); err == nil {
		t.Fatal("expected an error when no usable CVE IDs are provided")
	}
}

func TestRemediate_AdvisorFailureDegradesGracefully(t *testing.T) {
	svc := New(fakeProvider{}, fakeAdvisor{err: errors.New("boom")})

	got, err := svc.Remediate(context.Background(), []string{"CVE-2021-44228"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].CVEID != "CVE-2021-44228" {
		t.Fatalf("expected a degraded remediation for the CVE, got %+v", got)
	}
	if len(got[0].Steps) == 0 {
		t.Fatal("expected a degraded step explaining the failure")
	}
}

func TestRemediate_ProviderFailureStillAdvises(t *testing.T) {
	svc := New(fakeProvider{err: errors.New("network down")}, fakeAdvisor{})

	got, err := svc.Remediate(context.Background(), []string{"CVE-2021-44228"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || len(got[0].Steps) != 3 {
		t.Fatalf("expected advice even when the provider fails, got %+v", got)
	}
}
