// Package httpapi is an inbound adapter exposing the RemediationService over
// HTTP. It depends on the inbound port, not on the concrete service.
package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/mattiazi/civue/internal/core/domain"
	"github.com/mattiazi/civue/internal/core/port"
)

// Handler adapts HTTP requests to the RemediationService port.
type Handler struct {
	svc port.RemediationService
}

// New builds the HTTP handler.
func New(svc port.RemediationService) *Handler {
	return &Handler{svc: svc}
}

type remediateRequest struct {
	CVEIDs []string `json:"cve_ids"`
}

type remediateResponse struct {
	Remediations []domain.Remediation `json:"remediations"`
}

// Routes returns the configured HTTP mux for the API.
func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /remediations", h.remediate)
	mux.HandleFunc("GET /healthz", h.health)
	return mux
}

func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (h *Handler) remediate(w http.ResponseWriter, r *http.Request) {
	var req remediateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.CVEIDs) == 0 {
		writeError(w, http.StatusBadRequest, "cve_ids must contain at least one CVE ID")
		return
	}

	remediations, err := h.svc.Remediate(r.Context(), req.CVEIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, remediateResponse{Remediations: remediations})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
