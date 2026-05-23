package handler

import (
	"encoding/json"
	"myfirewall/internal/service"
	"myfirewall/pkg/models"
	"net/http"
)

type Handler struct {
	service service.Service
}

func NewHandler(svc service.Service) *Handler {
	return &Handler{
		service: svc,
	}
}

// ========== Existing Methods ==========

func (h *Handler) AddRule(w http.ResponseWriter, r *http.Request) {
	var rule models.Rule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.service.AddRule(rule); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(rule)
}

func (h *Handler) DeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "rule id required", http.StatusBadRequest)
		return
	}
	if err := h.service.DeleteRule(id); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.service.GetRules()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rules)
}

func (h *Handler) GetLogs(w http.ResponseWriter, r *http.Request) {
	logs := h.service.GetLogs()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(logs)
}

func (h *Handler) Start(w http.ResponseWriter, r *http.Request) {
	iface := r.URL.Query().Get("interface")
	if iface == "" {
		iface = "eth0"
	}
	if err := h.service.Start(iface); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":    "started",
		"interface": iface,
	})
}

func (h *Handler) Stop(w http.ResponseWriter, r *http.Request) {
	h.service.Stop()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status": "stopped",
	})
}

// ========== DNS Tunnel Methods ==========

func (h *Handler) AddDNSTunnelRule(w http.ResponseWriter, r *http.Request) {
	var rule models.DNSTunnelRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.service.AddDNSTunnelRule(rule); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(rule)
}

func (h *Handler) DeleteDNSTunnelRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "DNS rule id required", http.StatusBadRequest)
		return
	}
	if err := h.service.DeleteDNSTunnelRule(id); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetDNSTunnelRules(w http.ResponseWriter, r *http.Request) {
	rules, err := h.service.GetDNSTunnelRules()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rules)
}

func (h *Handler) GetDNSDetections(w http.ResponseWriter, r *http.Request) {
	detections := h.service.GetDNSDetections()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(detections)
}

// ========== Map Markers (NEW) ==========

func (h *Handler) GetMarkers(w http.ResponseWriter, r *http.Request) {
	detections := h.service.GetDNSDetections()

	type Marker struct {
		Lat       float64 `json:"lat"`
		Lng       float64 `json:"lng"`
		Domain    string  `json:"domain"`
		Country   string  `json:"country"`
		Timestamp string  `json:"timestamp"`
	}

	markers := []Marker{}
	for _, d := range detections {
		// Добавляем только точки с координатами
		if d.Latitude != 0 || d.Longitude != 0 {
			markers = append(markers, Marker{
				Lat:       d.Latitude,
				Lng:       d.Longitude,
				Domain:    d.Domain,
				Country:   d.Country,
				Timestamp: d.Timestamp.Format("2006-01-02 15:04:05"),
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(markers)
}
