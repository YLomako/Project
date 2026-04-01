package handler

import (
	"encoding/json"
	"html/template"
	"myfirewall/internal/service"
	"myfirewall/pkg/models"
	"net/http"
	"sort"
	"strings"
	"time"
)

type WebHandler struct {
	service   service.Service
	templates *template.Template
}

func NewWebHandler(svc service.Service) *WebHandler {
	funcMap := template.FuncMap{
		"toLower": strings.ToLower,
	}

	tmpl, err := template.New("index.html").Funcs(funcMap).ParseFiles("web/templates/index.html")
	if err != nil {
		panic(err)
	}

	return &WebHandler{
		service:   svc,
		templates: tmpl,
	}
}

type DetectionView struct {
	Timestamp string
	SourceIP  string
	Domain    string
	Reason    string
	Action    string
	Severity  string
}

func (h *WebHandler) Dashboard(w http.ResponseWriter, r *http.Request) {
	detections := h.service.GetDNSDetections()

	detectionList := make([]DetectionView, 0)
	for _, d := range detections {
		severity := "LOW"
		if len(d.Domain) > 60 {
			severity = "HIGH"
		} else if len(d.Domain) > 40 {
			severity = "MEDIUM"
		}

		timestamp := d.Timestamp
		if timestamp.IsZero() {
			timestamp = time.Now()
		}

		detectionList = append(detectionList, DetectionView{
			Timestamp: timestamp.Format("02.01.2006, 15:04:05"),
			SourceIP:  d.SourceIP.String(),
			Domain:    d.Domain,
			Reason:    d.Reason,
			Action:    string(d.Action),
			Severity:  severity,
		})
	}

	// Сортировка по времени (новые сверху)
	sort.Slice(detectionList, func(i, j int) bool {
		return detectionList[i].Timestamp > detectionList[j].Timestamp
	})

	data := map[string]interface{}{
		"Detections":    detectionList,
		"TotalRequests": len(detections),
		"TotalAlerts":   countAlerts(detections),
		"CurrentTime":   time.Now().Format("02.01.2006, 15:04:05"),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err := h.templates.Execute(w, data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func countAlerts(detections []models.DNSTunnelDetection) int {
	count := 0
	for _, d := range detections {
		if d.Action == models.Deny {
			count++
		}
	}
	return count
}

func (h *WebHandler) GetStatsJSON(w http.ResponseWriter, r *http.Request) {
	detections := h.service.GetDNSDetections()

	totalAlerts := 0
	for _, d := range detections {
		if d.Action == models.Deny {
			totalAlerts++
		}
	}

	stats := map[string]interface{}{
		"total_requests": len(detections),
		"total_alerts":   totalAlerts,
		"current_time":   time.Now().Format("2006-01-02 15:04:05"),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}
