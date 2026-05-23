package models

import (
	"net"
	"time"
)

type Action string

const (
	Allow Action = "ALLOW"
	Deny  Action = "DENY"
)

type Direction string

const (
	Inbound  Direction = "INBOUND"
	Outbound Direction = "OUTBOUND"
)

type Rule struct {
	ID          string    `json:"id"`
	Port        int       `json:"port"`
	Protocol    string    `json:"protocol"`
	Action      Action    `json:"action"`
	Direction   Direction `json:"direction"`
	SourceIP    string    `json:"source_ip,omitempty"`
	DestIP      string    `json:"dest_ip,omitempty"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	Enabled     bool      `json:"enabled"`
	Priority    int       `json:"priority"`
}

type Packet struct {
	SourceIP   net.IP
	DestIP     net.IP
	SourcePort int
	DestPort   int
	Protocol   string
	Direction  Direction
	Data       []byte
	Timestamp  time.Time
}

type LogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Packet    Packet    `json:"packet"`
	RuleID    string    `json:"rule_id"`
	Action    Action    `json:"action"`
	Message   string    `json:"message"`
}

// ========== DNS Tunnel Detection ==========

// DNSQuery структура DNS запроса
type DNSQuery struct {
	ID         uint16    `json:"id"`
	Domain     string    `json:"domain"`
	QueryType  string    `json:"query_type"`
	QueryClass string    `json:"query_class"`
	SourceIP   net.IP    `json:"source_ip"`
	SourcePort int       `json:"source_port"`
	DestIP     net.IP    `json:"dest_ip"`
	DestPort   int       `json:"dest_port"`
	PacketSize int       `json:"packet_size"`
	Timestamp  time.Time `json:"timestamp"`
}

// DNSTunnelRule правило для обнаружения DNS-туннелей
type DNSTunnelRule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Action          Action    `json:"action"`
	MaxQueryRate    int       `json:"max_query_rate"`
	MinDomainLength int       `json:"min_domain_length"`
	MaxSubdomainLen int       `json:"max_subdomain_len"`
	MaxEntropy      float64   `json:"max_entropy"`
	BlockedDomains  []string  `json:"blocked_domains"`
	Enabled         bool      `json:"enabled"`
	Description     string    `json:"description"`
	CreatedAt       time.Time `json:"created_at"`
}

// DNSTunnelDetection данные о подозрительной активности
type DNSTunnelDetection struct {
	Timestamp time.Time `json:"timestamp"`
	SourceIP  net.IP    `json:"source_ip"`
	Domain    string    `json:"domain"`
	QueryType string    `json:"query_type"`
	QueryRate float64   `json:"query_rate"`
	Entropy   float64   `json:"entropy"` // ДОБАВЛЕНО: значение энтропии
	Reason    string    `json:"reason"`
	Action    Action    `json:"action"`
	// НОВЫЕ ПОЛЯ ДЛЯ КАРТЫ
	Country   string  `json:"country"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}
