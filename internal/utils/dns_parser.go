package utils

import (
	"encoding/binary"
	"fmt"
	"math"
	"myfirewall/pkg/models"
	"net"
	"strings"
	"time"
)

type DNSParser struct{}

func NewDNSParser() *DNSParser {
	return &DNSParser{}
}

// CalculateEntropy вычисляет энтропию Шеннона для строки
// Чем выше энтропия (ближе к 5 для строчных букв), тем более случайной считается строка
func CalculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	charCount := make(map[rune]int)
	for _, ch := range s {
		charCount[ch]++
	}

	var entropy float64
	length := float64(len(s))
	for _, count := range charCount {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ParseDNSQuery парсит DNS запрос из UDP пакета
func (p *DNSParser) ParseDNSQuery(data []byte, srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) (*models.DNSQuery, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("packet too small for DNS header")
	}

	dnsID := binary.BigEndian.Uint16(data[0:2])

	// Проверяем, что это запрос (QR бит = 0)
	flags := binary.BigEndian.Uint16(data[2:4])
	if (flags & 0x8000) != 0 {
		return nil, fmt.Errorf("not a query (response)")
	}

	qdcount := binary.BigEndian.Uint16(data[4:6])
	if qdcount == 0 {
		return nil, fmt.Errorf("no questions")
	}

	offset := 12
	domain, newOffset, err := p.parseDomainName(data, offset)
	if err != nil {
		return nil, err
	}
	offset = newOffset

	if offset+4 > len(data) {
		return nil, fmt.Errorf("incomplete query")
	}

	qtype := binary.BigEndian.Uint16(data[offset : offset+2])
	qclass := binary.BigEndian.Uint16(data[offset+2 : offset+4])

	query := &models.DNSQuery{
		ID:         dnsID,
		Domain:     domain,
		QueryType:  getQueryTypeName(qtype),
		QueryClass: getQueryClassName(qclass),
		SourceIP:   srcIP,
		SourcePort: srcPort,
		DestIP:     dstIP,
		DestPort:   dstPort,
		PacketSize: len(data),
		Timestamp:  time.Now(),
	}

	return query, nil
}

func (p *DNSParser) parseDomainName(data []byte, offset int) (string, int, error) {
	var parts []string
	originalOffset := offset

	for {
		if offset >= len(data) {
			return "", originalOffset, fmt.Errorf("unexpected end of packet")
		}

		length := int(data[offset])
		if length == 0 {
			offset++
			break
		}

		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return "", originalOffset, fmt.Errorf("incomplete pointer")
			}
			ptrOffset := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			domain, _, err := p.parseDomainName(data, ptrOffset)
			if err != nil {
				return "", originalOffset, err
			}
			parts = append(parts, domain)
			offset += 2
			break
		}

		offset++
		if offset+length > len(data) {
			return "", originalOffset, fmt.Errorf("label length exceeds packet")
		}

		label := string(data[offset : offset+length])
		parts = append(parts, label)
		offset += length
	}

	return strings.Join(parts, "."), offset, nil
}

// DetectTunnel проверяет, похож ли DNS запрос на туннель
func (p *DNSParser) DetectTunnel(query *models.DNSQuery, rules []models.DNSTunnelRule) *models.DNSTunnelDetection {
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		// 1. Проверка по длине домена
		if rule.MinDomainLength > 0 && len(query.Domain) > rule.MinDomainLength {
			return &models.DNSTunnelDetection{
				Timestamp: time.Now(),
				SourceIP:  query.SourceIP,
				Domain:    query.Domain,
				QueryType: query.QueryType,
				QueryRate: 0,
				Entropy:   0,
				Reason:    fmt.Sprintf("Домен слишком длинный: %d символов", len(query.Domain)),
				Action:    rule.Action,
			}
		}

		// 2. НОВОЕ: Проверка энтропии (случайности символов)
		if rule.MaxEntropy > 0 {
			entropy := CalculateEntropy(query.Domain)
			if entropy > rule.MaxEntropy {
				return &models.DNSTunnelDetection{
					Timestamp: time.Now(),
					SourceIP:  query.SourceIP,
					Domain:    query.Domain,
					QueryType: query.QueryType,
					QueryRate: 0,
					Entropy:   entropy,
					Reason:    fmt.Sprintf("Слишком высокая энтропия: %.2f (макс: %.2f)", entropy, rule.MaxEntropy),
					Action:    rule.Action,
				}
			}
		}

		// 3. Проверка на TXT записи (часто используются для туннелей)
		if query.QueryType == "TXT" && len(query.Domain) > 30 {
			return &models.DNSTunnelDetection{
				Timestamp: time.Now(),
				SourceIP:  query.SourceIP,
				Domain:    query.Domain,
				QueryType: query.QueryType,
				QueryRate: 0,
				Entropy:   0,
				Reason:    "TXT запрос с длинным доменом - возможный туннель",
				Action:    rule.Action,
			}
		}

		// 4. Проверка на блокированные домены
		for _, blockedDomain := range rule.BlockedDomains {
			if strings.Contains(query.Domain, blockedDomain) {
				return &models.DNSTunnelDetection{
					Timestamp: time.Now(),
					SourceIP:  query.SourceIP,
					Domain:    query.Domain,
					QueryType: query.QueryType,
					QueryRate: 0,
					Entropy:   0,
					Reason:    fmt.Sprintf("Заблокированный домен: %s", blockedDomain),
					Action:    rule.Action,
				}
			}
		}
	}

	return nil
}

func getQueryTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func getQueryClassName(qclass uint16) string {
	switch qclass {
	case 1:
		return "IN"
	case 3:
		return "CHAOS"
	case 4:
		return "HESIOD"
	default:
		return fmt.Sprintf("CLASS%d", qclass)
	}
}
