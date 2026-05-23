package service

import (
	"fmt"
	"myfirewall/internal/repository"
	"myfirewall/internal/utils"
	"myfirewall/pkg/models"
	"net"
	"os"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang"
	"github.com/sirupsen/logrus"
)

var log = logrus.New()

func init() {
	log.SetFormatter(&logrus.TextFormatter{
		FullTimestamp:   true,
		TimestampFormat: "2006-01-02 15:04:05",
		ForceColors:     true,
	})
	log.SetLevel(logrus.DebugLevel)
	fmt.Println("[INIT] Logrus initialized")
}

type Service interface {
	AddRule(rule models.Rule) error
	DeleteRule(id string) error
	GetRules() ([]models.Rule, error)
	ProcessPacket(packet models.Packet) (models.Action, error)
	Start(interfaceName string) error
	Stop()
	GetLogs() []models.LogEntry
	AddDNSTunnelRule(rule models.DNSTunnelRule) error
	DeleteDNSTunnelRule(id string) error
	GetDNSTunnelRules() ([]models.DNSTunnelRule, error)
	GetDNSDetections() []models.DNSTunnelDetection
}

type service struct {
	repo            repository.Repository
	parser          *utils.PacketParser
	logs            []models.LogEntry
	logMutex        sync.RWMutex
	running         bool
	portMap         map[int]bool
	portMu          sync.RWMutex
	listeners       map[int]net.Listener
	listenersMu     sync.RWMutex
	dnsParser       *utils.DNSParser
	dnsRules        []models.DNSTunnelRule
	dnsRulesMu      sync.RWMutex
	dnsStats        map[string]*dnsStats
	dnsStatsMu      sync.RWMutex
	dnsDetections   []models.DNSTunnelDetection
	dnsDetectionsMu sync.RWMutex
	udpConn         *net.UDPConn
	geoipDB         *geoip2.Reader
	testIPCounter   int
	testIPMu        sync.Mutex
}

type dnsStats struct {
	queries    []time.Time
	totalBytes int
	lastAlert  time.Time
}

func NewService(repo repository.Repository) Service {
	srv := &service{
		repo:          repo,
		parser:        utils.NewPacketParser(),
		dnsParser:     utils.NewDNSParser(),
		logs:          make([]models.LogEntry, 0),
		portMap:       make(map[int]bool),
		listeners:     make(map[int]net.Listener),
		dnsStats:      make(map[string]*dnsStats),
		dnsRules:      make([]models.DNSTunnelRule, 0),
		dnsDetections: make([]models.DNSTunnelDetection, 0),
		testIPCounter: 0,
	}

	geoipDB, err := geoip2.Open("data/GeoLite2-City.mmdb")
	if err != nil {
		log.Warn("GeoIP database not found or invalid. Map features disabled.")
		srv.geoipDB = nil
	} else {
		srv.geoipDB = geoipDB
		log.Info("GeoIP database loaded successfully. Map features enabled.")
	}

	return srv
}

func (s *service) getLocationFromIP(ip net.IP) (string, float64, float64) {
	if s.geoipDB == nil {
		return "Unknown", 0, 0
	}
	record, err := s.geoipDB.City(ip)
	if err != nil {
		return "Unknown", 0, 0
	}
	country := record.Country.Names["ru"]
	if country == "" {
		country = record.Country.Names["en"]
	}
	if country == "" {
		country = "Unknown"
	}
	return country, record.Location.Latitude, record.Location.Longitude
}

// getQueryRate возвращает количество запросов в минуту для указанного IP
func (s *service) getQueryRate(ip net.IP) float64 {
	key := ip.String()
	s.dnsStatsMu.RLock()
	defer s.dnsStatsMu.RUnlock()

	stats, exists := s.dnsStats[key]
	if !exists || len(stats.queries) == 0 {
		return 0
	}

	// Берём запросы за последнюю минуту
	cutoff := time.Now().Add(-1 * time.Minute)
	count := 0
	for _, t := range stats.queries {
		if t.After(cutoff) {
			count++
		}
	}
	return float64(count)
}

// isQueryRateExceeded проверяет, превышает ли частота запросов установленный порог
func (s *service) isQueryRateExceeded(ip net.IP, rules []models.DNSTunnelRule) bool {
	rate := s.getQueryRate(ip)
	for _, rule := range rules {
		if rule.Enabled && rule.MaxQueryRate > 0 && rate > float64(rule.MaxQueryRate) {
			return true
		}
	}
	return false
}

func (s *service) stopListener(port int) {
	s.listenersMu.Lock()
	defer s.listenersMu.Unlock()
	if listener, exists := s.listeners[port]; exists {
		listener.Close()
		delete(s.listeners, port)
		log.WithField("port", port).Info("Listener stopped and removed")
	}
}

func (s *service) ensurePortClosed(port int) {
	s.portMu.Lock()
	delete(s.portMap, port)
	s.portMu.Unlock()
	s.stopListener(port)
}

func (s *service) AddDNSTunnelRule(rule models.DNSTunnelRule) error {
	s.dnsRulesMu.Lock()
	defer s.dnsRulesMu.Unlock()
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("dns-rule-%d", time.Now().UnixNano())
	}
	rule.CreatedAt = time.Now()
	s.dnsRules = append(s.dnsRules, rule)
	log.WithFields(logrus.Fields{"name": rule.Name, "action": rule.Action}).Info("Added DNS rule")
	return nil
}

func (s *service) DeleteDNSTunnelRule(id string) error {
	s.dnsRulesMu.Lock()
	defer s.dnsRulesMu.Unlock()
	for i, rule := range s.dnsRules {
		if rule.ID == id {
			s.dnsRules = append(s.dnsRules[:i], s.dnsRules[i+1:]...)
			log.WithField("id", id).Info("Deleted DNS rule")
			return nil
		}
	}
	return fmt.Errorf("DNS rule %s not found", id)
}

func (s *service) GetDNSTunnelRules() ([]models.DNSTunnelRule, error) {
	s.dnsRulesMu.RLock()
	defer s.dnsRulesMu.RUnlock()
	return s.dnsRules, nil
}

func (s *service) GetDNSDetections() []models.DNSTunnelDetection {
	s.dnsDetectionsMu.RLock()
	defer s.dnsDetectionsMu.RUnlock()
	return s.dnsDetections
}

func (s *service) addDNSDetection(detection models.DNSTunnelDetection) {
	s.dnsDetectionsMu.Lock()
	defer s.dnsDetectionsMu.Unlock()
	if detection.Timestamp.IsZero() {
		detection.Timestamp = time.Now()
	}
	s.dnsDetections = append(s.dnsDetections, detection)
	if len(s.dnsDetections) > 1000 {
		s.dnsDetections = s.dnsDetections[len(s.dnsDetections)-1000:]
	}
}

func (s *service) handleDNSPacket(data []byte, srcIP net.IP, srcPort int, dstIP net.IP, dstPort int) {
	fmt.Printf("[UDP] Got packet on port %d from %s\n", dstPort, srcIP.String())

	if dstPort != 5354 && srcPort != 5354 {
		fmt.Printf("[UDP] Not DNS port, skipping\n")
		return
	}

	query, err := s.dnsParser.ParseDNSQuery(data, srcIP, srcPort, dstIP, dstPort)
	if err != nil {
		fmt.Printf("[UDP] DNS parse error: %v\n", err)
		return
	}

	fmt.Printf("[UDP] DNS query: %s (%s)\n", query.Domain, query.QueryType)

	// Обновляем статистику ДО проверки частоты
	s.updateDNSStats(query)

	s.dnsRulesMu.RLock()
	rules := make([]models.DNSTunnelRule, len(s.dnsRules))
	copy(rules, s.dnsRules)
	s.dnsRulesMu.RUnlock()

	// НОВОЕ: Проверка частоты запросов
	if s.isQueryRateExceeded(query.SourceIP, rules) {
		rate := s.getQueryRate(query.SourceIP)
		fmt.Printf("[UDP] HIGH QUERY RATE! %.2f requests/min from %s\n", rate, query.SourceIP.String())

		detection := &models.DNSTunnelDetection{
			Timestamp: time.Now(),
			SourceIP:  query.SourceIP,
			Domain:    query.Domain,
			QueryType: query.QueryType,
			QueryRate: rate,
			Entropy:   0, // ДОБАВЛЕНО: поле энтропии (при частотной блокировке не считается)
			Reason:    fmt.Sprintf("Слишком высокая частота запросов: %.2f запросов/мин", rate),
			Action:    models.Deny,
		}

		log.WithFields(logrus.Fields{
			"source": detection.SourceIP.String(),
			"domain": detection.Domain,
			"rate":   rate,
		}).Warn("HIGH QUERY RATE DETECTED!")

		if s.geoipDB != nil {
			country, lat, lon := s.getLocationFromIP(detection.SourceIP)
			detection.Country = country
			detection.Latitude = lat
			detection.Longitude = lon
		}

		s.addDNSDetection(*detection)
		s.addLog(models.Packet{SourceIP: srcIP, DestIP: dstIP, Protocol: "DNS"}, "", models.Deny, fmt.Sprintf("High query rate: %.2f req/min", rate))
		log.WithField("domain", query.Domain).Warn("DNS query BLOCKED (high rate)")
		return
	}

	detection := s.dnsParser.DetectTunnel(query, rules)

	if detection != nil {
		fmt.Printf("[UDP] SUSPICIOUS DNS! %s\n", detection.Reason)

		// ВРЕМЕННО: подменяем IP на разные адреса для демонстрации карты
		s.testIPMu.Lock()
		testIPs := []string{
			"8.8.8.8",        // США (Калифорния)
			"1.1.1.1",        // Австралия
			"208.67.222.222", // Великобритания
			"77.88.8.8",      // Россия
			"9.9.9.9",        // Япония
		}
		idx := s.testIPCounter % len(testIPs)
		detection.SourceIP = net.ParseIP(testIPs[idx])
		s.testIPCounter++
		s.testIPMu.Unlock()

		log.WithFields(logrus.Fields{
			"source": detection.SourceIP.String(),
			"domain": detection.Domain,
			"type":   detection.QueryType,
			"reason": detection.Reason,
		}).Warn("SUSPICIOUS DNS QUERY!")

		if s.geoipDB != nil {
			country, lat, lon := s.getLocationFromIP(detection.SourceIP)
			detection.Country = country
			detection.Latitude = lat
			detection.Longitude = lon
		}

		s.addDNSDetection(*detection)
		s.addLog(models.Packet{SourceIP: srcIP, DestIP: dstIP, Protocol: "DNS"}, "", models.Deny, fmt.Sprintf("DNS tunnel: %s - %s", query.Domain, detection.Reason))
		if detection.Action == models.Deny {
			log.WithField("domain", query.Domain).Warn("DNS query BLOCKED")
		}
	} else {
		fmt.Printf("[UDP] Normal DNS query\n")
		log.WithFields(logrus.Fields{
			"domain": query.Domain,
			"type":   query.QueryType,
			"from":   srcIP,
		}).Debug("DNS query")
	}
}

func (s *service) updateDNSStats(query *models.DNSQuery) {
	key := query.SourceIP.String()
	s.dnsStatsMu.Lock()
	defer s.dnsStatsMu.Unlock()
	stats, exists := s.dnsStats[key]
	if !exists {
		stats = &dnsStats{queries: make([]time.Time, 0)}
		s.dnsStats[key] = stats
	}
	stats.queries = append(stats.queries, query.Timestamp)
	// Очищаем старые записи (старше 1 минуты)
	cutoff := time.Now().Add(-1 * time.Minute)
	newQueries := make([]time.Time, 0)
	for _, t := range stats.queries {
		if t.After(cutoff) {
			newQueries = append(newQueries, t)
		}
	}
	stats.queries = newQueries
}

func (s *service) listenUDP() {
	fmt.Println("[UDP] ========== listenUDP STARTED ==========")
	addr, err := net.ResolveUDPAddr("udp", ":5354")
	if err != nil {
		fmt.Printf("[UDP] Resolve error: %v\n", err)
		return
	}
	fmt.Printf("[UDP] Address: %v\n", addr)
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		fmt.Printf("[UDP] Listen error: %v\n", err)
		return
	}
	s.udpConn = conn
	defer conn.Close()
	fmt.Println("[UDP] UDP listener started on port 5354")
	buffer := make([]byte, 65536)
	fmt.Println("[UDP] Waiting for data...")
	for s.running {
		n, remoteAddr, err := conn.ReadFromUDP(buffer)
		if err != nil {
			if !s.running {
				return
			}
			continue
		}
		fmt.Printf("[UDP] ========== GOT DATA! %d bytes from %s ==========\n", n, remoteAddr.IP.String())
		s.handleDNSPacket(buffer[:n], remoteAddr.IP, remoteAddr.Port, net.ParseIP("0.0.0.0"), 5354)
	}
}

func (s *service) AddRule(rule models.Rule) error {
	fmt.Printf("[DEBUG] ========== AddRule CALLED ==========\n")
	fmt.Printf("[DEBUG] Port: %d, Action: %s, Enabled: %v\n", rule.Port, rule.Action, rule.Enabled)
	if rule.Port < 1 || rule.Port > 65535 {
		return fmt.Errorf("invalid port: %d", rule.Port)
	}
	if rule.Protocol != "TCP" && rule.Protocol != "UDP" && rule.Protocol != "ICMP" {
		return fmt.Errorf("unsupported protocol: %s", rule.Protocol)
	}
	if rule.Action != models.Allow && rule.Action != models.Deny {
		return fmt.Errorf("invalid action: %s", rule.Action)
	}
	log.WithFields(logrus.Fields{
		"port":        rule.Port,
		"protocol":    rule.Protocol,
		"action":      rule.Action,
		"description": rule.Description,
	}).Info("Added rule")
	if rule.Action == models.Deny || !rule.Enabled {
		fmt.Printf("[DEBUG] Deny or disabled rule for port %d. Closing port.\n", rule.Port)
		s.ensurePortClosed(rule.Port)
	} else if rule.Action == models.Allow && rule.Enabled {
		fmt.Printf("[DEBUG] Allow rule for port %d. Ensuring port is closed before opening.\n", rule.Port)
		s.ensurePortClosed(rule.Port)
		s.portMu.Lock()
		s.portMap[rule.Port] = true
		s.portMu.Unlock()
		log.WithField("port", rule.Port).Info("Port added to proxy")
		fmt.Printf("[DEBUG] Calling listenOnPort(%d)...\n", rule.Port)
		go s.listenOnPort(rule.Port)
	}
	return s.repo.Add(rule)
}

func (s *service) DeleteRule(id string) error {
	rule, err := s.repo.Get(id)
	if err == nil {
		s.ensurePortClosed(rule.Port)
		log.WithField("port", rule.Port).Info("Port removed from proxy")
	}
	log.WithField("rule_id", id).Info("Deleted rule")
	return s.repo.Delete(id)
}

func (s *service) GetRules() ([]models.Rule, error) {
	return s.repo.GetAll()
}

func (s *service) ProcessPacket(packet models.Packet) (models.Action, error) {
	fmt.Printf("[PROCESS] Packet: %s:%d -> %s:%d (%s)\n",
		packet.SourceIP, packet.SourcePort, packet.DestIP, packet.DestPort, packet.Protocol)
	if packet.DestPort == 5354 || packet.SourcePort == 5354 {
		fmt.Printf("[PROCESS] DNS packet detected on port %d\n", packet.DestPort)
		s.handleDNSPacket(packet.Data, packet.SourceIP, packet.SourcePort, packet.DestIP, packet.DestPort)
	}
	rules, err := s.repo.GetAll()
	if err != nil {
		return models.Deny, err
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if s.matchRule(packet, rule) {
			log.WithFields(logrus.Fields{
				"port":        rule.Port,
				"protocol":    rule.Protocol,
				"description": rule.Description,
			}).Info("ALLOWED")
			allowMsg := fmt.Sprintf("ALLOWED: port %d (%s) by rule: %s",
				rule.Port, rule.Protocol, rule.Description)
			s.addLog(packet, rule.ID, rule.Action, allowMsg)
			return rule.Action, nil
		}
	}
	log.WithFields(logrus.Fields{
		"dest_port": packet.DestPort,
		"protocol":  packet.Protocol,
	}).Warn("BLOCKED")
	denyMsg := fmt.Sprintf("BLOCKED: port %d (%s) - no matching rule", packet.DestPort, packet.Protocol)
	s.addLog(packet, "", models.Deny, denyMsg)
	return models.Deny, nil
}

func (s *service) matchRule(packet models.Packet, rule models.Rule) bool {
	if packet.Direction != rule.Direction {
		return false
	}
	if rule.Protocol != "" && rule.Protocol != packet.Protocol {
		return false
	}
	var port int
	if rule.Direction == models.Inbound {
		port = packet.DestPort
	} else {
		port = packet.SourcePort
	}
	if rule.Port != 0 && rule.Port != port {
		return false
	}
	if rule.Direction == models.Inbound && rule.SourceIP != "" {
		if packet.SourceIP.String() != rule.SourceIP {
			return false
		}
	}
	if rule.Direction == models.Outbound && rule.DestIP != "" {
		if packet.DestIP.String() != rule.DestIP {
			return false
		}
	}
	return true
}

func (s *service) Start(interfaceName string) error {
	fmt.Printf("[START] Starting firewall on interface %s\n", interfaceName)
	log.WithField("interface", interfaceName).Info("Starting firewall")
	s.running = true
	go s.monitorPorts()
	go s.listenUDP()
	log.Info("Firewall started in TCP proxy + UDP DNS monitoring mode")
	log.Info("DNS monitoring active on port 5354")
	return nil
}

func (s *service) monitorPorts() {
	fmt.Println("[MONITOR] Port monitoring started")
	log.Info("Port monitoring started")
	for s.running {
		s.portMu.RLock()
		ports := make([]int, 0, len(s.portMap))
		for port := range s.portMap {
			ports = append(ports, port)
		}
		s.portMu.RUnlock()
		fmt.Printf("[MONITOR] Active ports: %v\n", ports)
		time.Sleep(5 * time.Second)
	}
}

func (s *service) listenOnPort(port int) {
	fmt.Printf("[DEBUG] ========== listenOnPort(%d) CALLED ==========\n", port)
	fmt.Printf("[LISTEN] Starting to listen on port %d\n", port)
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		fmt.Printf("[DEBUG] listenOnPort ERROR: %v\n", err)
		fmt.Printf("[LISTEN] Error listening on port %d: %v\n", port, err)
		return
	}
	s.listenersMu.Lock()
	s.listeners[port] = listener
	s.listenersMu.Unlock()
	defer func() {
		s.listenersMu.Lock()
		delete(s.listeners, port)
		s.listenersMu.Unlock()
		listener.Close()
		fmt.Printf("[DEBUG] Listener for port %d closed\n", port)
	}()
	fmt.Printf("[DEBUG] listenOnPort(%d) SUCCESS! Listener created\n", port)
	fmt.Printf("[LISTEN] Started listening on port %d\n", port)
	for s.running {
		conn, err := listener.Accept()
		if err != nil {
			if !s.running {
				return
			}
			continue
		}
		fmt.Printf("[LISTEN] New connection on port %d!\n", port)
		go s.handleTCPConnection(conn, port)
	}
}

func (s *service) handleTCPConnection(conn net.Conn, port int) {
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.TCPAddr)
	remoteAddr := conn.RemoteAddr().(*net.TCPAddr)
	log.WithFields(logrus.Fields{
		"src":  fmt.Sprintf("%s:%d", remoteAddr.IP, remoteAddr.Port),
		"dst":  fmt.Sprintf("%s:%d", localAddr.IP, localAddr.Port),
		"port": port,
	}).Info("TCP connection")
	packet := models.Packet{
		SourceIP:   remoteAddr.IP,
		SourcePort: remoteAddr.Port,
		DestIP:     localAddr.IP,
		DestPort:   localAddr.Port,
		Protocol:   "TCP",
		Direction:  models.Inbound,
		Timestamp:  time.Now(),
		Data:       make([]byte, 0),
	}
	action, _ := s.ProcessPacket(packet)
	if action == models.Deny {
		log.WithField("port", port).Warn("TCP connection BLOCKED")
		return
	}
	log.WithField("port", port).Info("TCP connection ALLOWED")
}

func (s *service) Stop() {
	log.Info("Stopping firewall...")
	s.running = false
	s.listenersMu.Lock()
	for port, listener := range s.listeners {
		listener.Close()
		log.WithField("port", port).Info("Listener closed during shutdown")
	}
	s.listenersMu.Unlock()
	if s.udpConn != nil {
		s.udpConn.Close()
	}
	log.Info("Firewall stopped")
}

func (s *service) addLog(packet models.Packet, ruleID string, action models.Action, message string) {
	s.logMutex.Lock()
	defer s.logMutex.Unlock()
	logEntry := models.LogEntry{
		Timestamp: time.Now(),
		Packet:    packet,
		RuleID:    ruleID,
		Action:    action,
		Message:   message,
	}
	s.logs = append(s.logs, logEntry)
	logLine := fmt.Sprintf("[%s] %s: %s\n", time.Now().Format("2006-01-02 15:04:05"), action, message)
	f, err := os.OpenFile("firewall.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err == nil {
		defer f.Close()
		f.WriteString(logLine)
	}
	if len(s.logs) > 1000 {
		s.logs = s.logs[len(s.logs)-1000:]
	}
}

func (s *service) GetLogs() []models.LogEntry {
	s.logMutex.RLock()
	defer s.logMutex.RUnlock()
	logs := make([]models.LogEntry, len(s.logs))
	copy(logs, s.logs)
	return logs
}
