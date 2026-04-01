package utils

import (
	"encoding/binary"
	"myfirewall/pkg/models"
	"net"
	"time"
)

type PacketParser struct{}

func NewPacketParser() *PacketParser {
	return &PacketParser{}
}

func (p *PacketParser) ParsePacket(data []byte) (*models.Packet, error) {
	if len(data) < 20 {
		return nil, nil
	}

	version := (data[0] >> 4) & 0x0F
	if version != 4 {
		return nil, nil
	}

	headerLen := int(data[0]&0x0F) * 4
	if len(data) < headerLen {
		return nil, nil
	}

	protocol := data[9]
	srcIP := net.IP(data[12:16])
	dstIP := net.IP(data[16:20])

	packet := &models.Packet{
		SourceIP:  srcIP,
		DestIP:    dstIP,
		Protocol:  getProtocolName(protocol),
		Data:      data[headerLen:],
		Timestamp: time.Now(),
	}

	if protocol == 6 || protocol == 17 {
		if len(data) >= headerLen+8 {
			transportHeader := data[headerLen:]
			packet.SourcePort = int(binary.BigEndian.Uint16(transportHeader[0:2]))
			packet.DestPort = int(binary.BigEndian.Uint16(transportHeader[2:4]))
		}
	}

	return packet, nil
}

func getProtocolName(protocol byte) string {
	switch protocol {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return "UNKNOWN"
	}
}

func (p *PacketParser) CreateRejectPacket(originalPacket *models.Packet) []byte {
	return []byte("REJECTED")
}
