package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"

	"github.com/MamangRust/monitoringnetworkdns/internal/metrics"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

type DNSEvent struct {
	PID       uint32
	TID       uint32
	Comm      [16]byte
	SrcIP     uint32
	DstIP     uint32
	SrcPort   uint16
	DstPort   uint16
	QueryName [255]byte
	QueryType uint16
	Timestamp uint64
}

type NetworkEvent struct {
	PID       uint32
	TID       uint32
	Comm      [16]byte
	SrcIP     uint32
	DstIP     uint32
	SrcPort   uint16
	DstPort   uint16
	Protocol  uint8
	Bytes     uint64
	Timestamp uint64
}

type Program struct {
	collection     *ebpf.Collection
	dnsReader      *perf.Reader
	networkReader  *perf.Reader
	xdpLink        link.Link
	tcLink         link.Link
	closeFunctions []func()
}

func LoadProgram() (*Program, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memory lock: %v", err)
	}

	collection, err := ebpf.LoadCollection("bpf_bpfel.o")
	if err != nil {
		return nil, fmt.Errorf("failed to load eBPF collection: %v", err)
	}

	dnsEventsMap := collection.Maps["dns_events"]
	dnsReader, err := perf.NewReader(dnsEventsMap, os.Getpagesize()*64)
	if err != nil {
		collection.Close()
		return nil, fmt.Errorf("failed to create DNS event reader: %v", err)
	}

	networkEventsMap := collection.Maps["network_events"]
	networkReader, err := perf.NewReader(networkEventsMap, os.Getpagesize()*64)
	if err != nil {
		dnsReader.Close()
		collection.Close()
		return nil, fmt.Errorf("failed to create network event reader: %v", err)
	}

	program := &Program{
		collection:    collection,
		dnsReader:     dnsReader,
		networkReader: networkReader,
	}

	if err := program.attachPrograms(); err != nil {
		program.Stop()
		return nil, err
	}

	go program.processDNSEvents()
	go program.processNetworkEvents()

	return program, nil
}

func (p *Program) attachPrograms() error {
	iface, err := net.InterfaceByName("eth0")
	if err != nil {
		log.Printf("Warning: eth0 interface not found, trying lo: %v", err)
		iface, err = net.InterfaceByName("lo")
		if err != nil {
			return fmt.Errorf("failed to find any network interface: %v", err)
		}
	}

	xdpProg := p.collection.Programs["monitor_dns_packets"]
	if err == nil {
		xdpLink, err := link.AttachXDP(link.XDPOptions{
			Program:   xdpProg,
			Interface: iface.Index,
		})
		if err != nil {
			log.Printf("Warning: Failed to attach XDP program: %v", err)
		} else {
			p.xdpLink = xdpLink
			p.closeFunctions = append(p.closeFunctions, func() { xdpLink.Close() })
		}
	}

	tcProg := p.collection.Programs["monitor_network_traffic"]
	if err == nil {
		tcLink, err := link.AttachTracing(link.TracingOptions{
			Program:    tcProg,
			AttachType: ebpf.AttachCGroupInetIngress,
		})
		if err != nil {
			log.Printf("Warning: Failed to attach TC program: %v", err)
		} else {
			p.tcLink = tcLink
			p.closeFunctions = append(p.closeFunctions, func() { tcLink.Close() })
		}
	}

	return nil
}

func (p *Program) processDNSEvents() {
	for {
		record, err := p.dnsReader.Read()
		if err != nil {
			if err == perf.ErrClosed {
				return
			}
			log.Printf("Error reading DNS event: %v", err)
			continue
		}

		var event DNSEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Error parsing DNS event: %v", err)
			continue
		}

		p.logDNSEvent(&event)
	}
}

func (p *Program) processNetworkEvents() {
	for {
		record, err := p.networkReader.Read()
		if err != nil {
			if err == perf.ErrClosed {
				return
			}
			log.Printf("Error reading network event: %v", err)
			continue
		}

		var event NetworkEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Error parsing network event: %v", err)
			continue
		}

		p.logNetworkEvent(&event)
	}
}

func (p *Program) logDNSEvent(event *DNSEvent) {
	srcIP := formatIP(event.SrcIP)
	dstIP := formatIP(event.DstIP)
	queryName := string(bytes.TrimRight(event.QueryName[:], "\x00"))
	comm := string(bytes.TrimRight(event.Comm[:], "\x00"))

	log.Printf("DNS Query - PID: %d (%s) %s:%d -> %s:%d Query: %s Type: %d",
		event.PID,
		comm,
		srcIP, event.SrcPort,
		dstIP, event.DstPort,
		queryName, event.QueryType)

	metrics.RecordDNSQuery(queryName, fmt.Sprintf("%d", event.QueryType), srcIP, dstIP, event.PID)
	metrics.UpdateProcessActivity(comm, event.PID)
}

func (p *Program) logNetworkEvent(event *NetworkEvent) {
	srcIP := formatIP(event.SrcIP)
	dstIP := formatIP(event.DstIP)
	protocol := getProtocolName(event.Protocol)

	log.Printf("Network Traffic - PID: %d %s:%d -> %s:%d Protocol: %s Bytes: %d",
		event.PID,
		srcIP, event.SrcPort,
		dstIP, event.DstPort,
		protocol, event.Bytes)

	metrics.RecordNetworkTraffic(protocol, srcIP, dstIP, event.SrcPort, event.DstPort, event.Bytes, 1, event.PID)
}

func (p *Program) Stop() {
	log.Println("Stopping eBPF program...")

	if p.dnsReader != nil {
		p.dnsReader.Close()
	}
	if p.networkReader != nil {
		p.networkReader.Close()
	}

	for _, closeFn := range p.closeFunctions {
		closeFn()
	}

	if p.collection != nil {
		p.collection.Close()
	}
}

func formatIP(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		(ip>>0)&0xFF,
		(ip>>8)&0xFF,
		(ip>>16)&0xFF,
		(ip>>24)&0xFF)
}

func getProtocolName(protocol uint8) string {
	switch protocol {
	case syscall.IPPROTO_TCP:
		return "TCP"
	case syscall.IPPROTO_UDP:
		return "UDP"
	case syscall.IPPROTO_ICMP:
		return "ICMP"
	default:
		return fmt.Sprintf("PROTO_%d", protocol)
	}
}
