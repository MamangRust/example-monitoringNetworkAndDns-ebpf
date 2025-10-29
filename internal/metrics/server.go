package metrics

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	dnsQueriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "dns_queries_total",
			Help: "Total number of DNS queries observed",
		},
		[]string{"query_name", "query_type", "src_ip", "dst_ip"},
	)

	networkBytesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "network_bytes_total",
			Help: "Total number of network bytes observed",
		},
		[]string{"protocol", "src_ip", "dst_ip", "src_port", "dst_port"},
	)

	networkPacketsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "network_packets_total",
			Help: "Total number of network packets observed",
		},
		[]string{"protocol", "src_ip", "dst_ip", "src_port", "dst_port"},
	)

	ebpfEventsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ebpf_events_total",
			Help: "Total number of eBPF events processed",
		},
		[]string{"event_type", "pid"},
	)

	processMetrics = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "dns_monitor_process_active",
			Help: "Active processes monitored for DNS activity",
		},
		[]string{"comm", "pid"},
	)
)

type Server struct {
	server *http.Server
}

func NewServer() *Server {
	registry := prometheus.NewRegistry()
	registry.MustRegister(dnsQueriesTotal)
	registry.MustRegister(networkBytesTotal)
	registry.MustRegister(networkPacketsTotal)
	registry.MustRegister(ebpfEventsTotal)
	registry.MustRegister(processMetrics)

	server := &http.Server{
		Addr:         ":8080",
		Handler:      promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}

	return &Server{server: server}
}

func (s *Server) Start() {
	log.Printf("Metrics server starting on %s", s.server.Addr)
	if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("Metrics server error: %v", err)
	}
}

func (s *Server) Stop() {
	if s.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.server.Shutdown(ctx)
	}
}

func RecordDNSQuery(queryName, queryType, srcIP, dstIP string, pid uint32) {
	dnsQueriesTotal.WithLabelValues(queryName, queryType, srcIP, dstIP).Inc()
	ebpfEventsTotal.WithLabelValues("dns", fmt.Sprintf("%d", pid)).Inc()
}

func RecordNetworkTraffic(protocol, srcIP, dstIP string, srcPort, dstPort uint16, bytes, packets uint64, pid uint32) {
	networkBytesTotal.WithLabelValues(protocol, srcIP, dstIP, fmt.Sprintf("%d", srcPort), fmt.Sprintf("%d", dstPort)).Add(float64(bytes))
	networkPacketsTotal.WithLabelValues(protocol, srcIP, dstIP, fmt.Sprintf("%d", srcPort), fmt.Sprintf("%d", dstPort)).Inc()
	ebpfEventsTotal.WithLabelValues("network", fmt.Sprintf("%d", pid)).Inc()
}

func UpdateProcessActivity(comm string, pid uint32) {
	processMetrics.WithLabelValues(comm, fmt.Sprintf("%d", pid)).Set(1)
}
