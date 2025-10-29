# DNS & Network Monitoring with eBPF

A comprehensive network and DNS monitoring solution using eBPF, Go, and modern observability tools.

## Overview

This project monitors network traffic and DNS queries using eBPF programs attached to the kernel, with full observability stack including:

- **eBPF Programs**: Low-overhead kernel-level monitoring
- **Go Application**: User-space data processing and metrics
- **OpenTelemetry**: Distributed tracing and metrics
- **Prometheus**: Time-series metrics collection
- **Grafana**: Visualization and dashboards
- **Jaeger**: Distributed tracing

## Architecture

```mermaid
graph LR
    A[eBPF Programs<br/>Kernel Space]
    B[Go Monitor<br/>User Space]
    C[OpenTelemetry<br/>Collector]
    D[Prometheus]
    E[Grafana<br/>Dashboard]

    A --> B --> C --> D --> E

    classDef kernel fill:#458588,stroke:#282828,stroke-width:1px,color:#fbf1c7;   
    classDef user fill:#98971a,stroke:#282828,stroke-width:1px,color:#fbf1c7;     
    classDef collector fill:#d79921,stroke:#282828,stroke-width:1px,color:#fbf1c7;
    classDef metrics fill:#cc241d,stroke:#282828,stroke-width:1px,color:#fbf1c7;  
    classDef dashboard fill:#b16286,stroke:#282828,stroke-width:1px,color:#fbf1c7;

    class A kernel
    class B user
    class C collector
    class D metrics
    class E dashboard
```

## Features

- **Real-time DNS Query Monitoring**: Track all DNS queries with source/destination, query types, and process information
- **Network Traffic Analysis**: Monitor TCP/UDP traffic with byte counts and process mapping
- **eBPF Event Processing**: High-performance kernel-level event collection
- **Prometheus Metrics**: Export all monitoring data as Prometheus metrics
- **Grafana Dashboards**: Pre-built dashboards for visualization
- **Distributed Tracing**: Full trace support with Jaeger
- **Docker Compose**: Easy deployment with all components

## Quick Start

### Prerequisites

- Linux kernel with eBPF support (4.9+)
- Docker and Docker Compose
- Go 1.21+ (for local development)
- clang/llvm (for eBPF compilation)

### Installation

1. **Clone and Build**:
```bash
git clone https://github.com/MamangRust/example-monitoringNetworkAndDns-ebpf monitoringnetworkdns
cd monitoringnetworkdns
make install-tools
make build
```

2. **Deploy Full Stack**:
```bash
docker-compose up -d
```

3. **Access Services**:
- Grafana Dashboard: http://localhost:3000 (admin/admin)
- Prometheus: http://localhost:9091
- Jaeger UI: http://localhost:16686
- Metrics: http://localhost:8080/metrics

### Manual Installation

1. **Build eBPF Programs**:
```bash
make ebpf
```

2. **Build Go Application**:
```bash
make deps
go build -o bin/monitor ./cmd/monitor
```

3. **Run eBPF Monitor** (requires root):
```bash
sudo ./bin/monitor
```

## Configuration

### OpenTelemetry Collector
Configuration file: `configs/otel-collector-config.yaml`

### Prometheus
Configuration file: `configs/prometheus.yml`

### Grafana
Dashboards: `configs/grafana/dashboards/`
Data sources: `configs/grafana/provisioning/`

## Metrics Available

### DNS Metrics
- `dns_queries_total`: Total DNS queries by query type, source/destination
- `dns_monitor_process_active`: Active processes making DNS queries

### Network Metrics  
- `network_bytes_total`: Network traffic by protocol and endpoints
- `network_packets_total`: Packet counts by protocol and endpoints

### eBPF Metrics
- `ebpf_events_total`: eBPF events processed by type and PID

## Development

### Local Development
```bash
# Install development tools
make install-tools

# Build everything
make build

# Run in development mode (requires sudo)
make dev
```

### Adding New Metrics

1. Update eBPF C program (`internal/ebpf/dns_monitor.c`)
2. Update Go event structures (`internal/ebpf/program.go`)
3. Add Prometheus metrics (`internal/metrics/server.go`)
4. Update Grafana dashboard (`configs/grafana/dashboards/`)

## Security Considerations

- Always run eBPF programs with minimal privileges
- Regularly update kernel and eBPF toolchain
- Monitor resource usage of eBPF maps
- Secure Grafana/Prometheus endpoints in production

## Troubleshooting

### Common Issues

1. **Permission Denied**: eBPF requires root privileges:
```bash
sudo ./bin/monitor
```

2. **Missing Headers**: Install kernel headers:
```bash
sudo apt-get install linux-headers-$(uname -r)
```

3. **Interface Not Found**: Update network interface in Go code
4. **Docker Issues**: Ensure Docker has sufficient privileges

### Logs

Check Docker container logs:
```bash
docker-compose logs monitor
docker-compose logs otel-collector
docker-compose logs prometheus
```



## Demo

![Dashboard-eBPF](./images/ebpf.png)