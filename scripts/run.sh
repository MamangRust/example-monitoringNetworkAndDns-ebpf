#!/bin/bash

set -e

echo "=== DNS & Network Monitor Setup ==="

# Check if running as root for eBPF
if [ "$EUID" -ne 0 ]; then
    echo "Note: For local development, this script can run without root for building only"
    echo "To run the monitor, you need: sudo ./bin/monitor"
fi

# Function to check dependencies
check_deps() {
    echo "Checking dependencies..."
    
    # Check Docker
    if ! command -v docker &> /dev/null; then
        echo "❌ Docker is not installed"
        exit 1
    fi
    
    # Check Docker Compose
    if ! command -v docker-compose &> /dev/null; then
        echo "❌ Docker Compose is not installed"
        exit 1
    fi
    
    # Check clang
    if ! command -v clang &> /dev/null; then
        echo "❌ clang is not installed (required for eBPF compilation)"
        echo "Run: sudo apt-get install clang llvm"
        exit 1
    fi
    
    echo "✅ All dependencies found"
}

# Function to build the project
build_project() {
    echo "Building eBPF monitoring project..."
    
    # Install Go dependencies
    echo "Installing Go dependencies..."
    go mod tidy
    
    # Build eBPF programs
    echo "Building eBPF programs..."
    clang -O2 -target bpf -c internal/ebpf/dns_monitor.c -o bpf_bpfel.o
    
    if [ ! -f "bpf_bpfel.o" ]; then
        echo "❌ eBPF compilation failed"
        exit 1
    fi
    
    echo "✅ eBPF programs compiled successfully"
    
    # Build Go application
    echo "Building Go application..."
    go build -o bin/monitor ./cmd/monitor
    
    if [ ! -f "bin/monitor" ]; then
        echo "❌ Go build failed"
        exit 1
    fi
    
    echo "✅ Go application built successfully"
}

# Function to run with Docker
run_docker() {
    echo "Deploying full observability stack with Docker..."
    
    # Build Docker images
    echo "Building Docker image..."
    docker-compose build monitor
    
    # Start all services
    echo "Starting all services..."
    docker-compose up -d
    
    # Wait a bit for services to start
    echo "Waiting for services to initialize..."
    sleep 10
    
    # Check if services are running
    echo "Checking service status..."
    docker-compose ps
    
    echo ""
    echo "🚀 Services are running!"
    echo ""
    echo "Access URLs:"
    echo "  Grafana Dashboard: http://localhost:3000 (admin/admin)"
    echo "  Prometheus:        http://localhost:9091"
    echo "  Jaeger UI:         http://localhost:16686"
    echo "  Metrics Endpoint:  http://localhost:8080/metrics"
    echo ""
    echo "View logs with: docker-compose logs -f [service-name]"
}

# Function to stop services
stop_services() {
    echo "Stopping all services..."
    docker-compose down
    echo "✅ All services stopped"
}

# Function to show logs
show_logs() {
    if [ -n "$1" ]; then
        docker-compose logs -f "$1"
    else
        docker-compose logs -f
    fi
}

# Function to run monitor locally (needs root)
run_monitor() {
    echo "Starting eBPF monitor locally..."
    echo "⚠️  This requires root privileges and will attach eBPF programs to network interfaces"
    
    if [ "$EUID" -ne 0 ]; then
        echo "Please run with sudo: sudo $0 monitor-local"
        exit 1
    fi
    
    if [ ! -f "bin/monitor" ]; then
        echo "Building monitor first..."
        build_project
    fi
    
    ./bin/monitor
}

# Main menu
case "${1:-}" in
    "deps")
        check_deps
        ;;
    "build")
        check_deps
        build_project
        ;;
    "docker")
        check_deps
        build_project
        run_docker
        ;;
    "stop")
        stop_services
        ;;
    "logs")
        show_logs "$2"
        ;;
    "monitor-local")
        run_monitor
        ;;
    "clean")
        echo "Cleaning up..."
        stop_services
        docker system prune -f
        rm -rf bin/ bpf_bpfel.o
        echo "✅ Cleanup completed"
        ;;
    *)
        echo "Usage: $0 {deps|build|docker|stop|logs|monitor-local|clean}"
        echo ""
        echo "Commands:"
        echo "  deps          Check dependencies"
        echo "  build         Build the project (no Docker)"
        echo "  docker        Build and run full stack with Docker"
        echo "  stop          Stop all Docker services"
        echo "  logs          Show logs (optional service name)"
        echo "  monitor-local Run eBPF monitor locally (needs sudo)"
        echo "  clean         Clean up everything"
        echo ""
        echo "Examples:"
        echo "  $0 docker     # Deploy full stack"
        echo "  $0 logs monitor # View monitor logs"
        echo "  $0 monitor-local # Run locally with sudo"
        exit 1
        ;;
esac
