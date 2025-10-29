.PHONY: all build clean ebpf clean-ebpf docker run deps

BPF_CLANG ?= clang
BPF_CFLAGS = -O2 -g -target bpf -D__TARGET_ARCH_x86 \
	-I/usr/include/$(shell uname -r)/include \
	-I/usr/include/$(shell uname -r)/arch/x86/include

# Default target
all: build

# Install dependencies
deps:
	go mod tidy
	go mod download

# Build eBPF programs
ebpf:
	$(BPF_CLANG) $(BPF_CFLAGS) -c internal/bpf/dns_monitor.c  -o bpf_bpfel.o

# Build the Go application
build: deps ebpf
	go build -o bin/monitor ./cmd/monitor

# Clean build artifacts
clean: clean-ebpf
	rm -rf bin/

clean-ebpf:
	rm -f bpf_bpfel.o

# Run with Docker (will create later)
docker-build:
	docker build -t dns-monitor .

docker-run:
	docker-compose up -d

# Install development tools
install-tools:
	sudo apt-get update
	sudo apt-get install -y clang llvm linux-headers-$(shell uname -r) libelf-dev
	go install github.com/cilium/ebpf/cmd/bpf2go@latest

# Development mode - build and run
dev: build
	sudo ./bin/monitor
