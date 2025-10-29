package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/MamangRust/monitoringnetworkdns/internal/ebpf"
	"github.com/MamangRust/monitoringnetworkdns/internal/metrics"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.21.0"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	initTracer(ctx)

	program, err := ebpf.LoadProgram()
	if err != nil {
		log.Fatalf("Failed to load eBPF program: %v", err)
	}
	defer program.Stop()

	metricsServer := metrics.NewServer()
	go metricsServer.Start()

	log.Println("Network DNS Monitoring started...")
	log.Println("Press Ctrl+C to stop")

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c

	log.Println("Shutting down...")
	program.Stop()
	metricsServer.Stop()
}

func initTracer(ctx context.Context) func() {
	exporter, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpoint("otel-collector:4318"),
		otlptracehttp.WithInsecure(),
	)
	if err != nil {
		log.Fatalf("Failed to create tracer exporter: %v", err)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewWithAttributes(
			semconv.SchemaURL,
			semconv.ServiceNameKey.String("dns-monitor"),
			semconv.ServiceVersionKey.String("1.0.0"),
		)),
	)

	otel.SetTracerProvider(tp)
	return func() {
		tp.Shutdown(ctx)
	}
}
