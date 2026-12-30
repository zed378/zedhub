//go:build !linux && !windows && !darwin

package localapi

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

type Handler interface {
	Handle(context.Context, Request) (Response, error)
}

type HandlerFunc func(context.Context, Request) (Response, error)

func (f HandlerFunc) Handle(ctx context.Context, req Request) (Response, error) { return f(ctx, req) }

type Config struct {
	Path              string
	OperatorGroup     string
	MaxConnections    int
	ReadDeadline      time.Duration
	OperationDeadline time.Duration
	Logger            *slog.Logger
}

type Server struct{}

func NewServer(Config, Handler) (*Server, error) {
	return nil, errors.New("localapi: Unix peer authorization unsupported on this operating system")
}
func (*Server) Listen() error {
	return errors.New("localapi: Unix peer authorization unsupported on this operating system")
}
func (*Server) Serve(context.Context) error {
	return errors.New("localapi: Unix peer authorization unsupported on this operating system")
}
func (*Server) Shutdown(context.Context) error {
	return errors.New("localapi: Unix peer authorization unsupported on this operating system")
}
func (*Server) Close() error { return nil }
