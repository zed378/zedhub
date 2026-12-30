package httpapi

import (
	"net/http"
	"time"
)

// Meter counts answers and logins. It gets no part of a request (AB-21).
type Meter interface {
	// Request reports one answer. An export runs as long as the client reads.
	Request(status int, took time.Duration, export bool)
	Login(ok bool)
}

type noMeter struct{}

func (noMeter) Request(int, time.Duration, bool) {}
func (noMeter) Login(bool)                       {}

// statusWriter remembers the status of the answer.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the deadlines and Flush.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
