package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func (s *Server) proxyGetAccount(w *responseRecorder, _ *http.Request, _ shyake.Address) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) relayOutbound(w *responseRecorder, _ *http.Request, _ shyake.MailID, _ *shyake.Envelope, _ []byte, _ string, _ uint64) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostRelay(w *responseRecorder, _ *http.Request) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) fetchRemoteIdentity(_ context.Context, _ shyake.Address) (*shyake.Identity, error) {
	return nil, errors.New("not implemented")
}
