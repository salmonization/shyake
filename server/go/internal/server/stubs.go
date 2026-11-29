package server

import "net/http"

func (s *Server) handlePostAccounts(w *responseRecorder, _ *http.Request, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleGetAccount(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePutEndorsement(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostReplacement(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleDeleteAccount(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostMail(w *responseRecorder, _ *http.Request, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleGetMailList(w *responseRecorder, _ *http.Request, _ string, _ map[string]string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleGetMail(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostBurn(w *responseRecorder, _ *http.Request, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleGetBlocks(w *responseRecorder, _ *http.Request, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePutBlock(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handleDeleteBlock(w *responseRecorder, _ *http.Request, _, _ string) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostRelay(w *responseRecorder, _ *http.Request) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}

func (s *Server) handlePostRelayBurn(w *responseRecorder, _ *http.Request) {
	s.writeError(w, http.StatusNotImplemented, "bad_request", "not implemented")
}
