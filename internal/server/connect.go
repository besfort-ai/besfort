package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/web/views"
)

// noClient is the title when an AI client asks in a way that Besfort does not accept.
const noClient = "This AI client can't connect"

// ConnectClients lets AI clients in through o. Without it this server has no address for them.
// Call WithAIAccess before.
func (s *Server) ConnectClients(o *oauth.Server) {
	s.oauth = o
	o.OnEnd(s.ai.StopConnection)
}

func (s *Server) clientRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+oauth.ServerMetadataPath, s.oauth.ServerMetadata)
	mux.HandleFunc("GET "+oauth.ResourceMetadataPath, s.oauth.ResourceMetadata)
	mux.HandleFunc("GET "+oauth.AuthorizePath, limited(s.pageLimit, s.connectPage))
	mux.HandleFunc("POST "+oauth.AuthorizePath, limited(s.pageLimit, s.connectAnswer))
	mux.HandleFunc("POST "+oauth.TokenPath, limited(s.pageLimit, s.oauth.Token))
	mux.HandleFunc("POST "+oauth.RevokePath, limited(s.pageLimit, s.oauth.Revoke))
	mux.HandleFunc("GET "+clientsPath, limited(s.pageLimit, s.clientList))
	mux.HandleFunc("POST "+clientsPath+"/{id}/rename", limited(s.pageLimit, s.clientRename))
	mux.HandleFunc("POST "+clientsPath+"/{id}/remove", limited(s.pageLimit, s.clientRemove))
	mux.HandleFunc("POST "+clientsPath+"/{id}/limits", limited(s.pageLimit, s.clientLimits))
	mux.HandleFunc("GET "+clientsPath+"/{id}/devices", limited(s.pageLimit, s.clientDevicesPage))
	mux.HandleFunc("POST "+clientsPath+"/{id}/devices", limited(s.pageLimit, s.clientDevices))
	mux.Handle(oauth.MCPPath, s.oauth.Protect(letIn(s.ai.Handler(caller, func(ctx context.Context, c gateway.Caller) (gateway.Access, bool, error) {
		a, there, err := s.oauth.Connected(ctx, c.TenantID, c.ConnectionID)
		return gateway.Access{PerMinute: a.PerMinute, AtOnce: a.AtOnce, Devices: a.Devices}, there, err
	}))))
}

// caller is who asks through an AI client that was let in.
func caller(ctx context.Context) (gateway.Caller, bool) {
	c, ok := oauth.ConnectionFrom(ctx)
	return gateway.Caller{
		TenantID: c.User.TenantID, PersonID: c.User.ID, Person: c.User.DisplayName, Role: c.User.Role,
		ConnectionID: c.ID, Connection: c.Name,
	}, ok
}

// connectPage asks the signed-in person whether an AI client may connect.
func (s *Server) connectPage(w http.ResponseWriter, r *http.Request) {
	if ownPage(r.URL.RequestURI()) == "/" {
		// The way back here after signing in would be lost, see ownPage.
		s.problem(w, r, http.StatusBadRequest, "This does not work", "The link of the AI client is broken or too long. Start the connection in your AI client again.")
		return
	}
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	req, err := s.oauth.Read(r.Context(), r.URL.RawQuery)
	if err != nil {
		s.connectProblem(w, r, err)
		return
	}
	p, ok := s.userPage(w, r, u, "Connect an AI client", "")
	if !ok {
		return
	}
	last, err := s.oauth.LastDevices(r.Context(), *u, req)
	if err != nil {
		s.connectProblem(w, r, err)
		return
	}
	s.mayGoTo(w, req.ReturnTo)
	s.render(w, r, http.StatusOK, views.Connect(p, viewUser(*u), views.Client{
		Name:     req.ClientName,
		Host:     req.ClientHost,
		ReturnTo: req.ReturnTo.Scheme + "://" + req.ReturnTo.Host,
		Local:    req.OnlyLocal,
		Request:  r.URL.RawQuery,
		Devices:  s.deviceChoice(u.TenantID, last),
	}))
}

// connectAnswer takes the person's answer. Another website can't send it: the cross-origin check
// stops its form, and the page can't be put into a frame.
func (s *Server) connectAnswer(w http.ResponseWriter, r *http.Request) {
	u, err := s.currentUser(r)
	if err != nil {
		s.sessionFailed(w, r, err)
		return
	}
	if u == nil {
		s.problem(w, r, http.StatusUnauthorized, "You are signed out", "Sign in and start the connection in your AI client again.")
		return
	}
	req, err := s.oauth.Read(r.Context(), r.PostFormValue("request"))
	if err != nil {
		s.connectProblem(w, r, err)
		return
	}
	s.mayGoTo(w, req.ReturnTo)
	switch r.PostFormValue("answer") {
	case "allow":
		last, err := s.oauth.LastDevices(r.Context(), *u, req)
		if err != nil {
			s.connectProblem(w, r, err)
			return
		}
		devices, wrong := s.chosenDevices(r, u.TenantID, last)
		if wrong != "" {
			s.problem(w, r, http.StatusBadRequest, "The AI client is not connected", wrong+" Go back and choose again.")
			return
		}
		if err := s.oauth.Allow(r.Context(), w, *u, req, r.PostFormValue("name"), devices); err != nil {
			s.connectProblem(w, r, err)
			return
		}
		s.log.InfoContext(r.Context(), "AI client let in", "tenant", u.TenantID, "user", u.ID, "client_host", req.ClientHost)
	case "refuse":
		s.oauth.Refuse(r.Context(), w, req)
	default:
		s.problem(w, r, http.StatusBadRequest, "This does not work", "Go back and choose Allow or Refuse.")
	}
}

func (s *Server) connectProblem(w http.ResponseWriter, r *http.Request, err error) {
	if refused, ok := errors.AsType[*oauth.Refused](err); ok {
		s.log.WarnContext(r.Context(), "AI client refused", "reason", refused.Name)
		s.problem(w, r, http.StatusBadRequest, noClient, refused.Reason)
		return
	}
	s.log.ErrorContext(r.Context(), "connecting an AI client failed", "err", err)
	s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "Besfort cannot connect the AI client at the moment. Start it again in a minute.")
}

// mayGoTo lets the form of this one page lead to the client. Browsers apply form-action to the
// redirect after a form too.
func (s *Server) mayGoTo(w http.ResponseWriter, u *url.URL) {
	target := u.Scheme + ":" // for a program's own scheme
	if u.Scheme == "https" || u.Scheme == "http" {
		target += "//" + u.Host
	}
	h := w.Header()
	h.Set("Content-Security-Policy", strings.Replace(h.Get("Content-Security-Policy"), "form-action 'self'", "form-action 'self' "+target, 1))
}
