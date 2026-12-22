package server

import (
	"net/http"
	"slices"
	"strings"
)

// route is one endpoint of SPEC.md §9.5. pattern names it in logs. params
// are the query parameters it defines. envelope marks the endpoints whose
// body carries an envelope, and bodyMax a body limit other than 65536 bytes
// (SPEC.md §9.1).
type route struct {
	pattern  string
	handle   handler
	params   []string
	envelope bool
	channel  bool
	bodyMax  int64
}

type handler func(*Server, *request) (*reply, error)

func endpoint(pattern string, handle handler, params ...string) *route {
	return &route{pattern: pattern, handle: handle, params: params}
}

func envelopeEndpoint(pattern string, handle handler) *route {
	return &route{pattern: pattern, handle: handle, envelope: true}
}

var (
	routeInstance    = endpoint("GET instance", (*Server).getInstance)
	routeGetAccount  = endpoint("GET accounts/{address}", (*Server).getAccount)
	routeRegister    = endpoint("POST accounts", (*Server).register)
	routeEndorsement = endpoint("PUT accounts/{address}/endorsement", (*Server).putEndorsement)
	routeReplacement = endpoint("POST accounts/{address}/replacement", (*Server).replace)
	routeDestroy     = endpoint("DELETE accounts/{address}", (*Server).destroy)
	routeSubmit      = envelopeEndpoint("POST mail", (*Server).submit)
	routeList        = endpoint("GET mail", (*Server).list, "folder", "after", "limit", "wait")
	routeFetch       = endpoint("GET mail/{mail_id}", (*Server).fetch)
	routeBurn        = endpoint("POST burn", (*Server).burn)
	routeBlocks      = endpoint("GET blocks", (*Server).blocks)
	routeBlock       = endpoint("PUT blocks/{target}", (*Server).block)
	routeUnblock     = endpoint("DELETE blocks/{target}", (*Server).unblock)
	routeRelay       = envelopeEndpoint("POST relay", (*Server).relayIn)
	routeRelayBurn   = endpoint("POST relay/burn", (*Server).relayBurnIn)
	routeNotify      = &route{pattern: "GET notify", channel: true}
)

var routeLinks = &route{
	pattern: "PUT accounts/{address}/links", handle: (*Server).putLinks, bodyMax: 131072,
}

// match returns the endpoint for a method and the segments of a path, or nil
// (SPEC.md §9.1).
func match(method string, segs []string) *route {
	switch len(segs) {
	case 1:
		return match1(method, segs)
	case 2:
		return match2(method, segs)
	case 3:
		return match3(method, segs)
	}
	return nil
}

func match1(method string, segs []string) *route {
	switch method + " " + segs[0] {
	case "GET instance":
		return routeInstance
	case "POST accounts":
		return routeRegister
	case "POST mail":
		return routeSubmit
	case "GET mail":
		return routeList
	case "POST burn":
		return routeBurn
	case "GET blocks":
		return routeBlocks
	case "POST relay":
		return routeRelay
	case "GET notify":
		return routeNotify
	}
	return nil
}

func match2(method string, segs []string) *route {
	switch method + " " + segs[0] {
	case "GET accounts":
		return routeGetAccount
	case "DELETE accounts":
		return routeDestroy
	case "GET mail":
		return routeFetch
	case "PUT blocks":
		return routeBlock
	case "DELETE blocks":
		return routeUnblock
	case "POST relay":
		if segs[1] == "burn" {
			return routeRelayBurn
		}
	}
	return nil
}

func match3(method string, segs []string) *route {
	if segs[0] != "accounts" {
		return nil
	}
	switch method + " " + segs[2] {
	case http.MethodPut + " endorsement":
		return routeEndorsement
	case http.MethodPost + " replacement":
		return routeReplacement
	case http.MethodPut + " links":
		return routeLinks
	}
	return nil
}

// parseQuery splits a query that matches the target grammar of SPEC.md §9.1
// into its parameters. It refuses a parameter that the endpoint does not
// define and a parameter that appears twice.
func parseQuery(raw string, defined []string) (map[string]string, *apiError) {
	out := map[string]string{}
	if raw == "" {
		return out, nil
	}
	for p := range strings.SplitSeq(raw, "&") {
		name, value, _ := strings.Cut(p, "=")
		if !slices.Contains(defined, name) {
			return nil, badRequest("The endpoint does not define this query parameter.")
		}
		if _, dup := out[name]; dup {
			return nil, badRequest("A query parameter appears twice.")
		}
		out[name] = value
	}
	return out, nil
}
