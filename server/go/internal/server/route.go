package server

import (
	"net/http"
	"slices"
	"strings"
)

// route is one endpoint of SPEC.md §9.5. pattern names it in logs. params
// are the query parameters it defines. envelope marks the endpoints whose
// body carries an envelope (SPEC.md §9.1).
type route struct {
	pattern  string
	handle   func(*Server, *request) (*reply, error)
	params   []string
	envelope bool
}

var (
	routeInstance    = &route{pattern: "GET instance", handle: (*Server).getInstance}
	routeGetAccount  = &route{pattern: "GET accounts/{address}", handle: (*Server).getAccount}
	routeRegister    = &route{pattern: "POST accounts", handle: (*Server).register}
	routeEndorsement = &route{
		pattern: "PUT accounts/{address}/endorsement",
		handle:  (*Server).putEndorsement,
	}
	routeReplacement = &route{
		pattern: "POST accounts/{address}/replacement",
		handle:  (*Server).replace,
	}
	routeDestroy = &route{pattern: "DELETE accounts/{address}", handle: (*Server).destroy}
	routeSubmit  = &route{pattern: "POST mail", handle: (*Server).submit, envelope: true}
	routeList    = &route{
		pattern: "GET mail",
		handle:  (*Server).list,
		params:  []string{"folder", "after", "limit", "wait"},
	}
	routeFetch     = &route{pattern: "GET mail/{mail_id}", handle: (*Server).fetch}
	routeBurn      = &route{pattern: "POST burn", handle: (*Server).burn}
	routeBlocks    = &route{pattern: "GET blocks", handle: (*Server).blocks}
	routeBlock     = &route{pattern: "PUT blocks/{target}", handle: (*Server).block}
	routeUnblock   = &route{pattern: "DELETE blocks/{target}", handle: (*Server).unblock}
	routeRelay     = &route{pattern: "POST relay", handle: (*Server).relayIn, envelope: true}
	routeRelayBurn = &route{pattern: "POST relay/burn", handle: (*Server).relayBurnIn}
)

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
