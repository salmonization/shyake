module github.com/salmonization/shyake/conformance/suite

go 1.26.0

replace github.com/salmonization/shyake/lib/go => ../../lib/go

require (
	github.com/cloudflare/circl v1.6.5
	github.com/coder/websocket v1.8.16
	github.com/salmonization/shyake/lib/go v0.0.0-00010101000000-000000000000
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)
