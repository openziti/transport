module github.com/openziti/transport/v2/proxytest

go 1.26.0

require (
	github.com/elazarl/goproxy v1.9.6-0.20261130174921-fd0c145cdd6e
	github.com/elazarl/goproxy/ext v0.0.0-20261130174921-fd0c145cdd6e
	github.com/openziti/identity v1.0.145
	github.com/openziti/transport/v2 v2.0.0
	github.com/stretchr/testify v1.12.1
	golang.org/x/net v0.61.0
)

require (
	github.com/fsnotify/fsnotify v1.8.0 // indirect
	github.com/miekg/pkcs11 v1.1.1 // indirect
	github.com/openziti/foundation/v2 v2.0.106 // indirect
	github.com/parallaxsecond/parsec-client-go v0.0.0-20221025095442-f0a77d263cf9 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/protobuf v1.36.5 // indirect
)

replace github.com/openziti/transport/v2 => ../
