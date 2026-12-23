//go:build darwin && capturemac

package capture

// captureMacBuilt: this binary was built with -tags capturemac, so
// `capture try|on` may load pf rules on this Mac (capture_gate_off.go).
const captureMacBuilt = true
