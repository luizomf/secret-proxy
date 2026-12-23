//go:build darwin && !capturemac

package capture

// captureMacBuilt: macOS host capture is experimental, so the default
// build can't turn it on: `capture try|on|confirm|supervise` refuse, and
// nothing loads a pf rule. `capture off` and `status` always work, so a
// gated install can be undone from any build. Build with
// `-tags capturemac` (`just build-capture-mac`) to opt in.
const captureMacBuilt = false
