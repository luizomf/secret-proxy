package capture

const (
	// Header on a CONNECT: "src=IP:PORT", the captured connection's
	// source. On the 421 answer: Pass.
	Header = "Secret-Proxy-Capture"
	// Pass is the 421 answer for one of the proxy's own connections.
	Pass = "pass"
	// HostsPath lists what capture should hand over (HostList), in the
	// list format Version.
	HostsPath = "/capture/hosts"
	// Version is the HostList format this catcher speaks.
	Version = 1
)

// HostList is the answer at HostsPath.
type HostList struct {
	V     int      `json:"v"`
	Hosts []string `json:"hosts"` // patterns as hostname.Match takes them
}

// DSCP marks the proxy's own outbound sockets while a catcher is
// polling it. The capture rules let a marked packet through untouched (and
// clear the mark before it leaves the host), so the proxy's upstream
// connections never enter the catcher: no loop to cut, and a catcher
// restart doesn't drop them. The value is from the DSCP pool reserved for
// local use (RFC 2474, xxxx11); setting it needs no privilege. Any program
// of the user could set it and bypass capture: capture is coverage, not a
// boundary.
const DSCP = 0x03

// TokenHeader carries the macOS catcher's token on its CONNECTs.
// Renamed with the vetted-token fix (see app's oldCatcherTokenHeader).
const TokenHeader = "Secret-Proxy-Catcher-V2"
