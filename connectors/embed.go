// Package connectors embeds Wirecall's built-in provider manifests.
package connectors

import "embed"

// FS holds the JSON catalog under providers/.
//
//go:embed providers/*.json
var FS embed.FS
