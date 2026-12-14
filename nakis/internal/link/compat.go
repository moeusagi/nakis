package link

import (
	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/secure"
)

func normServers(v string) (string, error)  { return config.NormServers(v) }
func normHost(v string) (string, error)     { return config.NormHost(v) }
func normalizePin(v string) (string, error) { return secure.NormalizePin(v) }
