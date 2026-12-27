package proxy

import (
	"net/netip"

	"netmon/internal/config"
	"netmon/internal/correlation"
)

type cfgAlias = config.Config

func corrTuple(l, r netip.AddrPort) correlation.Tuple { return correlation.NewTuple("tcp", l, r) }
