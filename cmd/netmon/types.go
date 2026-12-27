package main

import "netmon/internal/events"

type events_Type = events.Type

var allTypes = []events.Type{events.ConnectionOpen, events.ConnectionClose, events.DNSQuery, events.DNSResponse, events.HTTPTransaction,
	events.TLSHandshake, events.WebSocketMessage, events.NetworkFlow, events.CaptureError}
