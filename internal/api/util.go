package api

import (
	"encoding/json"

	"netmon/internal/statistics"
)

type statisticsBucket = statistics.Bucket

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
