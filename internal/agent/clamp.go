package agent

func clamp(v float64) float64 { return max(0, min(1, v)) }
