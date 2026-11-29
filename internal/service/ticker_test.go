package service

import (
	"testing"
	"time"
)

func TestTickerIntervalClampsNonPositive(t *testing.T) {
	tests := []struct {
		name     string
		seconds  int
		minimum  int
		expected time.Duration
	}{
		{"zero", 0, 1, time.Second},
		{"negative", -30, 1, time.Second},
		{"below push minimum", 3, 5, 5 * time.Second},
		{"valid", 10, 1, 10 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tickerInterval(tc.seconds, tc.minimum); got != tc.expected {
				t.Fatalf("tickerInterval(%d, %d) = %v, want %v",
					tc.seconds, tc.minimum, got, tc.expected)
			}
		})
	}
}
