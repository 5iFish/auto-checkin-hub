package newapi

import (
	"fmt"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var ErrChallengeRequired = provider.ErrChallengeRequired

type ChallengeError struct {
	Challenge  provider.ChallengeRequest
	RetryAfter time.Duration
	Rotated    provider.Credentials
}

func (e *ChallengeError) Error() string {
	return fmt.Sprintf("%s: %s", ErrChallengeRequired, e.Challenge.Type)
}
func (e *ChallengeError) Is(target error) bool                        { return target == ErrChallengeRequired }
func (e *ChallengeError) ChallengeRequest() provider.ChallengeRequest { return e.Challenge }
func (e *ChallengeError) RetryAfterDuration() time.Duration           { return e.RetryAfter }
func (e *ChallengeError) RotatedCredentials() provider.Credentials    { return e.Rotated }

type RetryableError struct {
	Message    string
	RetryAfter time.Duration
}

func (e *RetryableError) Error() string                     { return e.Message }
func (e *RetryableError) RetryAfterDuration() time.Duration { return e.RetryAfter }
