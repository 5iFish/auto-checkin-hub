package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

const maxRetries = 3

type JobStatus string

const (
	JobQueued         JobStatus = "queued"
	JobRunning        JobStatus = "running"
	JobSucceeded      JobStatus = "succeeded"
	JobFailed         JobStatus = "failed"
	JobNeedsChallenge JobStatus = "challenge_required"
)

type Job struct {
	ID          string     `json:"id"`
	AccountID   int64      `json:"account_id"`
	Status      JobStatus  `json:"status"`
	Attempts    int        `json:"attempts"`
	Message     string     `json:"message,omitempty"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type Sleeper func(context.Context, time.Duration) error
type RunnerOptions struct {
	ChallengeSolver provider.ChallengeSolver
	Sleeper         Sleeper
	Random          func(min, max time.Duration) time.Duration
}

type Runner struct {
	store     *storage.Store
	registry  *provider.Registry
	solver    provider.ChallengeSolver
	sleep     Sleeper
	random    func(time.Duration, time.Duration) time.Duration
	mu        sync.Mutex
	jobs      map[string]*Job
	active    map[int64]string
	lastStart time.Time
}

func NewRunner(store *storage.Store, registry *provider.Registry, options RunnerOptions) *Runner {
	sleep := options.Sleeper
	if sleep == nil {
		sleep = defaultSleep
	}
	random := options.Random
	if random == nil {
		random = func(min, max time.Duration) time.Duration {
			if max <= min {
				return min
			}
			return min + time.Duration(rand.Int63n(int64(max-min)+1))
		}
	}
	return &Runner{store: store, registry: registry, solver: options.ChallengeSolver, sleep: sleep, random: random, jobs: map[string]*Job{}, active: map[int64]string{}}
}

func (r *Runner) Enqueue(ctx context.Context, accountID int64) (Job, error) {
	account, err := r.store.GetAccount(ctx, accountID)
	if err != nil {
		return Job{}, err
	}
	if !account.Enabled {
		return Job{}, errors.New("account is disabled")
	}
	r.mu.Lock()
	if id := r.active[accountID]; id != "" {
		job := cloneJob(r.jobs[id])
		r.mu.Unlock()
		return job, nil
	}
	id := newJobID()
	job := &Job{ID: id, AccountID: accountID, Status: JobQueued, CreatedAt: time.Now().UTC()}
	r.jobs[id] = job
	r.active[accountID] = id
	result := cloneJob(job)
	r.mu.Unlock()
	go r.execute(id, account)
	return result, nil
}

func (r *Runner) RunAll(ctx context.Context) ([]Job, error) {
	accounts, err := r.store.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	jobs := make([]Job, 0, len(accounts))
	for _, account := range accounts {
		if !account.Enabled {
			continue
		}
		job, enqueueErr := r.Enqueue(ctx, account.ID)
		if enqueueErr != nil {
			continue
		}
		jobs = append(jobs, job)
	}
	return jobs, nil
}

func (r *Runner) GetJob(id string) (Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	job, ok := r.jobs[id]
	if !ok {
		return Job{}, false
	}
	return cloneJob(job), true
}
func (r *Runner) Jobs() []Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Job, 0, len(r.jobs))
	for _, j := range r.jobs {
		out = append(out, cloneJob(j))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (r *Runner) execute(jobID string, account storage.Account) {
	ctx := context.Background()
	r.updateJob(jobID, func(j *Job) { j.Status = JobRunning; now := time.Now().UTC(); j.StartedAt = &now })
	_ = r.store.SetAccountStatus(ctx, account.ID, "running", "")
	if err := r.waitGlobalSpacing(ctx); err != nil {
		r.fail(jobID, account.ID, err)
		return
	}
	p, err := r.registry.Get(provider.SiteType(account.SiteType))
	if err != nil {
		r.fail(jobID, account.ID, errors.New("provider unavailable"))
		return
	}
	secrets, err := r.store.ListCredentials(ctx, account.ID)
	if err != nil {
		r.fail(jobID, account.ID, errors.New("unable to read encrypted credentials"))
		return
	}
	creds := make(provider.Credentials, len(secrets)+2)
	versions := make(map[string]uint64, len(secrets))
	original := make(map[string][]byte, len(secrets))
	for name, record := range secrets {
		creds[name] = append([]byte(nil), record.Value...)
		versions[name] = record.Version
		original[name] = append([]byte(nil), record.Value...)
	}
	creds["auth_mode"] = []byte(account.AuthMode)
	creds["checkin_mode"] = []byte(account.CheckInMode)
	session := provider.Session{Account: provider.SiteAccount{ID: account.ID, Name: account.Name, SiteType: provider.SiteType(account.SiteType), BaseURL: account.BaseURL, Timezone: account.Timezone}, Credentials: creds}
	var lastErr error
	for retry := 0; retry <= maxRetries; retry++ {
		r.updateJob(jobID, func(j *Job) { j.Attempts = retry + 1 })
		result, runErr := p.CheckIn(ctx, session)
		if rotated, ok := runErr.(interface{ RotatedCredentials() provider.Credentials }); ok {
			for name, value := range rotated.RotatedCredentials() {
				session.Credentials[name] = append([]byte(nil), value...)
			}
		}
		if saveErr := r.persistRotations(ctx, account.ID, session.Credentials, original, versions); saveErr != nil && runErr == nil {
			runErr = fmt.Errorf("failed to save rotated credentials")
		}
		if runErr == nil {
			result.Message = redactMessage(result.Message, creds)
			status, jobStatus := "failed", JobFailed
			if result.Succeeded || strings.Contains(strings.ToLower(result.Message), "already checked") {
				status, jobStatus = "succeeded", JobSucceeded
			}
			checked := result.CheckedAt
			if checked.IsZero() {
				checked = time.Now().UTC()
			}
			if err := r.store.SaveCheckIn(ctx, account.ID, status, result.Message, checked); err != nil {
				r.finish(jobID, JobFailed, "", "failed to store check-in result")
				return
			}
			r.finish(jobID, jobStatus, result.Message, "")
			return
		}
		lastErr = runErr
		if errors.Is(runErr, provider.ErrChallengeRequired) {
			if r.solver == nil {
				_ = r.store.SetAccountStatus(ctx, account.ID, "challenge_required", "interactive challenge required")
				_ = r.store.SaveCheckIn(ctx, account.ID, "challenge_required", "interactive challenge required", time.Now().UTC())
				r.finish(jobID, JobNeedsChallenge, "", "interactive challenge required")
				return
			}
			if challenge, ok := runErr.(interface {
				ChallengeRequest() provider.ChallengeRequest
			}); ok {
				solution, solveErr := r.solver.Solve(ctx, challenge.ChallengeRequest())
				if solveErr != nil {
					lastErr = errors.New("challenge solver failed")
				} else {
					ctx = provider.ContextWithChallenge(ctx, solution)
					if retry < maxRetries {
						continue
					}
				}
			} else {
				lastErr = errors.New("provider returned an unsupported challenge")
			}
		}
		if retry == maxRetries {
			break
		}
		delay := retryDelay(retry+1, runErr, r.random)
		if sleepErr := r.sleep(ctx, delay); sleepErr != nil {
			lastErr = sleepErr
			break
		}
	}
	message := "check-in failed after retries"
	if lastErr != nil {
		message = redactMessage(lastErr.Error(), creds)
		if len(message) > 300 {
			message = message[:300]
		}
	}
	_ = r.store.SaveCheckIn(ctx, account.ID, "failed", message, time.Now().UTC())
	r.finish(jobID, JobFailed, "", message)
}

func (r *Runner) persistRotations(ctx context.Context, id int64, current, original map[string][]byte, versions map[string]uint64) error {
	values := map[string][]byte{}
	expected := map[string]uint64{}
	for name, value := range current {
		old, exists := original[name]
		if exists && string(old) == string(value) {
			continue
		}
		if name == "auth_mode" || name == "checkin_mode" || name == "challenge_token" {
			continue
		}
		values[name] = append([]byte(nil), value...)
		expected[name] = versions[name]
	}
	if len(values) == 0 {
		return nil
	}
	if err := r.store.PutCredentialsCAS(ctx, id, values, expected); err != nil {
		return err
	}
	for name, value := range values {
		original[name] = append([]byte(nil), value...)
		versions[name]++
	}
	return nil
}

func (r *Runner) waitGlobalSpacing(ctx context.Context) error {
	r.mu.Lock()
	now := time.Now()
	wait := time.Duration(0)
	if !r.lastStart.IsZero() {
		wait = time.Second + r.random(0, 2*time.Second) - now.Sub(r.lastStart)
		if wait < 0 {
			wait = 0
		}
	}
	r.lastStart = now.Add(wait)
	r.mu.Unlock()
	if wait > 0 {
		return r.sleep(ctx, wait)
	}
	return nil
}
func (r *Runner) fail(jobID string, accountID int64, err error) {
	_ = r.store.SetAccountStatus(context.Background(), accountID, "failed", err.Error())
	r.finish(jobID, JobFailed, "", err.Error())
}
func (r *Runner) updateJob(id string, update func(*Job)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if j := r.jobs[id]; j != nil {
		update(j)
	}
}
func (r *Runner) finish(id string, status JobStatus, message, errText string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.jobs[id]
	if j == nil {
		return
	}
	j.Status = status
	j.Message = message
	j.Error = errText
	now := time.Now().UTC()
	j.CompletedAt = &now
	delete(r.active, j.AccountID)
}
func cloneJob(j *Job) Job {
	if j == nil {
		return Job{}
	}
	copy := *j
	if j.StartedAt != nil {
		t := *j.StartedAt
		copy.StartedAt = &t
	}
	if j.CompletedAt != nil {
		t := *j.CompletedAt
		copy.CompletedAt = &t
	}
	return copy
}
func retryDelay(retry int, err error, random func(time.Duration, time.Duration) time.Duration) time.Duration {
	base := 30 * time.Second
	if retry >= 2 {
		base = 120 * time.Second
	}
	if value, ok := err.(interface{ RetryAfterDuration() time.Duration }); ok && value.RetryAfterDuration() > base {
		base = value.RetryAfterDuration()
	}
	return base + random(0, 10*time.Second)
}
func defaultSleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func redactMessage(message string, credentials provider.Credentials) string {
	for _, value := range credentials {
		if len(value) >= 3 {
			message = strings.ReplaceAll(message, string(value), "[redacted]")
		}
	}
	return message
}

func newJobID() string { return fmt.Sprintf("job-%d-%08x", time.Now().UnixNano(), rand.Uint32()) }
