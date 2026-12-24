package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

const (
	maxRetries                 = 3
	maxTimeoutRetries          = 1
	defaultJobTimeout          = 20 * time.Minute
	terminalPersistenceTimeout = 10 * time.Second
	staleRunningRecoveryReason = "interrupted by server restart"
)

type JobStatus string

const (
	JobQueued           JobStatus = "queued"
	JobRunning          JobStatus = "running"
	JobSucceeded        JobStatus = "succeeded"
	JobAlreadyCheckedIn JobStatus = "already_checked_in"
	JobUnknown          JobStatus = "unknown"
	JobFailed           JobStatus = "failed"
	JobNeedsChallenge   JobStatus = "challenge_required"
)

type Job struct {
	ID              string                  `json:"id"`
	AccountID       int64                   `json:"account_id"`
	Status          JobStatus               `json:"status"`
	Outcome         provider.CheckInOutcome `json:"outcome,omitempty"`
	EvidenceLevel   provider.EvidenceLevel  `json:"evidence_level,omitempty"`
	EvidenceSummary string                  `json:"evidence_summary,omitempty"`
	Attempts        int                     `json:"attempts"`
	Message         string                  `json:"message,omitempty"`
	Error           string                  `json:"error,omitempty"`
	Reward          string                  `json:"reward,omitempty"`
	Already         bool                    `json:"already_checked_in,omitempty"`
	CreatedAt       time.Time               `json:"created_at"`
	StartedAt       *time.Time              `json:"started_at,omitempty"`
	CompletedAt     *time.Time              `json:"completed_at,omitempty"`
	scheduled       bool
	batchID         string
}

type BatchSummary struct {
	ID          string    `json:"id"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	Jobs        []Job     `json:"jobs"`
	Succeeded   int       `json:"succeeded"`
	Already     int       `json:"already_checked_in"`
	Unknown     int       `json:"unknown,omitempty"`
	Failed      int       `json:"failed"`
}

type Sleeper func(context.Context, time.Duration) error
type RunnerOptions struct {
	ChallengeSolver provider.ChallengeSolver
	Sleeper         Sleeper
	Random          func(min, max time.Duration) time.Duration
	Now             func() time.Time
	OnBatchComplete func(context.Context, BatchSummary)
	OnAlert         func(context.Context, storage.Account, string)
	JobTimeout      time.Duration
}

type batchState struct {
	summary   BatchSummary
	remaining int
}

type Runner struct {
	store           *storage.Store
	registry        *provider.Registry
	solver          provider.ChallengeSolver
	sleep           Sleeper
	random          func(time.Duration, time.Duration) time.Duration
	now             func() time.Time
	onBatchComplete func(context.Context, BatchSummary)
	onAlert         func(context.Context, storage.Account, string)
	jobTimeout      time.Duration
	mu              sync.Mutex
	jobs            map[string]*Job
	active          map[int64]string
	batches         map[string]*batchState
	lastStart       time.Time
	life            context.Context
	cancel          context.CancelFunc
	workers         sync.WaitGroup
	closed          bool
}

const manualVerificationMessage = "网站交互验证待人工处理，签到结果尚未确认"

var browserJobSlot = make(chan struct{}, 1)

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
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	jobTimeout := options.JobTimeout
	if jobTimeout <= 0 {
		jobTimeout = defaultJobTimeout
	}
	life, cancel := context.WithCancel(context.Background())
	r := &Runner{store: store, registry: registry, solver: options.ChallengeSolver, sleep: sleep, random: random, now: nowFn, onBatchComplete: options.OnBatchComplete, onAlert: options.OnAlert, jobTimeout: jobTimeout, jobs: map[string]*Job{}, active: map[int64]string{}, batches: map[string]*batchState{}, life: life, cancel: cancel}
	if store != nil {
		recoverCtx, recoverCancel := context.WithTimeout(context.Background(), terminalPersistenceTimeout)
		recovered, err := store.RecoverRunningAccounts(recoverCtx, staleRunningRecoveryReason)
		recoverCancel()
		if err != nil {
			log.Printf("checkin runner: recover stale running accounts failed: %v", err)
		} else if recovered > 0 {
			log.Printf("checkin runner: recovered %d stale running account(s) on startup", recovered)
		}
	}
	return r
}

func (r *Runner) Enqueue(ctx context.Context, accountID int64) (Job, error) {
	account, err := r.store.GetAccount(ctx, accountID)
	if err != nil {
		return Job{}, err
	}
	if !account.Enabled {
		return Job{}, errors.New("account is disabled")
	}
	jobs := r.enqueueBatch(ctx, []storage.Account{account}, true)
	if len(jobs) == 0 {
		return Job{}, errors.New("unable to enqueue account")
	}
	return jobs[0], nil
}

// EnqueueBatch starts all eligible accounts as one completion-tracked batch.
func (r *Runner) EnqueueBatch(ctx context.Context, accounts []storage.Account) []Job {
	return r.enqueueBatch(ctx, accounts, false)
}

func (r *Runner) enqueueBatch(_ context.Context, accounts []storage.Account, manual bool) []Job {
	type pendingJob struct {
		id        string
		account   storage.Account
		manual    bool
		createdAt time.Time
	}
	pending := make([]pendingJob, 0, len(accounts))
	jobs := make([]Job, 0, len(accounts))
	batchID := newJobID()
	started := r.now().UTC()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return jobs
	}
	// 进程内仅保留最近 1000 个已完成任务；持久历史仍在 SQLite。
	if len(r.jobs) > 1000 {
		for id, job := range r.jobs {
			if job.CompletedAt != nil && r.now().Sub(*job.CompletedAt) > time.Hour {
				delete(r.jobs, id)
			}
		}
	}
	for _, account := range accounts {
		if !account.Enabled {
			continue
		}
		if activeID := r.active[account.ID]; activeID != "" {
			if existing := r.jobs[activeID]; existing != nil {
				jobs = append(jobs, cloneJob(existing))
			}
			continue
		}
		id := newJobID()
		job := &Job{ID: id, AccountID: account.ID, Status: JobQueued, CreatedAt: started, scheduled: !manual, batchID: batchID}
		r.jobs[id] = job
		r.active[account.ID] = id
		pending = append(pending, pendingJob{id: id, account: account, manual: manual, createdAt: started})
		jobs = append(jobs, cloneJob(job))
	}
	if len(pending) > 0 {
		r.batches[batchID] = &batchState{summary: BatchSummary{ID: batchID, StartedAt: started, Jobs: make([]Job, 0, len(pending))}, remaining: len(pending)}
	}
	r.workers.Add(len(pending))
	r.mu.Unlock()
	for _, item := range pending {
		go func() { defer r.workers.Done(); r.execute(item.id, item.account, item.manual, item.createdAt) }()
	}
	return jobs
}

func (r *Runner) RunAll(ctx context.Context) ([]Job, error) {
	accounts, err := r.store.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	return r.enqueueBatch(ctx, accounts, true), nil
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

// Close 停止接收任务，取消浏览器和退避并等待回调退出，必须先于 Store.Close。
func (r *Runner) Close() {
	r.mu.Lock()
	r.closed = true
	r.cancel()
	r.mu.Unlock()
	r.workers.Wait()
}

func (r *Runner) execute(jobID string, account storage.Account, manual bool, createdAt time.Time) {
	var attemptedPlan *time.Time
	if !manual && account.PlannedAt != nil {
		plan := *account.PlannedAt
		attemptedPlan = &plan
	}
	ownsBrowserSlot := false
	acquireBrowser := func(ctx context.Context) error {
		if ownsBrowserSlot {
			return nil
		}
		select {
		case browserJobSlot <- struct{}{}:
			ownsBrowserSlot = true
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() {
		if ownsBrowserSlot {
			<-browserJobSlot
		}
		if recover() != nil {
			r.fail(jobID, account.ID, errors.New("check-in job panicked"), attemptedPlan)
		}
	}()
	if account.CheckInMode == "browser_action" {
		if err := acquireBrowser(r.life); err != nil {
			r.fail(jobID, account.ID, err, attemptedPlan)
			return
		}
	}
	startedAt := createdAt.UTC()
	if startedAt.IsZero() {
		startedAt = r.now().UTC()
	}
	wallStart := time.Now()
	ctx, cancel := context.WithTimeout(r.life, r.jobTimeout)
	defer cancel()
	if manual {
		ctx = provider.ContextWithManualCheckIn(ctx)
	}
	r.updateJob(jobID, func(j *Job) { j.Status = JobRunning; now := r.now().UTC(); j.StartedAt = &now })
	if err := r.store.SetAccountStatus(ctx, account.ID, "running", ""); err != nil {
		log.Printf("checkin job=%s account=%d set running status failed: %v", jobID, account.ID, err)
	}
	log.Printf("checkin start job=%s account=%d site_type=%s checkin_mode=%s", jobID, account.ID, account.SiteType, account.CheckInMode)
	if err := r.waitGlobalSpacing(ctx); err != nil {
		r.fail(jobID, account.ID, err, attemptedPlan)
		return
	}
	p, err := r.registry.Get(provider.SiteType(account.SiteType))
	if err != nil {
		r.fail(jobID, account.ID, errors.New("provider unavailable"), attemptedPlan)
		return
	}
	proxy, bound, err := r.store.AccountProxy(ctx, account.ID)
	if err != nil {
		r.fail(jobID, account.ID, err, attemptedPlan)
		return
	}
	if bound {
		transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: proxy.Username, Password: proxy.Password})
		if err != nil {
			r.fail(jobID, account.ID, err, attemptedPlan)
			return
		}
		defer transport.CloseIdleConnections()
		ctx = provider.ContextWithProxyTransport(ctx, transport)
	}
	snapshot, err := storage.LoadCredentialSnapshot(ctx, r.store, account.ID)
	if err != nil {
		r.fail(jobID, account.ID, errors.New("unable to read encrypted credentials"), attemptedPlan)
		return
	}
	creds := provider.Credentials(snapshot.Values)
	creds["auth_mode"] = []byte(account.AuthMode)
	creds["checkin_mode"] = []byte(account.CheckInMode)
	session := provider.Session{Account: provider.SiteAccount{ID: account.ID, Name: account.Name, SiteType: provider.SiteType(account.SiteType), BaseURL: account.BaseURL, Timezone: account.Timezone}, Credentials: creds}
	// Keep the proxy/manual context separate from one-use browser callbacks.
	baseCtx := ctx
	flush := func() error {
		// A cancelled network call may still have rotated credentials.
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		defer cancel()
		return snapshot.Flush(saveCtx)
	}
	var lastErr error
	var lastCategory string
	var lastSolverErr error
	var lastSolverCategory string
	lastSolverKey := ""
	timeoutRetries := 0
	solvedChallengeKey := ""
	for retry := 0; retry <= maxRetries; retry++ {
		r.updateJob(jobID, func(j *Job) { j.Attempts = retry + 1 })
		attemptOAuthState := string(creds["oauth_state"])
		attemptStart := time.Now()
		result, runErr := p.CheckIn(ctx, session)
		var rotated interface{ RotatedCredentials() provider.Credentials }
		if errors.As(runErr, &rotated) {
			for name, value := range rotated.RotatedCredentials() {
				session.Credentials[name] = append([]byte(nil), value...)
			}
		}
		var challenge provider.ChallengeRequest
		var challengeErr interface {
			ChallengeRequest() provider.ChallengeRequest
		}
		if errors.Is(runErr, provider.ErrChallengeRequired) && errors.As(runErr, &challengeErr) {
			challenge = challengeErr.ChallengeRequest()
			challenge.AccountID = account.ID
			if state := challenge.Metadata["state"]; state != "" {
				if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Code != "" && attemptOAuthState != "" && state != attemptOAuthState {
					// The provider consumed a one-use code while rotating to a new OAuth state.
					// Never carry the old code into a challenge for the new flow.
					ctx = baseCtx
				}
				session.Credentials["oauth_state"] = []byte(state)
			}
		}
		if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Code != "" && (len(creds["oauth_state"]) == 0 || string(creds["oauth_state"]) != attemptOAuthState) {
			// Once the provider consumes this stage and clears or rotates state,
			// discard its one-use code before the next attempt.
			ctx = baseCtx
		}
		if saveErr := flush(); saveErr != nil {
			r.fail(jobID, account.ID, errors.New("failed to save rotated credentials (CAS conflict)"), attemptedPlan)
			return
		}
		if runErr == nil {
			result.Message = redactMessage(result.Message, creds)
			result.EvidenceSummary = redactMessage(result.EvidenceSummary, creds)
			outcome := resolveCheckInOutcome(result)
			already := outcome == provider.CheckInOutcomeAlreadyCheckedIn
			status, jobStatus := "failed", JobFailed
			switch outcome {
			case provider.CheckInOutcomeSucceeded:
				status, jobStatus = "succeeded", JobSucceeded
			case provider.CheckInOutcomeAlreadyCheckedIn:
				status, jobStatus = "already_checked_in", JobAlreadyCheckedIn
			case provider.CheckInOutcomeUnknown:
				status, jobStatus = "unknown", JobUnknown
			default:
				status, jobStatus = "failed", JobFailed
			}
			quotaBefore := result.QuotaBefore
			quotaAfter := result.QuotaAfter
			if outcome == provider.CheckInOutcomeSucceeded || outcome == provider.CheckInOutcomeAlreadyCheckedIn {
				refreshedProfile, refreshErr := r.refreshUsageCacheAfterCheckIn(ctx, account, p, session)
				if refreshErr != nil {
					log.Printf("post-checkin usage refresh failed for account %d (%s): %v", account.ID, account.Name, redactMessage(refreshErr.Error(), creds))
				} else if refreshedProfile != nil && quotaAfter == nil {
					q := refreshedProfile.Quota
					quotaAfter = &q
				}
				// Refresh may rotate a cookie/token before a later profile request fails;
				// flush on every terminal refresh outcome, not only successful profiles.
				if flushErr := flush(); flushErr != nil {
					log.Printf("post-checkin credential flush warning for account %d: %v", account.ID, flushErr)
				}
			}
			logMessage := result.Message
			if result.EvidenceLevel != "" && result.EvidenceLevel != provider.EvidenceNone && !strings.Contains(logMessage, "["+string(result.EvidenceLevel)+"]") {
				if logMessage != "" {
					logMessage += " [" + string(result.EvidenceLevel) + "]"
				} else {
					logMessage = "[" + string(result.EvidenceLevel) + "]"
				}
			}
			checked := result.CheckedAt
			if checked.IsZero() {
				checked = r.now().UTC()
			}
			record := storage.CheckInRecord{
				StartedAt:       &startedAt,
				AttemptedPlanAt: attemptedPlan,
				Status:          status,
				Outcome:         string(outcome),
				Message:         logMessage,
				Reward:          result.Reward,
				QuotaBefore:     quotaBefore,
				QuotaAfter:      quotaAfter,
				EvidenceLevel:   string(result.EvidenceLevel),
				CheckedInAt:     checked,
			}
			saveCtx, saveCancel := r.terminalContext()
			saveErr := r.store.SaveCheckInRecord(saveCtx, account.ID, record)
			saveCancel()
			if saveErr != nil {
				log.Printf("checkin job=%s account=%d persist result failed: %v", jobID, account.ID, saveErr)
				r.fail(jobID, account.ID, errors.New("failed to store check-in result"), attemptedPlan)
				return
			}
			r.updateJob(jobID, func(j *Job) {
				j.Outcome = outcome
				j.EvidenceLevel = result.EvidenceLevel
				j.EvidenceSummary = result.EvidenceSummary
				j.Reward = result.Reward
				j.Already = already
			})
			errText := ""
			if jobStatus == JobUnknown || jobStatus == JobFailed {
				errText = logMessage
				if jobStatus == JobUnknown {
					alertCtx, alertCancel := r.terminalContext()
					r.notifyAlert(alertCtx, account, logMessage)
					alertCancel()
				}
			}
			log.Printf("checkin done job=%s account=%d status=%s outcome=%s evidence=%s attempts=%d duration_ms=%d", jobID, account.ID, jobStatus, outcome, result.EvidenceLevel, retry+1, time.Since(wallStart).Milliseconds())
			r.finish(jobID, jobStatus, logMessage, errText)
			return
		}
		lastErr = runErr
		lastCategory = classifyErrorLabel(runErr)
		if !errors.Is(runErr, provider.ErrChallengeRequired) {
			lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
		}
		timedOut := isTimeoutError(runErr)
		if errors.Is(runErr, provider.ErrChallengeRequired) {
			if challengeErr == nil {
				r.finishManualVerification(jobID, account, attemptedPlan, retry+1, provider.ChallengeRequest{}, lastCategory, false, wallStart)
				return
			}
			challengeKey := strings.Join([]string{string(challenge.Type), challenge.Metadata["action"], challenge.Metadata["provider"], challenge.Metadata["callback_url"]}, "|")
			if lastSolverKey != "" && lastSolverKey != challengeKey {
				lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
			}
			challengeAttemptKey := challengeKey + "|" + challenge.Metadata["state"]
			if challengeAttemptKey == solvedChallengeKey {
				r.finishManualVerification(jobID, account, attemptedPlan, retry+1, challenge, lastCategory, false, wallStart)
				return
			}
			if retry == maxRetries {
				if lastSolverErr == nil && (challenge.Type == provider.ChallengeWAF || challenge.Type == provider.ChallengeTurnstile) {
					r.finishManualVerification(jobID, account, attemptedPlan, retry+1, challenge, lastCategory, false, wallStart)
					return
				}
				if lastSolverErr != nil {
					lastErr, lastCategory = lastSolverErr, lastSolverCategory
				}
				break
			}
			if r.solver == nil {
				r.finishManualVerification(jobID, account, attemptedPlan, retry+1, challenge, lastCategory, false, wallStart)
				return
			}
			if err := acquireBrowser(ctx); err != nil {
				r.fail(jobID, account.ID, err, attemptedPlan)
				return
			}
			solveStart := time.Now()
			solution, solveErr := r.solver.Solve(ctx, challenge)
			if solveErr != nil {
				timedOut = timedOut || isTimeoutError(solveErr)
				if errors.Is(solveErr, provider.ErrManualVerificationRequired) {
					audited := false
					var auditState interface{ AuditRecorded() bool }
					if errors.As(solveErr, &auditState) {
						audited = auditState.AuditRecorded()
					}
					r.finishManualVerification(jobID, account, attemptedPlan, retry+1, challenge, classifyErrorLabel(solveErr), audited, wallStart)
					return
				}
				lastCategory = classifyErrorLabel(solveErr)
				lastSolverErr, lastSolverCategory, lastSolverKey = sanitizedSolverError{cause: solveErr, summary: summarizeSolveError(solveErr)}, lastCategory, challengeKey
				log.Printf("checkin solve_failed job=%s account=%d attempt=%d duration_ms=%d category=%s", jobID, account.ID, retry+1, time.Since(solveStart).Milliseconds(), lastCategory)
				lastErr = lastSolverErr
				if hasNonRetryableCause(solveErr) {
					break
				}
			} else {
				// A successful solve makes earlier solver failures irrelevant to
				// any later challenge in this check-in sequence.
				lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
				solvedChallengeKey = challengeKey + "|" + challenge.Metadata["state"]
				if solution.ActionOutcome == "" && solution.EvidenceLevel == provider.EvidenceNone {
					log.Printf("checkin page_observed job=%s account=%d attempt=%d duration_ms=%d business_confirmation=pending evidence=none", jobID, account.ID, retry+1, time.Since(solveStart).Milliseconds())
				} else {
					log.Printf("checkin solve_ok job=%s account=%d attempt=%d duration_ms=%d outcome=%s evidence=%s", jobID, account.ID, retry+1, time.Since(solveStart).Milliseconds(), solution.ActionOutcome, solution.EvidenceLevel)
				}
				if err := snapshot.Reload(ctx); err != nil {
					r.fail(jobID, account.ID, errors.New("failed to reload browser credentials"), attemptedPlan)
					return
				}
				ctx = provider.ContextWithChallenge(ctx, solution)
				continue
			}
		} else {
			lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
			log.Printf("checkin attempt_failed job=%s account=%d attempt=%d duration_ms=%d category=%s", jobID, account.ID, retry+1, time.Since(attemptStart).Milliseconds(), lastCategory)
		}
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		if timedOut {
			timeoutRetries++
			if timeoutRetries > maxTimeoutRetries {
				log.Printf("checkin timeout_retry_budget_exhausted job=%s account=%d attempts=%d duration_ms=%d", jobID, account.ID, retry+1, time.Since(wallStart).Milliseconds())
				break
			}
		}
		if retry == maxRetries {
			break
		}
		delay := retryDelay(retry+1, runErr, r.random)
		if sleepErr := r.sleep(ctx, delay); sleepErr != nil {
			if lastErr == nil {
				lastErr = sleepErr
			}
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
	saveCtx, saveCancel := r.terminalContext()
	if err := r.store.SaveCheckInRecord(saveCtx, account.ID, storage.CheckInRecord{
		AttemptedPlanAt: attemptedPlan,
		Status:          "failed",
		Outcome:         "failed",
		Message:         message,
		CheckedInAt:     r.now().UTC(),
	}); err != nil {
		log.Printf("checkin job=%s account=%d persist failure log failed: %v", jobID, account.ID, err)
		if statusErr := r.store.SetAccountStatus(saveCtx, account.ID, "failed", message); statusErr != nil {
			log.Printf("checkin job=%s account=%d fallback set failed status failed: %v", jobID, account.ID, statusErr)
		}
	}
	r.notifyAlert(saveCtx, account, message)
	saveCancel()
	log.Printf("checkin done job=%s account=%d status=%s duration_ms=%d category=%s", jobID, account.ID, JobFailed, time.Since(wallStart).Milliseconds(), lastCategory)
	r.finish(jobID, JobFailed, "", message)
}

func (r *Runner) finishManualVerification(jobID string, account storage.Account, attemptedPlan *time.Time, attempts int, challenge provider.ChallengeRequest, errorCategory string, auditRecorded bool, wallStart time.Time) {
	challengeType := strings.TrimSpace(string(challenge.Type))
	if challengeType == "" {
		challengeType = string(provider.ChallengeUnknown)
	}
	if errorCategory == "" {
		errorCategory = "challenge_required"
	}
	saveCtx, saveCancel := r.terminalContext()
	defer saveCancel()
	if !auditRecorded {
		if _, err := r.store.SaveChallengeTrace(saveCtx, storage.ChallengeTrace{
			AccountID:     account.ID,
			ChallengeType: challengeType,
			Status:        "manual_verification_required",
			Metadata: map[string]any{
				"phase":                 "interaction",
				"business_confirmation": "pending_manual_verification",
				"error_category":        errorCategory,
				"outcome":               string(provider.CheckInOutcomeUnknown),
				"evidence_level":        string(provider.EvidenceNone),
				"attempts":              attempts,
			},
			CreatedAt: r.now().UTC(),
		}); err != nil {
			log.Printf("checkin job=%s account=%d persist manual-verification trace failed: %v", jobID, account.ID, err)
		}
	}
	if err := r.store.SaveCheckInRecord(saveCtx, account.ID, storage.CheckInRecord{
		AttemptedPlanAt: attemptedPlan,
		Status:          string(JobNeedsChallenge),
		Outcome:         string(provider.CheckInOutcomeUnknown),
		Message:         manualVerificationMessage,
		EvidenceLevel:   string(provider.EvidenceNone),
		CheckedInAt:     r.now().UTC(),
	}); err != nil {
		log.Printf("checkin job=%s account=%d persist challenge_required log failed: %v", jobID, account.ID, err)
		if statusErr := r.store.SetAccountStatus(saveCtx, account.ID, string(JobNeedsChallenge), manualVerificationMessage); statusErr != nil {
			log.Printf("checkin job=%s account=%d fallback set challenge_required status failed: %v", jobID, account.ID, statusErr)
		}
	}
	r.notifyAlert(saveCtx, account, manualVerificationMessage)
	r.updateJob(jobID, func(j *Job) {
		j.Outcome = provider.CheckInOutcomeUnknown
		j.EvidenceLevel = provider.EvidenceNone
		j.EvidenceSummary = "business check-in confirmation is pending manual verification"
	})
	log.Printf("checkin pending_manual_verification job=%s account=%d challenge_type=%s source_error_category=%s attempts=%d duration_ms=%d business_confirmation=pending evidence=none", jobID, account.ID, challengeType, errorCategory, attempts, time.Since(wallStart).Milliseconds())
	r.finish(jobID, JobNeedsChallenge, "", manualVerificationMessage)
}

// refreshUsageCacheAfterCheckIn performs a lightweight Profile + Usage refresh
// over the account's bound proxy context and merges the updated balance/usage
// into usage_cache without erasing existing usage_stats or models.
func (r *Runner) refreshUsageCacheAfterCheckIn(ctx context.Context, account storage.Account, p provider.SiteProvider, session provider.Session) (*provider.AccountProfile, error) {
	refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	profile, err := p.GetProfile(refreshCtx, session)
	if err != nil {
		return nil, err
	}
	if profile.UserID == "" && profile.Username == "" && profile.Email == "" && profile.Balance == "" && profile.Quota == 0 && profile.UsedQuota == 0 && profile.CheckedAt.IsZero() {
		return nil, nil
	}
	if ratioProvider, ok := p.(interface {
		QuotaPerUnit(context.Context, string) int64
	}); ok {
		if perUnit := ratioProvider.QuotaPerUnit(refreshCtx, account.BaseURL); perUnit > 0 {
			if profile.Metadata == nil {
				profile.Metadata = map[string]string{}
			}
			profile.Metadata["quota_per_unit"] = strconv.FormatInt(perUnit, 10)
			if profile.Quota == 0 {
				profile.Balance = "0.00"
			} else {
				profile.Balance = strconv.FormatFloat(float64(profile.Quota)/float64(perUnit), 'f', 2, 64)
			}
		}
	}
	usage, err := p.GetUsage(refreshCtx, session)
	if err != nil {
		usage = provider.UsageSnapshot{Quota: profile.Quota, UsedQuota: profile.UsedQuota, FetchedAt: time.Now().UTC()}
	}
	merged := map[string]any{}
	if _, ok, readErr := r.store.GetUsageCache(refreshCtx, account.ID, &merged); readErr != nil || !ok || merged == nil {
		merged = map[string]any{}
	}
	now := time.Now().UTC()
	merged["profile"] = &profile
	merged["usage"] = &usage
	merged["refreshed_at"] = now
	if err := r.store.SaveUsageCache(refreshCtx, account.ID, merged, now); err != nil {
		return &profile, err
	}
	return &profile, nil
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
func (r *Runner) terminalContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), terminalPersistenceTimeout)
}

func (r *Runner) fail(jobID string, accountID int64, err error, attemptedPlan *time.Time) {
	saveCtx, saveCancel := r.terminalContext()
	defer saveCancel()
	if saveErr := r.store.SaveCheckInRecord(saveCtx, accountID, storage.CheckInRecord{
		AttemptedPlanAt: attemptedPlan,
		Status:          "failed",
		Outcome:         "failed",
		Message:         err.Error(),
		CheckedInAt:     r.now().UTC(),
	}); saveErr != nil {
		log.Printf("checkin job=%s account=%d persist fail log failed: %v", jobID, accountID, saveErr)
		if setErr := r.store.SetAccountStatus(saveCtx, accountID, "failed", err.Error()); setErr != nil {
			log.Printf("checkin job=%s account=%d persist fail status failed: %v", jobID, accountID, setErr)
		}
	}
	if account, getErr := r.store.GetAccount(saveCtx, accountID); getErr == nil {
		r.notifyAlert(saveCtx, account, err.Error())
	}
	log.Printf("checkin done job=%s account=%d status=%s category=%s", jobID, accountID, JobFailed, classifyErrorLabel(err))
	r.finish(jobID, JobFailed, "", err.Error())
}
func (r *Runner) notifyAlert(ctx context.Context, account storage.Account, message string) {
	if r.onAlert != nil {
		r.onAlert(ctx, account, message)
	}
}
func (r *Runner) updateJob(id string, update func(*Job)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if j := r.jobs[id]; j != nil {
		update(j)
	}
}
func (r *Runner) finish(id string, status JobStatus, message, errText string) {
	var completed *BatchSummary
	var callback func(context.Context, BatchSummary)
	r.mu.Lock()
	j := r.jobs[id]
	if j == nil {
		r.mu.Unlock()
		return
	}
	j.Status = status
	j.Message = message
	j.Error = errText
	now := r.now().UTC()
	j.CompletedAt = &now
	delete(r.active, j.AccountID)
	if j.batchID != "" {
		if batch := r.batches[j.batchID]; batch != nil {
			finished := cloneJob(j)
			batch.summary.Jobs = append(batch.summary.Jobs, finished)
			if finished.Already || finished.Status == JobAlreadyCheckedIn {
				batch.summary.Already++
			} else if finished.Status == JobSucceeded {
				batch.summary.Succeeded++
			} else if finished.Status == JobUnknown {
				batch.summary.Unknown++
			} else {
				batch.summary.Failed++
			}
			batch.remaining--
			if batch.remaining <= 0 {
				batch.summary.CompletedAt = now
				summary := batch.summary
				completed = &summary
				callback = r.onBatchComplete
				delete(r.batches, j.batchID)
			}
		}
	}
	r.mu.Unlock()
	if completed != nil && callback != nil {
		r.workers.Go(func() { callback(r.life, *completed) })
	}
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
	var value interface{ RetryAfterDuration() time.Duration }
	if errors.As(err, &value) && value.RetryAfterDuration() > base {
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

// nonSecretCredentialKeys are routing/display values. Redacting them corrupts
// ordinary words in errors ("login", "github", "oauth") without protecting a
// secret, so only actual credential material is replaced.
var nonSecretCredentialKeys = map[string]bool{
	"auth_mode":                         true,
	"checkin_mode":                      true,
	"oauth_provider":                    true,
	"user_id":                           true,
	"upstream_user_id":                  true,
	"access_expires_at":                 true,
	"last_checkin_date":                 true,
	"last_checkin_path":                 true,
	"checkin_path":                      true,
	"checkin_page_path":                 true,
	"checkin_response_url":              true,
	"checkin_response_success_key":      true,
	"checkin_success_selector":          true,
	"checkin_already_selector":          true,
	"challenge_success_selector":        true,
	"challenge_selector":                true,
	"challenge_token_selector":          true,
	"browser_token_storage_key":         true,
	"browser_session_token_storage_key": true,
	"browser_user_storage_key":          true,
	"browser_user_json_storage_key":     true,
	"challenge_origin":                  true,
	"browser_action_baseline":           true,
	"browser_action_baseline_at":        true,
	"browser_action_quota_before":       true,
}

func resolveCheckInOutcome(result provider.CheckInResult) provider.CheckInOutcome {
	if !result.Succeeded {
		if result.Outcome == provider.CheckInOutcomeUnknown {
			return provider.CheckInOutcomeUnknown
		}
		return provider.CheckInOutcomeFailed
	}
	if result.Outcome != "" {
		return result.Outcome
	}
	if strings.Contains(strings.ToLower(result.Message), "already checked") {
		return provider.CheckInOutcomeAlreadyCheckedIn
	}
	return provider.CheckInOutcomeSucceeded
}

func redactMessage(message string, credentials provider.Credentials) string {
	for key, value := range credentials {
		if nonSecretCredentialKeys[key] {
			continue
		}
		if len(value) >= 3 {
			message = strings.ReplaceAll(message, string(value), "[redacted]")
		}
	}
	return message
}

type sanitizedSolverError struct {
	cause   error
	summary string
}

func hasNonRetryableCause(err error) bool {
	if err == nil {
		return false
	}
	if marker, ok := err.(interface{ NonRetryable() bool }); ok && marker.NonRetryable() {
		return true
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range many.Unwrap() {
			if hasNonRetryableCause(child) {
				return true
			}
		}
		return false
	}
	return hasNonRetryableCause(errors.Unwrap(err))
}

func (e sanitizedSolverError) Error() string { return e.summary }
func (e sanitizedSolverError) Unwrap() error { return e.cause }

func summarizeSolveError(err error) string {
	if err == nil {
		return "challenge solver failed"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "challenge solver failed (solver_timeout)"
	}
	if errors.Is(err, context.Canceled) {
		return "challenge solver failed (solver_canceled)"
	}
	var categorized interface{ ErrorCategory() string }
	if errors.As(err, &categorized) && categorized.ErrorCategory() != "" {
		msg := sanitizeErrorSnippet(err.Error())
		if msg != "" {
			return "challenge solver failed (" + msg + ")"
		}
		return "challenge solver failed (" + categorized.ErrorCategory() + ")"
	}
	msg := sanitizeErrorSnippet(err.Error())
	if msg == "" {
		return "challenge solver failed"
	}
	return "challenge solver failed: " + msg
}

func sanitizeErrorSnippet(raw string) string {
	msg := strings.TrimSpace(raw)
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if idx := strings.IndexByte(msg, '?'); idx >= 0 {
		msg = msg[:idx]
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return strings.TrimSpace(msg)
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var categorized interface{ ErrorCategory() string }
	if errors.As(err, &categorized) {
		cat := strings.ToLower(strings.TrimSpace(categorized.ErrorCategory()))
		if strings.Contains(cat, "timeout") {
			return true
		}
	}
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "solver_timeout") || strings.Contains(lower, "vlm_timeout")
}

func classifyErrorLabel(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var categorized interface{ ErrorCategory() string }
	if errors.As(err, &categorized) && categorized.ErrorCategory() != "" {
		return categorized.ErrorCategory()
	}
	if errors.Is(err, provider.ErrChallengeRequired) {
		return "challenge_required"
	}
	if isTimeoutError(err) {
		return "timeout"
	}
	return "error"
}

func newJobID() string { return fmt.Sprintf("job-%d-%08x", time.Now().UnixNano(), rand.Uint32()) }
