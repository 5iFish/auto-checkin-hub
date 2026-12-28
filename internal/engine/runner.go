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
	"syscall"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

const (
	maxRetries                 = 3
	maxTimeoutRetries          = 1
	defaultJobTimeout          = 20 * time.Minute
	defaultChallengeRequestTTL = 10 * time.Minute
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
	JobWAFCooldown      JobStatus = "waf_cooldown"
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
	ID                string    `json:"id"`
	StartedAt         time.Time `json:"started_at"`
	CompletedAt       time.Time `json:"completed_at"`
	Jobs              []Job     `json:"jobs"`
	Succeeded         int       `json:"succeeded"`
	Already           int       `json:"already_checked_in"`
	Unknown           int       `json:"unknown,omitempty"`
	Cooling           int       `json:"waf_cooldown,omitempty"`
	ChallengeRequired int       `json:"challenge_required,omitempty"`
	Failed            int       `json:"failed"`
}

type Sleeper func(context.Context, time.Duration) error
type RunnerOptions struct {
	ChallengeSolver    provider.ChallengeSolver
	Sleeper            Sleeper
	Random             func(min, max time.Duration) time.Duration
	Now                func() time.Time
	OnBatchComplete    func(context.Context, BatchSummary)
	OnAlert            func(context.Context, storage.Account, string)
	JobTimeout         time.Duration
	WAFRetryDelays     []time.Duration
	WAFMaxDailyRetries int
}

type batchState struct {
	summary   BatchSummary
	remaining int
}

type Runner struct {
	store              *storage.Store
	registry           *provider.Registry
	solver             provider.ChallengeSolver
	sleep              Sleeper
	random             func(time.Duration, time.Duration) time.Duration
	now                func() time.Time
	onBatchComplete    func(context.Context, BatchSummary)
	onAlert            func(context.Context, storage.Account, string)
	jobTimeout         time.Duration
	wafRetryDelays     []time.Duration
	wafMaxDailyRetries int
	mu                 sync.Mutex
	jobs               map[string]*Job
	active             map[int64]string
	batches            map[string]*batchState
	lastStart          time.Time
	life               context.Context
	cancel             context.CancelFunc
	workers            sync.WaitGroup
	closed             bool
}

const manualVerificationMessage = "网站交互验证待人工处理，签到结果尚未确认"

var browserJobSlot = make(chan struct{}, 1)

// AcquireBrowserSlot acquires the process-wide single browser execution slot
// shared between scheduled/manual check-ins and account refresh challenge solving.
func AcquireBrowserSlot(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case browserJobSlot <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-browserJobSlot
			return nil, err
		}
		var once sync.Once
		return func() {
			once.Do(func() {
				<-browserJobSlot
			})
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	jobTimeout := options.JobTimeout
	if jobTimeout <= 0 {
		jobTimeout = defaultJobTimeout
	}
	wafDelays := append([]time.Duration(nil), options.WAFRetryDelays...)
	if len(wafDelays) == 0 {
		wafDelays = retryDurations(config.Default().Schedule)
	}
	maxWAF := options.WAFMaxDailyRetries
	if maxWAF <= 0 {
		maxWAF = config.DefaultWAFMaxDailyRetries
	}
	life, cancel := context.WithCancel(context.Background())
	r := &Runner{store: store, registry: registry, solver: options.ChallengeSolver, sleep: sleep, random: random, now: nowFn, onBatchComplete: options.OnBatchComplete, onAlert: options.OnAlert, jobTimeout: jobTimeout, wafRetryDelays: wafDelays, wafMaxDailyRetries: maxWAF, jobs: map[string]*Job{}, active: map[int64]string{}, batches: map[string]*batchState{}, life: life, cancel: cancel}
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
	var releaseBrowserSlot func()
	releaseBrowser := func() {
		if releaseBrowserSlot != nil {
			fn := releaseBrowserSlot
			releaseBrowserSlot = nil
			fn()
		}
	}
	var rc *accountRunContext
	acquireBrowser := func() error {
		if releaseBrowserSlot != nil {
			return nil
		}
		if rc != nil {
			if rc.remaining <= 0 {
				return context.DeadlineExceeded
			}
			rc.pauseBudget()
		}
		waitCtx := r.life
		if rc != nil && rc.lifeCtx != nil {
			waitCtx = rc.lifeCtx
		}
		release, err := AcquireBrowserSlot(waitCtx)
		if err != nil {
			return err
		}
		releaseBrowserSlot = release
		if rc != nil {
			rc.startBudget()
		}
		return nil
	}
	defer func() {
		if rc != nil {
			rc.closeBudget()
		}
		releaseBrowser()
		if recover() != nil {
			r.fail(jobID, account.ID, errors.New("check-in job panicked"), attemptedPlan)
		}
	}()
	if account.CheckInMode == "browser_action" {
		if err := acquireBrowser(); err != nil {
			r.fail(jobID, account.ID, err, attemptedPlan)
			return
		}
	}
	startedAt := createdAt.UTC()
	if startedAt.IsZero() {
		startedAt = r.now().UTC()
	}
	wallStart := time.Now()
	lifeCtx := r.life
	if manual {
		lifeCtx = provider.ContextWithManualCheckIn(lifeCtx)
	}
	rc = &accountRunContext{
		jobID:          jobID,
		account:        account,
		attemptedPlan:  attemptedPlan,
		startedAt:      startedAt,
		wallStart:      wallStart,
		lifeCtx:        lifeCtx,
		remaining:      r.jobTimeout,
		acquireBrowser: acquireBrowser,
		releaseBrowser: releaseBrowser,
	}
	rc.startBudget()
	r.updateJob(jobID, func(j *Job) { j.Status = JobRunning; now := r.now().UTC(); j.StartedAt = &now })
	if err := r.store.SetAccountStatus(rc.ctx(), account.ID, "running", ""); err != nil {
		log.Printf("checkin job=%s account=%d set running status failed: %v", jobID, account.ID, err)
	}
	log.Printf("checkin start job=%s account=%d site_type=%s checkin_mode=%s", jobID, account.ID, account.SiteType, account.CheckInMode)
	if err := r.waitGlobalSpacing(rc.ctx()); err != nil {
		r.fail(jobID, account.ID, err, attemptedPlan)
		return
	}
	p, err := r.registry.Get(provider.SiteType(account.SiteType))
	if err != nil {
		r.fail(jobID, account.ID, errors.New("provider unavailable"), attemptedPlan)
		return
	}
	proxy, bound, err := r.store.AccountProxy(rc.ctx(), account.ID)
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
		rc.pauseBudget()
		rc.lifeCtx = provider.ContextWithProxyTransport(rc.lifeCtx, transport)
		rc.startBudget()
	}
	snapshot, err := storage.LoadCredentialSnapshot(rc.ctx(), r.store, account.ID)
	if err != nil {
		r.fail(jobID, account.ID, errors.New("unable to read encrypted credentials"), attemptedPlan)
		return
	}
	// Reset stale budgets through the same snapshot as rotated credentials.
	// Same-day successes must not grant another daily retry allowance.
	if loc, err := time.LoadLocation(account.Timezone); err == nil && snapshot.Runtime.WAFRetryDate != "" && snapshot.Runtime.WAFRetryDate != r.now().In(loc).Format(time.DateOnly) {
		snapshot.Runtime.WAFRetryDate, snapshot.Runtime.WAFRetryCount = "", 0
	}
	creds := provider.Credentials(snapshot.Values)
	session := provider.Session{
		Account: provider.SiteAccount{
			ID:          account.ID,
			Name:        account.Name,
			SiteType:    provider.SiteType(account.SiteType),
			BaseURL:     account.BaseURL,
			Timezone:    account.Timezone,
			AuthMode:    account.AuthMode,
			CheckInMode: account.CheckInMode,
			Config:      account.Config,
		},
		Credentials: creds,
		Runtime:     &snapshot.Runtime,
	}
	rc.provider = p
	rc.snapshot = snapshot
	rc.session = session
	r.runAccount(rc)
}

type accountRunContext struct {
	jobID          string
	account        storage.Account
	attemptedPlan  *time.Time
	startedAt      time.Time
	wallStart      time.Time
	lifeCtx        context.Context
	remaining      time.Duration
	phaseStart     time.Time
	curCtx         context.Context
	curCancel      context.CancelFunc
	provider       provider.SiteProvider
	snapshot       *storage.CredentialSnapshot
	session        provider.Session
	acquireBrowser func() error
	releaseBrowser func()
	attempts       int
}

func (rc *accountRunContext) startBudget() {
	if rc.curCancel != nil {
		return
	}
	rem := rc.remaining
	if rem < 0 {
		rem = 0
	}
	rc.phaseStart = time.Now()
	rc.curCtx, rc.curCancel = context.WithTimeout(rc.lifeCtx, rem)
}

func (rc *accountRunContext) pauseBudget() {
	if rc.curCancel == nil {
		return
	}
	elapsed := time.Since(rc.phaseStart)
	if elapsed > 0 {
		rc.remaining -= elapsed
		if rc.remaining < 0 {
			rc.remaining = 0
		}
	}
	rc.curCancel()
	rc.curCancel = nil
	rc.curCtx = nil
}

func (rc *accountRunContext) closeBudget() {
	if rc.curCancel != nil {
		rc.curCancel()
		rc.curCancel = nil
		rc.curCtx = nil
	}
}

func (rc *accountRunContext) ctx() context.Context {
	if rc.curCtx == nil {
		rc.startBudget()
	}
	return rc.curCtx
}

func (rc *accountRunContext) flush() error {
	// A cancelled network call may still have rotated credentials.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(rc.ctx()), 5*time.Second)
	defer cancel()
	return rc.snapshot.Flush(saveCtx)
}

type recoveryOutcome struct {
	manualVerification bool
	challenge          provider.ChallengeRequest
	errorCategory      string
	auditRecorded      bool
	casConflict        bool
	fatalErr           error
	lastErr            error
	cooldown           bool
}

// runAccount dispatches explicitly by checkin_mode:
//   - browser_action (when provider implements BrowserCheckInProvider) runs the
//     explicit 3-step pipeline: CaptureBrowserBaseline -> Solver -> ReconcileBrowserCheckIn.
//   - api / login runs the HTTP CheckIn pipeline with ErrChallengeRequired
//     reserved strictly for genuine WAF/Turnstile/OAuth/login interruptions.
func (r *Runner) runAccount(rc *accountRunContext) {
	if rc.account.CheckInMode == "browser_action" {
		if bp, ok := rc.provider.(provider.BrowserCheckInProvider); ok {
			r.runBrowserCheckInPipeline(rc, bp)
			return
		}
	}
	r.runHTTPCheckInPipeline(rc)
}

func (r *Runner) runHTTPCheckInPipeline(rc *accountRunContext) {
	result, outcome := runWithChallengeRecovery(r, rc, func(ctx context.Context) (provider.CheckInResult, error) {
		return rc.provider.CheckIn(ctx, rc.session)
	})
	if r.handleRecoveryTerminal(rc, outcome) {
		return
	}
	r.finishCheckInResult(rc, result)
}

func (r *Runner) runBrowserCheckInPipeline(rc *accountRunContext, bp provider.BrowserCheckInProvider) {
	// Stage 1: Capture optional pure in-memory Tier-3 baseline. Any genuine
	// WAF/Turnstile/OAuth/login challenge during preflight is resolved via the
	// shared challenge recovery middleware without consuming Stage 2's budget.
	baseline, outcome := runWithChallengeRecovery(r, rc, func(ctx context.Context) (*provider.BrowserActionBaseline, error) {
		return bp.CaptureBrowserBaseline(ctx, rc.session)
	})
	if r.handleRecoveryTerminal(rc, outcome) {
		return
	}

	// Stage 2: Build explicit browser_action goal request and run the Solver.
	buildReq := func(ctx context.Context) (provider.ChallengeRequest, error) {
		req, err := bp.BuildBrowserCheckInRequest(ctx, rc.session, baseline)
		if err != nil {
			return provider.ChallengeRequest{}, err
		}
		req.AccountID = rc.account.ID
		return req, nil
	}
	req, err := buildReq(rc.ctx())
	if err != nil {
		r.finishFailure(rc, err, classifyErrorLabel(err))
		return
	}
	if r.solver == nil {
		r.finishManualVerification(rc.jobID, rc.account, rc.attemptedPlan, max(rc.attempts, 1), req, "challenge_required", false, rc.wallStart)
		return
	}
	solution, solveOutcome := r.solveBrowserActionStep(rc, req, buildReq)
	if r.handleRecoveryTerminal(rc, solveOutcome) {
		return
	}
	if err := rc.snapshot.Reload(rc.ctx()); err != nil {
		r.fail(rc.jobID, rc.account.ID, errors.New("failed to reload browser credentials"), rc.attemptedPlan)
		return
	}

	// Stage 3: Reconcile stratified evidence against the pure in-memory baseline.
	reconcileCtx := provider.ContextWithChallenge(rc.ctx(), solution)
	result, err := bp.ReconcileBrowserCheckIn(reconcileCtx, rc.session, baseline, solution)
	if saveErr := rc.flush(); saveErr != nil {
		r.fail(rc.jobID, rc.account.ID, errors.New("failed to save rotated credentials (CAS conflict)"), rc.attemptedPlan)
		return
	}
	if err != nil {
		r.finishFailure(rc, err, classifyErrorLabel(err))
		return
	}
	r.finishCheckInResult(rc, result)
}

func challengeRequestTTL(req provider.ChallengeRequest, now time.Time) time.Duration {
	if req.ExpiresAt.IsZero() {
		return 0
	}
	if ttl := req.ExpiresAt.Sub(now); ttl > 0 {
		return ttl
	}
	return defaultChallengeRequestTTL
}

func refreshChallengeRequest(req provider.ChallengeRequest, now time.Time, ttl time.Duration) provider.ChallengeRequest {
	if req.ExpiresAt.IsZero() && ttl <= 0 {
		return req
	}
	if ttl <= 0 {
		ttl = defaultChallengeRequestTTL
	}
	req.ExpiresAt = now.Add(ttl)
	return req
}

func (r *Runner) solveBrowserActionStep(rc *accountRunContext, initialReq provider.ChallengeRequest, buildReq func(context.Context) (provider.ChallengeRequest, error)) (provider.ChallengeSolution, recoveryOutcome) {
	var lastErr error
	var lastCategory string
	reqTTL := challengeRequestTTL(initialReq, r.now())
	for retry := 0; retry <= maxRetries; retry++ {
		rc.attempts++
		r.updateJob(rc.jobID, func(j *Job) { j.Attempts = rc.attempts })
		req := initialReq
		if retry > 0 && buildReq != nil {
			rebuilt, err := buildReq(rc.ctx())
			if err != nil {
				return provider.ChallengeSolution{}, recoveryOutcome{lastErr: err, errorCategory: classifyErrorLabel(err)}
			}
			req = rebuilt
			if rebuiltTTL := challengeRequestTTL(rebuilt, r.now()); rebuiltTTL > 0 {
				reqTTL = rebuiltTTL
			}
		}
		if err := rc.acquireBrowser(); err != nil {
			if lastErr != nil && !errors.Is(err, context.Canceled) {
				return provider.ChallengeSolution{}, recoveryOutcome{lastErr: lastErr, errorCategory: lastCategory}
			}
			return provider.ChallengeSolution{}, recoveryOutcome{fatalErr: err}
		}
		req = refreshChallengeRequest(req, r.now(), reqTTL)
		solveStart := time.Now()
		solution, solveErr := r.solver.Solve(rc.ctx(), req)
		// Release the single browser slot immediately once the browser session
		// finishes so retry backoff sleeps or downstream reconciliation never
		// starve other accounts waiting for Chromium.
		rc.releaseBrowser()
		if solveErr == nil {
			if solution.ActionOutcome == "" && solution.EvidenceLevel == provider.EvidenceNone {
				log.Printf("checkin page_observed job=%s account=%d attempt=%d duration_ms=%d business_confirmation=pending evidence=none", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds())
			} else {
				log.Printf("checkin solve_ok job=%s account=%d attempt=%d duration_ms=%d outcome=%s evidence=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds(), solution.ActionOutcome, solution.EvidenceLevel)
			}
			return solution, recoveryOutcome{}
		}
		if errors.Is(solveErr, provider.ErrManualVerificationRequired) {
			audited := false
			var auditState interface{ AuditRecorded() bool }
			if errors.As(solveErr, &auditState) {
				audited = auditState.AuditRecorded()
			}
			return provider.ChallengeSolution{}, recoveryOutcome{
				manualVerification: true,
				challenge:          req,
				errorCategory:      classifyErrorLabel(solveErr),
				auditRecorded:      audited,
			}
		}
		lastCategory = classifyErrorLabel(solveErr)
		lastErr = sanitizedSolverError{cause: solveErr, summary: summarizeSolveError(solveErr)}
		log.Printf("checkin solve_failed job=%s account=%d attempt=%d duration_ms=%d category=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds(), lastCategory)
		if hasNonRetryableCause(solveErr) || rc.ctx().Err() != nil {
			break
		}
		if stop, reason := shouldStopBrowserRetry(solveErr); stop {
			log.Printf("checkin browser_retry_aborted job=%s account=%d attempt=%d duration_ms=%d category=%s reason=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(rc.wallStart).Milliseconds(), lastCategory, reason)
			break
		}
		if retry == maxRetries {
			break
		}
		delay := retryDelay(retry+1, solveErr, r.random)
		if sleepErr := r.sleep(rc.ctx(), delay); sleepErr != nil {
			if lastErr == nil {
				lastErr = sleepErr
			}
			break
		}
	}
	return provider.ChallengeSolution{}, recoveryOutcome{lastErr: lastErr, errorCategory: lastCategory}
}

func runWithChallengeRecovery[T any](r *Runner, rc *accountRunContext, op func(context.Context) (T, error)) (T, recoveryOutcome) {
	var zero T
	var activeChallenge *provider.ChallengeSolution
	var lastErr error
	var lastCategory string
	var lastSolverErr error
	var lastSolverCategory string
	lastSolverKey := ""
	timeoutRetries := 0
	solvedChallengeKey := ""

	for retry := 0; retry <= maxRetries; retry++ {
		rc.attempts++
		r.updateJob(rc.jobID, func(j *Job) { j.Attempts = rc.attempts })
		if retry > 0 && rc.account.CheckInMode == "browser_action" {
			if _, isBrowserProvider := rc.provider.(provider.BrowserCheckInProvider); !isBrowserProvider {
				if err := rc.acquireBrowser(); err != nil {
					return zero, recoveryOutcome{fatalErr: err}
				}
			}
		}
		attemptOAuthState := rc.snapshot.Runtime.OAuthState
		attemptStart := time.Now()
		attemptCtx := rc.ctx()
		if activeChallenge != nil {
			attemptCtx = provider.ContextWithChallenge(attemptCtx, *activeChallenge)
		}
		value, runErr := op(attemptCtx)
		var rotated interface{ RotatedCredentials() provider.Credentials }
		if errors.As(runErr, &rotated) {
			for name, v := range rotated.RotatedCredentials() {
				if storage.IsSecretKey(name) {
					rc.session.Credentials[name] = append([]byte(nil), v...)
				}
			}
		}
		var challenge provider.ChallengeRequest
		var challengeErr interface {
			ChallengeRequest() provider.ChallengeRequest
		}
		if errors.Is(runErr, provider.ErrChallengeRequired) && errors.As(runErr, &challengeErr) {
			challenge = challengeErr.ChallengeRequest()
			challenge.AccountID = rc.account.ID
			if state := challenge.Metadata["state"]; state != "" {
				if activeChallenge != nil && activeChallenge.Code != "" && attemptOAuthState != "" && state != attemptOAuthState {
					// The provider consumed a one-use code while rotating to a new OAuth state.
					// Never carry the old code into a challenge for the new flow.
					activeChallenge = nil
				}
				rc.snapshot.Runtime.OAuthState = state
			}
		}
		if activeChallenge != nil && activeChallenge.Code != "" && (rc.snapshot.Runtime.OAuthState == "" || rc.snapshot.Runtime.OAuthState != attemptOAuthState) {
			// Once the provider consumes this stage and clears or rotates state,
			// discard its one-use code before the next attempt.
			activeChallenge = nil
		}
		if saveErr := rc.flush(); saveErr != nil {
			return zero, recoveryOutcome{casConflict: true}
		}
		if runErr == nil {
			return value, recoveryOutcome{}
		}
		lastErr = runErr
		lastCategory = classifyErrorLabel(runErr)
		if !errors.Is(runErr, provider.ErrChallengeRequired) {
			lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
		}
		timedOut := isTimeoutError(runErr)
		if errors.Is(runErr, provider.ErrChallengeRequired) {
			if challengeErr == nil {
				return zero, recoveryOutcome{manualVerification: true, errorCategory: lastCategory}
			}
			// A scheduled Aliyun block ends this attempt immediately. A challenge
			// persisting after interaction always stays on the manual path.
			if rc.attemptedPlan != nil && challenge.Type == provider.ChallengeWAF && challenge.Metadata["waf_marker"] == "aliyun_waf" {
				return zero, recoveryOutcome{manualVerification: true, cooldown: activeChallenge == nil, challenge: challenge, errorCategory: "aliyun_waf", lastErr: runErr}
			}
			challengeKey := strings.Join([]string{string(challenge.Type), challenge.Metadata["action"], challenge.Metadata["provider"], challenge.Metadata["callback_url"]}, "|")
			if lastSolverKey != "" && lastSolverKey != challengeKey {
				lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
			}
			challengeAttemptKey := challengeKey + "|" + challenge.Metadata["state"]
			if challengeAttemptKey == solvedChallengeKey {
				return zero, recoveryOutcome{manualVerification: true, challenge: challenge, errorCategory: lastCategory}
			}
			if retry == maxRetries {
				if lastSolverErr == nil && (challenge.Type == provider.ChallengeWAF || challenge.Type == provider.ChallengeTurnstile) {
					return zero, recoveryOutcome{manualVerification: true, challenge: challenge, errorCategory: lastCategory}
				}
				if lastSolverErr != nil {
					lastErr, lastCategory = lastSolverErr, lastSolverCategory
				}
				break
			}
			if r.solver == nil {
				return zero, recoveryOutcome{manualVerification: true, challenge: challenge, errorCategory: lastCategory}
			}
			challengeTTL := challengeRequestTTL(challenge, r.now())
			if err := rc.acquireBrowser(); err != nil {
				return zero, recoveryOutcome{fatalErr: err}
			}
			challenge = refreshChallengeRequest(challenge, r.now(), challengeTTL)
			solveStart := time.Now()
			solution, solveErr := r.solver.Solve(rc.ctx(), challenge)
			rc.releaseBrowser()
			if solveErr != nil {
				if errors.Is(solveErr, provider.ErrManualVerificationRequired) {
					audited := false
					var auditState interface{ AuditRecorded() bool }
					if errors.As(solveErr, &auditState) {
						audited = auditState.AuditRecorded()
					}
					return zero, recoveryOutcome{
						manualVerification: true,
						challenge:          challenge,
						errorCategory:      classifyErrorLabel(solveErr),
						auditRecorded:      audited,
					}
				}
				lastCategory = classifyErrorLabel(solveErr)
				lastSolverErr, lastSolverCategory, lastSolverKey = sanitizedSolverError{cause: solveErr, summary: summarizeSolveError(solveErr)}, lastCategory, challengeKey
				log.Printf("checkin solve_failed job=%s account=%d attempt=%d duration_ms=%d category=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds(), lastCategory)
				lastErr = lastSolverErr
				if hasNonRetryableCause(solveErr) {
					break
				}
				if stop, reason := shouldStopBrowserRetry(solveErr); stop {
					log.Printf("checkin browser_retry_aborted job=%s account=%d attempt=%d duration_ms=%d category=%s reason=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(rc.wallStart).Milliseconds(), lastCategory, reason)
					break
				}
			} else {
				// A successful solve makes earlier solver failures irrelevant to
				// any later challenge in this check-in sequence.
				lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
				solvedChallengeKey = challengeKey + "|" + challenge.Metadata["state"]
				if solution.ActionOutcome == "" && solution.EvidenceLevel == provider.EvidenceNone {
					log.Printf("checkin page_observed job=%s account=%d attempt=%d duration_ms=%d business_confirmation=pending evidence=none", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds())
				} else {
					log.Printf("checkin solve_ok job=%s account=%d attempt=%d duration_ms=%d outcome=%s evidence=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(solveStart).Milliseconds(), solution.ActionOutcome, solution.EvidenceLevel)
				}
				if err := rc.snapshot.Reload(rc.ctx()); err != nil {
					return zero, recoveryOutcome{fatalErr: errors.New("failed to reload browser credentials")}
				}
				solCopy := solution
				activeChallenge = &solCopy
				continue
			}
		} else {
			lastSolverErr, lastSolverCategory, lastSolverKey = nil, "", ""
			log.Printf("checkin attempt_failed job=%s account=%d attempt=%d duration_ms=%d category=%s", rc.jobID, rc.account.ID, rc.attempts, time.Since(attemptStart).Milliseconds(), lastCategory)
		}
		if rc.ctx().Err() != nil {
			if lastErr == nil {
				lastErr = rc.ctx().Err()
			}
			break
		}
		if timedOut {
			timeoutRetries++
			if timeoutRetries > maxTimeoutRetries {
				log.Printf("checkin timeout_retry_budget_exhausted job=%s account=%d attempts=%d duration_ms=%d", rc.jobID, rc.account.ID, rc.attempts, time.Since(rc.wallStart).Milliseconds())
				break
			}
		}
		if retry == maxRetries {
			break
		}
		// Never hold the global single browser slot during retry backoff sleep.
		rc.releaseBrowser()
		delay := retryDelay(retry+1, runErr, r.random)
		if sleepErr := r.sleep(rc.ctx(), delay); sleepErr != nil {
			if lastErr == nil {
				lastErr = sleepErr
			}
			break
		}
	}
	return zero, recoveryOutcome{lastErr: lastErr, errorCategory: lastCategory}
}

func (r *Runner) handleRecoveryTerminal(rc *accountRunContext, outcome recoveryOutcome) bool {
	if outcome.casConflict {
		r.fail(rc.jobID, rc.account.ID, errors.New("failed to save rotated credentials (CAS conflict)"), rc.attemptedPlan)
		return true
	}
	if outcome.fatalErr != nil {
		r.fail(rc.jobID, rc.account.ID, outcome.fatalErr, rc.attemptedPlan)
		return true
	}
	if outcome.manualVerification {
		if outcome.cooldown && r.scheduleWAFRetry(rc, outcome.lastErr) {
			return true
		}
		r.finishManualVerification(rc.jobID, rc.account, rc.attemptedPlan, max(rc.attempts, 1), outcome.challenge, outcome.errorCategory, outcome.auditRecorded, rc.wallStart)
		return true
	}
	if outcome.lastErr != nil {
		r.finishFailure(rc, outcome.lastErr, outcome.errorCategory)
		return true
	}
	return false
}

func retryDurations(schedule config.ScheduleConfig) []time.Duration {
	delays := make([]time.Duration, len(schedule.WAFRetryDelaysMinutes))
	for i, minutes := range schedule.WAFRetryDelaysMinutes {
		delays[i] = time.Duration(minutes) * time.Minute
	}
	return delays
}

func (r *Runner) setRetryPolicy(schedule config.ScheduleConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.wafRetryDelays = retryDurations(schedule)
	r.wafMaxDailyRetries = schedule.WAFMaxDailyRetries
}

func (r *Runner) scheduleWAFRetry(rc *accountRunContext, cause error) bool {
	loc, err := time.LoadLocation(rc.account.Timezone)
	if err != nil {
		return false
	}
	now := r.now().UTC()
	date := now.In(loc).Format(time.DateOnly)
	count := 0
	if rc.snapshot.Runtime.WAFRetryDate == date {
		count = rc.snapshot.Runtime.WAFRetryCount
	}
	r.mu.Lock()
	delays, limit := r.wafRetryDelays, r.wafMaxDailyRetries
	r.mu.Unlock()
	if count < 0 || count >= limit || len(delays) == 0 || rc.startedAt.In(loc).Format(time.DateOnly) != date {
		return false
	}
	delay := delays[min(count, len(delays)-1)]
	var hint interface{ RetryAfterDuration() time.Duration }
	if errors.As(cause, &hint) {
		delay = max(delay, hint.RetryAfterDuration())
	}
	planned := now.Add(delay)
	if delay <= 0 || planned.In(loc).Format(time.DateOnly) != date {
		return false
	}
	message := fmt.Sprintf("阿里云 WAF 拦截，预计 %s 后自动补签（%d/%d）", planned.In(loc).Format("15:04 MST"), count+1, limit)
	ctx, cancel := r.terminalContext()
	defer cancel()
	err = r.store.SaveCheckInRecord(ctx, rc.account.ID, storage.CheckInRecord{
		StartedAt: &rc.startedAt, AttemptedPlanAt: rc.attemptedPlan, CheckedInAt: now,
		Status: string(JobWAFCooldown), Outcome: string(provider.CheckInOutcomeUnknown),
		EvidenceLevel: string(provider.EvidenceNone), Message: message,
		WAFRetry: &storage.WAFRetry{Date: date, Number: count + 1, PlannedAt: planned},
	})
	if err != nil {
		log.Printf("checkin job=%s account=%d persist WAF retry failed: %v", rc.jobID, rc.account.ID, err)
		return false
	}
	r.updateJob(rc.jobID, func(j *Job) {
		j.Outcome = provider.CheckInOutcomeUnknown
		j.EvidenceLevel = provider.EvidenceNone
	})
	r.finish(rc.jobID, JobWAFCooldown, message, "")
	return true
}

func (r *Runner) finishCheckInResult(rc *accountRunContext, result provider.CheckInResult) {
	result.Message = redactMessage(result.Message, rc.session.Credentials, &rc.snapshot.Runtime)
	result.EvidenceSummary = redactMessage(result.EvidenceSummary, rc.session.Credentials, &rc.snapshot.Runtime)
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
		refreshedProfile, refreshErr := r.refreshUsageCacheAfterCheckIn(rc.ctx(), rc.account, rc.provider, rc.session)
		if refreshErr != nil {
			log.Printf("post-checkin usage refresh failed for account %d (%s): %v", rc.account.ID, rc.account.Name, redactMessage(refreshErr.Error(), rc.session.Credentials, &rc.snapshot.Runtime))
		} else if refreshedProfile != nil && quotaAfter == nil {
			q := refreshedProfile.Quota
			quotaAfter = &q
		}
		// Refresh may rotate a cookie/token before a later profile request fails;
		// flush on every terminal refresh outcome, not only successful profiles.
		if flushErr := rc.flush(); flushErr != nil {
			log.Printf("post-checkin credential flush warning for account %d: %v", rc.account.ID, flushErr)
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
		StartedAt:       &rc.startedAt,
		AttemptedPlanAt: rc.attemptedPlan,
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
	saveErr := r.store.SaveCheckInRecord(saveCtx, rc.account.ID, record)
	saveCancel()
	if saveErr != nil {
		log.Printf("checkin job=%s account=%d persist result failed: %v", rc.jobID, rc.account.ID, saveErr)
		r.fail(rc.jobID, rc.account.ID, errors.New("failed to store check-in result"), rc.attemptedPlan)
		return
	}
	r.updateJob(rc.jobID, func(j *Job) {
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
			r.notifyAlert(alertCtx, rc.account, logMessage)
			alertCancel()
		}
	}
	log.Printf("checkin done job=%s account=%d status=%s outcome=%s evidence=%s attempts=%d duration_ms=%d", rc.jobID, rc.account.ID, jobStatus, outcome, result.EvidenceLevel, rc.attempts, time.Since(rc.wallStart).Milliseconds())
	r.finish(rc.jobID, jobStatus, logMessage, errText)
}

func (r *Runner) finishFailure(rc *accountRunContext, lastErr error, lastCategory string) {
	message := "check-in failed after retries"
	if lastErr != nil {
		message = redactMessage(lastErr.Error(), rc.session.Credentials, &rc.snapshot.Runtime)
		if len(message) > 300 {
			message = message[:300]
		}
	}
	saveCtx, saveCancel := r.terminalContext()
	if err := r.store.SaveCheckInRecord(saveCtx, rc.account.ID, storage.CheckInRecord{
		AttemptedPlanAt: rc.attemptedPlan,
		Status:          "failed",
		Outcome:         "failed",
		Message:         message,
		CheckedInAt:     r.now().UTC(),
	}); err != nil {
		log.Printf("checkin job=%s account=%d persist failure log failed: %v", rc.jobID, rc.account.ID, err)
		if statusErr := r.store.SetAccountStatus(saveCtx, rc.account.ID, "failed", message); statusErr != nil {
			log.Printf("checkin job=%s account=%d fallback set failed status failed: %v", rc.jobID, rc.account.ID, statusErr)
		}
	}
	r.notifyAlert(saveCtx, rc.account, message)
	saveCancel()
	log.Printf("checkin done job=%s account=%d status=%s duration_ms=%d category=%s", rc.jobID, rc.account.ID, JobFailed, time.Since(rc.wallStart).Milliseconds(), lastCategory)
	r.finish(rc.jobID, JobFailed, "", message)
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
			profile.Balance = provider.FormatMoneyRatio(profile.Quota, perUnit)
		}
	}
	usage, err := p.GetUsage(refreshCtx, session)
	if err != nil {
		usage = provider.UsageSnapshot{Quota: profile.Quota, UsedQuota: profile.UsedQuota, FetchedAt: time.Now().UTC()}
	}
	now := time.Now().UTC()
	if err := r.store.MergeUsageCacheProfile(refreshCtx, account.ID, &profile, &usage, now); err != nil {
		return &profile, err
	}
	return &profile, nil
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
			} else if finished.Status == JobWAFCooldown {
				batch.summary.Cooling++
			} else if finished.Status == JobUnknown {
				batch.summary.Unknown++
			} else {
				if finished.Status == JobNeedsChallenge {
					batch.summary.ChallengeRequired++
				}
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

func redactMessage(message string, credentials provider.Credentials, runtime *provider.AccountRuntimeState) string {
	for _, value := range credentials {
		if len(value) >= 3 {
			message = strings.ReplaceAll(message, string(value), "[redacted]")
		}
	}
	if runtime != nil {
		for _, value := range runtime.SensitiveValues() {
			if len(value) >= 3 {
				message = strings.ReplaceAll(message, value, "[redacted]")
			}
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
		cat := categorized.ErrorCategory()
		msg := sanitizeErrorSnippet(err.Error())
		if msg != "" {
			if strings.Contains(msg, cat) {
				return "challenge solver failed (" + msg + ")"
			}
			return "challenge solver failed (" + cat + ": " + msg + ")"
		}
		return "challenge solver failed (" + cat + ")"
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

// shouldStopBrowserRetry prevents immediately spawning another Chromium instance
// inside the same check-in job after a high-cost browser failure (timeout,
// launch failure, process crash, or OOM). Normal transient errors remain retryable.
func shouldStopBrowserRetry(err error) (bool, string) {
	if err == nil {
		return false, ""
	}
	if isTimeoutError(err) {
		return true, "timeout"
	}
	if errors.Is(err, browser.ErrUnavailable) || errors.Is(err, browser.ErrEngineUnavailable) {
		return true, "browser_unavailable"
	}
	if errors.Is(err, syscall.ENOMEM) {
		return true, "browser_oom"
	}
	var categorized interface{ ErrorCategory() string }
	if errors.As(err, &categorized) {
		cat := strings.ToLower(strings.TrimSpace(categorized.ErrorCategory()))
		switch cat {
		case "browser_open_failed",
			"browser_engine_unavailable",
			"browser_target_binding_failed",
			"browser_crash",
			"browser_oom":
			return true, cat
		case "proxy_unreachable",
			"browser_navigate_failed":
			return false, ""
		}
	}
	if isBrowserCrashOrLaunchError(err) {
		return true, "browser_crash_or_launch_failed"
	}
	return false, ""
}

func isBrowserCrashOrLaunchError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"启动浏览器失败",
		"启动浏览器超时",
		"连接浏览器失败",
		"存在未退出的浏览器进程",
		"关闭已有常驻浏览器失败",
		"browser process did not exit",
		"signal: killed",
		"exit status 137",
		"exit status 139",
		"exit status 134",
		"out of memory",
		"cannot allocate memory",
		"oom-kill",
		"oom_kill",
		"oom killed",
		"browser_oom",
		"target crashed",
		"page crashed",
		"browser crashed",
		"chrome crashed",
		"chromium crashed",
		"renderer crashed",
		"target closed",
		"session closed",
		"inspected target navigated or closed",
		"use of closed network connection",
		"websocket: close",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range many.Unwrap() {
			if isBrowserCrashOrLaunchError(child) {
				return true
			}
		}
		return false
	}
	return isBrowserCrashOrLaunchError(errors.Unwrap(err))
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
