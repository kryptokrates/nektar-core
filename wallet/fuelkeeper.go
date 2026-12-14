package wallet

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	MaxConsolidationFeeSatsDay uint64 = 5_000
	MaxFuelFanOutFeeSatsDay    uint64 = 2_500
)

// FuelKeeper maintains the two-tier UTXO hierarchy (default -> reserve -> fuel)
// off the critical path using Engine.fanOutBasket over lightwebinc/bcommon/mint + bwallet.Signer.
type FuelKeeper struct {
	engine             *Engine
	wakeCh             chan struct{}
	mu                 sync.Mutex
	lastCheck          time.Time
	consolDayWindow    int64
	consolDailyFeeSats uint64
	fanOutDayWindow    int64
	fanOutDailyFeeSats uint64
}

func newFuelKeeper(e *Engine) *FuelKeeper {
	return &FuelKeeper{
		engine: e,
		wakeCh: make(chan struct{}, 1),
	}
}

// Wake schedules an asynchronous non-blocking fuel replenishment check.
func (f *FuelKeeper) Wake() {
	select {
	case f.wakeCh <- struct{}{}:
	default:
	}
}

func (f *FuelKeeper) run(ctx context.Context) {
	if _, err := f.RunOnce(ctx); err != nil && ctx.Err() == nil {
		f.engine.logf("wallet fuelkeeper: startup warm warning: %v", err)
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.wakeCh:
			f.mu.Lock()
			since := time.Since(f.lastCheck)
			f.mu.Unlock()
			if since < 250*time.Millisecond {
				select {
				case <-ctx.Done():
					return
				case <-time.After(250*time.Millisecond - since):
				}
			}
			if _, err := f.RunOnce(ctx); err != nil && ctx.Err() == nil {
				f.engine.logf("wallet fuelkeeper: wake refill warning: %v", err)
			}
			f.mu.Lock()
			f.lastCheck = time.Now()
			f.mu.Unlock()
		case <-ticker.C:
			if _, err := f.RunOnce(ctx); err != nil && ctx.Err() == nil {
				f.engine.logf("wallet fuelkeeper: periodic refill warning: %v", err)
			}
			f.mu.Lock()
			f.lastCheck = time.Now()
			f.mu.Unlock()
		}
	}
}

func (f *FuelKeeper) waitSpendGuardInterval(ctx context.Context) error {
	if f.engine == nil || f.engine.cfg.SpendGuardRemainingInterval == nil {
		return nil
	}
	rem := f.engine.cfg.SpendGuardRemainingInterval()
	if rem <= 0 {
		return nil
	}
	timer := time.NewTimer(rem + 5*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RunOnce checks whether proven/total fuel count is below low-water mark and replenishes via fanOutBasket.
func (f *FuelKeeper) RunOnce(ctx context.Context) (int, error) {
	if !f.engine.svc.hasBroadcaster() {
		return 0, nil
	}
	bal, err := f.engine.Balance(ctx)
	if err != nil {
		return 0, err
	}
	prof := f.engine.profile
	fuelDenom := f.engine.fuelDenom
	if fuelDenom == 0 {
		fuelDenom = prof.FuelSats
	}
	effTarget := prof.FuelTarget
	if fuelDenom > 0 && effTarget > 0 {
		maxCoins := bal.TotalSats / fuelDenom
		if maxCoins < uint64(effTarget) {
			effTarget = int(maxCoins) // #nosec G115 -- maxCoins < effTarget (positive int)
		}
	}
	if effTarget < 2 {
		return 0, nil
	}
	lowWater := max(effTarget*prof.LowWaterPct/100, 1)
	if !f.engine.cfg.InMemoryStore && bal.ConfirmedSats == 0 && f.engine.cfg.MaxUnprovenDepth > 0 {
		// Leave at least 3 unconfirmed hops below MaxUnprovenDepth when operating on unconfirmed
		// funds so a faucet drip (+1), recipient policy anchor (+1), and first user anchor (+1)
		// all remain strictly below MaxUnprovenDepth without waiting for a block confirmation.
		fuelDepthCap := max(1, f.engine.cfg.MaxUnprovenDepth-4)
		if bal.MaxUnprovenDepth >= fuelDepthCap && bal.FuelCount >= 2 {
			return 0, nil
		}
	}
	needProvenRefill := bal.ProvenFuelCount < lowWater && bal.ConfirmedSats >= fuelDenom*2 && bal.FuelCount < effTarget
	if bal.FuelCount < lowWater || needProvenRefill {
		if !f.allowBackgroundFanOutToday() {
			return 0, nil
		}
		minted, wErr := f.WarmFuel(WithOverrideGuard(ctx), effTarget, prof.FuelSats)
		if minted > 0 {
			fanMax := 1
			if f.engine.fanoutMax > 1 && f.engine.fanoutMax <= 256 {
				fanMax = int(f.engine.fanoutMax)
			} else if f.engine.fanoutMax > 256 {
				fanMax = 256
			}
			estFee := f.engine.estimateFeeSats(ctx, 2, min(minted, fanMax)+1)
			f.recordBackgroundFanOutFee(estFee)
		}
		return minted, wErr
	}
	if err := f.consolidateIdleDust(ctx, prof); err != nil {
		return 0, err
	}
	return 0, nil
}

func (f *FuelKeeper) allowBackgroundFanOutToday() bool {
	curDay := time.Now().UTC().Unix() / 86400
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fanOutDayWindow != curDay {
		f.fanOutDayWindow = curDay
		f.fanOutDailyFeeSats = 0
	}
	return f.fanOutDailyFeeSats < MaxFuelFanOutFeeSatsDay
}

func (f *FuelKeeper) recordBackgroundFanOutFee(feeSats uint64) {
	if feeSats == 0 {
		return
	}
	curDay := time.Now().UTC().Unix() / 86400
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fanOutDayWindow != curDay {
		f.fanOutDayWindow = curDay
		f.fanOutDailyFeeSats = 0
	}
	f.fanOutDailyFeeSats += feeSats
}

// ConsolidateIdleNow triggers one fee-gated, Fuel-preserving background dust consolidation pass
// under the dedicated MaxConsolidationFeeSatsDay budget (without consuming SpendGuard deal budget).
func (f *FuelKeeper) ConsolidateIdleNow(ctx context.Context) error {
	if f == nil || f.engine == nil {
		return nil
	}
	return f.consolidateIdleDust(ctx, f.engine.profile)
}

func (f *FuelKeeper) consolidateIdleDust(ctx context.Context, prof FuelProfile) error {
	if prof.DustThresholdSats == 0 || prof.DustConsolidateTrigger <= 0 {
		return nil
	}
	fees := f.engine.activeFees(ctx)
	if fees.Rate.Bytes > 0 && (fees.Rate.Sats*1000+fees.Rate.Bytes-1)/fees.Rate.Bytes > 110 {
		// Pause background consolidation during elevated fee spikes (>110 sat/kB).
		return nil
	}
	curDay := time.Now().UTC().Unix() / 86400
	f.mu.Lock()
	if f.consolDayWindow != curDay {
		f.consolDayWindow = curDay
		f.consolDailyFeeSats = 0
	}
	usedToday := f.consolDailyFeeSats
	f.mu.Unlock()
	if usedToday >= MaxConsolidationFeeSatsDay {
		return nil
	}
	if dustCount := f.engine.countDustUTXOs(ctx, prof.DustThresholdSats); dustCount < prof.DustConsolidateTrigger {
		return nil
	}
	if err := f.waitSpendGuardInterval(ctx); err != nil {
		return err
	}
	res, cErr := f.engine.Consolidate(ctx, ConsolidateArgs{
		BelowSats:     prof.DustThresholdSats,
		MaxInputs:     100,
		ExcludeFuel:   true,
		OverrideGuard: true,
	})
	if cErr != nil {
		f.engine.recordSweepError()
		f.engine.logf("wallet fuelkeeper: idle dust consolidation warning: %v", cErr)
		return nil
	}
	if res != nil && res.FeeSats > 0 {
		f.mu.Lock()
		f.consolDailyFeeSats += res.FeeSats
		f.mu.Unlock()
	}
	return nil
}

// WarmFuel synchronously mints exact-denomination fuel UTXOs until at least targetCount fuel UTXOs exist.
func (f *FuelKeeper) WarmFuel(ctx context.Context, targetCount int, overrideFuelSats uint64) (int, error) {
	if targetCount <= 0 {
		targetCount = f.engine.profile.FuelTarget
	}
	fuelSats := overrideFuelSats
	if fuelSats == 0 {
		fuelSats = f.engine.fuelDenom
	}
	if fuelSats == 0 {
		fuelSats = f.engine.profile.FuelSats
	}
	if !f.engine.svc.hasBroadcaster() {
		return 0, nil
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if _, err := f.engine.AbsorbFundingBasket(ctx); err != nil {
		f.engine.logf("wallet fuelkeeper: absorb funding warning: %v", err)
	}

	bal, err := f.engine.Balance(ctx)
	if err != nil {
		return 0, err
	}
	if bal.FuelCount >= targetCount {
		return 0, nil
	}
	need := targetCount - bal.FuelCount
	maxOut := int(f.engine.fanoutMax)
	if maxOut <= 0 {
		maxOut = 64
	}

	if err := f.fanOutReserveIfNeeded(ctx, bal, need, maxOut, fuelSats); err != nil {
		return 0, err
	}
	return f.mintFuelLeaves(ctx, need, maxOut, fuelSats)
}

func (f *FuelKeeper) fanOutReserveIfNeeded(ctx context.Context, bal BalanceBreakdown, need, maxOut int, fuelSats uint64) error {
	leafTxs := (need + maxOut - 1) / maxOut
	estLeafFee := f.engine.estimateFeeSats(ctx, 2, min(need, maxOut)+1)
	neededReserveSats := uint64(need)*fuelSats + uint64(leafTxs)*(estLeafFee+200)

	minReserveChunk := f.engine.fanoutMax * fuelSats
	if bal.ReserveSats >= neededReserveSats || bal.DefaultSats <= minReserveChunk+2000 {
		return nil
	}
	chunkSats := max(f.engine.profile.ReserveSats, minReserveChunk+estLeafFee+500)
	availForReserve := bal.DefaultSats - (f.engine.estimateFeeSats(ctx, 4, 8) + 1000)
	if chunkSats > availForReserve {
		chunkSats = availForReserve
	}
	if chunkSats < minReserveChunk || availForReserve < chunkSats {
		return nil
	}
	chunks := int(min(uint64(max(1, leafTxs)), availForReserve/chunkSats))
	if chunks > f.engine.profile.ReserveTarget && f.engine.profile.ReserveTarget > 0 {
		chunks = f.engine.profile.ReserveTarget
	}
	if chunks > maxOut {
		chunks = maxOut
	}
	if chunks < 1 {
		return nil
	}
	if err := f.waitSpendGuardInterval(ctx); err != nil {
		return err
	}
	if _, rErr := f.engine.fanOutBasket(ctx, BasketReserve, chunks, chunkSats); rErr != nil {
		return fmt.Errorf("wallet fuelkeeper: fan-out reserve: %w", rErr)
	}
	return nil
}

func (f *FuelKeeper) fitFuelBatch(ctx context.Context, avail uint64, batch int, fuelSats uint64) (int, uint64) {
	batchFee := f.engine.estimateFeeSats(ctx, 2, batch+1) + 200
	if avail <= batchFee || uint64(batch)*fuelSats+batchFee <= avail {
		return batch, batchFee
	}
	maxFit := int((avail - batchFee) / fuelSats)
	if maxFit < batch {
		batch = maxFit
	}
	batchFee = f.engine.estimateFeeSats(ctx, 2, max(1, batch)+1) + 200
	for batch > 1 && uint64(batch)*fuelSats+batchFee > avail {
		batch--
		batchFee = f.engine.estimateFeeSats(ctx, 2, batch+1) + 200
	}
	return batch, batchFee
}

func (f *FuelKeeper) mintFuelLeaves(ctx context.Context, need, maxOut int, fuelSats uint64) (int, error) {
	minted := 0
	for minted < need {
		balNow, bErr := f.engine.Balance(ctx)
		if bErr != nil {
			return minted, bErr
		}
		if minted > 0 && !f.engine.cfg.InMemoryStore && balNow.ConfirmedSats == 0 && f.engine.cfg.MaxUnprovenDepth > 0 {
			break
		}
		avail := balNow.ReserveSats + balNow.DefaultSats + balNow.FundingSats
		batch, batchFee := f.fitFuelBatch(ctx, avail, min(need-minted, maxOut), fuelSats)
		if batch <= 0 || uint64(batch)*fuelSats+batchFee > avail {
			if minted == 0 {
				return 0, fmt.Errorf("%w: available %d sats < minimum fuel slot (%d + %d fee)", ErrInsufficient, avail, fuelSats, batchFee)
			}
			break
		}
		if err := f.waitSpendGuardInterval(ctx); err != nil {
			return minted, err
		}
		n, lErr := f.engine.fanOutBasket(ctx, BasketFuel, batch, fuelSats)
		if lErr != nil {
			if minted > 0 {
				return minted, lErr
			}
			return 0, fmt.Errorf("wallet fuelkeeper: fan-out fuel: %w", lErr)
		}
		minted += n
	}
	return minted, nil
}
