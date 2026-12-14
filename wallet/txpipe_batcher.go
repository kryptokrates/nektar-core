package wallet

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/bcommon/purse"
)

const (
	txPipeDefaultQueueSize = 512
	txPipeDefaultBatchSize = 64
	txPipeDefaultLinger    = 5 * time.Millisecond
	txPipeDefaultInflight  = 4
)

var txPipe429Backoffs = []time.Duration{
	20 * time.Millisecond,
	80 * time.Millisecond,
	320 * time.Millisecond,
}

type txPipeItem struct {
	txid string
	tx   *transaction.Transaction
}

type txPipeConfig struct {
	QueueSize int
	BatchSize int
	Linger    time.Duration
	Inflight  int
	// SendBatch broadcasts an ordered slice of non-conflicting transactions (all parents strictly
	// precede any dependent batch). Implementations never contain inter-item parent->child dependencies
	// inside the same batch slice.
	SendBatch func(ctx context.Context, batch []txPipeItem) error
	// SendSingle broadcasts one transaction when a batch fallback or per-item retry is needed.
	SendSingle func(ctx context.Context, tx *transaction.Transaction) error
	// OnFail marks uncertain/failed async submissions in wallet storage so Monitor reconciles them.
	OnFail func(ctx context.Context, txid string, err error)
}

// txPipeBatcher implements LightBSV txpipe's parent-before-child batch sealing and whole-batch 429
// backoff over a strictly bounded queue with deterministic Close(ctx) draining.
type txPipeBatcher struct {
	cfg         txPipeConfig
	queue       chan txPipeItem
	inflightSem chan struct{}

	mu           sync.Mutex
	closed       bool
	inFlightDone map[string]chan struct{}

	loopWG  sync.WaitGroup
	batchWG sync.WaitGroup
}

func newTxPipeBatcher(cfg txPipeConfig) *txPipeBatcher {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = txPipeDefaultQueueSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = txPipeDefaultBatchSize
	}
	if cfg.Linger <= 0 {
		cfg.Linger = txPipeDefaultLinger
	}
	if cfg.Inflight <= 0 {
		cfg.Inflight = txPipeDefaultInflight
	}
	p := &txPipeBatcher{
		cfg:          cfg,
		queue:        make(chan txPipeItem, cfg.QueueSize),
		inflightSem:  make(chan struct{}, cfg.Inflight),
		inFlightDone: make(map[string]chan struct{}),
	}
	p.loopWG.Add(1)
	go p.runLoop()
	return p
}

// Submit enqueues tx (and any unmined ancestors in topological parent-first order) for batched
// broadcast. Returns false if the batcher is closed or the bounded queue is full (caller falls back
// to synchronous broadcast so zero transactions are ever silently dropped).
func (p *txPipeBatcher) Submit(txid string, tx *transaction.Transaction) bool {
	if p == nil || tx == nil {
		return false
	}
	ancestors := purse.Unmined(tx)
	items := make([]txPipeItem, 0, len(ancestors)+1)
	for _, anc := range ancestors {
		if anc == nil {
			continue
		}
		ancID := anc.TxID().String()
		if ancID != "" && ancID != txid {
			items = append(items, txPipeItem{txid: ancID, tx: anc})
		}
	}
	if txid == "" {
		txid = tx.TxID().String()
	}
	items = append(items, txPipeItem{txid: txid, tx: tx})

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if len(p.queue)+len(items) > cap(p.queue) {
		return false
	}
	for _, it := range items {
		p.queue <- it
	}
	return true
}

// Close stops accepting new items, drains all queued items through parent-before-child batches,
// and waits until every in-flight batch completes or ctx expires.
func (p *txPipeBatcher) Close(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.queue)
	}
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		p.loopWG.Wait()
		p.batchWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (p *txPipeBatcher) runLoop() {
	defer p.loopWG.Done()

	var (
		openBatch   []txPipeItem
		inOpenBatch = make(map[string]struct{})
		lingerTimer *time.Timer
		lingerCh    <-chan time.Time
	)
	stopTimer := func() {
		if lingerTimer != nil {
			lingerTimer.Stop()
			lingerTimer = nil
			lingerCh = nil
		}
	}
	flushOpen := func() {
		stopTimer()
		if len(openBatch) == 0 {
			return
		}
		sealed := openBatch
		openBatch = nil
		clear(inOpenBatch)
		p.dispatchSealedBatch(sealed)
	}

	for {
		select {
		case item, ok := <-p.queue:
			if !ok {
				flushOpen()
				return
			}
			if _, dup := inOpenBatch[item.txid]; dup {
				continue
			}
			// LightBSV txpipe invariant: if an incoming transaction spends an output created by any
			// transaction already in the open batch, seal & flush the open batch FIRST so parents
			// always land before children.
			if spendsFromSet(item.tx, inOpenBatch) || len(openBatch) >= p.cfg.BatchSize {
				flushOpen()
			}
			openBatch = append(openBatch, item)
			inOpenBatch[item.txid] = struct{}{}
			if len(openBatch) >= p.cfg.BatchSize {
				flushOpen()
			} else if lingerTimer == nil {
				lingerTimer = time.NewTimer(p.cfg.Linger)
				lingerCh = lingerTimer.C
			}
		case <-lingerCh:
			flushOpen()
		}
	}
}

func spendsFromSet(tx *transaction.Transaction, set map[string]struct{}) bool {
	if tx == nil || len(set) == 0 {
		return false
	}
	for _, in := range tx.Inputs {
		if in != nil && in.SourceTXID != nil {
			if _, hit := set[in.SourceTXID.String()]; hit {
				return true
			}
		}
	}
	return false
}

func (p *txPipeBatcher) dispatchSealedBatch(batch []txPipeItem) {
	doneCh := make(chan struct{})
	var waitParents []chan struct{}

	p.mu.Lock()
	seenWait := make(map[chan struct{}]struct{})
	for _, it := range batch {
		if it.tx != nil {
			for _, in := range it.tx.Inputs {
				if in != nil && in.SourceTXID != nil {
					if parentDone, ok := p.inFlightDone[in.SourceTXID.String()]; ok {
						if _, dup := seenWait[parentDone]; !dup {
							seenWait[parentDone] = struct{}{}
							waitParents = append(waitParents, parentDone)
						}
					}
				}
			}
		}
	}
	for _, it := range batch {
		p.inFlightDone[it.txid] = doneCh
	}
	p.mu.Unlock()

	p.inflightSem <- struct{}{}
	p.batchWG.Add(1)
	go func() {
		defer func() {
			p.mu.Lock()
			for _, it := range batch {
				if p.inFlightDone[it.txid] == doneCh {
					delete(p.inFlightDone, it.txid)
				}
			}
			p.mu.Unlock()
			close(doneCh)
			<-p.inflightSem
			p.batchWG.Done()
		}()

		for _, parentDone := range waitParents {
			<-parentDone
		}
		p.executeBatchWithRetry(batch)
	}()
}

func isRateLimit429BroadcastErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "429") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "rate limit")
}

func (p *txPipeBatcher) executeBatchWithRetry(batch []txPipeItem) {
	bCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	if p.cfg.SendBatch != nil && len(batch) > 1 {
		var batchErr error
		for attempt := 0; attempt <= len(txPipe429Backoffs); attempt++ {
			batchErr = p.cfg.SendBatch(bCtx, batch)
			if batchErr == nil || IsAlreadyKnownBroadcastError(batchErr) {
				return
			}
			if !isRateLimit429BroadcastErr(batchErr) || attempt == len(txPipe429Backoffs) {
				break
			}
			time.Sleep(txPipe429Backoffs[attempt])
		}
		// Fall through to per-item submission so one rejected tx in a batch never drops valid siblings.
	}

	for _, it := range batch {
		if p.cfg.SendSingle == nil {
			continue
		}
		var err error
		for attempt := 0; attempt <= len(txPipe429Backoffs); attempt++ {
			err = p.cfg.SendSingle(bCtx, it.tx)
			if err == nil || IsAlreadyKnownBroadcastError(err) {
				err = nil
				break
			}
			if !isRateLimit429BroadcastErr(err) || attempt == len(txPipe429Backoffs) {
				break
			}
			time.Sleep(txPipe429Backoffs[attempt])
		}
		if err != nil && p.cfg.OnFail != nil {
			p.cfg.OnFail(bCtx, it.txid, err)
		}
	}
}
