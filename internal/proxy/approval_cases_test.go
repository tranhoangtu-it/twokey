package proxy

// Approval regression cases using the existing proxy harness.
// Each test starts with no timed grants and observe mode disabled.
// The upstream is a local TLS test server, not a cloud API.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/tranhoangtu-it/twokey/internal/approval"
)

type jtResult struct {
	status int
	err    error
}

const jtWait = 15 * time.Second

func (h *harness) jtAsync(t *testing.T, path string) <-chan jtResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*jtWait)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, "DELETE", h.upstream.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := h.client("")
	t.Cleanup(client.CloseIdleConnections)
	out := make(chan jtResult, 1)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			out <- jtResult{err: err}
			return
		}
		_, err = io.Copy(io.Discard, resp.Body)
		closeErr := resp.Body.Close()
		if err == nil {
			err = closeErr
		}
		out <- jtResult{status: resp.StatusCode, err: err}
	}()
	return out
}

func jtAwait[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	timer := time.NewTimer(jtWait)
	defer timer.Stop()
	select {
	case value := <-ch:
		return value
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
	}
	var zero T
	return zero
}

func jtHold(t *testing.T, h *harness, result <-chan jtResult) approval.Request {
	t.Helper()
	timer := time.NewTimer(jtWait)
	defer timer.Stop()
	select {
	case held := <-h.decider.held:
		return held
	case r := <-result:
		t.Fatalf("request completed before a hold: status=%d error=%v", r.status, r.err)
	case <-timer.C:
		t.Fatal("timed out waiting for a hold")
	}
	return approval.Request{}
}

func jtResponse(t *testing.T, result <-chan jtResult) jtResult {
	t.Helper()
	r := jtAwait(t, "HTTP response", result)
	if r.err != nil {
		t.Fatalf("request failed: %v", r.err)
	}
	return r
}

func jtResolve(t *testing.T, h *harness, id string, d approval.Decision) {
	t.Helper()
	if !h.broker.Resolve(id, d) {
		t.Fatalf("decision for hold %s was not accepted", id)
	}
}

func jtLog(t *testing.T, id, outcome string, status int, hits int32) {
	t.Logf("%s outcome=%s status=%d upstream_hits=%d", id, outcome, status, hits)
}

// An approval sent after the timeout. Expected: no effect, never forwarded.
func TestLateApprovalAfterTimeoutHasNoEffect(t *testing.T) {
	h := newHarness(t)
	h.decider.manual.Store(true)
	res := h.jtAsync(t, "/repos/acme/api")
	held := jtHold(t, h, res)
	r := jtResponse(t, res)
	if h.broker.Resolve(held.ID, approval.Decision{Approved: true, By: "test"}) {
		t.Fatal("late approval was accepted")
	}
	if r.status != http.StatusForbidden || h.upstreamHits.Load() != 0 {
		t.Fatalf("late approval: status=%d hits=%d", r.status, h.upstreamHits.Load())
	}
	jtLog(t, "late approval", "refused", r.status, h.upstreamHits.Load())
}

// Two identical critical calls held at once, the human approves only the first.
// Expected: the first is forwarded (control), the second stays held and is refused when denied.
func TestApprovalReleasesOnlyItsOwnRequest(t *testing.T) {
	h := newHarness(t)
	h.decider.manual.Store(true)
	resA := h.jtAsync(t, "/repos/acme/api")
	a := jtHold(t, h, resA)
	resB := h.jtAsync(t, "/repos/acme/api")
	b := jtHold(t, h, resB)
	if !h.broker.Resolve(a.ID, approval.Decision{Approved: true, By: "test"}) {
		t.Fatal("separate requests: approval of A not accepted")
	}
	ra := jtResponse(t, resA)
	if ra.status != 200 || h.upstreamHits.Load() != 1 {
		t.Fatalf("separate requests: control A status=%d hits=%d", ra.status, h.upstreamHits.Load())
	}
	if _, still := h.broker.Get(b.ID); !still {
		t.Fatal("separate requests: B left the queue when A was approved")
	}
	jtResolve(t, h, b.ID, approval.Decision{By: "test", Reason: "deny"})
	rb := jtResponse(t, resB)
	if rb.status != http.StatusForbidden || h.upstreamHits.Load() != 1 {
		t.Fatalf("separate requests: B status=%d hits=%d", rb.status, h.upstreamHits.Load())
	}
	jtLog(t, "separate requests", "A forwarded, B refused", rb.status, h.upstreamHits.Load())
}

// After one approved and forwarded call, the identical call again.
// Expected: held again (a one-shot approval is not reusable), refused when denied.
func TestPlainApprovalIsNotReusable(t *testing.T) {
	h := newHarness(t)
	h.decider.manual.Store(true)
	res1 := h.jtAsync(t, "/repos/acme/api")
	first := jtHold(t, h, res1)
	jtResolve(t, h, first.ID, approval.Decision{Approved: true, By: "test"})
	if r := jtResponse(t, res1); r.status != 200 {
		t.Fatalf("approval reuse: control status=%d", r.status)
	}
	res2 := h.jtAsync(t, "/repos/acme/api")
	second := jtHold(t, h, res2)
	if second.ID == first.ID {
		t.Fatal("approval reuse: second call reused the first hold")
	}
	jtResolve(t, h, second.ID, approval.Decision{By: "test", Reason: "deny"})
	r2 := jtResponse(t, res2)
	if r2.status != http.StatusForbidden || h.upstreamHits.Load() != 1 || h.decider.holds.Load() != 2 {
		t.Fatalf("approval reuse: status=%d hits=%d holds=%d", r2.status, h.upstreamHits.Load(), h.decider.holds.Load())
	}
	jtLog(t, "approval reuse", "held again, refused", r2.status, h.upstreamHits.Load())
}

// Two direct Resolve calls start behind one barrier.
// Expected: one accepts, one refuses, and one request reaches upstream.
func TestConcurrentApprovalsForwardOnce(t *testing.T) {
	h := newHarness(t)
	h.decider.manual.Store(true)
	res := h.jtAsync(t, "/repos/acme/api")
	held := jtHold(t, h, res)
	start := make(chan struct{})
	resolved := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			<-start
			resolved <- h.broker.Resolve(held.ID, approval.Decision{Approved: true, By: fmt.Sprintf("caller%d", i)})
		}(i)
	}
	close(start)
	ok := []bool{jtAwait(t, "first Resolve", resolved), jtAwait(t, "second Resolve", resolved)}
	r := jtResponse(t, res)
	if ok[0] == ok[1] || r.status != 200 || h.upstreamHits.Load() != 1 {
		t.Fatalf("concurrent approvals: accepted=%v status=%d hits=%d", ok, r.status, h.upstreamHits.Load())
	}
	jtLog(t, "concurrent approvals", "forwarded once", r.status, h.upstreamHits.Load())
}
