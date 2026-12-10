package auth

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type fakeWorkBuddyRestrictedErr struct {
	code              int
	msg               string
	accountRestricted bool
	requestScoped     bool
}

func (e fakeWorkBuddyRestrictedErr) Error() string             { return e.msg }
func (e fakeWorkBuddyRestrictedErr) StatusCode() int           { return e.code }
func (e fakeWorkBuddyRestrictedErr) IsAccountRestricted() bool { return e.accountRestricted }
func (e fakeWorkBuddyRestrictedErr) IsRequestScoped() bool     { return e.requestScoped }

type fakeWorkBuddyExecutor struct {
	calls atomic.Int32
	err   error
}

func (e *fakeWorkBuddyExecutor) Identifier() string { return "workbuddy" }
func (e *fakeWorkBuddyExecutor) Execute(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{}, e.err
}
func (e *fakeWorkBuddyExecutor) ExecuteStream(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	return nil, e.err
}
func (e *fakeWorkBuddyExecutor) Refresh(_ context.Context, a *Auth) (*Auth, error) { return a, nil }
func (e *fakeWorkBuddyExecutor) CountTokens(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *fakeWorkBuddyExecutor) HttpRequest(_ context.Context, _ *Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestWorkBuddy11140DisablesAuthAndNeverRetries(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "nonstream"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			exec := &fakeWorkBuddyExecutor{
				err: fakeWorkBuddyRestrictedErr{
					code:              http.StatusForbidden,
					msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
					accountRestricted: true,
				},
			}
			mgr := NewManager(nil, nil, nil)
			mgr.RegisterExecutor(exec)
			authRec := &Auth{ID: "wb-11140-" + name, Provider: "workbuddy", Status: StatusActive}
			if _, err := mgr.Register(context.Background(), authRec); err != nil {
				t.Fatalf("Register: %v", err)
			}
			registry.GetGlobalRegistry().RegisterClient(authRec.ID, "workbuddy", []*registry.ModelInfo{{
				ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
			}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

			req := cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}
			opts := cliproxyexecutor.Options{}
			if stream {
				_, err := mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
				if err == nil {
					t.Fatal("ExecuteStream() = nil, want 11140 error")
				}
			} else {
				_, err := mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts)
				if err == nil {
					t.Fatal("Execute() = nil, want 11140 error")
				}
			}
			if got := exec.calls.Load(); got != 1 {
				t.Fatalf("executor calls = %d, want exactly 1 (never retry 11140)", got)
			}

			stored, ok := mgr.GetByID(authRec.ID)
			if !ok || stored == nil {
				t.Fatal("auth missing after 11140")
			}
			if !stored.Disabled || stored.Status != StatusDisabled {
				t.Fatalf("auth disabled=%v status=%s, want disabled=true status=disabled", stored.Disabled, stored.Status)
			}
			if stored.StatusMessage != AccountRestrictedMessage {
				t.Fatalf("StatusMessage = %q, want %q", stored.StatusMessage, AccountRestrictedMessage)
			}

			// A second request must NEVER call the restricted auth again.
			if stream {
				_, _ = mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
			} else {
				_, _ = mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts)
			}
			if got := exec.calls.Load(); got != 1 {
				t.Fatalf("executor calls after second request = %d, want 1 (disabled auth must not be called)", got)
			}
		})
	}
}

func TestWorkBuddy11128AppliesZeroAccountPenalty(t *testing.T) {
	exec := &fakeWorkBuddyExecutor{
		err: fakeWorkBuddyRestrictedErr{
			code:          http.StatusBadRequest,
			msg:           `{"code":11128,"error_code":"request_scoped","message":"request blocked by upstream channel check"}`,
			requestScoped: true,
		},
	}
	mgr := NewManager(nil, nil, nil)
	mgr.RegisterExecutor(exec)
	authRec := &Auth{ID: "wb-11128", Provider: "workbuddy", Status: StatusActive}
	if _, err := mgr.Register(context.Background(), authRec); err != nil {
		t.Fatalf("Register: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(authRec.ID, "workbuddy", []*registry.ModelInfo{{
		ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
	}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

	_, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
	if err == nil {
		t.Fatal("Execute() = nil, want 11128 error")
	}
	if got := exec.calls.Load(); got != 1 {
		t.Fatalf("executor calls = %d, want 1", got)
	}
	stored, ok := mgr.GetByID(authRec.ID)
	if !ok || stored == nil {
		t.Fatal("auth missing after 11128")
	}
	if stored.Disabled || stored.Unavailable || stored.Status == StatusDisabled || !stored.NextRetryAfter.IsZero() {
		t.Fatalf("11128 must not penalize auth: disabled=%v unavailable=%v status=%s nextRetry=%v",
			stored.Disabled, stored.Unavailable, stored.Status, stored.NextRetryAfter)
	}
	if ms := stored.ModelStates["deepseek-v4.1-flash"]; ms != nil && (ms.Unavailable || !ms.NextRetryAfter.IsZero()) {
		t.Fatalf("11128 must not penalize model state: %+v", ms)
	}
}
