package auth

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestWorkBuddyAuthenticatorIdentityAndRefreshLead(t *testing.T) {
	authenticator := NewWorkBuddyAuthenticator()
	if got := authenticator.Provider(); got != "workbuddy" {
		t.Fatalf("Provider() = %q, want workbuddy", got)
	}
	lead := authenticator.RefreshLead()
	if lead == nil || *lead != 24*time.Hour {
		t.Fatalf("RefreshLead() = %v, want 24h", lead)
	}
}

type workBuddyRestartRestrictedErr struct{}

func (workBuddyRestartRestrictedErr) Error() string {
	return `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`
}
func (workBuddyRestartRestrictedErr) StatusCode() int           { return http.StatusForbidden }
func (workBuddyRestartRestrictedErr) IsAccountRestricted() bool { return true }

type workBuddyRestartExecutor struct {
	calls atomic.Int32
}

func (e *workBuddyRestartExecutor) Identifier() string { return "workbuddy" }
func (e *workBuddyRestartExecutor) Execute(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{}, workBuddyRestartRestrictedErr{}
}
func (e *workBuddyRestartExecutor) ExecuteStream(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	return nil, workBuddyRestartRestrictedErr{}
}
func (e *workBuddyRestartExecutor) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return a, nil
}
func (e *workBuddyRestartExecutor) CountTokens(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *workBuddyRestartExecutor) HttpRequest(_ context.Context, _ *coreauth.Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestWorkBuddy11140PersistsDisabledAcrossFileStoreRestart(t *testing.T) {
	dir := t.TempDir()
	store1 := NewFileTokenStore()
	store1.SetBaseDir(dir)

	exec1 := &workBuddyRestartExecutor{}
	mgr1 := coreauth.NewManager(store1, nil, nil)
	mgr1.RegisterExecutor(exec1)

	initial := &coreauth.Auth{
		ID:       "workbuddy-restart-001.json",
		FileName: "workbuddy-restart-001.json",
		Provider: "workbuddy",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{
			"type":         "workbuddy",
			"access_token": "tok-restart-test",
			"uid":          "restart-001",
		},
	}
	if _, err := mgr1.Register(context.Background(), initial); err != nil {
		t.Fatalf("Register: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(initial.ID, "workbuddy", []*registry.ModelInfo{{
		ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
	}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(initial.ID) })

	if _, err := mgr1.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("Execute() = nil, want 11140 error")
	}
	if got := exec1.calls.Load(); got != 1 {
		t.Fatalf("exec1 calls = %d, want 1", got)
	}

	// Late concurrent transient 503 and late 200 success on the same AccountEpoch must never overwrite
	// Disabled, Status, or StatusMessage in memory or on disk.
	mgr1.MarkResult(context.Background(), coreauth.Result{
		AuthID:            initial.ID,
		Provider:          "workbuddy",
		Model:             "deepseek-v4.1-flash",
		Success:           false,
		Error:             &coreauth.Error{Code: "upstream_error", Message: "503 temporary overload", HTTPStatus: http.StatusServiceUnavailable},
		CredentialVersion: 1,
		RegistrationEpoch: 1,
	})
	mgr1.MarkResult(context.Background(), coreauth.Result{
		AuthID:            initial.ID,
		Provider:          "workbuddy",
		Model:             "deepseek-v4.1-flash",
		Success:           true,
		CredentialVersion: 1,
		RegistrationEpoch: 1,
	})
	inMem, ok := mgr1.GetByID(initial.ID)
	if !ok || !inMem.Disabled || inMem.Status != coreauth.StatusDisabled || inMem.StatusMessage != coreauth.AccountRestrictedMessage || !coreauth.IsAuthAccountRestricted(inMem) {
		t.Fatalf("in-memory auth mutated by late concurrent results: %+v", inMem)
	}

	// Simulate vault process restart: brand-new FileTokenStore and brand-new Manager reading from the same dir.
	store2 := NewFileTokenStore()
	store2.SetBaseDir(dir)
	exec2 := &workBuddyRestartExecutor{}
	mgr2 := coreauth.NewManager(store2, nil, nil)
	mgr2.RegisterExecutor(exec2)
	if err := mgr2.Load(context.Background()); err != nil {
		t.Fatalf("mgr2.Load(): %v", err)
	}

	loaded, ok := mgr2.GetByID(initial.ID)
	if !ok || loaded == nil {
		t.Fatalf("auth %q missing after restart Load()", initial.ID)
	}
	if !loaded.Disabled || loaded.Status != coreauth.StatusDisabled {
		t.Fatalf("after restart disabled=%v status=%s, want disabled=true status=disabled", loaded.Disabled, loaded.Status)
	}
	if loaded.StatusMessage != coreauth.AccountRestrictedMessage {
		t.Fatalf("after restart StatusMessage = %q, want %q", loaded.StatusMessage, coreauth.AccountRestrictedMessage)
	}
	if !coreauth.IsAuthAccountRestricted(loaded) {
		t.Fatal("after restart IsAuthAccountRestricted(loaded) = false, want true")
	}

	// Subsequent execution after restart must NEVER call the restricted auth.
	_, _ = mgr2.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
	if got := exec2.calls.Load(); got != 0 {
		t.Fatalf("exec2 calls after restart = %d, want 0", got)
	}
}
