package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"go05-charity-project/internal/auth"
	"go05-charity-project/internal/model"
	"go05-charity-project/internal/store"
)

func TestChangePasswordCanceledContextLeavesCredentialsAndSessionsUnchanged(t *testing.T) {
	now := time.Date(2026, 8, 25, 11, 0, 0, 0, time.UTC)
	st := store.NewMemoryStore(nil, nil)
	hasher := auth.NewPasswordHasher()
	sessions := auth.NewSessionManager(time.Hour)
	svc := NewServices(st, hasher, sessions, fakeClock{t: now}, DefaultLimits())
	actor := mustUser(t, st, hasher, "cancelpwd", "oldpass1", model.RoleDonor)
	token, err := sessions.Create(actor)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = svc.User.ChangePassword(ctx, actor, token, model.ChangePasswordRequest{
		OldPassword: "oldpass1",
		NewPassword: "newpass1",
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ChangePassword error=%v, want context.Canceled", err)
	}

	stored, err := st.GetUserByID(context.Background(), actor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !hasher.Verify("oldpass1", stored.PasswordSalt, stored.PasswordHash, stored.Iterations) {
		t.Fatal("old password stopped working after canceled request")
	}
	if hasher.Verify("newpass1", stored.PasswordSalt, stored.PasswordHash, stored.Iterations) {
		t.Fatal("new password became active after canceled request")
	}
	if _, err := sessions.Get(token); err != nil {
		t.Fatalf("existing session invalidated after canceled request: %v", err)
	}
}
