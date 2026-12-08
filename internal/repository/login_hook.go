package repository

import (
	"context"
	"crypto/rand"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const (
	defaultHookDBRetryAttempts = 3
	defaultHookUserCodeLength  = 16

	postgresLoginHookUpsertSQL = `INSERT INTO auth_users (
    id,
    created_at,
    updated_at,
    access_time,
    name,
    email,
    user_code,
    vip,
    phone,
    github_id,
    github_name,
    password,
    company,
    location,
    external_accounts,
    employee_number,
    github_star,
    devices,
    invite_code,
    inviter_id
) VALUES (
    $1, $2, $2, $2, $3, $4, $5, 0,
    '', '', '', '', '', '', '00000000-0000-0000-0000-000000000000', '', '', '[]'::jsonb, '', NULL
)
ON CONFLICT (id) DO UPDATE SET
    updated_at  = GREATEST(COALESCE(auth_users.updated_at, EXCLUDED.updated_at), EXCLUDED.updated_at),
    access_time = GREATEST(COALESCE(auth_users.access_time, EXCLUDED.access_time), EXCLUDED.access_time),
    name        = CASE WHEN $6 THEN EXCLUDED.name ELSE auth_users.name END,
    email       = CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE auth_users.email END;`
)

var loginHookRetryBaseBackoff = 100 * time.Millisecond

// HookUserUpsertInput carries the fields derived from a loginservice login.authenticated hook event.
type HookUserUpsertInput struct {
	ID              uuid.UUID
	Name            string
	HasExplicitName bool
	Email           string
	UserCode        string
	OccurredAt      time.Time
	MaxAttempts     int
}

type sqlStateError interface {
	SQLState() string
}

// UpsertAuthUserFromHook atomically inserts or updates a user row in public.auth_users
// without overwriting existing extended user columns.
func (d *Database) UpsertAuthUserFromHook(ctx context.Context, input HookUserUpsertInput) error {
	if d == nil || d.db == nil {
		return errors.New("database is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if input.ID == uuid.Nil {
		return errors.New("user id must not be nil")
	}

	dialector := ""
	if d.db.Dialector != nil {
		dialector = d.db.Dialector.Name()
	}
	if dialector != "postgres" {
		return fmt.Errorf("login hook upsert only supports postgres, got %q", dialector)
	}

	occurredAt := input.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}

	userCode := input.UserCode
	if userCode == "" {
		var err error
		userCode, err = generateHookUserCode(defaultHookUserCodeLength)
		if err != nil {
			return fmt.Errorf("failed to generate user code: %w", err)
		}
	}

	maxAttempts := input.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultHookDBRetryAttempts
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		execErr := d.db.WithContext(ctx).Exec(
			postgresLoginHookUpsertSQL,
			input.ID,
			occurredAt,
			input.Name,
			input.Email,
			userCode,
			input.HasExplicitName,
		).Error
		if execErr == nil {
			return nil
		}

		lastErr = execErr
		if attempt == maxAttempts || !isTransientDBError(execErr) {
			break
		}

		backoff := loginHookRetryBaseBackoff << (attempt - 1)
		if err := sleepWithContext(ctx, backoff); err != nil {
			return err
		}
	}

	return fmt.Errorf("failed to upsert auth user from login hook: %w", lastErr)
}

func isTransientDBError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}

	var stateErr sqlStateError
	if errors.As(err, &stateErr) {
		state := stateErr.SQLState()
		if strings.HasPrefix(state, "08") {
			return true
		}
		switch state {
		case "40001", "40P01", "53300", "57P01", "57P02", "57P03":
			return true
		}
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "deadlock detected") ||
		strings.Contains(msg, "could not serialize access") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "bad connection") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "too many connections") ||
		strings.Contains(msg, "connection refused")
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func generateHookUserCode(length int) (string, error) {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = charset[int(b[i])%len(charset)]
	}
	return string(b), nil
}
