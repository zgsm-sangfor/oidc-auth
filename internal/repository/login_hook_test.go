package repository

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type stubSQLStateError struct {
	state string
	msg   string
}

func (e stubSQLStateError) Error() string    { return e.msg }
func (e stubSQLStateError) SQLState() string { return e.state }

type recordedExec struct {
	query string
	args  []driver.NamedValue
}

type stubDriverState struct {
	mu      sync.Mutex
	execs   []recordedExec
	results []error
}

func (s *stubDriverState) nextError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.results) == 0 {
		return nil
	}
	err := s.results[0]
	s.results = s.results[1:]
	return err
}

func (s *stubDriverState) record(query string, args []driver.NamedValue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := make([]driver.NamedValue, len(args))
	copy(copied, args)
	s.execs = append(s.execs, recordedExec{query: query, args: copied})
}

func (s *stubDriverState) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.execs)
}

var (
	stubDriverOnce   sync.Once
	stubDriversMu    sync.Mutex
	stubDriversByDSN = map[string]*stubDriverState{}
)

type hookStubDriver struct{}

func (hookStubDriver) Open(dsn string) (driver.Conn, error) {
	stubDriversMu.Lock()
	state := stubDriversByDSN[dsn]
	stubDriversMu.Unlock()
	if state == nil {
		return nil, fmt.Errorf("unknown stub dsn: %s", dsn)
	}
	return &hookStubConn{state: state}, nil
}

type hookStubConn struct {
	state *stubDriverState
}

func (c *hookStubConn) Prepare(query string) (driver.Stmt, error) {
	return nil, errors.New("prepare not implemented")
}
func (c *hookStubConn) Close() error              { return nil }
func (c *hookStubConn) Begin() (driver.Tx, error) { return nil, errors.New("begin not implemented") }

func (c *hookStubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.record(query, args)
	if err := c.state.nextError(); err != nil {
		return nil, err
	}
	return driver.RowsAffected(1), nil
}

func newStubPostgresDatabase(t *testing.T, errs ...error) (*Database, *stubDriverState) {
	t.Helper()
	stubDriverOnce.Do(func() {
		sql.Register("login_hook_pg_stub", hookStubDriver{})
	})

	dsn := fmt.Sprintf("stub-%s-%d", t.Name(), time.Now().UnixNano())
	state := &stubDriverState{results: errs}
	stubDriversMu.Lock()
	stubDriversByDSN[dsn] = state
	stubDriversMu.Unlock()
	t.Cleanup(func() {
		stubDriversMu.Lock()
		delete(stubDriversByDSN, dsn)
		stubDriversMu.Unlock()
	})

	sqlDB, err := sql.Open("login_hook_pg_stub", dsn)
	if err != nil {
		t.Fatalf("open stub sql db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	gdb, err := gorm.Open(postgres.New(postgres.Config{
		Conn:                 sqlDB,
		PreferSimpleProtocol: true,
	}), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open gorm postgres stub: %v", err)
	}

	return &Database{db: gdb}, state
}

func TestUpsertAuthUserFromHook_SQLAndBoundArgs(t *testing.T) {
	db, state := newStubPostgresDatabase(t)

	userID := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	occurredAt := time.Date(2026, 12, 7, 8, 40, 0, 0, time.UTC)

	err := db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{
		ID:              userID,
		Name:            "zhangsan",
		HasExplicitName: true,
		Email:           "zhangsan@example.com",
		UserCode:        "ABCDEFGHIJKLMNOP",
		OccurredAt:      occurredAt,
		MaxAttempts:     3,
	})
	if err != nil {
		t.Fatalf("UpsertAuthUserFromHook failed: %v", err)
	}

	if state.count() != 1 {
		t.Fatalf("expected 1 SQL execution, got %d", state.count())
	}

	exec := state.execs[0]
	for _, snippet := range []string{
		"INSERT INTO auth_users",
		"ON CONFLICT (id) DO UPDATE SET",
		"GREATEST(COALESCE(auth_users.updated_at, EXCLUDED.updated_at), EXCLUDED.updated_at)",
		"GREATEST(COALESCE(auth_users.access_time, EXCLUDED.access_time), EXCLUDED.access_time)",
		"CASE WHEN $6 THEN EXCLUDED.name ELSE auth_users.name END",
		"CASE WHEN EXCLUDED.email <> '' THEN EXCLUDED.email ELSE auth_users.email END",
		"'[]'::jsonb",
	} {
		if !strings.Contains(exec.query, snippet) {
			t.Fatalf("expected SQL to contain %q, got:\n%s", snippet, exec.query)
		}
	}

	if len(exec.args) != 6 {
		t.Fatalf("expected 6 bound args, got %d: %+v", len(exec.args), exec.args)
	}
	if exec.args[0].Value != userID.String() {
		t.Fatalf("arg[0] expected %q, got %#v", userID.String(), exec.args[0].Value)
	}
	if gotTime, ok := exec.args[1].Value.(time.Time); !ok || !gotTime.Equal(occurredAt) {
		t.Fatalf("arg[1] expected %v, got %#v", occurredAt, exec.args[1].Value)
	}
	if exec.args[2].Value != "zhangsan" {
		t.Fatalf("arg[2] expected zhangsan, got %#v", exec.args[2].Value)
	}
	if exec.args[3].Value != "zhangsan@example.com" {
		t.Fatalf("arg[3] expected email, got %#v", exec.args[3].Value)
	}
	if exec.args[4].Value != "ABCDEFGHIJKLMNOP" {
		t.Fatalf("arg[4] expected user code, got %#v", exec.args[4].Value)
	}
	if exec.args[5].Value != true {
		t.Fatalf("arg[5] expected true, got %#v", exec.args[5].Value)
	}
}

func TestUpsertAuthUserFromHook_RetriesOnlyTransientErrors(t *testing.T) {
	origBackoff := loginHookRetryBaseBackoff
	loginHookRetryBaseBackoff = time.Millisecond
	t.Cleanup(func() { loginHookRetryBaseBackoff = origBackoff })

	t.Run("recovers after transient deadlock and connection errors", func(t *testing.T) {
		db, state := newStubPostgresDatabase(
			t,
			stubSQLStateError{state: "40P01", msg: "ERROR: deadlock detected"},
			stubSQLStateError{state: "08006", msg: "connection failure"},
			nil,
		)

		err := db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{
			ID:          uuid.New(),
			Name:        "retry-user",
			MaxAttempts: 3,
		})
		if err != nil {
			t.Fatalf("expected retry to succeed on attempt 3, got error: %v", err)
		}
		if state.count() != 3 {
			t.Fatalf("expected 3 attempts, got %d", state.count())
		}
	})

	t.Run("does not retry non-transient SQL error", func(t *testing.T) {
		db, state := newStubPostgresDatabase(
			t,
			stubSQLStateError{state: "22001", msg: "ERROR: value too long for type character varying(100)"},
			nil,
		)

		err := db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{
			ID:          uuid.New(),
			Name:        "non-transient",
			MaxAttempts: 3,
		})
		if err == nil {
			t.Fatalf("expected non-transient error to fail")
		}
		if state.count() != 1 {
			t.Fatalf("expected exactly 1 attempt for non-transient error, got %d", state.count())
		}
	})

	t.Run("stops retrying when context is cancelled", func(t *testing.T) {
		loginHookRetryBaseBackoff = 50 * time.Millisecond
		db, state := newStubPostgresDatabase(
			t,
			stubSQLStateError{state: "40P01", msg: "deadlock"},
			stubSQLStateError{state: "40P01", msg: "deadlock"},
		)

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
			ID:          uuid.New(),
			Name:        "cancel-user",
			MaxAttempts: 3,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if state.count() != 1 {
			t.Fatalf("expected 1 attempt before cancellation, got %d", state.count())
		}
	})
}

func TestUpsertAuthUserFromHook_ValidationAndDialectorChecks(t *testing.T) {
	t.Run("nil database", func(t *testing.T) {
		var db *Database
		if err := db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{ID: uuid.New()}); err == nil {
			t.Fatalf("expected error for nil database")
		}
	})

	t.Run("nil user id", func(t *testing.T) {
		db, state := newStubPostgresDatabase(t)
		if err := db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{ID: uuid.Nil}); err == nil {
			t.Fatalf("expected error for nil user ID")
		}
		if state.count() != 0 {
			t.Fatalf("expected no SQL exec for nil user ID")
		}
	})

	t.Run("non-postgres dialector rejected", func(t *testing.T) {
		stubDriverOnce.Do(func() {
			sql.Register("login_hook_pg_stub", hookStubDriver{})
		})
		dsn := fmt.Sprintf("stub-mysql-%d", time.Now().UnixNano())
		stubDriversMu.Lock()
		stubDriversByDSN[dsn] = &stubDriverState{}
		stubDriversMu.Unlock()
		t.Cleanup(func() {
			stubDriversMu.Lock()
			delete(stubDriversByDSN, dsn)
			stubDriversMu.Unlock()
		})
		sqlDB, err := sql.Open("login_hook_pg_stub", dsn)
		if err != nil {
			t.Fatalf("open stub sql db: %v", err)
		}
		t.Cleanup(func() { _ = sqlDB.Close() })

		gdb, err := gorm.Open(mysql.New(mysql.Config{
			Conn:                      sqlDB,
			SkipInitializeWithVersion: true,
		}), &gorm.Config{
			Logger: logger.Default.LogMode(logger.Silent),
		})
		if err != nil {
			t.Fatalf("open mysql gorm stub: %v", err)
		}
		db := &Database{db: gdb}
		err = db.UpsertAuthUserFromHook(context.Background(), HookUserUpsertInput{ID: uuid.New(), Name: "u"})
		if err == nil || !strings.Contains(err.Error(), "only supports postgres") {
			t.Fatalf("expected postgres-only error, got %v", err)
		}
	})
}

func TestIsTransientDBError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "context canceled", err: context.Canceled, want: false},
		{name: "context deadline", err: context.DeadlineExceeded, want: false},
		{name: "driver bad conn", err: driver.ErrBadConn, want: true},
		{name: "pg deadlock", err: stubSQLStateError{state: "40P01", msg: "deadlock"}, want: true},
		{name: "pg serialization", err: stubSQLStateError{state: "40001", msg: "serialization"}, want: true},
		{name: "pg connection class", err: stubSQLStateError{state: "08003", msg: "conn does not exist"}, want: true},
		{name: "pg too many conns", err: stubSQLStateError{state: "53300", msg: "too many"}, want: true},
		{name: "pg cannot connect now", err: stubSQLStateError{state: "57P03", msg: "starting up"}, want: true},
		{name: "pg unique violation", err: stubSQLStateError{state: "23505", msg: "duplicate key"}, want: false},
		{name: "pg invalid syntax", err: stubSQLStateError{state: "42601", msg: "syntax error"}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientDBError(tc.err); got != tc.want {
				t.Fatalf("isTransientDBError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestUpsertAuthUserFromHook_PostgresIntegration runs end-to-end PostgreSQL verification when
// TEST_POSTGRES_DSN is provided (e.g. "host=127.0.0.1 port=5432 user=postgres password=postgres dbname=auth sslmode=disable").
func TestUpsertAuthUserFromHook_PostgresIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("skipping PostgreSQL integration test: TEST_POSTGRES_DSN is not set")
	}

	gdb, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		Logger:                                   logger.Default.LogMode(logger.Silent),
		PrepareStmt:                              true,
		DisableForeignKeyConstraintWhenMigrating: true,
	})
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	if err := gdb.AutoMigrate(&AuthUser{}, &SyncLock{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	db := &Database{db: gdb}
	ctx := context.Background()

	// 1. First login insert
	firstID := uuid.New()
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM auth_users WHERE id = ?", firstID).Error
	})

	t1 := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	if err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
		ID:              firstID,
		Name:            "new-user",
		HasExplicitName: true,
		Email:           "new@example.com",
		UserCode:        "CODE123456789012",
		OccurredAt:      t1,
		MaxAttempts:     3,
	}); err != nil {
		t.Fatalf("first insert failed: %v", err)
	}

	var inserted AuthUser
	if err := gdb.Where("id = ?", firstID).First(&inserted).Error; err != nil {
		t.Fatalf("query inserted user: %v", err)
	}
	if inserted.Name != "new-user" || inserted.Email != "new@example.com" || inserted.UserCode != "CODE123456789012" {
		t.Fatalf("unexpected inserted fields: %+v", inserted)
	}
	if inserted.Vip != 0 || len(inserted.Devices) != 0 || inserted.InviterID != nil {
		t.Fatalf("unexpected default fields: vip=%d devices=%v inviter=%v", inserted.Vip, inserted.Devices, inserted.InviterID)
	}
	if !inserted.CreatedAt.Equal(t1) || !inserted.UpdatedAt.Equal(t1) || !inserted.AccessTime.Equal(t1) {
		t.Fatalf("unexpected timestamps: created=%v updated=%v access=%v", inserted.CreatedAt, inserted.UpdatedAt, inserted.AccessTime)
	}

	// 2. Populate legacy extended columns on existing user, then re-login via hook
	inviterID := uuid.New()
	longPhone := "+86-13800138000-ext-1234567890"
	legacyDevices := []Device{{ID: uuid.New(), MachineCode: "mc-1", AccessTokenHash: "hash-1"}}
	legacyDevicesJSON, err := json.Marshal(legacyDevices)
	if err != nil {
		t.Fatalf("marshal legacy devices: %v", err)
	}
	if err := gdb.Model(&AuthUser{}).Where("id = ?", firstID).UpdateColumns(map[string]any{
		"vip":             3,
		"phone":           longPhone,
		"github_id":       "gh-123",
		"github_name":     "octocat",
		"github_star":     "zgsm-ai/costrict",
		"employee_number": "EMP-001",
		"company":         "Acme",
		"location":        "Shenzhen",
		"invite_code":     "INVITE01",
		"inviter_id":      inviterID,
		"devices":         string(legacyDevicesJSON),
	}).Error; err != nil {
		t.Fatalf("seed legacy fields: %v", err)
	}

	// 2a. Fallback name (HasExplicitName=false) & empty email must NOT overwrite existing name/email or legacy fields
	t2 := t1.Add(10 * time.Minute)
	if err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
		ID:              firstID,
		Name:            firstID.String(),
		HasExplicitName: false,
		Email:           "",
		UserCode:        "SHOULDNOTREPLACE",
		OccurredAt:      t2,
		MaxAttempts:     3,
	}); err != nil {
		t.Fatalf("re-login without explicit profile failed: %v", err)
	}

	var afterFallback AuthUser
	if err := gdb.Where("id = ?", firstID).First(&afterFallback).Error; err != nil {
		t.Fatalf("query user after fallback update: %v", err)
	}
	if afterFallback.Name != "new-user" || afterFallback.Email != "new@example.com" || afterFallback.UserCode != "CODE123456789012" {
		t.Fatalf("fallback update overwrote existing fields: %+v", afterFallback)
	}
	if !afterFallback.CreatedAt.Equal(t1) || !afterFallback.UpdatedAt.Equal(t2) || !afterFallback.AccessTime.Equal(t2) {
		t.Fatalf("unexpected timestamps after t2: created=%v updated=%v access=%v",
			afterFallback.CreatedAt, afterFallback.UpdatedAt, afterFallback.AccessTime)
	}
	if afterFallback.Vip != 3 || afterFallback.Phone != longPhone || afterFallback.EmployeeNumber != "EMP-001" ||
		afterFallback.GithubID != "gh-123" || afterFallback.GithubName != "octocat" || afterFallback.GithubStar != "zgsm-ai/costrict" ||
		afterFallback.Company != "Acme" || afterFallback.Location != "Shenzhen" || afterFallback.InviteCode != "INVITE01" ||
		afterFallback.InviterID == nil || *afterFallback.InviterID != inviterID || len(afterFallback.Devices) != 1 {
		t.Fatalf("legacy extended fields were modified: %+v", afterFallback)
	}

	// 2b. Out-of-order older timestamp must NOT regress updated_at / access_time
	tOld := t1.Add(-5 * time.Minute)
	if err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
		ID:              firstID,
		Name:            "updated-name",
		HasExplicitName: true,
		Email:           "updated@example.com",
		OccurredAt:      tOld,
		MaxAttempts:     3,
	}); err != nil {
		t.Fatalf("out-of-order update failed: %v", err)
	}

	var afterOld AuthUser
	if err := gdb.Where("id = ?", firstID).First(&afterOld).Error; err != nil {
		t.Fatalf("query user after out-of-order update: %v", err)
	}
	if afterOld.Name != "updated-name" || afterOld.Email != "updated@example.com" {
		t.Fatalf("explicit name/email not updated: %+v", afterOld)
	}
	if !afterOld.AccessTime.Equal(t2) || !afterOld.UpdatedAt.Equal(t2) {
		t.Fatalf("out-of-order occurred_at regressed timestamps: updated=%v access=%v want=%v",
			afterOld.UpdatedAt, afterOld.AccessTime, t2)
	}

	// 3. 10 concurrent goroutines pushing the same universal_id
	concurrentID := uuid.New()
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM auth_users WHERE id = ?", concurrentID).Error
	})

	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
				ID:              concurrentID,
				Name:            fmt.Sprintf("concurrent-%d", idx),
				HasExplicitName: true,
				Email:           fmt.Sprintf("c%d@example.com", idx),
				OccurredAt:      t2.Add(time.Duration(idx) * time.Second),
				MaxAttempts:     3,
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent upsert failed: %v", err)
	}

	var rowCount int64
	if err := gdb.Model(&AuthUser{}).Where("id = ?", concurrentID).Count(&rowCount).Error; err != nil {
		t.Fatalf("count concurrent user rows: %v", err)
	}
	if rowCount != 1 {
		t.Fatalf("expected 1 row after concurrent upserts, got %d", rowCount)
	}

	// 4. 100-rune UTF-8 Chinese name & email
	utf8ID := uuid.New()
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM auth_users WHERE id = ?", utf8ID).Error
	})
	cnName := strings.Repeat("测", 100)
	if err := db.UpsertAuthUserFromHook(ctx, HookUserUpsertInput{
		ID:              utf8ID,
		Name:            cnName,
		HasExplicitName: true,
		Email:           strings.Repeat("a", 88) + "@example.com",
		OccurredAt:      t2,
		MaxAttempts:     3,
	}); err != nil {
		t.Fatalf("100-rune UTF-8 insert failed: %v", err)
	}

	// 5. Full 20-column table scan (matching legacy quota-manager Find(&users))
	var allUsers []AuthUser
	if err := gdb.Find(&allUsers).Error; err != nil {
		t.Fatalf("full table scan failed: %v", err)
	}
	if len(allUsers) < 3 {
		t.Fatalf("expected at least 3 scanned users, got %d", len(allUsers))
	}
}
