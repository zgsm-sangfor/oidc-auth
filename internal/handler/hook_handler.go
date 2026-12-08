package handler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/zgsm-ai/oidc-auth/internal/config"
	"github.com/zgsm-ai/oidc-auth/internal/repository"
	"github.com/zgsm-ai/oidc-auth/pkg/log"
	"github.com/zgsm-ai/oidc-auth/pkg/utils"
)

const (
	loginHookPath                   = "/oidc-auth/api/v1/internal/hooks/login"
	loginHookEventTypeAuthenticated = "login.authenticated"
	loginHookSupportedEventVersion  = 1
	loginHookExternalKeyPrefix      = "casdoor:"
	loginHookHeaderEvent            = "X-LoginService-Event"
	loginHookHeaderIdempotencyKey   = "Idempotency-Key"
	loginHookMaxVarcharRunes        = 100
	loginHookUserCodeLength         = 16
)

var (
	dsnPasswordPattern = regexp.MustCompile(`(?i)(password\s*=\s*)([^\s'"]+|'[^']*'|"[^"]*")`)
	urlCredsPattern    = regexp.MustCompile(`(://[^/\s:@]+:)([^/\s@]+)(@)`)
)

type loginHookUserUpserter interface {
	UpsertAuthUserFromHook(ctx context.Context, input repository.HookUserUpsertInput) error
}

type loginHookEvent struct {
	EventID       string         `json:"event_id"`
	EventType     string         `json:"event_type"`
	EventVersion  int            `json:"event_version"`
	TransactionID string         `json:"transaction_id"`
	Surface       string         `json:"surface"`
	SubjectID     string         `json:"subject_id"`
	Provider      string         `json:"provider"`
	User          *loginHookUser `json:"user"`
	OccurredAt    string         `json:"occurred_at"`
}

type loginHookUser struct {
	SubjectID   string                `json:"subject_id"`
	ExternalKey string                `json:"external_key"`
	IsNew       bool                  `json:"is_new"`
	Profile     *loginHookUserProfile `json:"profile"`
}

type loginHookUserProfile struct {
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
}

// loginHookResponse strictly matches loginservice hook.HookResult where Code is a string.
type loginHookResponse struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

func writeLoginHookSuccess(c *gin.Context) {
	c.JSON(http.StatusOK, loginHookResponse{
		Success: true,
		Code:    "ok",
	})
}

func writeLoginHookError(c *gin.Context, status int, code, message string) {
	c.JSON(status, loginHookResponse{
		Success: false,
		Code:    code,
		Message: message,
	})
}

func (s *Server) loginHookHandler(c *gin.Context) {
	idempotencyKey := strings.TrimSpace(c.GetHeader(loginHookHeaderIdempotencyKey))

	if !s.authenticateLoginHook(c) {
		log.Warn(nil, "login hook rejected: result=unauthorized idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusUnauthorized, "unauthorized", "invalid hook key")
		return
	}

	if !isJSONContentType(c.GetHeader("Content-Type")) {
		log.Warn(nil, "login hook rejected: result=unsupported_media_type idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusUnsupportedMediaType, "unsupported_media_type", "content-type must be application/json")
		return
	}

	if eventHeader := strings.TrimSpace(c.GetHeader(loginHookHeaderEvent)); eventHeader != "" && eventHeader != loginHookEventTypeAuthenticated {
		log.Warn(nil, "login hook rejected: result=invalid_payload reason=event_header_mismatch idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusBadRequest, "invalid_payload", "unsupported event header")
		return
	}

	maxBodyBytes := s.LoginHook.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = config.DefaultLoginHookMaxBodyBytes
	}
	if c.Request.ContentLength > maxBodyBytes {
		log.Warn(nil, "login hook rejected: result=payload_too_large idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds size limit")
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			log.Warn(nil, "login hook rejected: result=payload_too_large idempotency_key=%s", idempotencyKey)
			writeLoginHookError(c, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds size limit")
			return
		}
		log.Warn(nil, "login hook rejected: result=invalid_payload reason=read_body_failed idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusBadRequest, "invalid_payload", "failed to read request body")
		return
	}

	var event loginHookEvent
	if err := json.Unmarshal(body, &event); err != nil {
		log.Warn(nil, "login hook rejected: result=invalid_payload reason=invalid_json idempotency_key=%s", idempotencyKey)
		writeLoginHookError(c, http.StatusBadRequest, "invalid_payload", "invalid json payload")
		return
	}

	eventID := strings.TrimSpace(event.EventID)
	input, validationMsg := buildHookUpsertInput(&event, s.LoginHook.DBRetryAttempts)
	if validationMsg != "" {
		log.Warn(nil, "login hook rejected: result=invalid_payload reason=%s event_id=%s idempotency_key=%s subject_id=%s",
			validationMsg, eventID, idempotencyKey, strings.TrimSpace(event.SubjectID))
		writeLoginHookError(c, http.StatusBadRequest, "invalid_payload", validationMsg)
		return
	}

	userCode, err := utils.GenerateRandomString(loginHookUserCodeLength)
	if err != nil {
		log.Error(nil, "login hook failed: result=internal_error reason=user_code_generation event_id=%s idempotency_key=%s subject_id=%s universal_id=%s",
			eventID, idempotencyKey, strings.TrimSpace(event.SubjectID), input.ID.String())
		writeLoginHookError(c, http.StatusInternalServerError, "internal_error", "failed to process login hook")
		return
	}
	input.UserCode = userCode

	repo := s.getLoginHookRepo()
	if repo == nil {
		log.Error(nil, "login hook failed: result=internal_error reason=db_not_initialized event_id=%s idempotency_key=%s subject_id=%s universal_id=%s",
			eventID, idempotencyKey, strings.TrimSpace(event.SubjectID), input.ID.String())
		writeLoginHookError(c, http.StatusInternalServerError, "internal_error", "failed to persist login hook user")
		return
	}

	if err := repo.UpsertAuthUserFromHook(c.Request.Context(), input); err != nil {
		log.Error(nil, "login hook failed: result=internal_error event_id=%s idempotency_key=%s subject_id=%s universal_id=%s err=%s",
			eventID, idempotencyKey, strings.TrimSpace(event.SubjectID), input.ID.String(), sanitizeHookError(err, s.LoginHook.Secret))
		writeLoginHookError(c, http.StatusInternalServerError, "internal_error", "failed to persist login hook user")
		return
	}

	log.Info(nil, "login hook processed: result=ok event_id=%s idempotency_key=%s subject_id=%s universal_id=%s",
		eventID, idempotencyKey, strings.TrimSpace(event.SubjectID), input.ID.String())
	writeLoginHookSuccess(c)
}

func (s *Server) authenticateLoginHook(c *gin.Context) bool {
	expectedSecret := s.LoginHook.Secret
	if strings.TrimSpace(expectedSecret) == "" {
		return false
	}

	headerName := strings.TrimSpace(s.LoginHook.HeaderName)
	if headerName == "" {
		headerName = config.DefaultLoginHookHeaderName
	}

	providedSecret := c.GetHeader(headerName)
	if providedSecret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(providedSecret), []byte(expectedSecret)) == 1
}

func (s *Server) getLoginHookRepo() loginHookUserUpserter {
	if s.loginHookRepo != nil {
		return s.loginHookRepo
	}
	db := repository.GetDB()
	if db == nil {
		return nil
	}
	return db
}

func isJSONContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func buildHookUpsertInput(event *loginHookEvent, dbRetryAttempts int) (repository.HookUserUpsertInput, string) {
	if event.EventType != loginHookEventTypeAuthenticated {
		return repository.HookUserUpsertInput{}, "event_type must be login.authenticated"
	}
	if event.EventVersion != loginHookSupportedEventVersion {
		return repository.HookUserUpsertInput{}, "event_version must be 1"
	}

	subjectID := strings.TrimSpace(event.SubjectID)
	if subjectID == "" {
		return repository.HookUserUpsertInput{}, "subject_id is required"
	}
	if event.User == nil {
		return repository.HookUserUpsertInput{}, "user is required"
	}
	if userSubjectID := strings.TrimSpace(event.User.SubjectID); userSubjectID != "" && userSubjectID != subjectID {
		return repository.HookUserUpsertInput{}, "user.subject_id does not match subject_id"
	}

	universalID, ok := parseCasdoorExternalKey(event.User.ExternalKey)
	if !ok {
		return repository.HookUserUpsertInput{}, "user.external_key must be casdoor:<uuid>"
	}

	var profileName, preferredUsername, email string
	if event.User.Profile != nil {
		profileName = strings.TrimSpace(event.User.Profile.Name)
		preferredUsername = strings.TrimSpace(event.User.Profile.PreferredUsername)
		email = strings.TrimSpace(event.User.Profile.Email)
	}

	name := profileName
	hasExplicitName := true
	if name == "" {
		name = preferredUsername
	}
	if name == "" {
		name = universalID.String()
		hasExplicitName = false
	}

	name = truncateRunes(name, loginHookMaxVarcharRunes)
	email = truncateRunes(email, loginHookMaxVarcharRunes)

	occurredAt := parseOccurredAt(event.OccurredAt)

	if dbRetryAttempts <= 0 {
		dbRetryAttempts = config.DefaultLoginHookDBRetryAttempts
	}

	return repository.HookUserUpsertInput{
		ID:              universalID,
		Name:            name,
		HasExplicitName: hasExplicitName,
		Email:           email,
		OccurredAt:      occurredAt,
		MaxAttempts:     dbRetryAttempts,
	}, ""
}

func parseCasdoorExternalKey(externalKey string) (uuid.UUID, bool) {
	if !strings.HasPrefix(externalKey, loginHookExternalKeyPrefix) {
		return uuid.Nil, false
	}
	rawID := strings.TrimPrefix(externalKey, loginHookExternalKeyPrefix)
	if rawID == "" || strings.TrimSpace(rawID) != rawID {
		return uuid.Nil, false
	}
	parsed, err := uuid.Parse(rawID)
	if err != nil || parsed == uuid.Nil {
		return uuid.Nil, false
	}
	return parsed, true
}

func parseOccurredAt(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, trimmed); err == nil && !parsed.IsZero() {
			return parsed
		}
	}
	return time.Now().UTC()
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func sanitizeHookError(err error, secret string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = dsnPasswordPattern.ReplaceAllString(msg, "${1}[REDACTED]")
	msg = urlCredsPattern.ReplaceAllString(msg, "${1}[REDACTED]${3}")
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
	}
	return msg
}
