package db

import (
	"strings"
	"time"
)

const (
	AuditActionJunk        = "junk"
	AuditActionDelete      = "delete"
	AuditActionArchive     = "archive"
	AuditActionUnsubscribe = "unsubscribe"
	AuditActionAbuseReport = "abuse_report"

	AuditOutcomeOK      = "ok"
	AuditOutcomePartial = "partial"
	AuditOutcomeFailed  = "failed"

	AuditTriggerRealtime  = "realtime"
	AuditTriggerScan      = "scan"
	AuditTriggerUser      = "user"
	AuditTriggerAuto      = "auto"
	AuditTriggerAbuseSync = "abuse_sync"
)

// AuditEntry records one action Sift took on the user's mail or on their behalf. It never holds message bodies.
type AuditEntry struct {
	ID          int64   `json:"id"`
	OccurredAt  string  `json:"occurred_at"`
	Action      string  `json:"action"`
	Outcome     string  `json:"outcome"`
	Error       string  `json:"error"`
	Trigger     string  `json:"trigger"`
	FromMailbox string  `json:"from_mailbox"`
	ToMailbox   string  `json:"to_mailbox"`
	MessageID   string  `json:"message_id"`
	Sender      string  `json:"sender"`
	Subject     string  `json:"subject"`
	CategoryID  string  `json:"category_id"`
	Confidence  float64 `json:"confidence"`
	Detail      string  `json:"detail"`
}

type AuditFilter struct {
	Action  string
	Outcome string
	Query   string
	// BeforeID pages backward from this ID. Zero starts at the newest entry.
	BeforeID int64
	Limit    int
}

// AuditOutcome turns an action's error into an outcome and its message.
func AuditOutcome(err error) (string, string) {
	if err != nil {
		return AuditOutcomeFailed, err.Error()
	}
	return AuditOutcomeOK, ""
}

func (s *Store) RecordAudit(entries ...AuditEntry) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO audit_log(occurred_at, action, outcome, error, trigger, from_mailbox, to_mailbox, message_id, sender, subject, category_id, confidence, detail)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	for _, e := range entries {
		if e.OccurredAt == "" {
			e.OccurredAt = now
		}
		if _, err := stmt.Exec(e.OccurredAt, e.Action, e.Outcome, e.Error, e.Trigger, e.FromMailbox, e.ToMailbox,
			e.MessageID, e.Sender, e.Subject, e.CategoryID, e.Confidence, e.Detail); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListAudit returns entries newest first.
func (s *Store) ListAudit(f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var where []string
	var args []any
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if f.Outcome != "" {
		where = append(where, "outcome = ?")
		args = append(args, f.Outcome)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + escapeLike(strings.ToLower(q)) + "%"
		where = append(where, `(LOWER(sender) LIKE ? ESCAPE '\' OR LOWER(subject) LIKE ? ESCAPE '\' OR LOWER(detail) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like)
	}
	if f.BeforeID > 0 {
		where = append(where, "id < ?")
		args = append(args, f.BeforeID)
	}
	query := `SELECT id, occurred_at, action, outcome, error, trigger, from_mailbox, to_mailbox, message_id, sender, subject, category_id, confidence, detail FROM audit_log`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.Action, &e.Outcome, &e.Error, &e.Trigger, &e.FromMailbox, &e.ToMailbox,
			&e.MessageID, &e.Sender, &e.Subject, &e.CategoryID, &e.Confidence, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
