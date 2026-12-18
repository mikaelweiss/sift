package db

import (
	"testing"
	"time"
)

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	cats, err := store.ListCategories()
	if err != nil {
		t.Fatalf("ListCategories: %v", err)
	}
	if len(cats) != 7 {
		t.Fatalf("expected 7 seeded builtin categories, got %d", len(cats))
	}

	cfg := DefaultSettings()
	cfg.IMAPUsername = "alice@icloud.com"
	cfg.IMAPPassword = "abcd-efgh-ijkl-mnop"
	cfg.AIProvider = "openrouter"
	cfg.AIAPIKey = "sk-or-test-key"
	cfg.DeleteEnabled = true
	if err := store.SaveSettings(cfg); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	loaded, err := store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if loaded.IMAPPassword != cfg.IMAPPassword || loaded.AIAPIKey != cfg.AIAPIKey || !loaded.DeleteEnabled {
		t.Fatalf("settings round-trip mismatch: %+v", loaded)
	}

	if _, err := store.AddAllowlistEntry("example.com", "domain"); err != nil {
		t.Fatalf("AddAllowlistEntry: %v", err)
	}

	today := time.Now().UTC().Format(time.RFC3339)
	ev := EmailEvent{
		UIDValidity:  10,
		UID:          42,
		Sender:       "scam@evil.test",
		SenderDomain: "evil.test",
		Subject:      "Claim prize",
		EmailDate:    today,
		CategoryID:   "phishing_scams",
		Confidence:   0.98,
		Action:       "junk",
		Source:       "realtime",
	}
	if err := store.RecordEmailEvent(ev); err != nil {
		t.Fatalf("RecordEmailEvent: %v", err)
	}
	if err := store.RecordEmailEvent(ev); err != nil {
		t.Fatalf("duplicate RecordEmailEvent should ignore: %v", err)
	}

	stats, err := store.DailySpamStats(30)
	if err != nil {
		t.Fatalf("DailySpamStats: %v", err)
	}
	if len(stats) != 1 || stats[0].Count != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	q1, err := store.UpsertAbuseQueueItem(AbuseQueueItem{
		RootDomain:      "evil.test",
		SendingIP:       "203.0.113.5",
		CategoryID:      "phishing_scams",
		Confidence:      0.96,
		Targets:         []AbuseTarget{{Address: "abuse@registrar.test", Kind: "registrar"}},
		RedactedHeaders: "From: scam@evil.test",
		Subject:         "Claim prize",
		Sender:          "scam@evil.test",
	})
	if err != nil || q1.HitCount != 1 {
		t.Fatalf("first UpsertAbuseQueueItem: %+v err=%v", q1, err)
	}
	q2, err := store.UpsertAbuseQueueItem(AbuseQueueItem{
		RootDomain:      "evil.test",
		SendingIP:       "203.0.113.6",
		CategoryID:      "phishing_scams",
		Confidence:      0.99,
		Targets:         []AbuseTarget{{Address: "abuse@registrar.test", Kind: "registrar"}},
		RedactedHeaders: "From: scam2@evil.test",
		Subject:         "Second scam",
		Sender:          "scam2@evil.test",
	})
	if err != nil || q2.HitCount != 2 || q2.Confidence != 0.99 {
		t.Fatalf("dedup UpsertAbuseQueueItem: %+v err=%v", q2, err)
	}

	if err := store.DismissAbuseDomain("evil.test"); err != nil {
		t.Fatalf("DismissAbuseDomain: %v", err)
	}
	dismissed, err := store.IsAbuseDismissed("evil.test")
	if err != nil || !dismissed {
		t.Fatalf("expected dismissed domain")
	}

	if err := store.CreatePairingCode("hash123", time.Minute); err != nil {
		t.Fatalf("CreatePairingCode: %v", err)
	}
	consumed, err := store.ConsumePairingCode("hash123")
	if err != nil || !consumed {
		t.Fatalf("expected pairing code to consume once")
	}
	consumedAgain, err := store.ConsumePairingCode("hash123")
	if err != nil || consumedAgain {
		t.Fatalf("pairing code must not be reusable")
	}

	if err := store.RecordScanResults([]ScanResult{
		{
			JobID:        "job-1",
			Mailbox:      "Archive",
			UIDValidity:  9,
			UID:          101,
			Sender:       "spam@bad.test",
			SenderDomain: "bad.test",
			Subject:      "Deal",
			EmailDate:    today,
			CategoryID:   "marketing_promotions",
			Confidence:   0.92,
			Action:       "junk",
		},
	}); err != nil {
		t.Fatalf("RecordScanResults: %v", err)
	}
	pending, err := store.ListPendingScanResults("job-1")
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending scan result, got %d err=%v", len(pending), err)
	}
	if err := store.MarkScanResultsApplied([]int64{pending[0].ID}); err != nil {
		t.Fatalf("MarkScanResultsApplied: %v", err)
	}
	pendingAfter, err := store.ListPendingScanResults("job-1")
	if err != nil || len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending scan results after mark applied, got %d", len(pendingAfter))
	}
}

func TestBuiltinAllowlistIsSeededOnceAndRemovable(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListAllowlist()
	if err != nil || len(entries) != len(BuiltinAllowlistDomains) {
		t.Fatalf("seeded %d entries (err %v), want %d", len(entries), err, len(BuiltinAllowlistDomains))
	}
	var apple AllowlistEntry
	for _, e := range entries {
		if e.Pattern == "apple.com" {
			apple = e
		}
	}
	if !apple.Builtin {
		t.Fatalf("apple.com not marked builtin: %+v", apple)
	}
	if err := store.DeleteAllowlistEntry(apple.ID); err != nil {
		t.Fatal(err)
	}
	store.Close()

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	entries, _ = reopened.ListAllowlist()
	for _, e := range entries {
		if e.Pattern == "apple.com" {
			t.Fatal("removed builtin entry came back on reopen")
		}
	}
}

func TestMailingListNeedsDMARCCleanHistoryAndThirtyDays(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sighting := func(sender, date string, dmarc, flagged bool) MailingListSighting {
		return MailingListSighting{Sender: sender, SenderDomain: "news.test", UnsubscribeURL: "https://news.test/u", DMARCPass: dmarc, Flagged: flagged, EmailDate: date, Subject: "Weekly"}
	}
	if err := store.RecordMailingListSightings([]MailingListSighting{
		sighting("legit@news.test", "2026-09-01T00:00:00Z", true, false),
		sighting("legit@news.test", "2026-11-01T00:00:00Z", true, false),
		sighting("young@news.test", "2026-11-01T00:00:00Z", true, false),
		sighting("young@news.test", "2026-11-10T00:00:00Z", true, false),
		sighting("spoofy@news.test", "2026-09-01T00:00:00Z", true, false),
		sighting("spoofy@news.test", "2026-11-01T00:00:00Z", false, false),
		sighting("scam@news.test", "2026-09-01T00:00:00Z", true, false),
		sighting("scam@news.test", "2026-11-01T00:00:00Z", true, true),
	}); err != nil {
		t.Fatal(err)
	}
	lists, err := store.ListLegitMailingLists()
	if err != nil {
		t.Fatal(err)
	}
	if len(lists) != 1 || lists[0].Sender != "legit@news.test" {
		t.Fatalf("legit lists %+v, want only legit@news.test", lists)
	}
	if m, _ := store.GetLegitMailingList("scam@news.test"); m != nil {
		t.Fatal("flagged sender was returned as legit")
	}
}

func TestDismissedMailingListStaysHidden(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sighting := func(date string) MailingListSighting {
		return MailingListSighting{Sender: "legit@news.test", SenderDomain: "news.test", UnsubscribeURL: "https://news.test/u", DMARCPass: true, EmailDate: date, Subject: "Weekly"}
	}
	if err := store.RecordMailingListSightings([]MailingListSighting{sighting("2026-09-01T00:00:00Z"), sighting("2026-11-01T00:00:00Z")}); err != nil {
		t.Fatal(err)
	}
	if found, err := store.DismissMailingList("Legit@news.test"); err != nil || !found {
		t.Fatalf("dismiss found=%v err=%v", found, err)
	}
	if err := store.RecordMailingListSightings([]MailingListSighting{sighting("2026-11-20T00:00:00Z")}); err != nil {
		t.Fatal(err)
	}
	lists, err := store.ListLegitMailingLists()
	if err != nil {
		t.Fatal(err)
	}
	if len(lists) != 0 {
		t.Fatalf("lists %+v, want none after dismiss", lists)
	}
}

func TestAuditListFiltersSearchesAndPages(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RecordAudit(
		AuditEntry{Action: AuditActionJunk, Outcome: AuditOutcomeOK, Trigger: AuditTriggerRealtime, Sender: "promo@shop.test", Subject: "50% off"},
		AuditEntry{Action: AuditActionDelete, Outcome: AuditOutcomeFailed, Error: "expunge: timeout", Trigger: AuditTriggerScan, Sender: "scam@evil.test", Subject: "Verify now"},
		AuditEntry{Action: AuditActionDelete, Outcome: AuditOutcomeOK, Trigger: AuditTriggerUser, Sender: "scam@evil.test", Subject: "Final notice"},
		AuditEntry{Action: AuditActionUnsubscribe, Outcome: AuditOutcomeOK, Trigger: AuditTriggerUser, Sender: "news@paper.test", Subject: "Weekly"},
	); err != nil {
		t.Fatal(err)
	}

	all, err := store.ListAudit(AuditFilter{})
	if err != nil || len(all) != 4 || all[0].Action != AuditActionUnsubscribe || all[0].OccurredAt == "" {
		t.Fatalf("all %+v (err %v), want 4 newest first", all, err)
	}
	if deletes, _ := store.ListAudit(AuditFilter{Action: AuditActionDelete}); len(deletes) != 2 {
		t.Fatalf("deletes %+v", deletes)
	}
	if failed, _ := store.ListAudit(AuditFilter{Outcome: AuditOutcomeFailed}); len(failed) != 1 || failed[0].Error != "expunge: timeout" {
		t.Fatalf("failed %+v", failed)
	}
	if found, _ := store.ListAudit(AuditFilter{Query: "EVIL.test"}); len(found) != 2 {
		t.Fatalf("search by sender %+v", found)
	}
	if found, _ := store.ListAudit(AuditFilter{Query: "50%"}); len(found) != 1 {
		t.Fatalf("search with a wildcard character %+v", found)
	}
	page, _ := store.ListAudit(AuditFilter{Limit: 2})
	next, _ := store.ListAudit(AuditFilter{Limit: 2, BeforeID: page[1].ID})
	if len(page) != 2 || len(next) != 2 || next[0].ID >= page[1].ID {
		t.Fatalf("pages %+v then %+v", page, next)
	}
}

func TestTunedCategoryDescriptionsReplaceOnlyBuiltinText(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const custom = "My own cold sales rules."
	for _, stmt := range []string{
		`UPDATE categories SET description = 'Bulk promotional blasts, discount offers, retail sales, and mass advertising emails. Excludes onboarding, welcome, and account or subscription setup emails.' WHERE id = 'marketing_promotions'`,
		`UPDATE categories SET description = '` + custom + `' WHERE id = 'cold_sales'`,
		`DELETE FROM schema_migrations WHERE version = 12`,
	} {
		if _, err := store.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	cats, err := reopened.ListCategories()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range cats {
		got[c.ID] = c.Description
	}
	if got["marketing_promotions"] != marketingPromotionsDescription {
		t.Fatalf("marketing description not upgraded: %q", got["marketing_promotions"])
	}
	if got["cold_sales"] != custom {
		t.Fatalf("custom cold sales description overwritten: %q", got["cold_sales"])
	}
}
