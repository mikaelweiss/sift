package imap

import (
	"errors"
	"fmt"
	"strings"

	goimap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// spamMailboxes names the special folders Sift moves messages into.
type spamMailboxes struct {
	junk    string
	trash   string
	archive string
}

func discoverSpamMailboxes(c *imapclient.Client) spamMailboxes {
	boxes := spamMailboxes{junk: "Junk", trash: "Deleted Messages", archive: "Archive"}
	list, err := c.List("", "*", nil).Collect()
	if err != nil {
		return boxes
	}
	junkFound, trashFound, archiveFound := false, false, false
	for _, m := range list {
		if !junkFound && hasAttr(m.Attrs, goimap.MailboxAttrJunk) {
			boxes.junk, junkFound = m.Mailbox, true
		}
		if !trashFound && hasAttr(m.Attrs, goimap.MailboxAttrTrash) {
			boxes.trash, trashFound = m.Mailbox, true
		}
		if !archiveFound && hasAttr(m.Attrs, goimap.MailboxAttrArchive) {
			boxes.archive, archiveFound = m.Mailbox, true
		}
	}
	for _, m := range list {
		switch strings.ToLower(m.Mailbox) {
		case "junk", "spam", "bulk mail":
			if !junkFound {
				boxes.junk, junkFound = m.Mailbox, true
			}
		case "deleted messages", "trash":
			if !trashFound {
				boxes.trash, trashFound = m.Mailbox, true
			}
		case "archive":
			if !archiveFound {
				boxes.archive, archiveFound = m.Mailbox, true
			}
		}
	}
	return boxes
}

// archiveMessages marks messages read and moves them to Archive.
func archiveMessages(c *imapclient.Client, uids []goimap.UID, source string, boxes spamMailboxes) error {
	if len(uids) == 0 || boxes.archive == "" || strings.EqualFold(source, boxes.archive) {
		return nil
	}
	var uidSet goimap.UIDSet
	for _, u := range uids {
		uidSet.AddNum(u)
	}
	_ = c.Store(uidSet, &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagSeen}}, nil).Close()
	if _, err := c.Move(uidSet, boxes.archive).Wait(); err != nil {
		return fmt.Errorf("move to %s: %w", boxes.archive, err)
	}
	return nil
}

// applySpamAction marks spam read and moves it into Junk, which trains iCloud's filter, including spam sitting in
// Trash. A delete moves first and then expunges the moved copies from Junk. The client is left with source selected.
func applySpamAction(c *imapclient.Client, uids []goimap.UID, action, source string, boxes spamMailboxes) error {
	if len(uids) == 0 {
		return nil
	}
	var uidSet goimap.UIDSet
	for _, u := range uids {
		uidSet.AddNum(u)
	}

	switch action {
	case "junk":
		if source == boxes.junk {
			return nil
		}
		_ = c.Store(uidSet, &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagSeen}}, nil).Close()
		if _, err := c.Move(uidSet, boxes.junk).Wait(); err != nil {
			return fmt.Errorf("move to %s: %w", boxes.junk, err)
		}
		return nil
	case "delete":
		if source == boxes.junk {
			return expungeUIDs(c, uidSet)
		}
		moved, err := c.Move(uidSet, boxes.junk).Wait()
		if err != nil {
			return fmt.Errorf("move to %s: %w", boxes.junk, err)
		}
		var dest goimap.UIDSet
		if moved != nil {
			dest, _ = moved.DestUIDs.(goimap.UIDSet)
		}
		if len(dest) == 0 {
			return errors.New("server did not report the moved UIDs, so the copies in Junk were kept")
		}
		if _, err := c.Select(boxes.junk, nil).Wait(); err != nil {
			return fmt.Errorf("select %s: %w", boxes.junk, err)
		}
		expungeErr := expungeUIDs(c, dest)
		if _, err := c.Select(source, nil).Wait(); err != nil {
			return errors.Join(expungeErr, fmt.Errorf("reselect %s: %w", source, err))
		}
		return expungeErr
	default:
		return fmt.Errorf("unknown spam action %q", action)
	}
}

// auditDestination returns where an action leaves a message, or false when the action would not touch it.
// An empty destination means the message is erased.
func auditDestination(action, source string, boxes spamMailboxes) (string, bool) {
	switch action {
	case "junk":
		return boxes.junk, source != boxes.junk
	case "delete":
		return "", true
	case "archive":
		return boxes.archive, boxes.archive != "" && !strings.EqualFold(source, boxes.archive)
	default:
		return "", false
	}
}

// expungeUIDs removes exactly these UIDs. A plain EXPUNGE would also remove anything else flagged \Deleted.
func expungeUIDs(c *imapclient.Client, uids goimap.UIDSet) error {
	if err := c.Store(uids, &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagDeleted}}, nil).Close(); err != nil {
		return fmt.Errorf("mark deleted: %w", err)
	}
	if err := c.UIDExpunge(uids).Close(); err != nil {
		return fmt.Errorf("expunge: %w", err)
	}
	return nil
}
