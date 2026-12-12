package storage

import (
	"context"
	"fmt"
)

func (s *Store) SetAllAccountSchedule(ctx context.Context, checkInAt string, jitter int, timezone string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE accounts SET checkin_at=?,jitter_minutes=?,timezone=?,updated_at=CURRENT_TIMESTAMP`, checkInAt, jitter, timezone); err != nil {
		return fmt.Errorf("update account schedule: %w", err)
	}
	return nil
}
