package main

import (
	"context"
	"errors"
	"testing"
)

func TestConfiguredEngagementMissing(t *testing.T) {
	for _, tt := range []struct {
		name        string
		taskID      int64
		err         error
		wantMissing bool
		wantErr     bool
	}{
		{name: "no engagement configured", taskID: 0},
		{name: "engagement exists", taskID: 7},
		{name: "engagement deleted", taskID: 8, wantMissing: true},
		{name: "lookup fails is not treated as missing", taskID: 7, err: errors.New("database unavailable"), wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAutoApproveStore{engagements: map[int64]bool{7: true}, err: tt.err}
			missing, err := configuredEngagementMissing(context.Background(), f, tt.taskID)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if missing != tt.wantMissing {
				t.Errorf("missing = %v, want %v", missing, tt.wantMissing)
			}
		})
	}
}
