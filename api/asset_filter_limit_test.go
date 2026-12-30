package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func TestLargeAssetFilterIsRefusedBeforeAnyQuery(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery(".")
	h := New(&store.Store{DB: db}, nil, 1, 1).Handler()
	for _, path := range []string{"/api/assets?limit=1&dsl=", "/api/search?q="} {
		for _, words := range []int{201, 1 << 19} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path+strings.Repeat("a+", words), nil))
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "asset filter too large") {
				t.Errorf("%s with %d words: %d %s", path, words, w.Code, w.Body)
			}
		}
	}
	if mock.ExpectationsWereMet() == nil {
		t.Error("a refused filter queried the database")
	}
}
