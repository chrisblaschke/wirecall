package webpage

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestParallelClaimsNextFreeIndex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate, done := make(chan struct{}), make(chan struct{})
		var calls [9]int
		go func() {
			defer close(done)
			parallel(len(calls), func(i int) {
				calls[i]++
				if i == 0 {
					<-gate
				}
			})
		}()
		synctest.Wait()
		if calls[4] != 1 || calls[8] != 1 {
			t.Error("idle workers left work behind index 0", calls)
		}
		close(gate)
		<-done
		for i, n := range calls {
			if n != 1 {
				t.Errorf("index %d called %d times", i, n)
			}
		}
	})
}

func TestShellTextDoesNotChangeOutput(t *testing.T) {
	body := []byte("<title>My Page</title><p>Mixed CASE</p><h2>Details</h2><p>New Text</p>")
	for _, format := range []string{"json", "text"} {
		p := contracts.Page{Format: format}
		if err := renderHTML(&p, body, contracts.Input{}, false); err != nil || !strings.Contains(p.Content, "My Page Mixed CASE Details New Text") {
			t.Fatal(p.Content, err)
		}
		if err := renderHTML(&p, body, contracts.Input{Args: map[string]any{"section": "Details"}}, false); err != nil || !strings.Contains(p.Content, "Details New Text") || strings.Contains(p.Content, "Mixed CASE") {
			t.Fatal(p.Content, err)
		}
	}
}
