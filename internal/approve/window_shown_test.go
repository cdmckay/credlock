//go:build darwin || (linux && gtk)

package approve

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cdmckay/credlock/internal/proto"
)

// TestMain renders the window to PNGs when CREDLOCK_SNAPSHOT_DIR is set, for
// checking the layout by eye:
//
//	CREDLOCK_SNAPSHOT_DIR=/tmp/shots go test ./internal/approve
//
// It happens here because AppKit and GTK need the main thread, and only
// TestMain runs on it.
func TestMain(m *testing.M) {
	if dir := os.Getenv("CREDLOCK_SNAPSHOT_DIR"); dir != "" && os.Getenv("CREDLOCK_FAKE_WINDOW") == "" {
		if err := snapshots(dir); err != nil {
			fmt.Fprintln(os.Stderr, "snapshots:", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func snapshots(dir string) error {
	one := sample
	one.Secrets = []proto.Secret{{Name: "IN_TOKEN", Ref: "op://Personal/Invoice Ninja/credential"}}
	one.Approved = 0
	one.Account = "my.1password.com (me@example.com)"

	long := sample
	long.Reason = "Plan the production Terraform change for the metrics collector, after the merge, to check nothing else moves"
	long.Command = []string{"terraform", "-chdir=infra/terraform/gcp/production", "plan", "-out=/tmp/metrics-collector-deploy-main.tfplan"}
	long.Cwd = "/Users/someone/src/a/rather/deeply/nested/project/directory"
	long.Secrets = nil
	for i := range 9 {
		long.Secrets = append(long.Secrets, proto.Secret{
			Name: fmt.Sprintf("METRICS_COLLECTOR_DEPLOY_KEY_%d", i),
			Ref:  fmt.Sprintf("op://Private/Metrics Collector Deploy Key %d/private key", i),
		})
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	remote := sample
	remote.Origin = "papaya"
	remote.Requester, remote.User = "alice (as papaya reports it)", "alice"
	remote.Cwd = "/srv/invoiceninja"
	pairing := remote
	pairing.Pairing, pairing.Code = "new", "4821"
	pairing.Secrets, pairing.Approved = nil, 0
	pairing.Command = []string{"credlock", "pair", "potato"}
	ttl := one
	ttl.Window, ttl.Cap = 15*time.Minute, 15*time.Minute // credlock run --ttl 15m
	search := one
	search.Secrets, search.Command = nil, nil
	search.Reason = "listing my open pull requests needs a GitHub token"
	search.Search = "github"
	longSearch := search
	longSearch.Reason = long.Reason
	longSearch.Search = strings.TrimSpace(strings.Repeat("metrics collector deploy key ", 4))[:proto.MaxSearch]
	mirror := sample
	mirror.Approved, mirror.Window, mirror.Cap = 0, 30*24*time.Hour, 0
	mirror.Mirror = "alice on papaya"
	mirror.Command = []string{"credlock", "hub", "mirror", "papaya", "op://Private/Invoice Ninja/credential", "op://Private/Invoice Ninja DB/password"}
	mirror.Secrets = []proto.Secret{
		{Name: "Invoice Ninja", Ref: "op://Private/Invoice Ninja/credential"},
		{Name: "Invoice Ninja DB", Ref: "op://Private/Invoice Ninja DB/password"},
	}
	mirror.Reason = "the nightly invoice run, while I'm away"
	mirrored := remote
	mirrored.Mirrored = len(remote.Secrets) - remote.Approved
	views := map[string]Request{"one": one, "two": sample, "many": long, "ttl": ttl, "search": search, "search-long": longSearch}
	if hubViews {
		views["remote"], views["pairing"] = remote, pairing
		views["mirror"], views["remote-mirrored"] = mirror, mirrored
	}
	for name, r := range views {
		for _, dark := range []bool{false, true} {
			mode := "light"
			if dark {
				mode = "dark"
			}
			path := filepath.Join(dir, strings.Join([]string{name, mode}, "-")+".png")
			if err := snapshot(NewView(r, 2*time.Minute), path, dark); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestWindowMainRefusesEmptyContent(t *testing.T) {
	if code := WindowMain(strings.NewReader(`{"question":"x"}`), os.Stdout); code != 2 {
		t.Fatalf("got status %d", code)
	}
	if code := WindowMain(strings.NewReader(`not json`), os.Stdout); code != 2 {
		t.Fatalf("got status %d", code)
	}
}
