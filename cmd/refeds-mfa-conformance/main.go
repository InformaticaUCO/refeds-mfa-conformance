// Command refeds-mfa-conformance is a test SP that checks a SAML IdP against the REFEDS MFA Profile v2.0.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/server"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// Exit codes.
const (
	exitOK     = 0
	exitNotMet = 1
	exitError  = 2
)

func main() {
	path := flag.String("config", "config.json", "configuration `file`")
	exposed := flag.Bool("allow-remote", false, "accept a listen address that other machines can reach: there is no access control")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := serve(ctx, *path, *exposed)
	stop()
	if err != nil {
		log.Print(err)
	}
	os.Exit(code)
}

// serve runs until ctx is done, and then writes the report.
func serve(ctx context.Context, path string, allowRemote bool) (int, error) {
	c, err := config.Load(path)
	if err != nil {
		return exitError, err
	}
	if c.Exposed() {
		if !allowRemote {
			return exitError, fmt.Errorf("listen: other machines can reach %q, and the suite has no access control; use a loopback address, or -allow-remote if it is intended", c.Listen)
		}
		log.Printf("WARNING: other machines may reach %s, and the suite has no access control", c.Listen)
	}
	idp, err := c.Metadata(ctx)
	if err != nil {
		return exitError, err
	}
	key, cert, err := c.KeyPair()
	if err != nil {
		return exitError, err
	}
	s, err := sp.New(sp.Options{
		EntityID: c.EntityID, ACS: *c.Base.JoinPath("saml", "acs"), Metadata: *c.Base.JoinPath("saml", "metadata"),
		Key: key, Certificate: cert, IdP: idp, SignRequests: c.SignRequests,
	})
	if err != nil {
		return exitError, err
	}
	r := run.New(suite.Settings{Declarations: c.Declarations, Tolerance: c.Allowance}, s, idp.EntityID, time.Now)

	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return exitError, err
	}
	srv := &http.Server{Handler: server.New(r, s, c.Base, c.Listen), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	log.Printf("IdP %s. Open %s and register the SP with %s", idp.EntityID, c.Base, c.Base.JoinPath("saml", "metadata"))

	var serveErr error
	select {
	case serveErr = <-failed:
	case <-ctx.Done():
		wait, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(wait)
	}
	rep := r.Report()
	if err := errors.Join(serveErr, write(c.ReportDir, rep)); err != nil {
		return exitError, err
	}
	log.Printf("report in %s: %d not met, %d depart from a recommendation, %d not judged", c.ReportDir,
		rep.Summary[suite.NotMet], rep.Summary[suite.Departs], rep.Summary[suite.NotJudged])
	if rep.HasNotMet {
		return exitNotMet, nil
	}
	return exitOK, nil
}

// write saves the report as JSON and HTML. It holds personal data of the test users, so only the owner can read it.
func write(dir string, rep *suite.Report) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "report.html"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // directory of the operator
	if err != nil {
		return err
	}
	if err := errors.Join(server.WriteReport(f, rep), f.Close()); err != nil {
		return fmt.Errorf("report.html: %w", err)
	}
	return os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600)
}
