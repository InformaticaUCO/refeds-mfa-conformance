// Command refeds-mfa-conformance is a test SP that checks a SAML IdP against the REFEDS MFA Profile v2.0.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/crewjam/saml"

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
	metadata := flag.Bool("metadata", false, "print the metadata of the SP and exit, making its key if there is none")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var code int
	var err error
	if *metadata {
		code, err = printMetadata(ctx, *path, os.Stdout)
	} else {
		code, err = serve(ctx, *path, *exposed)
	}
	stop()
	if err != nil {
		log.Print(err)
	}
	os.Exit(code)
}

// options of the SP. Without the metadata of the IdP, idp is nil.
func options(c *config.Config, idp *saml.EntityDescriptor) (sp.Options, error) {
	key, cert, err := c.KeyPair()
	return sp.Options{
		EntityID: c.EntityID, ACS: *c.Base.JoinPath("saml", "acs"), Metadata: *c.Base.JoinPath("saml", "metadata"),
		Key: key, Certificate: cert, IdP: idp, SignRequests: c.SignRequests,
	}, err
}

// printMetadata lets the operator register the SP before the first run, even with no metadata of the IdP yet.
func printMetadata(ctx context.Context, path string, w io.Writer) (int, error) {
	c, err := config.Load(path)
	if err != nil {
		return exitError, err
	}
	idp, err := c.Metadata(ctx)
	if err != nil {
		log.Printf("%v. So AuthnRequestsSigned only follows sign_requests, not what the IdP wants", err)
	}
	o, err := options(c, idp)
	if err != nil {
		return exitError, err
	}
	b, err := o.MetadataXML()
	if err != nil {
		return exitError, err
	}
	if _, err := fmt.Fprintf(w, "%s\n", b); err != nil {
		return exitError, err
	}
	log.Printf("key of the SP in %s", c.KeyFile)
	return exitOK, nil
}

// serve runs until ctx is done, and then writes the report that is open, if any.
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
	o, err := options(c, idp)
	if err != nil {
		return exitError, err
	}
	s, err := sp.New(o)
	if err != nil {
		return exitError, err
	}
	reports := run.NewReports(c.RunsDir, suite.Settings{Declarations: c.Declarations, Tolerance: c.Allowance}, s, idp.EntityID, time.Now)

	save := func(rep *suite.Report) ([]string, error) { return write(c.ReportDir, rep) }

	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return exitError, err
	}
	srv := &http.Server{Handler: server.New(reports, s, c.Base, c.Listen, save), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx }} // Shutdown waits for the streams of the pages, and this ends them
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
	r, open := reports.Current()
	if !open { // an empty report would replace the last one
		if serveErr != nil {
			return exitError, serveErr
		}
		log.Print("no report was open, so none was written")
		return exitOK, nil
	}
	rep := r.Report()
	paths, err := save(rep)
	if err := errors.Join(serveErr, err); err != nil {
		return exitError, err
	}
	log.Printf("report in %s: %d not met, %d depart from a recommendation, %d not judged", strings.Join(paths, " and "),
		rep.Summary[suite.NotMet], rep.Summary[suite.Departs], rep.Summary[suite.NotJudged])
	log.Printf("to go on with it, start the suite again and continue %s", r.ID())
	if rep.HasNotMet {
		return exitNotMet, nil
	}
	return exitOK, nil
}

// write saves the report as HTML and JSON, and returns the paths. It holds personal data of the test users, so only the owner can read it.
func write(dir string, rep *suite.Report) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	paths := []string{filepath.Join(dir, "report.html"), filepath.Join(dir, "report.json")}
	f, err := os.OpenFile(paths[0], os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // directory of the operator
	if err != nil {
		return nil, err
	}
	if err := errors.Join(server.WriteReport(f, rep), f.Close()); err != nil {
		return nil, fmt.Errorf("report.html: %w", err)
	}
	return paths, os.WriteFile(paths[1], b, 0o600)
}
