package server

import (
	"fmt"
	"net/http"
	"time"
)

// heartbeat tells the page that the connection is alive. The script of the pages gives up after two and a half.
const heartbeat = 15 * time.Second

// version of what the pages show. It is another one if the suite starts again.
func (h *server) version() (string, <-chan struct{}) {
	n, next := h.reports.Changes()
	return fmt.Sprintf("%s-%d", h.boot, n), next
}

// events sends the version when it changes, and as a heartbeat. The page then asks for its content again.
func (h *server) events(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	c := http.NewResponseController(w)
	_ = c.SetReadDeadline(time.Time{}) // ReadTimeout would end the context of the request
	beat := time.NewTicker(heartbeat)
	defer beat.Stop()
	for {
		version, next := h.version()
		_ = c.SetWriteDeadline(time.Now().Add(heartbeat)) // instead of WriteTimeout, which counts from the request
		if _, err := fmt.Fprintf(w, "data: %s\n\n", version); err != nil {
			return
		}
		if err := c.Flush(); err != nil {
			return
		}
		select {
		case <-next:
		case <-beat.C:
		case <-r.Context().Done():
			return
		}
	}
}
