// Command mamochi-hub runs a collective hub: it accepts signed sightings
// from Mamochis and publishes the shared feed.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:7314", "listen address")
	data := flag.String("data", "hub.json", "file that stores reports")
	threshold := flag.Int("threshold", 3, "distinct devices needed to publish a malicious hash")
	swarm := flag.Int("swarm", 5, "distinct devices that make a new hash a possible swarm")
	flag.Parse()

	h := collective.NewHub(*data)
	h.Threshold, h.SwarmDevices = *threshold, *swarm
	srv := &http.Server{Addr: *addr, Handler: h.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	log.Printf("mamochi-hub listening on %s (threshold %d, swarm %d)", *addr, h.Threshold, h.SwarmDevices)
	log.Fatal(srv.ListenAndServe())
}
