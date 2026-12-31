// Command mamochi-hub runs the central Mamochi service: device linking and
// the Telegram bot, the collective threat feed, public statistics and the
// threat map website.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hernalfelix/mamochi/internal/geo"
	"github.com/hernalfelix/mamochi/internal/hub"
	"github.com/hernalfelix/mamochi/internal/intel"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:7314", "listen address")
	data := flag.String("data", "hub.json", "state file")
	threshold := flag.Int("threshold", 3, "distinct devices needed to publish a malicious hash")
	swarm := flag.Int("swarm", 5, "distinct devices that make a new hash a possible swarm")
	tokenEnv := flag.String("token-env", "MAMOCHI_BOT_TOKEN", "environment variable holding the Telegram bot token")
	site := flag.String("site", "", "public URL of the threat map, linked from the bot")
	downloads := flag.String("downloads", "", "folder of agent builds to serve at /download/")
	intelDir := flag.String("intel-dir", "", "folder that caches threat intel downloads (empty disables intel)")
	signalsDir := flag.String("signals-dir", "", "folder for the AI brain queue and keys (default: next to -data)")
	cf := flag.Bool("cloudflare", false, "trust Cloudflare's CF-IPCountry header for device countries")
	flag.Parse()

	store, err := hub.Open(*data)
	if err != nil {
		log.Fatal(err)
	}
	store.Hashes.Threshold, store.Hashes.SwarmDevices = *threshold, *swarm
	srv := &hub.Server{Store: store, TrustCountryHeader: *cf, Downloads: *downloads}
	sigDir := *signalsDir
	if sigDir == "" {
		sigDir = filepath.Join(filepath.Dir(*data), "signals")
	}
	if srv.Signals, err = hub.OpenSignals(sigDir); err != nil {
		log.Fatalf("signals: %v", err)
	}

	stop := make(chan struct{})
	if *intelDir != "" {
		m := intel.NewManager(*intelDir, intel.DefaultSources())
		m.Geo = &geo.DB{}
		m.LoadCache()
		srv.Intel = m
		go m.Geo.Keep(*intelDir, m.HTTP, stop, m.Rebuild)
		go m.Run(stop)
	}
	if token := os.Getenv(*tokenEnv); token != "" {
		bot, err := hub.NewBot(token, store)
		if err != nil {
			log.Fatalf("telegram bot: %v", err)
		}
		bot.Site = *site
		bot.Lookup = srv.Lookup
		bot.Signals = srv.Signals
		srv.Bot = bot
		go bot.Poll(stop)
		log.Printf("telegram bot @%s ready", bot.Username)
	} else {
		log.Printf("no %s set; running without the Telegram bot", *tokenEnv)
	}
	go store.SaveLoop(stop)
	go srv.Signals.SaveLoop(stop)

	hs := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		close(stop)
		_ = store.Save()
		_ = srv.Signals.Save()
		_ = hs.Close()
	}()
	log.Printf("mamochi-hub listening on %s", *addr)
	if err := hs.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
}
