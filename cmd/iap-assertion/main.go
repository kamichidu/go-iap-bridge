// Command iap-assertion serves the verification endpoint: it returns the IAP
// signed assertion that IAP attached to each request. Deploy it as its own
// IAP-protected service whose ingress is restricted to IAP.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/kamichidu/go-iap-bridge/assertion"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           assertion.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
