package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberstrike/cyberstrike/internal/oob"
)

var oobCmd = &cobra.Command{Use: "oob", Short: "Out-of-band encrypted chunk transfer (zero-knowledge data plane)"}

var oobServeFlags struct {
	listen, adminToken, dataDir string
}
var oobServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run a token-gated zero-knowledge OOB chunk hub (lab/edge data plane)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(oobServeFlags.listen) == "" {
			return errors.New("--listen is required")
		}
		hub := oob.NewHub()
		if strings.TrimSpace(oobServeFlags.dataDir) != "" {
			var err error
			hub, err = oob.OpenHub(oobServeFlags.dataDir, oob.DefaultHubOptions())
			if err != nil {
				return err
			}
		}
		mux := http.NewServeMux()
		mux.Handle("/oob/", hub)
		mux.HandleFunc("/admin/offer", hub.AdminOfferHandler(oobServeFlags.adminToken))
		srv := &http.Server{Addr: oobServeFlags.listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		}()
		if strings.TrimSpace(oobServeFlags.dataDir) != "" {
			fmt.Printf("oob hub listening on %s (persistent dir %s)\n", oobServeFlags.listen, oobServeFlags.dataDir)
		} else {
			fmt.Printf("oob hub listening on %s\n", oobServeFlags.listen)
		}
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	},
}

var oobOfferFlags struct {
	hub, adminToken, out, keyOut, baseURL string
	chunkCount, ttlSeconds                int
}
var oobOfferCmd = &cobra.Command{
	Use:   "offer",
	Short: "Request an OOB offer and generate a local transfer key",
	RunE: func(cmd *cobra.Command, args []string) error {
		if oobOfferFlags.hub == "" || oobOfferFlags.adminToken == "" || oobOfferFlags.chunkCount <= 0 {
			return errors.New("--hub, --admin-token and --chunk-count are required")
		}
		body, _ := json.Marshal(map[string]any{"chunk_count": oobOfferFlags.chunkCount, "ttl_seconds": oobOfferFlags.ttlSeconds, "base_url": oobOfferFlags.baseURL})
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(oobOfferFlags.hub, "/")+"/admin/offer", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+oobOfferFlags.adminToken)
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("oob offer status %d: %s", resp.StatusCode, data)
		}
		var offer oob.Offer
		if err := json.NewDecoder(resp.Body).Decode(&offer); err != nil {
			return err
		}
		key, err := oob.NewTransferKey()
		if err != nil {
			return err
		}
		offerJSON, _ := json.MarshalIndent(offer, "", "  ")
		out := oobOfferFlags.out
		if out == "" {
			out = "oob-offer.json"
		}
		keyOut := oobOfferFlags.keyOut
		if keyOut == "" {
			keyOut = out + ".key"
		}
		if err := os.WriteFile(out, offerJSON, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(keyOut, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Printf("oob offer %s chunks=%d endpoint=%s\n  offer: %s\n  key:   %s (send only over encrypted C2 control channel)\n",
			offer.TransferID, offer.ChunkCount, offer.Endpoint, out, keyOut)
		return nil
	},
}

func loadOOBMaterial(offerPath, keyPath string) (oob.Offer, []byte, error) {
	var offer oob.Offer
	raw, err := os.ReadFile(offerPath)
	if err != nil {
		return offer, nil, err
	}
	if err := json.Unmarshal(raw, &offer); err != nil {
		return offer, nil, err
	}
	keyRaw, err := os.ReadFile(keyPath)
	if err != nil {
		return offer, nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(keyRaw)))
	if err != nil || len(key) != 32 {
		return offer, nil, errors.New("oob key must be 64 hex chars (32 bytes)")
	}
	return offer, key, nil
}

var oobPutFlags struct{ offer, key, file string }
var oobPutCmd = &cobra.Command{
	Use:   "put",
	Short: "Encrypt a local file client-side and upload opaque chunks to an OOB hub",
	RunE: func(cmd *cobra.Command, args []string) error {
		if oobPutFlags.offer == "" || oobPutFlags.key == "" || oobPutFlags.file == "" {
			return errors.New("--offer, --key and --file are required")
		}
		offer, key, err := loadOOBMaterial(oobPutFlags.offer, oobPutFlags.key)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(oobPutFlags.file)
		if err != nil {
			return err
		}
		res, err := oob.Upload(context.Background(), &http.Client{Timeout: 60 * time.Second}, offer, key, data)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
		if res.Blocked {
			return fmt.Errorf("oob egress blocked (%s); completed chunks=%v can fall back via SACK", res.Error, res.Completed)
		}
		return nil
	},
}

var oobGetFlags struct{ offer, key, out string }
var oobGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Pull encrypted chunks from an OOB hub, decrypt/authenticate locally, then burn remote chunks",
	RunE: func(cmd *cobra.Command, args []string) error {
		if oobGetFlags.offer == "" || oobGetFlags.key == "" || oobGetFlags.out == "" {
			return errors.New("--offer, --key and --out are required")
		}
		offer, key, err := loadOOBMaterial(oobGetFlags.offer, oobGetFlags.key)
		if err != nil {
			return err
		}
		ctx := context.Background()
		client := &http.Client{Timeout: 60 * time.Second}
		data, err := oob.Fetch(ctx, client, offer, key, offer.ChunkCount)
		if err != nil {
			return err
		}
		if err := os.WriteFile(oobGetFlags.out, data, 0o600); err != nil {
			return err
		}
		req, _ := http.NewRequest(http.MethodDelete, offer.Endpoint, nil)
		req.Header.Set("Authorization", "Bearer "+offer.Token)
		resp, delErr := client.Do(req)
		if delErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
		}
		fmt.Printf("oob fetched %d bytes to %s; remote burn=%v\n", len(data), oobGetFlags.out, delErr == nil && resp != nil && resp.StatusCode == http.StatusNoContent)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(oobCmd)
	oobCmd.AddCommand(oobServeCmd, oobOfferCmd, oobPutCmd, oobGetCmd)
	oobServeCmd.Flags().StringVar(&oobServeFlags.listen, "listen", "127.0.0.1:9000", "listen address")
	oobServeCmd.Flags().StringVar(&oobServeFlags.adminToken, "admin-token", "", "admin bearer token for POST /admin/offer")
	oobServeCmd.Flags().StringVar(&oobServeFlags.dataDir, "data-dir", "", "optional persistent hub directory (offers/chunks survive restart)")
	oobOfferCmd.Flags().StringVar(&oobOfferFlags.hub, "hub", "", "hub base URL")
	oobOfferCmd.Flags().StringVar(&oobOfferFlags.adminToken, "admin-token", "", "hub admin token")
	oobOfferCmd.Flags().StringVar(&oobOfferFlags.baseURL, "base-url", "", "public hub base URL returned inside the offer")
	oobOfferCmd.Flags().StringVar(&oobOfferFlags.out, "out", "oob-offer.json", "offer JSON output")
	oobOfferCmd.Flags().StringVar(&oobOfferFlags.keyOut, "key-out", "", "transfer key hex output (default <out>.key)")
	oobOfferCmd.Flags().IntVar(&oobOfferFlags.chunkCount, "chunk-count", 0, "number of OOB chunks")
	oobOfferCmd.Flags().IntVar(&oobOfferFlags.ttlSeconds, "ttl-seconds", 1800, "offer lifetime seconds")
	oobPutCmd.Flags().StringVar(&oobPutFlags.offer, "offer", "", "offer JSON file")
	oobPutCmd.Flags().StringVar(&oobPutFlags.key, "key", "", "transfer key hex file")
	oobPutCmd.Flags().StringVar(&oobPutFlags.file, "file", "", "plaintext file to encrypt/upload")
	oobGetCmd.Flags().StringVar(&oobGetFlags.offer, "offer", "", "offer JSON file")
	oobGetCmd.Flags().StringVar(&oobGetFlags.key, "key", "", "transfer key hex file")
	oobGetCmd.Flags().StringVar(&oobGetFlags.out, "out", "", "decrypted output file")
}
