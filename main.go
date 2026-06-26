package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ── Constants ───────────────────────────────────────────────────────────────

const (
	clientID          = "b1a00492-073a-47ea-816f-4c329264a828"
	scope             = "openid profile email offline_access grok-cli:access api:access"
	authEndpoint      = "https://auth.x.ai/oauth2/authorize"
	tokenURL          = "https://auth.x.ai/oauth2/token"
	deviceCodeURL     = "https://auth.x.ai/oauth2/device/code"
	redirectURI       = "http://127.0.0.1:56121/callback"
	upstreamHost      = "cli-chat-proxy.grok.com"
	clientName        = "composer-proxy"
	clientVer         = "0.2.16"
	devicePollInterval = 5 * time.Second
)

// ── Types ───────────────────────────────────────────────────────────────────

type AuthStore struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"` // unix seconds
	Email        string `json:"email,omitempty"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

// ── Global State ────────────────────────────────────────────────────────────

var (
	authMu     sync.RWMutex
	store      *AuthStore
	authPath   string
	refreshMu  sync.Mutex // prevents concurrent refresh
)

// ── Auth File I/O ───────────────────────────────────────────────────────────

func defaultAuthPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".composer-proxy", "auth.json")
}

func loadAuth() error {
	data, err := os.ReadFile(authPath)
	if err != nil {
		return err
	}
	var s AuthStore
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s.AccessToken == "" {
		return fmt.Errorf("empty access token")
	}
	authMu.Lock()
	store = &s
	authMu.Unlock()
	return nil
}

func saveAuth(s *AuthStore) error {
	dir := filepath.Dir(authPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Atomic write
	tmp := authPath + ".tmp"
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, authPath); err != nil {
		return err
	}
	authMu.Lock()
	store = s
	authMu.Unlock()
	return nil
}

// ── PKCE Utilities ──────────────────────────────────────────────────────────

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func base64URL(b []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(b), "=")
}

func generateCodeVerifier() (string, error) {
	b, err := randBytes(96)
	if err != nil {
		return "", err
	}
	return base64URL(b), nil
}

func generateCodeChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64URL(h[:])
}

func randomHex(n int) (string, error) {
	b, err := randBytes(n)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}

// ── OAuth Login ─────────────────────────────────────────────────────────────

func openBrowser(url string) {
	switch runtime.GOOS {
	case "darwin":
		exec.Command("open", url).Start()
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		exec.Command("xdg-open", url).Start()
	}
}

func runLogin() error {
	codeVerifier, err := generateCodeVerifier()
	if err != nil {
		return fmt.Errorf("pkce: %w", err)
	}
	codeChallenge := generateCodeChallenge(codeVerifier)
	state, err := randomHex(32)
	if err != nil {
		return err
	}
	nonce, err := randomHex(16)
	if err != nil {
		return err
	}

	// Build authorize URL
	authURL := fmt.Sprintf(
		"%s?response_type=code&client_id=%s&redirect_uri=%s&scope=%s&code_challenge=%s&code_challenge_method=S256&state=%s&nonce=%s&plan=generic&referrer=cli-proxy-api",
		authEndpoint, clientID, url.QueryEscape(redirectURI), url.QueryEscape(scope),
		codeChallenge, state, nonce,
	)

	// Start callback server
	type result struct {
		code  string
		state string
		err   error
	}
	done := make(chan result, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errStr := q.Get("error"); errStr != "" {
			done <- result{err: fmt.Errorf("%s: %s", errStr, q.Get("error_description"))}
			http.Error(w, "Login failed: "+errStr, http.StatusBadRequest)
			return
		}
		code := q.Get("code")
		if code == "" {
			done <- result{err: fmt.Errorf("no authorization code received")}
			http.Error(w, "No code received", http.StatusBadRequest)
			return
		}
		done <- result{code: code, state: q.Get("state")}
		fmt.Fprint(w, "<html><body><h3>Login successful!</h3><p>You may close this window.</p></body></html>")
	})

	ln, err := net.Listen("tcp", "127.0.0.1:56121")
	if err != nil {
		return fmt.Errorf("cannot bind callback port: %w", err)
	}
	server := &http.Server{Handler: mux}
	go server.Serve(ln)
	defer server.Close()

	// Open browser
	fmt.Printf("Opening browser for xAI login...\n\n")
	fmt.Printf("If the browser does not open, visit:\n%s\n\n", authURL)
	time.Sleep(500 * time.Millisecond)
	openBrowser(authURL)

	// Wait for callback with timeout
	fmt.Print("Waiting for authorization... ")
	select {
	case r := <-done:
		if r.err != nil {
			return fmt.Errorf("\nauthorization failed: %w", r.err)
		}
		if r.state != state {
			return fmt.Errorf("\nstate mismatch: possible CSRF attack")
		}
		fmt.Println("OK")

		// Exchange code for tokens
		fmt.Print("Exchanging code for tokens... ")
		tokens, err := exchangeCode(r.code, codeVerifier)
		if err != nil {
			return fmt.Errorf("\nexchange failed: %w", err)
		}

		store := &AuthStore{
			AccessToken:  tokens.AccessToken,
			RefreshToken: tokens.RefreshToken,
			ExpiresAt:    time.Now().Unix() + int64(tokens.ExpiresIn),
		}

		if err := saveAuth(store); err != nil {
			return fmt.Errorf("save auth: %w", err)
		}
		fmt.Println("OK")
		return nil

	case <-time.After(5 * time.Minute):
		return fmt.Errorf("\ntimeout waiting for authorization")
	}
}

func exchangeCode(code, codeVerifier string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}

	resp, err := http.PostForm(tokenURL, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var tr TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return nil, fmt.Errorf("parse token response: %w", err)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("empty access token in response")
	}
	return &tr, nil
}

// ── Device Code (Headless) Login ─────────────────────────────────────────────

type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func runDeviceLogin() error {
	fmt.Println("=== Headless Device Code Login ===")

	// Step 1: Request device code
	fmt.Print("Requesting device code... ")
	form := url.Values{
		"client_id": {clientID},
		"scope":     {scope},
	}
	resp, err := http.PostForm(deviceCodeURL, form)
	if err != nil {
		return fmt.Errorf("\ndevice code request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("\ndevice code HTTP %d: %s", resp.StatusCode, string(body))
	}

	var dcr DeviceCodeResponse
	if err := json.NewDecoder(resp.Body).Decode(&dcr); err != nil {
		return fmt.Errorf("\nparse device code: %w", err)
	}
	fmt.Println("OK")

	// Step 2: Show instructions
	fmt.Println()
	fmt.Println("┌─────────────────────────────────────────────┐")
	fmt.Println("│  On another device, open:                   │")
	fmt.Printf("│  %-44s│\n", dcr.VerificationURI)
	fmt.Println("│                                             │")
	fmt.Println("│  Then enter this code:                      │")
	fmt.Printf("│         %-35s│\n", dcr.UserCode)
	fmt.Println("└─────────────────────────────────────────────┘")
	fmt.Println()

	if dcr.VerificationURIComplete != "" {
		fmt.Printf("Or visit directly: %s\n\n", dcr.VerificationURIComplete)
	}

	interval := dcr.Interval
	if interval < 5 {
		interval = 5
	}

	// Step 3: Poll for token
	fmt.Printf("Polling for authorization (every %ds, timeout %ds)...\n", interval, dcr.ExpiresIn)
	deadline := time.Now().Add(time.Duration(dcr.ExpiresIn) * time.Second)

	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("\ntimed out waiting for authorization")
		}

		time.Sleep(time.Duration(interval) * time.Second)

		tokens, err := pollDeviceToken(dcr.DeviceCode)
		if err == nil {
			store := &AuthStore{
				AccessToken:  tokens.AccessToken,
				RefreshToken: tokens.RefreshToken,
				ExpiresAt:    time.Now().Unix() + int64(tokens.ExpiresIn),
			}
			if err := saveAuth(store); err != nil {
				return fmt.Errorf("save auth: %w", err)
			}
			fmt.Println("\nOK — logged in successfully!")
			return nil
		}

		switch {
		case strings.Contains(err.Error(), "authorization_pending"):
			fmt.Print(".")
		case strings.Contains(err.Error(), "slow_down"):
			interval += 5
			fmt.Print(".")
		default:
			return fmt.Errorf("\nauthorization failed: %w", err)
		}
	}
}

func pollDeviceToken(deviceCode string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id":   {clientID},
		"device_code": {deviceCode},
	}
	resp, err := http.PostForm(tokenURL, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == http.StatusOK {
		var tr TokenResponse
		if err := json.Unmarshal(body, &tr); err != nil {
			return nil, fmt.Errorf("parse token: %w", err)
		}
		if tr.AccessToken == "" {
			return nil, fmt.Errorf("empty access token")
		}
		return &tr, nil
	}

	var errResp struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Error != "" {
		return nil, fmt.Errorf("%s: %s", errResp.Error, errResp.ErrorDescription)
	}
	return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
}

// ── Token Refresh ───────────────────────────────────────────────────────────

func refreshToken() error {
	refreshMu.Lock()
	defer refreshMu.Unlock()

	authMu.RLock()
	s := store
	authMu.RUnlock()

	if s == nil || s.RefreshToken == "" {
		return fmt.Errorf("no refresh token available")
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {s.RefreshToken},
	}

	resp, err := http.PostForm(tokenURL, form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	var tr TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return err
	}

	updated := *s
	updated.AccessToken = tr.AccessToken
	if tr.RefreshToken != "" {
		updated.RefreshToken = tr.RefreshToken
	}
	updated.ExpiresAt = time.Now().Unix() + int64(tr.ExpiresIn)

	if err := saveAuth(&updated); err != nil {
		return err
	}
	log.Printf("[auth] token refreshed, expires in %ds", tr.ExpiresIn)
	return nil
}

func ensureFreshToken() {
	authMu.RLock()
	s := store
	authMu.RUnlock()

	if s == nil {
		return
	}

	// Refresh if expiring within 5 minutes
	if time.Now().Unix()+300 >= s.ExpiresAt {
		if err := refreshToken(); err != nil {
			log.Printf("[auth] refresh warning: %v", err)
		}
	}
}

// ── Proxy Handler ───────────────────────────────────────────────────────────

func getToken() string {
	authMu.RLock()
	defer authMu.RUnlock()
	if store != nil {
		return store.AccessToken
	}
	return ""
}

func proxyHandler() http.Handler {
	upstream, _ := url.Parse("https://" + upstreamHost)

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = upstream.Scheme
			req.URL.Host = upstream.Host
			req.Host = upstream.Host

			// Auth
			if token := getToken(); token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}

			// CLI proxy headers
			req.Header.Set("x-grok-client-identifier", clientName)
			req.Header.Set("x-grok-client-version", clientVer)
			req.Header.Set("x-xai-token-auth", "xai-grok-cli")

			// Strip client's Authorization to prevent conflicts
			req.Header.Del("X-Forwarded-For")
			req.Header.Del("X-Real-Ip")
		},

		Transport: &http.Transport{
			MaxIdleConns:        10,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  false,
		},

		// Handle auth errors
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[proxy] error: %v", err)
			http.Error(w, `{"error":"upstream error"}`, http.StatusBadGateway)
		},
	}

	return proxy
}

// ── Usage / Billing ──────────────────────────────────────────────────────────

// Billing response from cli-chat-proxy.grok.com/v1/billing.
// Two known formats — wrapped under "config" or flat with top-level "usage"/"billingCycle".
// All monetary values are in cents (val=99900 means $999.00).
type BillingVal struct {
	Val int64 `json:"val"`
}

type BillingConfig struct {
	MonthlyLimit       *BillingVal `json:"monthlyLimit"`
	Used               *BillingVal `json:"used"`
	OnDemandCap        *BillingVal `json:"onDemandCap"`
	BillingPeriodStart string      `json:"billingPeriodStart"`
	BillingPeriodEnd   string      `json:"billingPeriodEnd"`
}

type BillingResponse struct {
	// Format 1: flat
	BillingCycle *struct {
		BillingPeriodStart string `json:"billingPeriodStart"`
		BillingPeriodEnd   string `json:"billingPeriodEnd"`
	} `json:"billingCycle,omitempty"`
	MonthlyLimit    *BillingVal `json:"monthlyLimit,omitempty"`
	Usage           *struct {
		TotalUsed *BillingVal `json:"totalUsed"`
	} `json:"usage,omitempty"`
	// Format 2: wrapped under "config"
	Config *BillingConfig `json:"config,omitempty"`
}

type UsageSummary struct {
	UsedUnits    int64  `json:"used_units"`
	LimitUnits   int64  `json:"limit_units"`
	UsedPercent  int    `json:"used_percent"`
	UsedDisplay  string `json:"used_display"`
	LimitDisplay string `json:"limit_display"`
	PeriodStart  string `json:"period_start"`
	PeriodEnd    string `json:"period_end"`
}

func fetchUsage() (*UsageSummary, error) {
	token := getToken()
	if token == "" {
		return nil, fmt.Errorf("not authenticated")
	}

	req, _ := http.NewRequest("GET", "https://"+upstreamHost+"/v1/billing", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-grok-client-identifier", clientName)
	req.Header.Set("x-grok-client-version", clientVer)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch billing: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		log.Printf("[billing] upstream returned %d: %s", resp.StatusCode, string(body))
		return nil, fmt.Errorf("billing HTTP %d", resp.StatusCode)
	}

	var br BillingResponse
	if err := json.NewDecoder(resp.Body).Decode(&br); err != nil {
		return nil, fmt.Errorf("parse billing: %w", err)
	}

	us := &UsageSummary{}

	// Format 1: wrapped under "config" (current production format)
	if br.Config != nil {
		if br.Config.MonthlyLimit != nil {
			us.LimitUnits = br.Config.MonthlyLimit.Val
		}
		if br.Config.Used != nil {
			us.UsedUnits = br.Config.Used.Val
		}
		us.PeriodStart = br.Config.BillingPeriodStart
		us.PeriodEnd = br.Config.BillingPeriodEnd
	} else {
		// Format 2: flat (legacy / older format)
		if br.MonthlyLimit != nil {
			us.LimitUnits = br.MonthlyLimit.Val
		}
		if br.Usage != nil && br.Usage.TotalUsed != nil {
			us.UsedUnits = br.Usage.TotalUsed.Val
		}
		if br.BillingCycle != nil {
			us.PeriodStart = br.BillingCycle.BillingPeriodStart
			us.PeriodEnd = br.BillingCycle.BillingPeriodEnd
		}
	}

	if us.LimitUnits > 0 {
		us.UsedPercent = int(float64(us.UsedUnits) / float64(us.LimitUnits) * 100)
	}
	us.UsedDisplay = formatCents(us.UsedUnits)
	us.LimitDisplay = formatCents(us.LimitUnits)

	return us, nil
}

func formatCents(cents int64) string {
	if cents >= 100 {
		return fmt.Sprintf("$%.2f", float64(cents)/100)
	}
	return fmt.Sprintf("%d¢", cents)
}

func usageHandler(w http.ResponseWriter, r *http.Request) {
	ensureFreshToken()
	w.Header().Set("Content-Type", "application/json")
	us, err := fetchUsage()
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(us)
}

// ── Middleware ───────────────────────────────────────────────────────────────

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func authCheckMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ensure token is fresh before forwarding
		ensureFreshToken()

		if getToken() == "" {
			http.Error(w, `{"error":"not authenticated, run --login first"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ── Main ────────────────────────────────────────────────────────────────────

func main() {
	port := flag.Int("port", 8080, "listening port")
	host := flag.String("host", "127.0.0.1", "listening host")
	doLogin := flag.Bool("login", false, "perform OAuth PKCE login (opens browser)")
	doDeviceLogin := flag.Bool("login-device", false, "perform headless device-code login (no browser)")
	doRefresh := flag.Bool("refresh", false, "refresh access token")
	flag.StringVar(&authPath, "auth-path", "", "path to auth.json (default ~/.composer-proxy/auth.json)")
	flag.Parse()

	if authPath == "" {
		authPath = defaultAuthPath()
	}

	// Handle --login
	if *doLogin {
		if err := runLogin(); err != nil {
			log.Fatalf("Login failed: %v", err)
		}
		fmt.Println("\nLogin successful! Token saved to", authPath)
		return
	}

	// Handle --login-device
	if *doDeviceLogin {
		if err := runDeviceLogin(); err != nil {
			log.Fatalf("Device login failed: %v", err)
		}
		fmt.Println("Token saved to", authPath)
		return
	}

	// Handle --refresh
	if *doRefresh {
		if err := loadAuth(); err != nil {
			log.Fatalf("Failed to load auth: %v (run --login first)", err)
		}
		if err := refreshToken(); err != nil {
			log.Fatalf("Refresh failed: %v", err)
		}
		fmt.Println("Token refreshed successfully.")
		return
	}

	// Load existing auth
	if err := loadAuth(); err != nil {
		log.Printf("Warning: no valid auth found (%v)", err)
		log.Println("Run with --login to authenticate.")
	}

	// Build handler chain
	proxy := proxyHandler()
	handler := corsMiddleware(authCheckMiddleware(proxy))

	// Health endpoint (no auth needed)
	mux := http.NewServeMux()
	// Usage endpoint
	usageWithCORS := corsMiddleware(http.HandlerFunc(usageHandler))
	mux.Handle("/usage", usageWithCORS)

	// Health endpoint (no auth needed)
	mux.Handle("/health", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMu.RLock()
		authed := store != nil && store.AccessToken != ""
		authMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		if authed {
			fmt.Fprint(w, `{"status":"ok","provider":"xai","models":["grok-composer-2.5-fast","grok-build"]}`)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"status":"unauthenticated","hint":"run --login first"}`)
		}
	}))
	mux.Handle("/", handler)

	server := &http.Server{
		Addr:    fmt.Sprintf("%s:%d", *host, *port),
		Handler: mux,
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("\nShutting down...")
		server.Close()
	}()

	addr := fmt.Sprintf("http://%s:%d", *host, *port)
	log.Printf("Composer Proxy starting on %s", addr)
	log.Printf("Upstream: https://%s", upstreamHost)
	log.Printf("Models: grok-composer-2.5-fast, grok-build")
	log.Printf("")
	log.Printf("Configure your client:")
	log.Printf("  base_url: %s/v1", addr)
	log.Printf("  api_key:  not required (handled by OAuth)")
	log.Printf("")

	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}
