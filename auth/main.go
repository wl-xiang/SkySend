// Command skysend-auth is the login gate in front of SkySend.
//
// It is deliberately small: one preset account (created on the first start), a
// SQLite database for sessions, a session cookie, and the two endpoints Caddy's
// forward_auth needs. Share links keep working without a session; every app page
// and every write API is checked here, so client-side navigation inside the SPA
// cannot get around the login.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type config struct {
	addr          string
	dbPath        string
	adminUser     string
	adminPassword string
	sessionHours  int
	rememberDays  int
	cookieName    string
	cookieSecure  bool
}

type app struct {
	cfg       config
	db        *sql.DB
	loginTmpl *template.Template
	dummyHash []byte
	limiter   *failLimiter
}

type loginData struct {
	Next         string
	Username     string
	Error        string
	RememberDays int
}

// ── Login page ─────────────────────────────────────────

const loginPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Sign in · SkySend</title>
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--fg:#18181b;--muted:#71717a;--border:#e4e4e7;--accent:#ff5f5a;--accent-fg:#fff;--error-bg:#fef2f2;--error-fg:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#09090b;--card:#18181b;--fg:#fafafa;--muted:#a1a1aa;--border:#27272a;--error-bg:#2a1215;--error-fg:#fca5a5}}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
.card{width:100%;max-width:380px;background:var(--card);border:1px solid var(--border);border-radius:18px;padding:32px;box-shadow:0 20px 50px -30px rgba(0,0,0,.45)}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:24px;font-weight:650;letter-spacing:-.02em}
.brand span{width:26px;height:26px;border-radius:8px;background:var(--accent);display:inline-block}
h1{margin:0 0 6px;font-size:24px;letter-spacing:-.03em}
.sub{margin:0 0 22px;color:var(--muted)}
.error{margin:0 0 16px;padding:10px 12px;border-radius:10px;background:var(--error-bg);color:var(--error-fg);font-size:14px}
label{display:block;margin-bottom:14px;font-size:13px;font-weight:550}
input[type=text],input[type=password]{width:100%;margin-top:6px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:transparent;color:inherit;font:inherit;outline:none}
input[type=text]:focus,input[type=password]:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(255,95,90,.18)}
.remember{display:flex;align-items:center;gap:8px;font-weight:400;color:var(--muted);margin:2px 0 20px}
.remember input{width:16px;height:16px;accent-color:var(--accent)}
button{width:100%;padding:11px 14px;border:0;border-radius:10px;background:var(--accent);color:var(--accent-fg);font:inherit;font-weight:600;cursor:pointer}
button:hover{filter:brightness(.95)}
.foot{margin:18px 0 0;text-align:center;color:var(--muted);font-size:12px}
</style>
</head>
<body>
<main class="card">
<div class="brand"><span></span>SkySend</div>
<h1>Sign in</h1>
<p class="sub">This instance is private. Sign in to share files and notes.</p>
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}">
<label>Username<input type="text" name="username" value="{{.Username}}" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<label class="remember"><input type="checkbox" name="remember" value="1"> Keep me signed in for {{.RememberDays}} days</label>
<button type="submit">Sign in</button>
</form>
<p class="foot">Share links remain accessible without signing in.</p>
</main>
</body>
</html>`

// ── Startup ────────────────────────────────────────────

func main() {
	cfg := loadConfig()

	db, err := openDB(cfg.dbPath)
	if err != nil {
		log.Fatalf("[auth] open database: %v", err)
	}
	defer db.Close()

	if err := ensureAdmin(db, cfg.adminUser, cfg.adminPassword); err != nil {
		log.Fatalf("[auth] create initial account: %v", err)
	}

	// A real hash keeps the failure time for an unknown user close to the one
	// for a wrong password.
	dummyHash, err := bcrypt.GenerateFromPassword([]byte("skysend-auth-dummy"), 12)
	if err != nil {
		log.Fatalf("[auth] prepare password hash: %v", err)
	}

	a := &app{
		cfg:       cfg,
		db:        db,
		loginTmpl: template.Must(template.New("login").Parse(loginPage)),
		dummyHash: dummyHash,
		limiter:   newFailLimiter(10, 15*time.Minute),
	}

	_, _ = db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	go a.cleanupLoop()

	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           logRequests(newHandler(a)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("[auth] listening on %s, database %s", cfg.addr, cfg.dbPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[auth] serve: %v", err)
	}
}

func newHandler(a *app) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", a.handleLogin)
	mux.HandleFunc("/logout", a.handleLogout)
	mux.HandleFunc("/auth/check", a.handleCheck)
	mux.HandleFunc("/auth/status", a.handleStatus)
	mux.HandleFunc("/auth/me", a.handleMe)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	return mux
}

func loadConfig() config {
	cfg := config{
		addr:          env("AUTH_LISTEN", ":8080"),
		dbPath:        env("AUTH_DB", "/data/auth.db"),
		adminUser:     env("AUTH_ADMIN_USER", "admin"),
		adminPassword: env("AUTH_ADMIN_PASSWORD", "admin@1234"),
		sessionHours:  envInt("AUTH_SESSION_HOURS", 12),
		rememberDays:  envInt("AUTH_REMEMBER_DAYS", 30),
		cookieName:    env("AUTH_COOKIE_NAME", "skysend_session"),
		cookieSecure:  envBool("AUTH_COOKIE_SECURE", true),
	}
	if cfg.sessionHours < 1 {
		cfg.sessionHours = 12
	}
	if cfg.rememberDays < 1 {
		cfg.rememberDays = 30
	}
	return cfg
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v, err := strconv.Atoi(env(key, ""))
	if err != nil || v < 1 {
		return fallback
	}
	return v
}

func envBool(key string, fallback bool) bool {
	v, err := strconv.ParseBool(env(key, ""))
	if err != nil {
		return fallback
	}
	return v
}

// ── Database ───────────────────────────────────────────

func openDB(path string) (*sql.DB, error) {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// A single connection keeps the PRAGMAs and the writes of this small
	// service serialized, so SQLite never has to wait on itself.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	statements := []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA busy_timeout=5000`,
		`PRAGMA foreign_keys=ON`,
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			remember INTEGER NOT NULL DEFAULT 0,
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at)`,
	}
	for _, q := range statements {
		if _, err := db.Exec(q); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("%s: %w", strings.SplitN(q, "\n", 2)[0], err)
		}
	}
	return db, nil
}

func ensureAdmin(db *sql.DB, username, password string) error {
	var id int64
	err := db.QueryRow(`SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	_, err = db.Exec(
		`INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)`,
		username, string(hash), time.Now().Unix(),
	)
	if err != nil {
		return err
	}
	log.Printf("[auth] created the initial account %q", username)
	return nil
}

func (a *app) cleanupLoop() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	}
}

// ── Sessions ───────────────────────────────────────────

func newSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (a *app) lookupUser(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(a.cfg.cookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}

	var username string
	var expiresAt int64
	err = a.db.QueryRow(
		`SELECT u.username, s.expires_at
		   FROM sessions s
		   JOIN users u ON u.id = s.user_id
		  WHERE s.token_hash = ?`,
		tokenHash(cookie.Value),
	).Scan(&username, &expiresAt)
	if err != nil || time.Now().Unix() >= expiresAt {
		return "", false
	}
	return username, true
}

func (a *app) createSession(w http.ResponseWriter, r *http.Request, userID int64, remember bool) error {
	token, err := newSessionToken()
	if err != nil {
		return err
	}

	ttl := time.Duration(a.cfg.sessionHours) * time.Hour
	if remember {
		ttl = time.Duration(a.cfg.rememberDays) * 24 * time.Hour
	}
	expires := time.Now().Add(ttl)

	_, err = a.db.Exec(
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at, remember, ip, user_agent)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tokenHash(token), userID, time.Now().Unix(), expires.Unix(), boolInt(remember),
		clientIP(r), r.UserAgent(),
	)
	if err != nil {
		return err
	}

	cookie := &http.Cookie{
		Name:     a.cfg.cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.cfg.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	}
	// Without "remember" this stays a browser-session cookie; the database
	// still expires it after AUTH_SESSION_HOURS.
	if remember {
		cookie.Expires = expires
		cookie.MaxAge = int(ttl.Seconds())
	}
	http.SetCookie(w, cookie)
	return nil
}

func clearSessionCookie(w http.ResponseWriter, cfg config) {
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   cfg.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func clientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		if i := strings.IndexByte(forwarded, ','); i >= 0 {
			forwarded = forwarded[:i]
		}
		if ip := strings.TrimSpace(forwarded); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ── Login / logout ─────────────────────────────────────

func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	nextParam := r.URL.Query().Get("next")
	if r.Method == http.MethodPost {
		// A login form is tiny; refuse anything that is not.
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		_ = r.ParseForm()
		if posted := r.PostForm.Get("next"); posted != "" {
			nextParam = posted
		}
	}
	next := safeNext(nextParam)

	if _, ok := a.lookupUser(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.renderLogin(w, http.StatusOK, next, "", "")
	case http.MethodPost:
		a.handleLoginPost(w, r, next)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *app) handleLoginPost(w http.ResponseWriter, r *http.Request, next string) {
	if !sameOrigin(r) {
		a.renderLogin(w, http.StatusForbidden, next, "", "Cross-origin sign-in is not allowed.")
		return
	}
	if err := r.ParseForm(); err != nil {
		a.renderLogin(w, http.StatusBadRequest, next, "", "The form could not be read.")
		return
	}

	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	remember := r.PostForm.Get("remember") != ""
	key := clientIP(r)

	if a.limiter.blocked(key) {
		a.renderLogin(w, http.StatusTooManyRequests, next, username,
			"Too many failed attempts. Try again later.")
		return
	}
	if username == "" || password == "" {
		a.renderLogin(w, http.StatusBadRequest, next, username, "Enter your username and password.")
		return
	}

	var id int64
	var hash string
	err := a.db.QueryRow(`SELECT id, password_hash FROM users WHERE username = ?`, username).
		Scan(&id, &hash)
	if err != nil {
		// Run a real comparison anyway, so an unknown name and a wrong password
		// take the same time.
		_ = bcrypt.CompareHashAndPassword(a.dummyHash, []byte(password))
		a.limiter.fail(key)
		a.renderLogin(w, http.StatusUnauthorized, next, username, "Wrong username or password.")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		a.limiter.fail(key)
		a.renderLogin(w, http.StatusUnauthorized, next, username, "Wrong username or password.")
		return
	}

	a.limiter.reset(key)
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	if err := a.createSession(w, r, id, remember); err != nil {
		log.Printf("[auth] create session: %v", err)
		a.renderLogin(w, http.StatusInternalServerError, next, username, "Could not sign in. Try again.")
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *app) renderLogin(w http.ResponseWriter, status int, next, username, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	data := loginData{
		Next:         next,
		Username:     username,
		Error:        message,
		RememberDays: a.cfg.rememberDays,
	}
	if err := a.loginTmpl.Execute(w, data); err != nil {
		log.Printf("[auth] render login page: %v", err)
	}
}

func (a *app) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	if cookie, err := r.Cookie(a.cfg.cookieName); err == nil && cookie.Value != "" {
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, tokenHash(cookie.Value))
	}
	clearSessionCookie(w, a.cfg)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ── Endpoints for Caddy forward_auth and the SPA guard ─

// handleCheck is the forward_auth endpoint. On success Caddy continues to the
// app; on a 401 or 302 Caddy passes this response straight to the client.
func (a *app) handleCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	method := r.Header.Get("X-Forwarded-Method")
	if method == "" {
		method = http.MethodGet
	}
	uri := r.Header.Get("X-Forwarded-Uri")
	if uri == "" {
		uri = "/"
	}

	if isPublic(method, uri) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if username, ok := a.lookupUser(r); ok {
		w.Header().Set("X-Auth-User", username)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// A fetch() that gets a 302 would follow it and try to parse the login page
	// as JSON, so API calls get a 401 and the SPA guard sends the browser to the
	// login page. Document requests get the redirect directly.
	if isAPIPath(uri) || method == http.MethodOptions {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"authentication required"}`)
		return
	}
	http.Redirect(w, r, "/login?next="+url.QueryEscape(uri), http.StatusFound)
}

// handleStatus tells the SPA whether this instance has a login gate and, if it
// does, whether the current browser is signed in.
func (a *app) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Auth-Gate", "1")

	if username, ok := a.lookupUser(r); ok {
		w.Header().Set("X-Auth-User", username)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"error":"authentication required"}`)
}

func (a *app) handleMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Auth-Gate", "1")

	username, ok := a.lookupUser(r)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"authentication required"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"username": username})
}

// ── Policy: what a share link needs, and what needs a login ─

func isAPIPath(uri string) bool {
	p := pathOnly(uri)
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

// isPublic lists exactly what a recipient of a share link needs: the share
// pages, the static files, and the read/recipient-upload API those pages call.
// Everything else, including creating shares and every management action, needs
// a session.
func isPublic(method, uri string) bool {
	p := pathOnly(uri)
	if method == http.MethodHead {
		method = http.MethodGet
	}

	// Share pages. Caddy serves these before the gate, but keeping the rule here
	// makes the policy complete and safe to reuse elsewhere.
	for _, prefix := range []string{"/file/", "/note/", "/d/", "/inbox/", "/request/"} {
		if hasPathPrefix(p, prefix) {
			return true
		}
	}

	// Static assets and PWA files.
	switch p {
	case "/download-sw.js", "/theme-init.js", "/manifest.webmanifest", "/site.webmanifest",
		"/robots.txt", "/favicon.ico", "/favicon.svg", "/logo.svg", "/logo.png",
		"/apple-touch-icon.png", "/pwa-192x192.png", "/pwa-512x512.png":
		return true
	}
	for _, prefix := range []string{"/assets/", "/branding/", "/.well-known/"} {
		if hasPathPrefix(p, prefix) {
			return true
		}
	}

	switch method {
	case http.MethodGet:
		switch p {
		case "/api/config", "/api/health", "/api/quota":
			return true
		}
		if hasPathPrefix(p, "/api/info/") ||
			hasPathPrefix(p, "/api/exists/") ||
			hasPathPrefix(p, "/api/download/") ||
			hasPathPrefix(p, "/api/note/") ||
			hasPathPrefix(p, "/api/inbox/") {
			return true
		}
		// Recipient pages and their WebSocket transport. /api/request/limit
		// belongs to creating a request, which needs a login.
		if hasPathPrefix(p, "/api/request/") && !strings.HasPrefix(p, "/api/request/limit") {
			return true
		}
	case http.MethodPost:
		if hasPathPrefix(p, "/api/password/") ||
			hasPathPrefix(p, "/api/inbox/") ||
			hasPathPrefix(p, "/api/request/") {
			return true
		}
		if strings.HasPrefix(p, "/api/note/") &&
			(strings.HasSuffix(p, "/view") || strings.HasSuffix(p, "/password")) {
			return true
		}
	case http.MethodDelete:
		if hasPathPrefix(p, "/api/request/") || hasPathPrefix(p, "/api/inbox/") {
			return true
		}
	case http.MethodOptions:
		// CORS preflight never changes anything; the real request is checked.
		return true
	}
	return false
}

func hasPathPrefix(p, prefix string) bool {
	return len(p) > len(prefix) && strings.HasPrefix(p, prefix)
}

func pathOnly(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		return uri[:i]
	}
	return uri
}

// safeNext only allows a path on this instance, never an absolute URL, a
// protocol-relative URL or anything that could become one after normalisation.
func safeNext(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") ||
		strings.HasPrefix(value, "//") || strings.Contains(value, "\\") {
		return "/"
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}

	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return "/"
	}
	// Check the decoded path too: /%5C%5Cevil.com decodes to two backslashes,
	// which some browsers then treat as //evil.com.
	p := parsed.Path
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return "/"
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	if p == "/login" || strings.HasPrefix(p, "/login/") || isAPIPath(p) {
		return "/"
	}
	if parsed.RawQuery != "" {
		return parsed.EscapedPath() + "?" + parsed.RawQuery
	}
	return parsed.EscapedPath()
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

// ── Small helpers ──────────────────────────────────────

type failLimiter struct {
	mu     sync.Mutex
	fails  map[string][]time.Time
	window time.Duration
	max    int
}

func newFailLimiter(max int, window time.Duration) *failLimiter {
	return &failLimiter{
		fails:  make(map[string][]time.Time),
		window: window,
		max:    max,
	}
}

func (l *failLimiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)
	kept := l.fails[key][:0]
	for _, at := range l.fails[key] {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, key)
		return false
	}
	l.fails[key] = kept
	return len(kept) >= l.max
}

func (l *failLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[key] = append(l.fails[key], time.Now())
}

func (l *failLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}
