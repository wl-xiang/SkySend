package main

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func testApp(t *testing.T) (*app, http.Handler) {
	t.Helper()

	db, err := openDB(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := config{
		dbPath:        "test",
		adminUser:     "admin",
		adminPassword: "admin@1234",
		sessionHours:  12,
		rememberDays:  30,
		cookieName:    "skysend_session",
		cookieSecure:  false,
	}
	if err := ensureAdmin(db, cfg.adminUser, cfg.adminPassword); err != nil {
		t.Fatalf("ensureAdmin: %v", err)
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("dummy"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("dummy hash: %v", err)
	}

	a := &app{
		cfg:       cfg,
		db:        db,
		loginTmpl: template.Must(template.New("login").Parse(loginPage)),
		dummyHash: dummy,
		limiter:   newFailLimiter(10, time.Minute),
	}
	return a, newHandler(a)
}

func TestIsPublic(t *testing.T) {
	cases := []struct {
		method string
		uri    string
		want   bool
	}{
		{"GET", "/file/abc", true},
		{"GET", "/note/abc", true},
		{"GET", "/inbox/abc", true},
		{"GET", "/request/abc", true},
		{"GET", "/assets/app.js", true},
		{"GET", "/logo.svg", true},
		{"GET", "/api/config", true},
		{"GET", "/api/health", true},
		{"GET", "/api/quota", true},
		{"GET", "/api/info/abc", true},
		{"GET", "/api/exists/abc", true},
		{"GET", "/api/download/abc", true},
		{"GET", "/api/note/abc", true},
		{"GET", "/api/inbox/abc", true},
		{"GET", "/api/request/abc", true},
		{"GET", "/api/request/abc/upload/ws", true},
		{"HEAD", "/api/info/abc", true},
		{"OPTIONS", "/api/upload/init", true},
		{"POST", "/api/password/abc", true},
		{"POST", "/api/note/abc/view", true},
		{"POST", "/api/note/abc/password", true},
		{"POST", "/api/request/abc/upload/init", true},
		{"POST", "/api/inbox/abc/close", true},
		{"DELETE", "/api/request/abc/upload/uid", true},
		{"DELETE", "/api/inbox/abc/file/uid", true},

		{"GET", "/", false},
		{"GET", "/uploads", false},
		{"GET", "/settings", false},
		{"GET", "/api/request/limit", false},
		{"POST", "/api/note", false},
		{"POST", "/api/note/abc", false},
		{"POST", "/api/upload/init", false},
		{"GET", "/api/upload/ws", false},
		{"POST", "/api/request", false},
		{"POST", "/api/meta/abc", false},
		{"DELETE", "/api/upload/abc", false},
		{"DELETE", "/api/note/abc", false},
	}
	for _, tc := range cases {
		if got := isPublic(tc.method, tc.uri); got != tc.want {
			t.Errorf("isPublic(%q, %q) = %v, want %v", tc.method, tc.uri, got, tc.want)
		}
	}
}

func TestSafeNext(t *testing.T) {
	cases := map[string]string{
		"":                     "/",
		"/":                    "/",
		"/uploads":             "/uploads",
		"/uploads?x=1":         "/uploads?x=1",
		"https://evil.com":     "/",
		"//evil.com":           "/",
		"/\\evil.com":          "/",
		"/%5C%5Cevil.com":      "/",
		"/%2F%2Fevil.com":      "/",
		"/login":               "/",
		"/login?next=/uploads": "/",
		"/api/upload/init":     "/",
		"javascript:alert(1)":  "/",
	}
	for in, want := range cases {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoginAndSession(t *testing.T) {
	_, handler := testApp(t)

	// No session: a page gets redirected, an API gets a 401.
	page := httptest.NewRequest(http.MethodGet, "http://localhost/auth/check", nil)
	page.Header.Set("X-Forwarded-Method", http.MethodGet)
	page.Header.Set("X-Forwarded-Uri", "/uploads")
	pageRec := httptest.NewRecorder()
	handler.ServeHTTP(pageRec, page)
	if pageRec.Code != http.StatusFound {
		t.Fatalf("page without session: status %d, want 302", pageRec.Code)
	}
	if loc := pageRec.Header().Get("Location"); loc != "/login?next=%2Fuploads" {
		t.Errorf("redirect location = %q", loc)
	}

	api := httptest.NewRequest(http.MethodPost, "http://localhost/auth/check", nil)
	api.Header.Set("X-Forwarded-Method", http.MethodPost)
	api.Header.Set("X-Forwarded-Uri", "/api/upload/init")
	apiRec := httptest.NewRecorder()
	handler.ServeHTTP(apiRec, api)
	if apiRec.Code != http.StatusUnauthorized {
		t.Fatalf("api without session: status %d, want 401", apiRec.Code)
	}

	// Wrong password.
	form := url.Values{"username": {"admin"}, "password": {"wrong"}, "next": {"/uploads"}}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://localhost")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: status %d, want 401", rec.Code)
	}

	// Correct password with "remember".
	form.Set("password", "admin@1234")
	form.Set("remember", "1")
	req = httptest.NewRequest(http.MethodPost, "http://localhost/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://localhost")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login: status %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/uploads" {
		t.Errorf("login redirect = %q, want /uploads", loc)
	}

	cookies := rec.Result().Cookies()
	var session *http.Cookie
	for _, c := range cookies {
		if c.Name == "skysend_session" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("login did not set the session cookie")
	}
	if !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie flags: HttpOnly=%v SameSite=%v", session.HttpOnly, session.SameSite)
	}
	if session.MaxAge <= 0 || time.Until(session.Expires) < 29*24*time.Hour {
		t.Errorf("remember cookie does not last 30 days: MaxAge=%d Expires=%v", session.MaxAge, session.Expires)
	}

	// The session satisfies the gate.
	check := httptest.NewRequest(http.MethodGet, "http://localhost/auth/check", nil)
	check.AddCookie(session)
	check.Header.Set("X-Forwarded-Method", http.MethodPost)
	check.Header.Set("X-Forwarded-Uri", "/api/upload/init")
	checkRec := httptest.NewRecorder()
	handler.ServeHTTP(checkRec, check)
	if checkRec.Code != http.StatusNoContent {
		t.Fatalf("check with session: status %d, want 204", checkRec.Code)
	}
	if user := checkRec.Header().Get("X-Auth-User"); user != "admin" {
		t.Errorf("X-Auth-User = %q, want admin", user)
	}

	// Status endpoint used by the SPA guard.
	status := httptest.NewRequest(http.MethodGet, "http://localhost/auth/status", nil)
	status.AddCookie(session)
	statusRec := httptest.NewRecorder()
	handler.ServeHTTP(statusRec, status)
	if statusRec.Code != http.StatusNoContent || statusRec.Header().Get("X-Auth-Gate") != "1" {
		t.Fatalf("status: code %d, gate %q", statusRec.Code, statusRec.Header().Get("X-Auth-Gate"))
	}

	// Logout removes the session.
	logout := httptest.NewRequest(http.MethodGet, "http://localhost/logout", nil)
	logout.AddCookie(session)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logout)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("logout: status %d, want 303", logoutRec.Code)
	}

	after := httptest.NewRequest(http.MethodGet, "http://localhost/auth/status", nil)
	after.AddCookie(session)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, after)
	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("status after logout: %d, want 401", afterRec.Code)
	}
}

func TestPublicAPIWithoutSession(t *testing.T) {
	_, handler := testApp(t)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/auth/check", nil)
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("X-Forwarded-Uri", "/api/download/abc?x=1")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("public API: status %d, want 204", rec.Code)
	}
}
