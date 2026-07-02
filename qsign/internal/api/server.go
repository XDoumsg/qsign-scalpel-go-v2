package api

import (
	"context"
	"net/http"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
	"qsign/internal/stats"
)

const defaultTimeoutSeconds = 70

type Session interface {
	Sign(context.Context, sign.Request) (*sign.Result, error)
	Energy(context.Context, qq.EnergyRequest) ([]byte, error)
	GetEst(context.Context) ([]byte, error)
	GetXwDebugID(context.Context, string) ([]byte, error)
	ByteData(context.Context, qq.ByteDataRequest) ([]byte, error)
	CmdWhiteList(context.Context) ([]string, error)
}

type SessionFetcher interface {
	Fetch(context.Context, env.Data, string) (Session, error)
}

type SessionController interface {
	AddWorker(context.Context, string, int) (int, error)
	Init(context.Context, string) (int, error)
	Register(context.Context, env.Data, string) (*session.Session, error)
	Contains(int64) bool
	WorkerCount(string) (int, error)
}

type SessionStatusProvider interface {
	Status() session.Status
}

type FetchFunc func(context.Context, env.Data, string) (Session, error)

func (f FetchFunc) Fetch(ctx context.Context, envData env.Data, version string) (Session, error) {
	return f(ctx, envData, version)
}

type Server struct {
	FetchSession   FetchFunc
	Sessions       SessionController
	Config         *config.Config
	Timeout        int
	APIKey         string
	ExchangeClient func(Session, exchange.ClientOptions) packetSender
	Stats          *stats.Collector
	signSemaphore  chan struct{}
}

func New(fetch FetchFunc) *Server {
	return &Server{FetchSession: fetch, Timeout: defaultTimeoutSeconds}
}

func (s *Server) ensureSignSemaphore() {
	if s == nil {
		return
	}
	limit := 8
	if s.Config != nil && s.Config.SignConcurrencyLimit > 0 {
		limit = s.Config.SignConcurrencyLimit
	}
	if s.signSemaphore == nil {
		s.signSemaphore = make(chan struct{}, limit)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", getOrPost(s.handleIndex))
	mux.HandleFunc("/register", getOrPost(s.handleRegister))
	mux.HandleFunc("/sign", getOrPost(s.handleSign))
	mux.HandleFunc("/energy", getOrPost(s.handleEnergy))
	mux.HandleFunc("/custom_energy", getOrPost(s.handleEnergy))
	mux.HandleFunc("/est", getOrPost(s.handleEst))
	mux.HandleFunc("/xwdebug", getOrPost(s.handleXwDebug))
	mux.HandleFunc("/get_tlv553", getOrPost(s.handleXwDebug))
	mux.HandleFunc("/bytedata", getOrPost(s.handleByteData))
	mux.HandleFunc("/get_byte", getOrPost(s.handleByteData))
	mux.HandleFunc("/get_cmd_whitelist", getOrPost(s.handleCmdWhiteList))
	mux.HandleFunc("/add_worker", getOrPost(s.handleAddWorker))
	mux.HandleFunc("/init", getOrPost(s.handleInit))
	mux.HandleFunc("/session_status", getOrPost(s.handleSessionStatus))
	mux.HandleFunc("/sessions", getOrPost(s.handleSessionStatus))
	mux.HandleFunc("/stats", getOrPost(s.handleStats))
	mux.HandleFunc("/stats/users", getOrPost(s.handleUserStats))
	mux.HandleFunc("/stats/recent", getOrPost(s.handleRecentStats))
	mux.HandleFunc("/stats.html", getOrPost(s.handleStatsHTML))
	mux.HandleFunc("/health", getOrPost(s.handleHealth))
	return s.withStats(mux)
}
