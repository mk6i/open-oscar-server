package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/kelseyhightower/envconfig"
	"golang.org/x/text/encoding"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/foodgroup"
	"github.com/mk6i/open-oscar-server/server/http"
	"github.com/mk6i/open-oscar-server/server/icq_legacy"
	"github.com/mk6i/open-oscar-server/server/kerberos"
	"github.com/mk6i/open-oscar-server/server/oscar"
	oscarmiddleware "github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/server/oscarclient"
	"github.com/mk6i/open-oscar-server/server/relay"
	"github.com/mk6i/open-oscar-server/server/socks"
	"github.com/mk6i/open-oscar-server/server/toc"
	"github.com/mk6i/open-oscar-server/server/webapi"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// Container groups common dependencies together.
type Container struct {
	arsServer              *oscar.ARSServer
	createAccount          state.CreateAccountFunc
	icqScreenNames         *icq_legacy.ScreenNames
	cfg                    config.Config
	chatSessionManager     *state.InMemoryChatSessionManager
	hmacCookieBaker        state.HMACCookieBaker
	icbmSvc                *foodgroup.ICBMService
	inMemorySessionManager *state.InMemorySessionManager
	legacyCharset          encoding.Encoding
	logger                 *slog.Logger
	rateLimitClasses       wire.RateLimitClasses
	snacRateLimits         wire.SNACRateLimits
	sqLiteUserStore        *state.SQLiteUserStore
	webAPISessionManager   *webapi.SessionManager
	Listeners              []config.ListenerGroup
	webAPIListeners        []config.WebAPIListener
	feedbagSvc             *foodgroup.FeedbagService
	icqService             *foodgroup.ICQService
}

// MakeCommonDeps creates common dependencies used by the food group services.
func MakeCommonDeps() (Container, error) {
	c := Container{}

	if err := validateConfigMigration(); err != nil {
		return c, fmt.Errorf("unable to validate config migration: %s", err.Error())
	}

	err := envconfig.Process("", &c.cfg)
	if err != nil {
		return c, fmt.Errorf("unable to process app config: %s", err.Error())
	}

	if err := c.cfg.Validate(); err != nil {
		return c, fmt.Errorf("configuration validation failed: %s", err.Error())
	}

	c.Listeners, err = c.cfg.ParseListenersCfg()
	if err != nil {
		return c, fmt.Errorf("unable to parse listener config: %s", err.Error())
	}

	c.webAPIListeners, err = c.cfg.ParseWebAPIListeners()
	if err != nil {
		return c, fmt.Errorf("unable to parse web API listener config: %s", err.Error())
	}

	c.legacyCharset, err = c.cfg.ParseICBMLegacyCharset()
	if err != nil {
		return c, fmt.Errorf("unable to parse ICBM legacy charset: %s", err.Error())
	}

	c.sqLiteUserStore, err = state.NewSQLiteUserStore(c.cfg.DBPath)
	if err != nil {
		return c, fmt.Errorf("unable to create feedbag store: %s", err.Error())
	}

	c.logger = oscarmiddleware.NewLogger(c.cfg)

	firstAIMNumber, lastAIMNumber, err := c.cfg.ICQLegacy.ParseAIMNumbers()
	if err != nil {
		return c, err
	}
	c.icqScreenNames, err = icq_legacy.NewScreenNames(
		context.Background(), c.sqLiteUserStore, firstAIMNumber, lastAIMNumber, c.logger)
	if err != nil {
		return c, err
	}
	c.createAccount = c.icqScreenNames.GuardAccounts(state.NewAccountCreator(c.sqLiteUserStore.InsertUser))

	c.hmacCookieBaker, err = state.NewHMACCookieBaker()
	if err != nil {
		return c, fmt.Errorf("unable to create HMAC cookie baker: %s", err.Error())
	}

	c.inMemorySessionManager = state.NewInMemorySessionManager(c.logger)
	c.chatSessionManager = state.NewInMemoryChatSessionManager(c.logger)
	c.webAPISessionManager = webapi.NewSessionManager()
	c.rateLimitClasses = wire.DefaultRateLimitClasses()
	c.snacRateLimits = wire.DefaultSNACRateLimits()

	c.feedbagSvc = foodgroup.NewFeedbagService(
		c.logger,
		c.inMemorySessionManager,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.inMemorySessionManager,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.legacyCharset,
	)

	c.arsServer = oscar.NewARSServer(
		c.logger.With("svc", "OSCAR"),
		c.cfg.ARSEnabled,
		c.cfg.ARSDetectTimeout,
		int64(c.cfg.ARSDailyLimitMB)<<20,
		c.inMemorySessionManager,
	)

	oscarInbox := icq_legacy.NewOSCARInbox(c.sqLiteUserStore, c.legacyCharset)
	c.icbmSvc = foodgroup.NewICBMService(
		c.sqLiteUserStore,
		c.inMemorySessionManager,
		oscarInbox,
		c.sqLiteUserStore,
		c.inMemorySessionManager,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.arsServer,
		c.snacRateLimits,
		c.legacyCharset,
		c.logger,
	)

	c.icqService = foodgroup.NewICQService(
		c.inMemorySessionManager,
		c.sqLiteUserStore,
		c.sqLiteUserStore,
		c.logger,
		c.inMemorySessionManager,
		oscarInbox,
		c.legacyCharset,
	)

	c.feedbagSvc.BridgeICBMService(c.icbmSvc)
	c.icbmSvc.BridgeFeedbagService(c.feedbagSvc)
	c.icqService.BridgeFeedbagService(c.feedbagSvc)

	return c, nil
}

func validateConfigMigration() error {
	// Old environment variables that should be removed
	oldEnvVars := []string{
		"API_HOST",
		"API_PORT",
		"KERBEROS_PORT",
		"ALERT_PORT",
		"AUTH_PORT",
		"BART_PORT",
		"BOS_PORT",
		"CHAT_NAV_PORT",
		"CHAT_PORT",
		"ADMIN_PORT",
		"ODIR_PORT",
		"OSCAR_HOST",
		"TOC_HOST",
		"TOC_PORT",
	}

	// New environment variables that should be present
	newEnvVars := []string{
		"API_LISTENER",
		"OSCAR_ADVERTISED_LISTENERS_PLAIN",
		"OSCAR_LISTENERS",
		"TOC_LISTENERS",
	}

	var oldEnvVarsFound []string
	var newEnvVarsMissing []string

	// Check for old environment variables that should be removed
	for _, envVar := range oldEnvVars {
		if os.Getenv(envVar) != "" {
			oldEnvVarsFound = append(oldEnvVarsFound, envVar)
		}
	}

	// Check for new environment variables that should be present
	for _, envVar := range newEnvVars {
		if os.Getenv(envVar) == "" {
			newEnvVarsMissing = append(newEnvVarsMissing, envVar)
		}
	}

	// If there are any issues, return an error with details
	if len(oldEnvVarsFound) > 0 || len(newEnvVarsMissing) > 0 {
		var errorMsg strings.Builder
		errorMsg.WriteString("Open OSCAR Server v0.19.0 introduced some breaking configuration changes that you need to fix.\n")

		if len(oldEnvVarsFound) > 0 {
			errorMsg.WriteString("\nOld environment variables that must be removed:\n\n")
			for _, envVar := range oldEnvVarsFound {
				fmt.Fprintf(&errorMsg, "  - %s\n", envVar)
			}
		}

		if len(newEnvVarsMissing) > 0 {
			errorMsg.WriteString("\nNew environment variables that must be provided:\n\n")
			for _, envVar := range newEnvVarsMissing {
				fmt.Fprintf(&errorMsg, "  - %s\n", envVar)
			}

			// Generate export commands based on old environment variables
			errorMsg.WriteString("\nCopy/paste this updated configuration into your settings file:\n\n")

			if contains(newEnvVarsMissing, "API_LISTENER") {
				apiHost := getEnvOrDefault("API_HOST", "127.0.0.1")
				apiPort := getEnvOrDefault("API_PORT", "8080")
				fmt.Fprintf(&errorMsg, "export API_LISTENER=%s:%s\n", apiHost, apiPort)
			}

			if contains(newEnvVarsMissing, "OSCAR_ADVERTISED_LISTENERS_PLAIN") {
				oscarHost := getEnvOrDefault("OSCAR_HOST", "127.0.0.1")
				authPort := getEnvOrDefault("AUTH_PORT", "5190")
				fmt.Fprintf(&errorMsg, "export OSCAR_ADVERTISED_LISTENERS_PLAIN=LOCAL://%s:%s\n", oscarHost, authPort)
			}

			if contains(newEnvVarsMissing, "OSCAR_LISTENERS") {
				authPort := getEnvOrDefault("AUTH_PORT", "5190")
				fmt.Fprintf(&errorMsg, "export OSCAR_LISTENERS=LOCAL://0.0.0.0:%s\n", authPort)
			}

			if contains(newEnvVarsMissing, "KERBEROS_LISTENERS") {
				kerberosPort := getEnvOrDefault("KERBEROS_PORT", "1088")
				fmt.Fprintf(&errorMsg, "export KERBEROS_LISTENERS=LOCAL://0.0.0.0:%s\n", kerberosPort)
			}

			if contains(newEnvVarsMissing, "TOC_LISTENERS") {
				tocHost := getEnvOrDefault("TOC_HOST", "0.0.0.0")
				tocPort := getEnvOrDefault("TOC_PORT", "9898")
				fmt.Fprintf(&errorMsg, "export TOC_LISTENERS=%s:%s\n", tocHost, tocPort)
			}
		}

		return errors.New(errorMsg.String())
	}

	return nil
}

// Helper function to check if a slice contains a string
func contains(slice []string, item string) bool {
	return slices.Contains(slice, item)
}

// Helper function to get environment variable or return default
func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// Relay creates a rendezvous relay server and has the ICBM service send
// direct offers through it. Config.Validate has checked the advertised address.
func Relay(deps Container) *relay.Server {
	server := relay.NewServer(
		deps.cfg.RelayListeners,
		netip.MustParseAddr(deps.cfg.RelayAdvertisedIP),
		deps.cfg.RelayAdvertisedPort,
		deps.logger.With("svc", "Relay"),
		deps.inMemorySessionManager,
	)
	deps.icbmSvc.SetRendezvousBroker(server)
	return server
}

// OSCAR creates an OSCAR server for the OSCAR food group.
func OSCAR(deps Container) *oscar.Server {
	logger := deps.logger.With("svc", "OSCAR")

	adminService := foodgroup.NewAdminService(
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.inMemorySessionManager,
		deps.logger,
	)
	authService := foodgroup.NewAuthService(
		deps.cfg,
		deps.inMemorySessionManager,
		deps.inMemorySessionManager,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.hmacCookieBaker,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.rateLimitClasses,
		deps.createAccount,
		logger,
	)
	bartService := foodgroup.NewBARTService(
		logger,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
	)
	buddyService := foodgroup.NewBuddyService(
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
	)
	chatService := foodgroup.NewChatService(deps.chatSessionManager)
	chatNavService := foodgroup.NewChatNavService(logger, deps.sqLiteUserStore)

	permitDenyService := foodgroup.NewPermitDenyService(
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.inMemorySessionManager,
	)
	locateService := foodgroup.NewLocateService(
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
	)
	oServiceService := foodgroup.NewOServiceService(
		deps.cfg,
		deps.inMemorySessionManager,
		logger,
		deps.hmacCookieBaker,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.snacRateLimits,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
	)
	userLookupService := foodgroup.NewUserLookupService(deps.sqLiteUserStore)
	statsService := foodgroup.NewStatsService()
	oDirService := foodgroup.NewODirService(logger, deps.sqLiteUserStore)

	if err := deps.sqLiteUserStore.ClearBuddyListRegistry(context.Background()); err != nil {
		panic(err)
	}

	return oscar.NewServer(
		authService,
		deps.sqLiteUserStore,
		deps.chatSessionManager,
		buddyService,
		logger,
		oServiceService,
		oscar.SNACHandler{
			AdminService:      adminService,
			BARTService:       bartService,
			BuddyService:      buddyService,
			ChatNavService:    chatNavService,
			ChatService:       chatService,
			FeedbagService:    deps.feedbagSvc,
			ICBMService:       deps.icbmSvc,
			ICQService:        deps.icqService,
			LocateService:     locateService,
			ODirService:       oDirService,
			OServiceService:   oServiceService,
			PermitDenyService: permitDenyService,
			StatsService:      statsService,
			UserLookupService: userLookupService,
			RouteLogger: oscarmiddleware.RouteLogger{
				Logger: logger,
			},
		}.Handle,
		oServiceService,
		deps.snacRateLimits,
		oscar.NewIPRateLimiter(rate.Every(1*time.Minute), 10),
		deps.Listeners,
		deps.icbmSvc.RestoreWarningLevel,
		deps.icbmSvc.UpdateWarnLevel,
		deps.arsServer,
	)
}

// KerberosAPI creates an HTTP server for the Kerberos server.
func KerberosAPI(deps Container) *kerberos.Server {
	logger := deps.logger.With("svc", "Kerberos")
	authService := foodgroup.NewAuthService(
		deps.cfg,
		deps.inMemorySessionManager,
		deps.inMemorySessionManager,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.hmacCookieBaker,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.rateLimitClasses,
		deps.createAccount,
		logger,
	)
	return kerberos.NewKerberosServer(deps.Listeners, logger, authService)
}

// MgmtAPI creates an HTTP server for the management API.
func MgmtAPI(deps Container) *http.Server {
	bld := config.Build{
		Version: version,
		Commit:  commit,
		Date:    date,
	}
	logger := deps.logger.With("svc", "API")
	buddyService := foodgroup.NewBuddyService(
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
	)
	popupService := foodgroup.NewPopupService(deps.inMemorySessionManager)
	return http.NewManagementAPI(
		bld,
		deps.cfg.APIListener,
		deps.sqLiteUserStore,        // userManager
		deps.inMemorySessionManager, // sessionRetriever
		buddyService,
		deps.sqLiteUserStore,          // chatRoomRetriever
		deps.sqLiteUserStore,          // chatRoomCreator
		deps.sqLiteUserStore,          // chatRoomDeleter
		deps.chatSessionManager,       // chatSessionRetriever
		deps.sqLiteUserStore,          // directoryManager
		deps.inMemorySessionManager,   // messageRelayer
		deps.icbmSvc.ChannelMsgToHost, // icbmSender
		popupService,                  // popupDisplayer
		deps.sqLiteUserStore,          // bartAssetManager
		deps.sqLiteUserStore,          // feedbagRetriever
		deps.sqLiteUserStore,          // feedbagManager
		deps.sqLiteUserStore,          // accountManager
		deps.sqLiteUserStore,          // profileRetriever
		deps.sqLiteUserStore,          // icqProfileManager
		deps.sqLiteUserStore,          // icqCatalogManager
		deps.sqLiteUserStore,          // icqUsageReportManager
		deps.sqLiteUserStore,          // icqActiveListManager
		deps.sqLiteUserStore,          // icqDepartmentManager
		deps.sqLiteUserStore,          // icqBroadcastManager
		deps.sqLiteUserStore,          // icqRegistrationManager
		deps.createAccount,
		logger,
	)
}

// TOC creates a TOC server whose users connect to oscarServer.
func TOC(deps Container, oscarServer *oscar.Server) *toc.Server {
	logger := deps.logger.With("svc", "TOC")

	return toc.NewServer(
		deps.cfg.TOCListeners,
		logger,
		toc.OSCARProxy{
			CookieBaker:       deps.hmacCookieBaker,
			DirSearchService:  foodgroup.NewODirService(logger, deps.sqLiteUserStore),
			HTTPIPRateLimiter: toc.NewIPRateLimiter(rate.Every(6*time.Second), 10), // profile and directory lookups
			LocateService: foodgroup.NewLocateService(
				deps.sqLiteUserStore,
				deps.inMemorySessionManager,
				deps.sqLiteUserStore,
				deps.sqLiteUserStore,
				deps.inMemorySessionManager,
				deps.sqLiteUserStore,
			),
			Logger: logger,
			OSCARClient: oscarclient.Client{
				Server: oscarServer,
				Logger: logger,
			},
			SessionRetriever: deps.inMemorySessionManager,
			TOCConfigStore:   deps.sqLiteUserStore,
			RandIntn:         rand.Intn,
		},
	)
}

// WebAPI creates an HTTP server for the webapi protocol.
func WebAPI(deps Container) *webapi.Server {
	logger := deps.logger.With("svc", "webapi")

	locateService := foodgroup.NewLocateService(
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
	)
	bartService := foodgroup.NewBARTService(
		logger,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
	)
	iconSource := webapi.BuddyIconSource{
		IconRetriever: deps.sqLiteUserStore,
		BARTService:   bartService,
		Logger:        logger,
	}
	buddyListManager := webapi.NewBuddyListManager(
		deps.feedbagSvc,
		locateService,
		iconSource,
		logger,
	)
	buddyService := foodgroup.NewBuddyService(
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
	)
	handler := webapi.Handler{
		AuthService: foodgroup.NewAuthService(
			deps.cfg,
			deps.inMemorySessionManager,
			deps.inMemorySessionManager,
			deps.chatSessionManager,
			deps.sqLiteUserStore,
			deps.hmacCookieBaker,
			deps.chatSessionManager,
			deps.sqLiteUserStore,
			deps.sqLiteUserStore,
			deps.sqLiteUserStore,
			deps.rateLimitClasses,
			deps.createAccount,
			logger,
		),
		BuddyListRegistry: deps.sqLiteUserStore,
		ICBMService:       deps.icbmSvc,
		LocateService:     locateService,
		Logger:            logger,
		OServiceService: foodgroup.NewOServiceService(
			deps.cfg,
			deps.inMemorySessionManager,
			logger,
			deps.hmacCookieBaker,
			deps.sqLiteUserStore,
			deps.sqLiteUserStore,
			deps.inMemorySessionManager,
			deps.sqLiteUserStore,
			deps.snacRateLimits,
			deps.chatSessionManager,
			deps.sqLiteUserStore,
			deps.sqLiteUserStore,
			deps.sqLiteUserStore,
		),
		BuddyBroadcaster: buddyService,
		BuddyService:     buddyService,
		BOSListener: slices.MinFunc(deps.Listeners, func(a, b config.ListenerGroup) int {
			return strings.Compare(a.Name, b.Name)
		}),
		BuddyListManager:   buddyListManager,
		ChatSessionManager: deps.chatSessionManager,
		RecalcWarning:      deps.icbmSvc.RestoreWarningLevel,
		LowerWarnLevel:     deps.icbmSvc.UpdateWarnLevel,
		FeedbagService:     deps.feedbagSvc,
		DirSearchService:   foodgroup.NewODirService(logger, deps.sqLiteUserStore),
		IconSource:         iconSource,
		BARTService:        bartService,
		SNACRateLimits:     deps.snacRateLimits,
		AllowedOrigins:     deps.cfg.WebAPIAllowedOrigins,
	}

	return webapi.NewServer(deps.webAPIListeners, logger, handler, deps.webAPISessionManager)
}

// ICQLegacy creates a legacy ICQ server for v2-v5 protocols.
func ICQLegacy(deps Container) (*icq_legacy.LegacyServer, *icq_legacy.PeerRelay, error) {
	logger := deps.logger.With("svc", "ICQLegacy")

	// Create session manager
	sessionManager := icq_legacy.NewLegacySessionManager(
		deps.inMemorySessionManager,
		deps.cfg.ICQLegacy,
		logger,
	)

	authService := foodgroup.NewAuthService(
		deps.cfg,
		deps.inMemorySessionManager,
		deps.inMemorySessionManager,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.hmacCookieBaker,
		deps.chatSessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.rateLimitClasses,
		deps.createAccount,
		logger,
	)

	buddyService := foodgroup.NewBuddyService(
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
		deps.inMemorySessionManager,
		deps.sqLiteUserStore,
		deps.sqLiteUserStore,
	)

	// Create the ICQ legacy service
	var usageReportStore icq_legacy.UsageReportStore
	if deps.cfg.ICQLegacy.UsageStatistics {
		usageReportStore = deps.sqLiteUserStore
	}
	var registrationStore icq_legacy.RegistrationRequestStore
	if deps.cfg.ICQLegacy.AccountRequests {
		registrationStore = deps.sqLiteUserStore
	}
	icqLegacyService := icq_legacy.NewICQLegacyService(
		authService,
		deps.sqLiteUserStore, // userManager
		deps.sqLiteUserStore, // accountManager
		deps.createAccount,
		deps.inMemorySessionManager, // sessionRetriever
		buddyService,                // buddyBroadcaster
		deps.sqLiteUserStore,        // offlineMessageManager
		deps.sqLiteUserStore,        // userFinder
		deps.sqLiteUserStore,        // userUpdater
		deps.sqLiteUserStore,        // buddyListRegistry
		buddyService,                // buddyService
		deps.icbmSvc,
		deps.sqLiteUserStore, // contactPreAuthorizer
		deps.sqLiteUserStore, // relationshipFetcher
		deps.sqLiteUserStore, // catalogRetriever
		usageReportStore,
		deps.sqLiteUserStore, // signupWatchStore
		deps.sqLiteUserStore, // activeListStore
		deps.sqLiteUserStore, // departmentStore
		deps.cfg.ICQLegacy.DepartmentsEnabled,
		deps.sqLiteUserStore, // broadcastStore
		deps.cfg.ICQLegacy.BroadcastEnabled,
		registrationStore,
		deps.legacyCharset,
		sessionManager, // legacySessionManager
		icq_legacy.NewIPRateLimiter(rate.Every(1*time.Minute), 10),
		deps.cfg.ICQLegacy.AutoRegistration,
		logger,
	)
	sessionManager.SetOnUndelivered(func(messages []icq_legacy.LegacyOfflineMessage) {
		icqLegacyService.StoreUndelivered(context.Background(), messages)
	})

	sessionManager.SetScreenNames(deps.icqScreenNames)

	sessionManager.SetUserCharset(func(uin uint32) encoding.Encoding {
		return icqLegacyService.UserCharset(context.Background(), uin)
	})

	// Create handlers (sender will be set after server creation)
	v1Handler := icq_legacy.NewV1Handler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)
	v2Handler := icq_legacy.NewV2Handler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)
	v3Handler := icq_legacy.NewV3Handler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)
	groupwareHandler := icq_legacy.NewGroupwareHandler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)
	v4Handler := icq_legacy.NewV4Handler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)
	v5Handler := icq_legacy.NewV5Handler(sessionManager, icqLegacyService, nil, deps.legacyCharset, logger)

	// Create protocol dispatcher
	dispatcher := icq_legacy.NewProtocolDispatcher(
		v1Handler,
		v2Handler,
		v3Handler,
		groupwareHandler,
		v4Handler,
		v5Handler,
		deps.cfg.ICQLegacy,
		logger,
	)

	// Create server
	server := icq_legacy.NewLegacyServer(
		deps.cfg.ICQLegacy,
		sessionManager,
		dispatcher,
		logger,
	)

	// Set the packet sender on handlers (circular dependency resolution)
	v1Handler.SetSender(server)
	v2Handler.SetSender(server)
	v3Handler.SetSender(server)
	groupwareHandler.SetSender(server)
	v4Handler.SetSender(server)
	v5Handler.SetSender(server)

	// Set the dispatcher on handlers for cross-protocol messaging
	v1Handler.SetDispatcher(dispatcher)
	v2Handler.SetDispatcher(dispatcher)
	v3Handler.SetDispatcher(dispatcher)
	groupwareHandler.SetDispatcher(dispatcher)
	v4Handler.SetDispatcher(dispatcher)
	v5Handler.SetDispatcher(dispatcher)

	// Wire up OSCAR->legacy message bridge so OSCAR status notifications
	// reach legacy clients via the session message pump
	legacyBridge := icq_legacy.NewLegacyMessageBridge(sessionManager, dispatcher, icqLegacyService, deps.legacyCharset, logger)

	// Set the bridge on the session manager so it can start the OSCAR message
	// pump for each new legacy session (converts BuddyArrived/Departed SNACs
	// into legacy protocol packets)
	sessionManager.SetBridge(legacyBridge)

	// Tell a client that its session was ended by a newer login or an operator
	sessionManager.SetOnKicked(func(session *icq_legacy.LegacySession) {
		if err := dispatcher.SendKick(session); err != nil {
			logger.Debug("failed to tell a client that its session ended", "uin", session.UIN, "err", err)
		}
	})

	// Set the expired session callback so timed-out sessions notify contacts
	// and OSCAR clients — same as a graceful logoff.
	sessionManager.SetOnSessionExpired(func(session *icq_legacy.LegacySession) {
		logger.Info("session expired, notifying contacts",
			"uin", session.UIN,
		)
		// Notify the legacy users who have this user in their contact list
		for _, watcher := range sessionManager.VisibleWatchers(session) {
			_ = dispatcher.SendUserOffline(watcher, session.UIN)
		}
		if session.IsListHost() {
			return // OSCAR clients have no ActiveLists
		}
		// Notify OSCAR clients
		ctx := context.Background()
		_ = icqLegacyService.NotifyUserOffline(ctx, session.UIN)
	})

	if !deps.cfg.ICQLegacy.RelayEnabled {
		return server, nil, nil
	}
	relay, err := icq_legacy.NewPeerRelay(deps.cfg.ICQLegacy, sessionManager, dispatcher, deps.legacyCharset, logger)
	if err != nil {
		return nil, nil, err
	}
	sessionManager.SetPeerRelay(relay)
	return server, relay, nil
}

// ICQLegacySocks creates the SOCKS5 proxy that leads to the legacy ICQ server.
func ICQLegacySocks(deps Container, server *icq_legacy.LegacyServer) (*socks.Server, error) {
	address, first, last, err := deps.cfg.ICQLegacy.ParseSocks()
	if err != nil {
		return nil, err
	}
	return socks.NewServer(socks.Config{
		Listener:     deps.cfg.ICQLegacy.SocksListener,
		AdvertisedIP: address,
		FirstPort:    first,
		LastPort:     last,
	}, server, deps.logger.With("svc", "ICQLegacySocks")), nil
}
