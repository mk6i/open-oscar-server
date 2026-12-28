package http

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func NewManagementAPI(bld config.Build, listener string, userManager UserManager, sessionRetriever SessionRetriever, buddyBroadcaster BuddyBroadcaster, chatRoomRetriever ChatRoomRetriever, chatRoomCreator ChatRoomCreator, chatRoomDeleter ChatRoomDeleter, chatSessionRetriever ChatSessionRetriever, directoryManager DirectoryManager, messageRelayer MessageRelayer, icbmSender ICBMSender, popupDisplayer PopupDisplayer, bartAssetManager BARTAssetManager, feedbagRetriever FeedBagRetriever, feedbagManager FeedbagManager, accountManager AccountManager, profileRetriever ProfileRetriever, icqProfileManager ICQProfileManager, icqCatalogManager ICQCatalogManager, icqUsageReportManager ICQUsageReportManager, icqActiveListManager ICQActiveListManager, icqDepartmentManager ICQDepartmentManager, icqBroadcastManager ICQBroadcastManager, icqRegistrationManager ICQRegistrationManager, createAccount state.CreateAccountFunc, logger *slog.Logger) *Server {
	mux := http.NewServeMux()

	// Handlers for '/user' route
	mux.HandleFunc("DELETE /user", func(w http.ResponseWriter, r *http.Request) {
		deleteUserHandler(w, r, userManager, logger)
	})
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		getUserHandler(w, r, userManager, logger)
	})
	mux.HandleFunc("POST /user", func(w http.ResponseWriter, r *http.Request) {
		postUserHandler(w, r, createAccount, icqActiveListManager, logger)
	})

	// Handlers for '/user/password' route
	mux.HandleFunc("PUT /user/password", func(w http.ResponseWriter, r *http.Request) {
		putUserPasswordHandler(w, r, userManager, logger)
	})

	// Handlers for '/user/login' route
	mux.HandleFunc("GET /user/login", func(w http.ResponseWriter, r *http.Request) {
		getUserLoginHandler(w, r, userManager, logger)
	})

	// Handlers for '/user/{screenname}/account' route
	mux.HandleFunc("GET /user/{screenname}/account", func(w http.ResponseWriter, r *http.Request) {
		getUserAccountHandler(w, r, userManager, accountManager, profileRetriever, logger)
	})
	mux.HandleFunc("PATCH /user/{screenname}/account", func(w http.ResponseWriter, r *http.Request) {
		patchUserAccountHandler(w, r, userManager, accountManager, logger)
	})

	// Handlers for '/user/{screenname}/icon' route
	mux.HandleFunc("GET /user/{screenname}/icon", func(w http.ResponseWriter, r *http.Request) {
		getUserBuddyIconHandler(w, r, userManager, feedbagRetriever, bartAssetManager, logger)
	})

	// Handlers for '/user/{screenname}/icq' route
	mux.HandleFunc("GET /user/{screenname}/icq", func(w http.ResponseWriter, r *http.Request) {
		getICQProfileHandler(w, r, icqProfileManager, logger)
	})
	mux.HandleFunc("PUT /user/{screenname}/icq", func(w http.ResponseWriter, r *http.Request) {
		putICQProfileHandler(w, r, icqProfileManager, logger)
	})

	// Handlers for '/session' route
	mux.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		getSessionHandler(w, r, sessionRetriever, time.Now)
	})

	// Handlers for '/session/{screenname}' route
	mux.HandleFunc("GET /session/{screenname}", func(w http.ResponseWriter, r *http.Request) {
		getSessionHandler(w, r, sessionRetriever, time.Now)
	})
	mux.HandleFunc("DELETE /session/{screenname}", func(w http.ResponseWriter, r *http.Request) {
		deleteSessionHandler(w, r, sessionRetriever)
	})

	// Handlers for '/chat/room/public' route
	mux.HandleFunc("GET /chat/room/public", func(w http.ResponseWriter, r *http.Request) {
		getPublicChatHandler(w, r, chatRoomRetriever, chatSessionRetriever, logger)
	})
	mux.HandleFunc("POST /chat/room/public", func(w http.ResponseWriter, r *http.Request) {
		postPublicChatHandler(w, r, chatRoomCreator, logger)
	})
	mux.HandleFunc("DELETE /chat/room/public", func(w http.ResponseWriter, r *http.Request) {
		deletePublicChatHandler(w, r, chatRoomDeleter, logger)
	})

	// Handlers for '/chat/room/private' route
	mux.HandleFunc("GET /chat/room/private", func(w http.ResponseWriter, r *http.Request) {
		getPrivateChatHandler(w, r, chatRoomRetriever, chatSessionRetriever, logger)
	})

	// Handlers for '/instant-message' route
	mux.HandleFunc("POST /instant-message", func(w http.ResponseWriter, r *http.Request) {
		postInstantMessageHandler(w, r, userManager, icbmSender, logger)
	})

	// Handlers for '/popup' route
	mux.HandleFunc("POST /popup", func(w http.ResponseWriter, r *http.Request) {
		postPopupHandler(w, r, popupDisplayer, logger)
	})

	// Handlers for '/version' route
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		getVersionHandler(w, bld)
	})

	// Handlers for '/directory/category' route
	mux.HandleFunc("GET /directory/category", func(w http.ResponseWriter, r *http.Request) {
		getDirectoryCategoryHandler(w, r, directoryManager, logger)
	})
	mux.HandleFunc("POST /directory/category", func(w http.ResponseWriter, r *http.Request) {
		postDirectoryCategoryHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/directory/category/{id}' route
	mux.HandleFunc("DELETE /directory/category/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleteDirectoryCategoryHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/directory/category/{id}/keyword' route
	mux.HandleFunc("GET /directory/category/{id}/keyword", func(w http.ResponseWriter, r *http.Request) {
		getDirectoryCategoryKeywordHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/directory/keyword' route
	mux.HandleFunc("POST /directory/keyword", func(w http.ResponseWriter, r *http.Request) {
		postDirectoryKeywordHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/directory/keyword/{id}' route
	mux.HandleFunc("DELETE /directory/keyword/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleteDirectoryKeywordHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/directory/aim' route
	mux.HandleFunc("GET /directory/aim", func(w http.ResponseWriter, r *http.Request) {
		getDirectoryAIMHandler(w, r, directoryManager, logger)
	})

	// Handlers for '/icq/catalog/{catalog}' route
	mux.HandleFunc("GET /icq/catalog/{catalog}", func(w http.ResponseWriter, r *http.Request) {
		getICQCatalogHandler(w, r, icqCatalogManager, logger)
	})
	mux.HandleFunc("POST /icq/catalog/{catalog}", func(w http.ResponseWriter, r *http.Request) {
		postICQCatalogHandler(w, r, icqCatalogManager, logger)
	})

	// Handlers for '/icq/catalog/{catalog}/original' route
	mux.HandleFunc("POST /icq/catalog/{catalog}/original", func(w http.ResponseWriter, r *http.Request) {
		postOriginalICQCatalogHandler(w, r, icqCatalogManager, logger)
	})

	// Handlers for '/icq/catalog/{catalog}/{id}' route
	mux.HandleFunc("DELETE /icq/catalog/{catalog}/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleteICQCatalogHandler(w, r, icqCatalogManager, logger)
	})

	// Handlers for '/icq/activelist' route
	mux.HandleFunc("GET /icq/activelist", func(w http.ResponseWriter, r *http.Request) {
		getICQActiveListsHandler(w, r, icqActiveListManager, logger)
	})

	// Handlers for '/icq/activelist/{uin}' route
	mux.HandleFunc("DELETE /icq/activelist/{uin}", func(w http.ResponseWriter, r *http.Request) {
		deleteICQActiveListHandler(w, r, icqActiveListManager, logger)
	})

	// Handlers for '/icq/registration' route
	mux.HandleFunc("GET /icq/registration", func(w http.ResponseWriter, r *http.Request) {
		getICQRegistrationsHandler(w, r, icqRegistrationManager, logger)
	})
	mux.HandleFunc("POST /icq/registration/{id}/accept", func(w http.ResponseWriter, r *http.Request) {
		acceptICQRegistrationHandler(w, r, icqRegistrationManager, icqActiveListManager, createAccount, logger)
	})
	mux.HandleFunc("DELETE /icq/registration/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleteICQRegistrationHandler(w, r, icqRegistrationManager, logger)
	})

	// Handlers for '/icq/broadcast' route
	mux.HandleFunc("GET /icq/broadcast", func(w http.ResponseWriter, r *http.Request) {
		getICQBroadcastsHandler(w, r, icqBroadcastManager, logger)
	})
	mux.HandleFunc("POST /icq/broadcast", func(w http.ResponseWriter, r *http.Request) {
		postICQBroadcastHandler(w, r, icqBroadcastManager, logger)
	})
	mux.HandleFunc("DELETE /icq/broadcast/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleteICQBroadcastHandler(w, r, icqBroadcastManager, logger)
	})

	// Handlers for '/icq/department' route
	mux.HandleFunc("GET /icq/department", func(w http.ResponseWriter, r *http.Request) {
		getICQDepartmentsHandler(w, r, icqDepartmentManager, logger)
	})
	mux.HandleFunc("PUT /icq/department", func(w http.ResponseWriter, r *http.Request) {
		putICQDepartmentsHandler(w, r, icqDepartmentManager, logger)
	})

	// Handlers for '/icq/usage' route
	mux.HandleFunc("GET /icq/usage", func(w http.ResponseWriter, r *http.Request) {
		getICQUsageHandler(w, r, icqUsageReportManager, logger)
	})
	mux.HandleFunc("DELETE /icq/usage", func(w http.ResponseWriter, r *http.Request) {
		deleteICQUsageHandler(w, r, icqUsageReportManager, logger)
	})

	// Handlers for '/icq/usage/{uin}' route
	mux.HandleFunc("GET /icq/usage/{uin}", func(w http.ResponseWriter, r *http.Request) {
		getICQUserUsageHandler(w, r, icqUsageReportManager, logger)
	})

	// Handlers for '/bart' route
	mux.HandleFunc("GET /bart", func(w http.ResponseWriter, r *http.Request) {
		getBARTByTypeHandler(w, r, bartAssetManager, logger)
	})

	// Handlers for '/bart/{hash}' route
	mux.HandleFunc("GET /bart/{hash}", func(w http.ResponseWriter, r *http.Request) {
		getBARTHandler(w, r, bartAssetManager, logger)
	})
	mux.HandleFunc("POST /bart/{hash}", func(w http.ResponseWriter, r *http.Request) {
		postBARTHandler(w, r, bartAssetManager, logger)
	})
	mux.HandleFunc("DELETE /bart/{hash}", func(w http.ResponseWriter, r *http.Request) {
		deleteBARTHandler(w, r, bartAssetManager, logger)
	})

	// Handlers for '/feedbag/{screen_name}/group' route
	mux.HandleFunc("GET /feedbag/{screen_name}/group", func(w http.ResponseWriter, r *http.Request) {
		getFeedbagBuddyHandler(w, r, feedbagManager, logger)
	})

	// Handlers for '/feedbag/{screen_name}/group/{group_name}' route
	mux.HandleFunc("PUT /feedbag/{screen_name}/group/{group_name}", func(w http.ResponseWriter, r *http.Request) {
		putFeedbagGroupHandler(w, r, userManager, feedbagManager, messageRelayer, logger, rand.Intn)
	})

	// Handlers for '/feedbag/{screen_name}/group/{group_id}/buddy/{buddy_screen_name}' route
	mux.HandleFunc("PUT /feedbag/{screen_name}/group/{group_id}/buddy/{buddy_screen_name}", func(w http.ResponseWriter, r *http.Request) {
		putFeedbagBuddyHandler(w, r, buddyBroadcaster, feedbagManager, sessionRetriever, messageRelayer, logger, rand.Intn)
	})
	mux.HandleFunc("DELETE /feedbag/{screen_name}/group/{group_id}/buddy/{buddy_screen_name}", func(w http.ResponseWriter, r *http.Request) {
		deleteFeedbagBuddyHandler(w, r, buddyBroadcaster, feedbagManager, sessionRetriever, messageRelayer, logger)
	})

	// Handlers for '/feedbag/{screen_name}/bart' route
	mux.HandleFunc("PUT /feedbag/{screen_name}/bart", func(w http.ResponseWriter, r *http.Request) {
		putFeedbagBARTHandler(w, r, userManager, bartAssetManager, feedbagManager, sessionRetriever, messageRelayer, buddyBroadcaster, logger, rand.Intn)
	})
	mux.HandleFunc("DELETE /feedbag/{screen_name}/bart", func(w http.ResponseWriter, r *http.Request) {
		deleteFeedbagBARTHandler(w, r, userManager, feedbagManager, sessionRetriever, messageRelayer, buddyBroadcaster, logger)
	})

	// Handlers for '/user/{screenname}/linked-account' routes
	mux.HandleFunc("GET /user/{screenname}/linked-account", func(w http.ResponseWriter, r *http.Request) {
		getLinkedAccountsHandler(w, r, userManager, feedbagManager)
	})
	mux.HandleFunc("POST /user/{screenname}/linked-account", func(w http.ResponseWriter, r *http.Request) {
		postLinkedAccountHandler(w, r, userManager, feedbagManager, logger, rand.Intn)
	})
	mux.HandleFunc("DELETE /user/{screenname}/linked-account/{linked_screenname}", func(w http.ResponseWriter, r *http.Request) {
		deleteLinkedAccountHandler(w, r, userManager, feedbagManager, logger, rand.Intn)
	})

	return &Server{
		server: http.Server{
			Addr:    listener,
			Handler: mux,
		},
		logger: logger,
	}
}

type Server struct {
	server http.Server
	logger *slog.Logger
}

func (s *Server) ListenAndServe() error {
	s.logger.Info("starting server", "addr", s.server.Addr)

	if err := s.server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("unable to start management API server: %w", err)
	}

	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	defer s.logger.Info("shutdown complete")
	return s.server.Shutdown(ctx)
}

// deleteUserHandler handles the DELETE /user endpoint.
func deleteUserHandler(w http.ResponseWriter, r *http.Request, manager UserManager, logger *slog.Logger) {
	user, err := userFromBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	err = manager.DeleteUser(r.Context(), state.NewIdentScreenName(user.ScreenName))
	switch {
	case errors.Is(err, state.ErrNoUser):
		http.Error(w, "user does not exist", http.StatusNotFound)
		return
	case err != nil:
		logger.Error("error deleting user DELETE /user", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
	_, _ = fmt.Fprintln(w, "User account successfully deleted.")
}

// putUserPasswordHandler handles the PUT /user/password endpoint.
func putUserPasswordHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, logger *slog.Logger) {
	input, err := userFromBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	sn := state.NewIdentScreenName(input.ScreenName)

	if err := userManager.SetUserPassword(r.Context(), sn, input.Password); err != nil {
		switch {
		case errors.Is(err, state.ErrNoUser):
			http.Error(w, "user does not exist", http.StatusNotFound)
			return
		case errors.Is(err, state.ErrPasswordInvalid):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		default:
			logger.Error("error updating user password PUT /user/password", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
	_, _ = fmt.Fprintln(w, "Password successfully reset.")
}

// getSessionHandler handles GET /session
func getSessionHandler(w http.ResponseWriter, r *http.Request, sessionRetriever SessionRetriever, nowFn func() time.Time) {
	w.Header().Set("Content-Type", "application/json")

	var allSessions []*state.Session

	if screenName := r.PathValue("screenname"); screenName != "" {
		session := sessionRetriever.RetrieveSession(state.NewIdentScreenName(screenName))
		if session == nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		allSessions = append(allSessions, session)
	} else {
		// AllSessions returns all sessions
		allSessions = sessionRetriever.AllSessions()
	}

	ou := onlineUsers{
		Count:    len(allSessions),
		Sessions: make([]sessionHandle, len(allSessions)),
	}

	for i, s := range allSessions {
		instances := s.Instances()
		instanceHandles := make([]instanceHandle, len(instances))
		for j, inst := range instances {
			instanceIdleSeconds := 0
			if inst.Idle() {
				instanceIdleSeconds = int(nowFn().Sub(inst.IdleTime()).Seconds())
			}

			awayMsg, _ := inst.AwayMessage()
			instanceHandles[j] = instanceHandle{
				Num:         int(inst.Num()),
				IdleSeconds: instanceIdleSeconds,
				IsAway:      inst.Away(),
				AwayMessage: awayMsg,
				IsInvisible: inst.Invisible(),
				ClientID:    inst.ClientID(),
			}
			ra := inst.RemoteAddr()
			if ra != nil {
				instanceHandles[j].RemoteAddr = ra.Addr().String()
				instanceHandles[j].RemotePort = int(ra.Port())
			}
		}

		sessionIdleSeconds := 0
		if s.Idle() {
			sessionIdleSeconds = int(nowFn().Sub(s.IdleTime()).Seconds())
		}

		allAway := s.Away()
		awayMessage := ""
		if allAway {
			awayMessage = s.AwayMessage()
		}

		ou.Sessions[i] = sessionHandle{
			ID:            s.IdentScreenName().String(),
			ScreenName:    s.DisplayScreenName().String(),
			OnlineSeconds: int(nowFn().Sub(s.SignonTime()).Seconds()),
			IsAway:        allAway,
			AwayMessage:   awayMessage,
			IdleSeconds:   sessionIdleSeconds,
			IsInvisible:   s.Invisible(),
			IsICQ:         s.UIN() > 0,
			InstanceCount: s.InstanceCount(),
			Instances:     instanceHandles,
		}
	}

	if err := json.NewEncoder(w).Encode(ou); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// deleteSessionHandler handles DELETE /session/{screenname}
func deleteSessionHandler(w http.ResponseWriter, r *http.Request, sessionRetriever SessionRetriever) {
	w.Header().Set("Content-Type", "application/json")

	if screenName := r.PathValue("screenname"); screenName != "" {
		session := sessionRetriever.RetrieveSession(state.NewIdentScreenName(screenName))
		if session == nil {
			errorMsg(w, "session not found", http.StatusNotFound)
			return
		}
		session.CloseSession()
	}
	w.WriteHeader(http.StatusNoContent)
}

// getUserHandler handles the GET /user endpoint.
func getUserHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	users, err := userManager.AllUsers(r.Context())
	if err != nil {
		logger.Error("error in GET /user", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := make([]userHandle, len(users))
	for i, u := range users {
		suspendedStatus, err := getSuspendedStatusErrCodeToText(u.SuspendedStatus)
		if err != nil {
			logger.Error("error getting suspended status in GET /user", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		out[i] = userHandle{
			ID:              u.IdentScreenName.String(),
			ScreenName:      u.DisplayScreenName.String(),
			IsICQ:           u.IsICQ,
			SuspendedStatus: suspendedStatus,
			IsBot:           u.IsBot,
			IsAdmin:         u.IsAdmin,
			IsAOL:           u.IsAOL,
		}
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// postUserHandler handles the POST /user endpoint.
func postUserHandler(w http.ResponseWriter, r *http.Request, createAccount state.CreateAccountFunc, activeListManager ICQActiveListManager, logger *slog.Logger) {
	input, err := userFromBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !createUser(w, r, state.DisplayScreenName(input.ScreenName), input.Password, createAccount, activeListManager, logger) {
		return
	}

	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintln(w, "User account created successfully.")
}

// createUser creates an account. If that fails, it writes the response and returns
// false.
func createUser(
	w http.ResponseWriter, r *http.Request, sn state.DisplayScreenName, password string,
	createAccount state.CreateAccountFunc, activeListManager ICQActiveListManager, logger *slog.Logger,
) bool {
	if uin := sn.IdentScreenName().UIN(); uin != 0 {
		used, err := activeListManager.IsICQActiveListNumber(r.Context(), uin)
		if err != nil {
			logger.Error("error looking up ActiveList when creating a user", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return false
		}
		if used {
			http.Error(w, "uin belongs to an ActiveList", http.StatusConflict)
			return false
		}
	}

	err := createAccount(r.Context(), sn, password)
	switch {
	case errors.Is(err, state.ErrDupUser):
		http.Error(w, "user already exists", http.StatusConflict)
		return false
	case errors.Is(err, state.ErrAIMHandleInvalidFormat), errors.Is(err, state.ErrAIMHandleLength):
		http.Error(w, fmt.Sprintf("invalid screen name: %s", err), http.StatusBadRequest)
		return false
	case errors.Is(err, state.ErrICQUINInvalidFormat):
		http.Error(w, fmt.Sprintf("invalid uin: %s", err), http.StatusBadRequest)
		return false
	case errors.Is(err, state.ErrPasswordInvalid):
		http.Error(w, fmt.Sprintf("invalid password: %s", err), http.StatusBadRequest)
		return false
	case err != nil:
		logger.Error("error inserting user", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return false
	}
	return true
}

func userFromBody(r *http.Request) (userWithPassword, error) {
	user := userWithPassword{}
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
		return userWithPassword{}, errors.New("malformed input")
	}
	return user, nil
}

// getUserLoginHandler is a temporary endpoint for validating user credentials.
// do not rely on this endpoint, as it will be eventually removed.
func getUserLoginHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, logger *slog.Logger) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		// No authentication header found
		w.WriteHeader(http.StatusUnauthorized)
		w.Header().Set("WWW-Authenticate", `Basic realm="User Login"`)
		_, _ = w.Write([]byte("401 Unauthorized\n"))
		return
	}

	auth := strings.SplitN(authHeader, " ", 2)
	if len(auth) != 2 || auth[0] != "Basic" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("401 Unauthorized: Missing Basic prefix\n"))
		return
	}

	payload, err := base64.StdEncoding.DecodeString(auth[1])
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("401 Unauthorized: Invalid Base64 Encoding\n"))
		return
	}

	pair := strings.SplitN(string(payload), ":", 2)
	if len(pair) != 2 {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("401 Unauthorized: Invalid Authentication Token\n"))
		return
	}

	username, password := state.NewIdentScreenName(pair[0]), pair[1]

	user, err := userManager.User(r.Context(), username)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("500 InternalServerError\n"))
		logger.Error("error getting user", "err", err.Error())
		return
	}
	if user == nil || !user.ValidateHash(wire.StrongMD5PasswordHash(password, user.AuthKey)) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("401 Unauthorized: Invalid Credentials\n"))
		return
	}

	// Successfully authenticated
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("200 OK: Successfully Authenticated\n"))
}

// getPublicChatHandler handles the GET /chat/room/public endpoint.
func getPublicChatHandler(w http.ResponseWriter, r *http.Request, chatRoomRetriever ChatRoomRetriever, chatSessionRetriever ChatSessionRetriever, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	rooms, err := chatRoomRetriever.AllChatRooms(r.Context(), state.PublicExchange)
	if err != nil {
		logger.Error("error in GET /chat/rooms/public", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := make([]chatRoom, len(rooms))
	for i, room := range rooms {
		sessions := chatSessionRetriever.AllSessions(room.Cookie())
		cr := chatRoom{
			CreateTime:   room.CreateTime(),
			Name:         room.Name(),
			Participants: make([]aimChatUserHandle, len(sessions)),
			URL:          room.URL().String(),
		}
		for j, sess := range sessions {
			cr.Participants[j] = aimChatUserHandle{
				ID:         sess.IdentScreenName().String(),
				ScreenName: sess.DisplayScreenName().String(),
			}
		}

		out[i] = cr
	}

	writeUnescapeChatURL(w, out)
}

// postPublicChatHandler handles the POST /chat/room/public endpoint.
func postPublicChatHandler(w http.ResponseWriter, r *http.Request, chatRoomCreator ChatRoomCreator, logger *slog.Logger) {
	input := chatRoomCreate{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "invalid input", http.StatusBadRequest)
		return
	}

	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 50 {
		http.Error(w, "chat room name must be between 1 and 50 characters", http.StatusBadRequest)
		return
	}

	cr := state.NewChatRoom(input.Name, state.NewIdentScreenName("system"), state.PublicExchange)

	err := chatRoomCreator.CreateChatRoom(r.Context(), &cr)
	switch {
	case errors.Is(err, state.ErrDupChatRoom):
		http.Error(w, "Chat room already exists.", http.StatusConflict)
		return
	case err != nil:
		logger.Error("error inserting chat room POST /chat/room/public", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintln(w, "Chat room created successfully.")
}

// getPrivateChatHandler handles the GET /chat/room/private endpoint.
func getPrivateChatHandler(w http.ResponseWriter, r *http.Request, chatRoomRetriever ChatRoomRetriever, chatSessionRetriever ChatSessionRetriever, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	rooms, err := chatRoomRetriever.AllChatRooms(r.Context(), state.PrivateExchange)
	if err != nil {
		logger.Error("error in GET /chat/rooms/private", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := make([]chatRoom, len(rooms))
	for i, room := range rooms {
		sessions := chatSessionRetriever.AllSessions(room.Cookie())
		cr := chatRoom{
			CreateTime:   room.CreateTime(),
			CreatorID:    room.Creator().String(),
			Name:         room.Name(),
			Participants: make([]aimChatUserHandle, len(sessions)),
			URL:          room.URL().String(),
		}
		for j, sess := range sessions {
			cr.Participants[j] = aimChatUserHandle{
				ID:         sess.IdentScreenName().String(),
				ScreenName: sess.DisplayScreenName().String(),
			}
		}

		out[i] = cr
	}

	writeUnescapeChatURL(w, out)
}

// deletePublicChatHandler handles the DELETE /chat/room/public endpoint.
func deletePublicChatHandler(w http.ResponseWriter, r *http.Request, chatRoomDeleter ChatRoomDeleter, logger *slog.Logger) {
	input := chatRoomDelete{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "malformed input", http.StatusBadRequest)
		return
	}

	if len(input.Names) == 0 {
		http.Error(w, "no chat room names provided", http.StatusBadRequest)
		return
	}

	err := chatRoomDeleter.DeleteChatRooms(r.Context(), state.PublicExchange, input.Names)
	if err != nil {
		logger.Error("error deleting public chat rooms DELETE /chat/room/public", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
	_, _ = fmt.Fprintln(w, "Chat rooms deleted successfully.")
}

// writeUnescapeChatURL writes a JSON-encoded list of chat rooms with unescaped
// ampersands preceding the exchange query param.
//
//	before: aim:gochat?roomname=Office+Hijinks\u0026exchange=5
//	after:  aim:gochat?roomname=Office+Hijinks&exchange=5
//
// This makes it easier to copy the gochat URL into AIM, which does not
// recognize the ampersand unicode character \u0026.
func writeUnescapeChatURL(w http.ResponseWriter, out []chatRoom) {
	buf := &bytes.Buffer{}
	if err := json.NewEncoder(buf).Encode(out); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	b := bytes.ReplaceAll(buf.Bytes(), []byte(`\u0026exchange`), []byte(`&exchange`))
	if _, err := w.Write(b); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// postInstantMessageHandler handles the POST /instant-message endpoint.
func postInstantMessageHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, icbmSender ICBMSender, logger *slog.Logger) {
	input := instantMessage{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "malformed input", http.StatusBadRequest)
		return
	}

	sender, err := userManager.User(r.Context(), state.NewIdentScreenName(input.From))
	if err != nil {
		logger.Error("error retrieving sender POST /instant-message", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if sender == nil {
		http.Error(w, "sender does not exist", http.StatusBadRequest)
		return
	}

	sess := state.NewSession()
	sess.SetIdentScreenName(state.NewIdentScreenName(input.From))
	sess.SetDisplayScreenName(state.DisplayScreenName(input.From))
	instance := sess.AddInstance()
	instance.SetCaps([][16]byte{wire.CapUTF8Messages})

	frame := wire.SNACFrame{
		FoodGroup: wire.ICBM,
		SubGroup:  wire.ICBMChannelMsgToHost,
	}
	body := wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
		Cookie:     uint64(time.Now().UnixNano()),
		ChannelID:  wire.ICBMChannelIM,
		ScreenName: input.To,
	}

	tlv, err := wire.ICBMFragmentList(input.Text)
	if err != nil {
		logger.Error("error sending message POST /instant-message", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	body.Append(wire.NewTLVBE(wire.ICBMTLVAOLIMData, tlv))
	if input.StoreOffline {
		body.Append(wire.NewTLVBE(wire.ICBMTLVStore, []byte{}))
	}

	reply, err := icbmSender(r.Context(), instance, frame, body)
	if err != nil {
		logger.Error("error sending message POST /instant-message", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if reply != nil {
		if snacErr, ok := reply.Body.(wire.SNACError); ok {
			switch snacErr.Code {
			case wire.ErrorCodeNotLoggedOn:
				http.Error(w, "recipient is not online", http.StatusNotFound)
			case wire.ErrorCodeInLocalPermitDeny:
				http.Error(w, "message blocked", http.StatusForbidden)
			default:
				logger.Error("error sending message POST /instant-message", "code", snacErr.Code)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
			return
		}
	}

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintln(w, "Message sent successfully.")
}

const (
	maxPopupMessageLen = 8000
	maxPopupURLLen     = 2048
)

// postPopupHandler handles the POST /popup endpoint.
func postPopupHandler(w http.ResponseWriter, r *http.Request, popupDisplayer PopupDisplayer, logger *slog.Logger) {
	input := popup{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "malformed input", http.StatusBadRequest)
		return
	}
	if input.Broadcast == (len(input.Recipients) > 0) {
		http.Error(w, "set either recipients or broadcast", http.StatusBadRequest)
		return
	}
	if input.Message == "" || len(input.Message) > maxPopupMessageLen {
		http.Error(w, fmt.Sprintf("message must be 1 to %d bytes", maxPopupMessageLen), http.StatusBadRequest)
		return
	}
	if len(input.URL) > maxPopupURLLen {
		http.Error(w, fmt.Sprintf("url must not exceed %d bytes", maxPopupURLLen), http.StatusBadRequest)
		return
	}

	var err error
	if input.Broadcast {
		err = popupDisplayer.DisplayAll(r.Context(), input.Message, input.URL, input.Width, input.Height)
	} else {
		screenNames := make([]state.IdentScreenName, 0, len(input.Recipients))
		for _, recipient := range input.Recipients {
			screenNames = append(screenNames, state.NewIdentScreenName(recipient))
		}
		err = popupDisplayer.Display(r.Context(), screenNames, input.Message, input.URL, input.Width, input.Height)
	}
	if err != nil {
		logger.Error("error displaying popup POST /popup", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintln(w, "Popup sent successfully.")
}

// getUserBuddyIconHandler handles the GET /user/{screenname}/icon endpoint.
func getUserBuddyIconHandler(w http.ResponseWriter, r *http.Request, u UserManager, f FeedBagRetriever, b BARTAssetManager, logger *slog.Logger) {
	screenName := state.NewIdentScreenName(r.PathValue("screenname"))
	user, err := u.User(r.Context(), screenName)
	if err != nil {
		logger.Error("error retrieving user", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	bartIDs, err := f.FeedbagBARTIDs(r.Context(), screenName)
	if err != nil {
		logger.Error("error retrieving buddy icon ref", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	iconRef, hasIcon := wire.PreferredBuddyIcon(bartIDs)
	if !hasIcon || iconRef.HasClearedIcon() {
		http.Error(w, "icon not found", http.StatusNotFound)
		return
	}
	icon, err := b.BARTItem(r.Context(), iconRef.Hash)
	if err != nil {
		logger.Error("error retrieving buddy icon bart item", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	contentType, ok := iconContentType(icon)
	if !ok {
		http.Error(w, "icon not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(icon)
}

// iconContentType returns the content type sniffed from icon if it's one of
// the image formats buddy icons are uploaded in.
func iconContentType(icon []byte) (string, bool) {
	switch ct := http.DetectContentType(icon); ct {
	case "image/gif", "image/jpeg", "image/png", "image/bmp":
		return ct, true
	}
	return "", false
}

// getUserAccountHandler handles the GET /user/{screenname}/account endpoint.
func getUserAccountHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, a AccountManager, p ProfileRetriever, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screenname")
	user, err := userManager.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil {
		logger.Error("error in GET /user/{screenname}/account", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}

	emailAddress := ""
	email, err := a.EmailAddress(r.Context(), user.IdentScreenName)
	if err != nil {
		emailAddress = ""
	} else {
		emailAddress = email.String()
	}
	regStatus, err := a.RegStatus(r.Context(), user.IdentScreenName)
	if err != nil {
		logger.Error("error in GET /user/*/account RegStatus", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	confirmStatus, err := a.ConfirmStatus(r.Context(), user.IdentScreenName)
	if err != nil {
		logger.Error("error in GET /user/*/account ConfirmStatus", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	profile, err := p.Profile(r.Context(), user.IdentScreenName)
	if err != nil {
		logger.Error("error in GET /user/*/account Profile", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	suspendedStatusText, err := getSuspendedStatusErrCodeToText(user.SuspendedStatus)
	if err != nil {
		logger.Error("error in GET /user/{screenname}/account", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
	out := userAccountHandle{
		ID:              user.IdentScreenName.String(),
		ScreenName:      user.DisplayScreenName.String(),
		EmailAddress:    emailAddress,
		RegStatus:       regStatus,
		Confirmed:       confirmStatus,
		Profile:         profile.ProfileText,
		IsICQ:           user.IsICQ,
		SuspendedStatus: suspendedStatusText,
		IsBot:           user.IsBot,
		IsAdmin:         user.IsAdmin,
		IsAOL:           user.IsAOL,
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// patchUserAccountHandler handles the PATCH /user/{screenname}/account endpoint.
func patchUserAccountHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, a AccountManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screenname")
	user, err := userManager.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil {
		logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}

	input := userAccountPatch{}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		errorMsg(w, err.Error(), http.StatusBadRequest)
		return
	}
	modifiedUser := false

	if input.SuspendedStatusText != nil {
		switch *input.SuspendedStatusText {
		case
			"", "deleted", "expired",
			"suspended", "suspended_age":
			suspendedStatus, err := getSuspendedStatusTextToErrCode(*input.SuspendedStatusText)
			if err != nil {
				logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if suspendedStatus != user.SuspendedStatus {
				if err := a.UpdateSuspendedStatus(r.Context(), suspendedStatus, user.IdentScreenName); err != nil {
					logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
					http.Error(w, "internal server error", http.StatusInternalServerError)
					return
				}
				modifiedUser = true
			}
		default:
			errorMsg(w, "suspended_status must be empty str or one of deleted,expired,suspended,suspended_age", http.StatusBadRequest)
			return
		}
	}

	if input.IsBot != nil && user.IsBot != *input.IsBot {
		if err := a.SetBotStatus(r.Context(), *input.IsBot, user.IdentScreenName); err != nil {
			logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		modifiedUser = true
	}

	if input.Confirmed != nil && user.ConfirmStatus != *input.Confirmed {
		if err := a.UpdateConfirmStatus(r.Context(), user.IdentScreenName, *input.Confirmed); err != nil {
			logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		modifiedUser = true
	}

	if input.IsAdmin != nil && user.IsAdmin != *input.IsAdmin {
		if err := a.SetAdminStatus(r.Context(), *input.IsAdmin, user.IdentScreenName); err != nil {
			logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		modifiedUser = true
	}

	if input.IsAOL != nil && user.IsAOL != *input.IsAOL {
		if err := a.SetAOLStatus(r.Context(), *input.IsAOL, user.IdentScreenName); err != nil {
			logger.Error("error in PATCH /user/{screenname}/account", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		modifiedUser = true
	}

	if !modifiedUser {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getSuspendedStatusTextToErrCode maps the given suspendedStatusText to
// the appropriate error code, or 0x0 for none.
func getSuspendedStatusTextToErrCode(suspendedStatusText string) (uint16, error) {
	suspendedStatusTextMap := map[string]uint16{
		"":              0x0,
		"deleted":       wire.LoginErrDeletedAccount,
		"expired":       wire.LoginErrExpiredAccount,
		"suspended":     wire.LoginErrSuspendedAccount,
		"suspended_age": wire.LoginErrSuspendedAccountAge,
	}
	suspendedStatus, ok := suspendedStatusTextMap[suspendedStatusText]
	if !ok {
		return 0x0, errors.New("unable to map suspendedText to error code")
	}
	return suspendedStatus, nil
}

// getSuspendedStatusErrCodeToText maps the given suspendedStatus to
// the appropriate text, or "" for none.
func getSuspendedStatusErrCodeToText(suspendedStatus uint16) (string, error) {
	suspendedStatusTextMap := map[uint16]string{
		0x0:                              "",
		wire.LoginErrDeletedAccount:      "deleted",
		wire.LoginErrExpiredAccount:      "expired",
		wire.LoginErrSuspendedAccount:    "suspended",
		wire.LoginErrSuspendedAccountAge: "suspended_age",
	}
	st, ok := suspendedStatusTextMap[suspendedStatus]
	if !ok {
		return "", errors.New("unable to map error code to suspendedText")
	}
	return st, nil
}

// getVersionHandler handles the GET /version endpoint.
func getVersionHandler(w http.ResponseWriter, bld config.Build) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(bld); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
}

// getDirectoryCategoryHandler handles the GET /directory/category endpoint.
func getDirectoryCategoryHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	categories, err := manager.Categories(r.Context())
	if err != nil {
		logger.Error("error in GET /directory/category", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := make([]directoryCategory, len(categories))
	for i, category := range categories {
		out[i] = directoryCategory{
			ID:   category.ID,
			Name: category.Name,
		}
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// postDirectoryCategoryHandler handles the POST /directory/category endpoint.
func postDirectoryCategoryHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	input := directoryCategoryCreate{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}

	category, err := manager.CreateCategory(r.Context(), input.Name)
	if err != nil {
		if errors.Is(err, state.ErrKeywordCategoryExists) {
			errorMsg(w, "category already exists", http.StatusConflict)
		} else {
			logger.Error("error in POST /directory/category", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusCreated)
	dc := directoryCategory{
		ID:   category.ID,
		Name: category.Name,
	}
	if err := json.NewEncoder(w).Encode(dc); err != nil {
		errorMsg(w, err.Error(), http.StatusBadRequest)
	}
}

// getICQUsageHandler handles the GET /icq/usage endpoint.
func getICQUsageHandler(w http.ResponseWriter, r *http.Request, manager ICQUsageReportManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	reports, err := manager.ICQUsageReports(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/usage", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(icqUsageByDay(reports)); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// icqUsageByDay sums up reports, which are in the order of their arrival, by day.
func icqUsageByDay(reports []state.ICQUsageReport) []*icqUsageDay {
	days := []*icqUsageDay{}
	var day *icqUsageDay
	latest := map[*icqUsageDay]map[uint32]state.ICQUsageReport{} // last report of each user
	for _, report := range reports {
		if date := report.Received.UTC().Format(time.DateOnly); day == nil || day.Day != date {
			day = &icqUsageDay{
				Day: date, Builds: map[string]int{}, Occupations: map[string]int{}, UsedAt: map[string]int{},
				Events: map[string]state.ICQUsageCounts{},
			}
			latest[day] = map[uint32]state.ICQUsageReport{}
			days = append(days, day)
		}
		latest[day][report.UIN] = report
		for event, counts := range report.Events {
			sum := day.Events[event]
			sum.Opened += counts.Opened
			sum.Sent += counts.Sent
			sum.Received += counts.Received
			sum.Seconds += counts.Seconds
			day.Events[event] = sum
		}
		day.ChatWindows += report.ChatWindows
		day.ChatSeconds += report.ChatSeconds
		day.WindowSeconds += report.WindowSeconds
		day.ConnectedSeconds += report.ConnectedSeconds
	}

	for day, users := range latest {
		day.Users = len(users)
		for _, report := range users {
			day.Builds[strconv.Itoa(int(report.Build))]++
			if report.Occupation != "" {
				day.Occupations[report.Occupation]++
			}
			if report.UsedAt != "" {
				day.UsedAt[report.UsedAt]++
			}
		}
	}
	return days
}

// getICQUserUsageHandler handles the GET /icq/usage/{uin} endpoint.
func getICQUserUsageHandler(w http.ResponseWriter, r *http.Request, manager ICQUsageReportManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	uin, err := strconv.ParseUint(r.PathValue("uin"), 10, 32)
	if err != nil {
		errorMsg(w, "invalid UIN", http.StatusBadRequest)
		return
	}
	reports, err := manager.ICQUsageReports(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/usage/{uin}", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := []icqUsageReport{}
	for _, report := range reports {
		if report.UIN != uint32(uin) {
			continue
		}
		item := icqUsageReport{Received: report.Received, ICQUsageReport: report}
		if report.PeriodStart.Unix() != 0 {
			item.PeriodStart = &report.PeriodStart
		}
		out = append(out, item)
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// deleteICQUsageHandler handles the DELETE /icq/usage endpoint.
func deleteICQUsageHandler(w http.ResponseWriter, r *http.Request, manager ICQUsageReportManager, logger *slog.Logger) {
	if err := manager.DeleteICQUsageReports(r.Context()); err != nil {
		logger.Error("error in DELETE /icq/usage", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getICQRegistrationsHandler handles the GET /icq/registration endpoint.
func getICQRegistrationsHandler(w http.ResponseWriter, r *http.Request, manager ICQRegistrationManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	requests, err := manager.ICQRegistrationRequests(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/registration", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	out := []icqRegistrationRequest{}
	for _, request := range requests {
		out = append(out, icqRegistrationRequest{ID: request.ID, Received: request.Received, Address: request.Address,
			Reason: request.Reason, Profile: icqProfile(0, request.Profile)})
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// acceptICQRegistrationHandler handles the POST /icq/registration/{id}/accept
// endpoint. It creates an account with the profile of the request and removes the
// request. The user has to change the password at the first login.
func acceptICQRegistrationHandler(
	w http.ResponseWriter, r *http.Request, manager ICQRegistrationManager, activeListManager ICQActiveListManager,
	createAccount state.CreateAccountFunc, logger *slog.Logger,
) {
	var input struct {
		UIN      uint32 `json:"uin"`
		Password string `json:"password"`
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		errorMsg(w, "invalid ID", http.StatusBadRequest)
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.UIN == 0 || input.Password == "" {
		errorMsg(w, "uin and password are required", http.StatusBadRequest)
		return
	}
	internalError := func(err error) {
		logger.Error("error in POST /icq/registration/{id}/accept", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
	}
	requests, err := manager.ICQRegistrationRequests(r.Context())
	if err != nil {
		internalError(err)
		return
	}
	i := slices.IndexFunc(requests, func(request state.ICQRegistrationRequest) bool { return request.ID == id })
	if i < 0 {
		errorMsg(w, "request not found", http.StatusNotFound)
		return
	}

	departments, err := manager.ICQDepartments(r.Context())
	if err != nil {
		internalError(err)
		return
	}
	profile := requests[i].Profile
	profile.MustChangePassword = true
	department, ok := departments.Name(profile.Work.DepartmentCode)
	profile.Work.Department = department
	if !ok {
		profile.Work.DepartmentCode = 0
	}

	name := state.DisplayScreenName(strconv.FormatUint(uint64(input.UIN), 10))
	if !createUser(w, r, name, input.Password, createAccount, activeListManager, logger) {
		return
	}
	if err := manager.SetICQInfo(r.Context(), name.IdentScreenName(), profile); err != nil {
		internalError(errors.Join(err, manager.DeleteUser(r.Context(), name.IdentScreenName())))
		return
	}
	if err := manager.DeleteICQRegistrationRequest(r.Context(), id); err != nil {
		internalError(err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// deleteICQRegistrationHandler handles the DELETE /icq/registration/{id} endpoint.
func deleteICQRegistrationHandler(w http.ResponseWriter, r *http.Request, manager ICQRegistrationManager, logger *slog.Logger) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		errorMsg(w, "invalid ID", http.StatusBadRequest)
		return
	}
	err = manager.DeleteICQRegistrationRequest(r.Context(), id)
	if errors.Is(err, state.ErrNoICQRegistrationRequest) {
		errorMsg(w, "request not found", http.StatusNotFound)
		return
	}
	if err != nil {
		logger.Error("error in DELETE /icq/registration/{id}", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getICQBroadcastsHandler handles the GET /icq/broadcast endpoint.
func getICQBroadcastsHandler(w http.ResponseWriter, r *http.Request, manager ICQBroadcastManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	broadcasts, err := manager.ICQBroadcasts(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/broadcast", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(broadcasts); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// postICQBroadcastHandler handles the POST /icq/broadcast endpoint, which stores a
// broadcast from the administrator.
func postICQBroadcastHandler(w http.ResponseWriter, r *http.Request, manager ICQBroadcastManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	var input struct {
		Department uint32 `json:"department"`
		Subject    string `json:"subject"`
		Text       string `json:"text"`
		URL        string `json:"url"`
		Button     string `json:"button"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}
	broadcast, err := manager.SaveICQBroadcast(r.Context(), state.ICQBroadcast{
		Sender: state.ICQAdministrator, Department: input.Department, Subject: input.Subject, Text: input.Text,
		URL: input.URL, Button: input.Button,
	})
	if errors.Is(err, state.ErrICQBroadcast) {
		errorMsg(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		logger.Error("error in POST /icq/broadcast", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(broadcast); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// deleteICQBroadcastHandler handles the DELETE /icq/broadcast/{id} endpoint.
func deleteICQBroadcastHandler(w http.ResponseWriter, r *http.Request, manager ICQBroadcastManager, logger *slog.Logger) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		errorMsg(w, "invalid ID", http.StatusBadRequest)
		return
	}
	err = manager.DeleteICQBroadcast(r.Context(), id)
	if errors.Is(err, state.ErrNoICQBroadcast) {
		errorMsg(w, "broadcast not found", http.StatusNotFound)
		return
	}
	if err != nil {
		logger.Error("error in DELETE /icq/broadcast/{id}", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getICQDepartmentsHandler handles the GET /icq/department endpoint.
func getICQDepartmentsHandler(w http.ResponseWriter, r *http.Request, manager ICQDepartmentManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	list, err := manager.ICQDepartments(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/department", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(list); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// putICQDepartmentsHandler handles the PUT /icq/department endpoint.
func putICQDepartmentsHandler(w http.ResponseWriter, r *http.Request, manager ICQDepartmentManager, logger *slog.Logger) {
	var departments []state.ICQDepartment
	if err := json.NewDecoder(r.Body).Decode(&departments); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}
	err := manager.SetICQDepartments(r.Context(), departments)
	if errors.Is(err, state.ErrICQDepartments) {
		errorMsg(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		logger.Error("error in PUT /icq/department", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getICQActiveListsHandler handles the GET /icq/activelist endpoint.
func getICQActiveListsHandler(w http.ResponseWriter, r *http.Request, manager ICQActiveListManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	lists, err := manager.ICQActiveLists(r.Context())
	if err != nil {
		logger.Error("error in GET /icq/activelist", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if lists == nil {
		lists = []state.ICQActiveList{}
	}
	if err := json.NewEncoder(w).Encode(lists); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// deleteICQActiveListHandler handles the DELETE /icq/activelist/{uin} endpoint.
func deleteICQActiveListHandler(w http.ResponseWriter, r *http.Request, manager ICQActiveListManager, logger *slog.Logger) {
	uin, err := strconv.ParseUint(r.PathValue("uin"), 10, 32)
	if err != nil {
		errorMsg(w, "invalid UIN", http.StatusBadRequest)
		return
	}
	err = manager.DeleteICQActiveList(r.Context(), uint32(uin))
	if errors.Is(err, state.ErrNoICQActiveList) {
		errorMsg(w, "ActiveList not found", http.StatusNotFound)
		return
	}
	if err != nil {
		logger.Error("error in DELETE /icq/activelist/{uin}", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// icqCatalogFromPath returns the catalog named in the path. It answers the
// request and returns false if there is none.
func icqCatalogFromPath(w http.ResponseWriter, r *http.Request) (state.ICQCatalog, bool) {
	catalog := state.ICQCatalog(r.PathValue("catalog"))
	switch catalog {
	case state.ICQCatalogServers, state.ICQCatalogPrograms, state.ICQCatalogTips, state.ICQCatalogChatGroups,
		state.ICQCatalogAnnouncements:
		return catalog, true
	}
	errorMsg(w, "catalog not found", http.StatusNotFound)
	return "", false
}

// getICQCatalogHandler handles the GET /icq/catalog/{catalog} endpoint.
func getICQCatalogHandler(w http.ResponseWriter, r *http.Request, manager ICQCatalogManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	catalog, ok := icqCatalogFromPath(w, r)
	if !ok {
		return
	}
	entries, err := manager.ICQCatalogEntries(r.Context(), catalog)
	if err != nil {
		logger.Error("error in GET /icq/catalog/{catalog}", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := []icqCatalogEntry{}
	for _, entry := range entries {
		if entry.DeletedID == 0 {
			out = append(out, icqCatalogEntry{ID: entry.ID, ICQCatalogEntry: entry})
		}
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// postICQCatalogHandler handles the POST /icq/catalog/{catalog} endpoint.
func postICQCatalogHandler(w http.ResponseWriter, r *http.Request, manager ICQCatalogManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	catalog, ok := icqCatalogFromPath(w, r)
	if !ok {
		return
	}
	input := state.ICQCatalogEntry{}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}

	entry, err := manager.AddICQCatalogEntry(r.Context(), catalog, input)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrICQCatalogEntryInvalid):
			errorMsg(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, state.ErrICQChatGroupExists):
			errorMsg(w, "chat group already exists", http.StatusConflict)
		case errors.Is(err, state.ErrICQCatalogFull):
			errorMsg(w, "catalog has no IDs left", http.StatusConflict)
		default:
			logger.Error("error in POST /icq/catalog/{catalog}", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(icqCatalogEntry{ID: entry.ID, ICQCatalogEntry: entry}); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// postOriginalICQCatalogHandler handles the POST
// /icq/catalog/{catalog}/original endpoint.
func postOriginalICQCatalogHandler(w http.ResponseWriter, r *http.Request, manager ICQCatalogManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	catalog, ok := icqCatalogFromPath(w, r)
	if !ok {
		return
	}
	if catalog != state.ICQCatalogPrograms && catalog != state.ICQCatalogChatGroups {
		errorMsg(w, "catalog has no original entries", http.StatusNotFound)
		return
	}
	entries, err := manager.AddOriginalICQCatalog(r.Context(), catalog)
	switch {
	case errors.Is(err, state.ErrICQCatalogFull):
		errorMsg(w, "catalog has no IDs left", http.StatusConflict)
		return
	case err != nil:
		logger.Error("error in POST /icq/catalog/{catalog}/original", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := []icqCatalogEntry{}
	for _, entry := range entries {
		out = append(out, icqCatalogEntry{ID: entry.ID, ICQCatalogEntry: entry})
	}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// deleteICQCatalogHandler handles the DELETE /icq/catalog/{catalog}/{id} endpoint.
func deleteICQCatalogHandler(w http.ResponseWriter, r *http.Request, manager ICQCatalogManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	catalog, ok := icqCatalogFromPath(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 16)
	if err != nil {
		errorMsg(w, "invalid entry ID", http.StatusBadRequest)
		return
	}

	if err := manager.DeleteICQCatalogEntry(r.Context(), catalog, uint16(id)); err != nil {
		switch {
		case errors.Is(err, state.ErrICQCatalogEntryNotFound):
			errorMsg(w, "entry not found", http.StatusNotFound)
		case errors.Is(err, state.ErrICQCatalogFull):
			errorMsg(w, "catalog has no IDs left", http.StatusConflict)
		default:
			logger.Error("error in DELETE /icq/catalog/{catalog}/{id}", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// deleteDirectoryCategoryHandler handles the DELETE /directory/category/{id} endpoint.
func deleteDirectoryCategoryHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	categoryID, err := strconv.ParseUint(r.PathValue("id"), 10, 8)
	if err != nil {
		http.Error(w, "invalid category ID", http.StatusBadRequest)
		return
	}

	if err := manager.DeleteCategory(r.Context(), uint8(categoryID)); err != nil {
		switch {
		case errors.Is(err, state.ErrKeywordCategoryNotFound):
			errorMsg(w, "category not found", http.StatusNotFound)
			return
		case errors.Is(err, state.ErrKeywordInUse):
			errorMsg(w, "can't delete because category in use by a user", http.StatusConflict)
			return
		default:
			logger.Error("error in DELETE /directory/category/{id}", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// getDirectoryCategoryKeywordHandler handles the GET /directory/category/{id}/keyword endpoint.
func getDirectoryCategoryKeywordHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	categoryID, err := strconv.ParseUint(r.PathValue("id"), 10, 8)
	if err != nil {
		errorMsg(w, "invalid category ID", http.StatusBadRequest)
		return
	}

	categories, err := manager.KeywordsByCategory(r.Context(), uint8(categoryID))
	if err != nil {
		if errors.Is(err, state.ErrKeywordCategoryNotFound) {
			errorMsg(w, "category not found", http.StatusNotFound)
		} else {
			logger.Error("error in GET /directory/category/{id}/keyword", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
		}
		return
	}

	out := make([]directoryCategory, len(categories))
	for i, category := range categories {
		out[i] = directoryCategory{
			ID:   category.ID,
			Name: category.Name,
		}
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// postDirectoryKeywordHandler handles the POST /directory/keyword endpoint.
func postDirectoryKeywordHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	input := directoryKeywordCreate{}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}

	kw, err := manager.CreateKeyword(r.Context(), input.Name, input.CategoryID)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrKeywordCategoryNotFound):
			errorMsg(w, "category not found", http.StatusNotFound)
			return
		case errors.Is(err, state.ErrKeywordExists):
			errorMsg(w, "keyword already exists", http.StatusConflict)
			return
		default:
			logger.Error("error in POST /directory/keyword", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusCreated)

	dc := directoryKeyword{
		ID:   kw.ID,
		Name: kw.Name,
	}
	if err := json.NewEncoder(w).Encode(dc); err != nil {
		errorMsg(w, err.Error(), http.StatusBadRequest)
	}
}

// deleteDirectoryKeywordHandler handles the DELETE /directory/keyword/{id} endpoint.
func deleteDirectoryKeywordHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	keywordID, err := strconv.ParseUint(r.PathValue("id"), 10, 8)
	if err != nil {
		errorMsg(w, "invalid keyword ID", http.StatusBadRequest)
		return
	}

	if err := manager.DeleteKeyword(r.Context(), uint8(keywordID)); err != nil {
		switch {
		case errors.Is(err, state.ErrKeywordInUse):
			errorMsg(w, "can't delete because category in use by a user", http.StatusConflict)
			return
		case errors.Is(err, state.ErrKeywordNotFound):
			errorMsg(w, "keyword not found", http.StatusNotFound)
			return
		default:
			logger.Error("error in DELETE /directory/keyword/{id}", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// getDirectoryAIMHandler handles the GET /directory/aim endpoint.
func getDirectoryAIMHandler(w http.ResponseWriter, r *http.Request, manager DirectoryManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	entries, err := manager.AIMDirectoryEntries(r.Context())
	if err != nil {
		logger.Error("error in GET /directory/aim", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	out := make([]aimDirectoryEntryHandle, len(entries))
	for i, entry := range entries {
		keywords := entry.Keywords
		if keywords == nil {
			keywords = []string{}
		}
		out[i] = aimDirectoryEntryHandle{
			ScreenName: entry.DisplayScreenName.String(),
			FirstName:  entry.Info.FirstName,
			MiddleName: entry.Info.MiddleName,
			LastName:   entry.Info.LastName,
			MaidenName: entry.Info.MaidenName,
			Nickname:   entry.Info.NickName,
			City:       entry.Info.City,
			State:      entry.Info.State,
			Country:    entry.Info.Country,
			Address:    entry.Info.Address,
			ZIP:        entry.Info.ZIPCode,
			Keywords:   keywords,
		}
	}

	if err := json.NewEncoder(w).Encode(out); err != nil {
		errorMsg(w, err.Error(), http.StatusInternalServerError)
	}
}

// getICQProfileHandler handles the GET /user/{screenname}/icq endpoint.
func getICQProfileHandler(w http.ResponseWriter, r *http.Request, mgr ICQProfileManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screenname")
	user, err := mgr.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil {
		logger.Error("error in GET /user/{screenname}/icq", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if !user.IsICQ {
		http.Error(w, "user is not an ICQ account", http.StatusBadRequest)
		return
	}

	if err := json.NewEncoder(w).Encode(icqProfile(user.IdentScreenName.UIN(), user.ICQInfo)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// icqProfile returns the profile of a user in the form of the API.
func icqProfile(uin uint32, info state.ICQInfo) icqProfileHandle {
	return icqProfileHandle{
		UIN:                uin,
		Charset:            &info.Charset,
		CanBroadcast:       &info.CanBroadcast,
		MustChangePassword: &info.MustChangePassword,
		BasicInfo: icqBasicInfoHandle{
			Nickname:          info.Basic.Nickname,
			FirstName:         info.Basic.FirstName,
			LastName:          info.Basic.LastName,
			EmailAddress:      info.Basic.EmailAddress,
			SecondEmail:       &info.Basic.SecondEmail,
			OldEmail:          &info.Basic.OldEmail,
			City:              info.Basic.City,
			State:             info.Basic.State,
			Phone:             info.Basic.Phone,
			Fax:               info.Basic.Fax,
			Address:           info.Basic.Address,
			CellPhone:         info.Basic.CellPhone,
			ZIPCode:           info.Basic.ZIPCode,
			CountryCode:       info.Basic.CountryCode,
			GMTOffset:         info.Basic.GMTOffset,
			PublishEmail:      info.Basic.PublishEmail,
			OriginCity:        info.Basic.OriginallyFromCity,
			OriginState:       info.Basic.OriginallyFromState,
			OriginCountryCode: info.Basic.OriginallyFromCountryCode,
		},
		MoreInfo: icqMoreInfoHandle{
			Gender:       info.More.Gender,
			HomePageAddr: info.More.HomePageAddr,
			BirthYear:    info.More.BirthYear,
			BirthMonth:   info.More.BirthMonth,
			BirthDay:     info.More.BirthDay,
			Lang1:        info.More.Lang1,
			Lang2:        info.More.Lang2,
			Lang3:        info.More.Lang3,
		},
		WorkInfo: icqWorkInfoHandle{
			Company:        info.Work.Company,
			Department:     info.Work.Department,
			DepartmentCode: &info.Work.DepartmentCode,
			Pager:          &info.Work.Pager,
			Position:       info.Work.Position,
			OccupationCode: info.Work.OccupationCode,
			Address:        info.Work.Address,
			City:           info.Work.City,
			State:          info.Work.State,
			ZIPCode:        info.Work.ZIPCode,
			CountryCode:    info.Work.CountryCode,
			Phone:          info.Work.Phone,
			Fax:            info.Work.Fax,
			WebPage:        info.Work.WebPage,
		},
		Notes: info.Notes.Notes,
		Interests: icqInterestsHandle{
			Code1:    info.Interests.Code1,
			Keyword1: info.Interests.Keyword1,
			Code2:    info.Interests.Code2,
			Keyword2: info.Interests.Keyword2,
			Code3:    info.Interests.Code3,
			Keyword3: info.Interests.Keyword3,
			Code4:    info.Interests.Code4,
			Keyword4: info.Interests.Keyword4,
		},
		Affiliations: icqAffiliationsHandle{
			PastCode1:       info.Affiliations.PastCode1,
			PastKeyword1:    info.Affiliations.PastKeyword1,
			PastCode2:       info.Affiliations.PastCode2,
			PastKeyword2:    info.Affiliations.PastKeyword2,
			PastCode3:       info.Affiliations.PastCode3,
			PastKeyword3:    info.Affiliations.PastKeyword3,
			CurrentCode1:    info.Affiliations.CurrentCode1,
			CurrentKeyword1: info.Affiliations.CurrentKeyword1,
			CurrentCode2:    info.Affiliations.CurrentCode2,
			CurrentKeyword2: info.Affiliations.CurrentKeyword2,
			CurrentCode3:    info.Affiliations.CurrentCode3,
			CurrentKeyword3: info.Affiliations.CurrentKeyword3,
		},
		Permissions: icqPermissionsHandle{
			AuthRequired: info.Permissions.AuthRequired,
			WebAware:     info.Permissions.WebAware,
			AllowSpam:    info.Permissions.AllowSpam,
		},
	}
}

// putICQProfileHandler handles the PUT /user/{screenname}/icq endpoint.
func putICQProfileHandler(w http.ResponseWriter, r *http.Request, mgr ICQProfileManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screenname")
	user, err := mgr.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil {
		logger.Error("error in PUT /user/{screenname}/icq", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if !user.IsICQ {
		http.Error(w, "user is not an ICQ account", http.StatusBadRequest)
		return
	}

	var input icqProfileHandle
	d := json.NewDecoder(r.Body)
	if err := d.Decode(&input); err != nil {
		errorMsg(w, "malformed input: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Validate field lengths. ICQ clients typically handle:
	// - String fields: max 127 chars (some fields shorter)
	// - Nickname: not checked. Clients save it through meta-info requests
	//   without any server-side limit, and the 20 their UIs allow is counted
	//   in ANSI characters, while a byte count here would cut UTF-8 text
	//   (Cyrillic, emoji) to half of that or less.
	// - Phone/fax: max 30 chars
	// - Email: max 64 chars
	// - Address/city/state: max 64 chars
	// - Country codes (basic_info.country_code, basic_info.origin_country_code,
	//   work_info.country_code): uint16 in JSON, not string length checks
	// - ZIP: max 12 chars
	// - Homepage: max 127 chars
	// - Notes: max 450 chars (v5 limit)
	// - Interest/affiliation keywords: max 64 chars
	// - Company/department/position: max 64 chars
	// - Web page: max 127 chars
	type fieldCheck struct {
		name string
		val  string
		max  int
	}
	checks := []fieldCheck{
		{"basic_info.first_name", input.BasicInfo.FirstName, 64},
		{"basic_info.last_name", input.BasicInfo.LastName, 64},
		{"basic_info.email", input.BasicInfo.EmailAddress, 64},
		{"basic_info.second_email", stringValue(input.BasicInfo.SecondEmail), 64},
		{"basic_info.old_email", stringValue(input.BasicInfo.OldEmail), 64},
		{"basic_info.city", input.BasicInfo.City, 64},
		{"basic_info.state", input.BasicInfo.State, 64},
		{"basic_info.phone", input.BasicInfo.Phone, 30},
		{"basic_info.fax", input.BasicInfo.Fax, 30},
		{"basic_info.address", input.BasicInfo.Address, 64},
		{"basic_info.cell_phone", input.BasicInfo.CellPhone, 30},
		{"basic_info.zip", input.BasicInfo.ZIPCode, 12},
		{"basic_info.origin_city", input.BasicInfo.OriginCity, 64},
		{"basic_info.origin_state", input.BasicInfo.OriginState, 64},
		// basic_info.origin_country_code is uint16 (like basic_info.country_code); validated by JSON binding only.
		{"more_info.homepage", input.MoreInfo.HomePageAddr, 127},
		{"work_info.company", input.WorkInfo.Company, 64},
		{"work_info.department", input.WorkInfo.Department, 64},
		{"work_info.position", input.WorkInfo.Position, 64},
		{"work_info.pager", stringValue(input.WorkInfo.Pager), 30},
		{"work_info.address", input.WorkInfo.Address, 64},
		{"work_info.city", input.WorkInfo.City, 64},
		{"work_info.state", input.WorkInfo.State, 64},
		{"work_info.zip", input.WorkInfo.ZIPCode, 12},
		{"work_info.phone", input.WorkInfo.Phone, 30},
		{"work_info.fax", input.WorkInfo.Fax, 30},
		{"work_info.web_page", input.WorkInfo.WebPage, 127},
		{"notes", input.Notes, 450},
		{"interests.keyword1", input.Interests.Keyword1, 64},
		{"interests.keyword2", input.Interests.Keyword2, 64},
		{"interests.keyword3", input.Interests.Keyword3, 64},
		{"interests.keyword4", input.Interests.Keyword4, 64},
		{"affiliations.past_keyword1", input.Affiliations.PastKeyword1, 64},
		{"affiliations.past_keyword2", input.Affiliations.PastKeyword2, 64},
		{"affiliations.past_keyword3", input.Affiliations.PastKeyword3, 64},
		{"affiliations.current_keyword1", input.Affiliations.CurrentKeyword1, 64},
		{"affiliations.current_keyword2", input.Affiliations.CurrentKeyword2, 64},
		{"affiliations.current_keyword3", input.Affiliations.CurrentKeyword3, 64},
	}
	var validationErrors []string
	for _, c := range checks {
		if len(c.val) > c.max {
			msg := fmt.Sprintf("field %s exceeds max length of %d (got %d)", c.name, c.max, len(c.val))
			validationErrors = append(validationErrors, msg)
			logger.Warn("ICQ profile field exceeds max length",
				"screenname", screenName,
				"field", c.name,
				"max", c.max,
				"got", len(c.val),
			)
		}
	}

	// Validate gender (0=not specified, 1=female, 2=male)
	if input.MoreInfo.Gender > 2 {
		validationErrors = append(validationErrors, "more_info.gender must be 0 (unspecified), 1 (female), or 2 (male)")
		logger.Warn("ICQ profile invalid gender value", "screenname", screenName, "gender", input.MoreInfo.Gender)
	}

	// Validate birth date
	if input.MoreInfo.BirthMonth > 12 {
		validationErrors = append(validationErrors, "more_info.birth_month must be 0-12")
		logger.Warn("ICQ profile invalid birth month", "screenname", screenName, "birth_month", input.MoreInfo.BirthMonth)
	}
	if input.MoreInfo.BirthDay > 31 {
		validationErrors = append(validationErrors, "more_info.birth_day must be 0-31")
		logger.Warn("ICQ profile invalid birth day", "screenname", screenName, "birth_day", input.MoreInfo.BirthDay)
	}

	charset := user.ICQInfo.Charset
	if input.Charset != nil {
		charset = ""
		if *input.Charset != "" {
			encoding, ok := config.LegacyCharset(*input.Charset)
			if !ok {
				validationErrors = append(validationErrors, "charset must be empty or a value of ICBM_LEGACY_CHARSET")
			} else {
				charset = config.LegacyCharsetName(encoding)
			}
		}
	}

	var department string
	if code := input.WorkInfo.DepartmentCode; code != nil && *code != 0 {
		list, err := mgr.ICQDepartments(r.Context())
		if err != nil {
			logger.Error("error getting departments", "err", err.Error())
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		var ok bool
		if department, ok = list.Name(*code); !ok {
			validationErrors = append(validationErrors, "work_info.department_code must be 0 or a code of the list of departments")
		}
	}

	if len(validationErrors) > 0 {
		errorMsg(w, strings.Join(validationErrors, "; "), http.StatusBadRequest)
		return
	}

	sn := user.IdentScreenName

	if err := mgr.SetBasicInfo(r.Context(), sn, state.ICQBasicInfo{
		Nickname:     input.BasicInfo.Nickname,
		FirstName:    input.BasicInfo.FirstName,
		LastName:     input.BasicInfo.LastName,
		EmailAddress: input.BasicInfo.EmailAddress,
		City:         input.BasicInfo.City,
		State:        input.BasicInfo.State,
		Phone:        input.BasicInfo.Phone,
		Fax:          input.BasicInfo.Fax,
		Address:      input.BasicInfo.Address,
		CellPhone:    input.BasicInfo.CellPhone,
		ZIPCode:      input.BasicInfo.ZIPCode,
		CountryCode:  input.BasicInfo.CountryCode,
		GMTOffset:    input.BasicInfo.GMTOffset,
		PublishEmail: input.BasicInfo.PublishEmail,
	}); err != nil {
		logger.Error("error setting basic info", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetMoreInfo(r.Context(), sn, state.ICQMoreInfo{
		Gender:       input.MoreInfo.Gender,
		HomePageAddr: input.MoreInfo.HomePageAddr,
		BirthYear:    input.MoreInfo.BirthYear,
		BirthMonth:   input.MoreInfo.BirthMonth,
		BirthDay:     input.MoreInfo.BirthDay,
		Lang1:        input.MoreInfo.Lang1,
		Lang2:        input.MoreInfo.Lang2,
		Lang3:        input.MoreInfo.Lang3,
	}); err != nil {
		logger.Error("error setting more info", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetWorkInfo(r.Context(), sn, state.ICQWorkInfo{
		Company:        input.WorkInfo.Company,
		Department:     input.WorkInfo.Department,
		Position:       input.WorkInfo.Position,
		OccupationCode: input.WorkInfo.OccupationCode,
		Address:        input.WorkInfo.Address,
		City:           input.WorkInfo.City,
		State:          input.WorkInfo.State,
		ZIPCode:        input.WorkInfo.ZIPCode,
		CountryCode:    input.WorkInfo.CountryCode,
		Phone:          input.WorkInfo.Phone,
		Fax:            input.WorkInfo.Fax,
		WebPage:        input.WorkInfo.WebPage,
	}); err != nil {
		logger.Error("error setting work info", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetUserNotes(r.Context(), sn, state.ICQUserNotes{
		Notes: input.Notes,
	}); err != nil {
		logger.Error("error setting notes", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetInterests(r.Context(), sn, state.ICQInterests{
		Code1:    input.Interests.Code1,
		Keyword1: input.Interests.Keyword1,
		Code2:    input.Interests.Code2,
		Keyword2: input.Interests.Keyword2,
		Code3:    input.Interests.Code3,
		Keyword3: input.Interests.Keyword3,
		Code4:    input.Interests.Code4,
		Keyword4: input.Interests.Keyword4,
	}); err != nil {
		logger.Error("error setting interests", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetAffiliations(r.Context(), sn, state.ICQAffiliations{
		PastCode1:       input.Affiliations.PastCode1,
		PastKeyword1:    input.Affiliations.PastKeyword1,
		PastCode2:       input.Affiliations.PastCode2,
		PastKeyword2:    input.Affiliations.PastKeyword2,
		PastCode3:       input.Affiliations.PastCode3,
		PastKeyword3:    input.Affiliations.PastKeyword3,
		CurrentCode1:    input.Affiliations.CurrentCode1,
		CurrentKeyword1: input.Affiliations.CurrentKeyword1,
		CurrentCode2:    input.Affiliations.CurrentCode2,
		CurrentKeyword2: input.Affiliations.CurrentKeyword2,
		CurrentCode3:    input.Affiliations.CurrentCode3,
		CurrentKeyword3: input.Affiliations.CurrentKeyword3,
	}); err != nil {
		logger.Error("error setting affiliations", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := mgr.SetPermissions(r.Context(), sn, state.ICQPermissions{
		AuthRequired: input.Permissions.AuthRequired,
		WebAware:     input.Permissions.WebAware,
		AllowSpam:    input.Permissions.AllowSpam,
	}); err != nil {
		logger.Error("error setting permissions", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	merged, err := mgr.User(r.Context(), sn)
	if err != nil {
		logger.Error("error reloading user after ICQ profile update", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if merged == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	merged.ICQInfo.Basic.OriginallyFromCity = input.BasicInfo.OriginCity
	merged.ICQInfo.Basic.OriginallyFromState = input.BasicInfo.OriginState
	merged.ICQInfo.Basic.OriginallyFromCountryCode = input.BasicInfo.OriginCountryCode
	if input.BasicInfo.SecondEmail != nil {
		merged.ICQInfo.Basic.SecondEmail = *input.BasicInfo.SecondEmail
	}
	if input.BasicInfo.OldEmail != nil {
		merged.ICQInfo.Basic.OldEmail = *input.BasicInfo.OldEmail
	}
	if input.WorkInfo.Pager != nil {
		merged.ICQInfo.Work.Pager = *input.WorkInfo.Pager
	}
	if code := input.WorkInfo.DepartmentCode; code != nil {
		merged.ICQInfo.Work.DepartmentCode = *code
		if *code != 0 {
			merged.ICQInfo.Work.Department = department
		}
	}
	merged.ICQInfo.Charset = charset
	if input.MustChangePassword != nil {
		merged.ICQInfo.MustChangePassword = *input.MustChangePassword
	}
	if input.CanBroadcast != nil {
		merged.ICQInfo.CanBroadcast = *input.CanBroadcast
	}
	if err := mgr.SetICQInfo(r.Context(), sn, merged.ICQInfo); err != nil {
		logger.Error("error setting ICQ info (origin fields)", "err", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func getLinkedAccountsHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, manager FeedbagManager) {
	screenName := r.PathValue("screenname")
	user, err := userManager.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil || user == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}

	feedbag, err := manager.Feedbag(r.Context(), user.IdentScreenName)
	if err != nil {
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	accounts := slices.Collect(func(yield func(item wire.FeedbagItem) bool) {
		for _, item := range feedbag {
			if item.ClassID == wire.FeedbagClassIdAlInfo {
				yield(item)
			}
		}
	})
	type response struct {
		LinkedAccounts []string `json:"linked_accounts"`
	}
	out := response{LinkedAccounts: make([]string, 0, len(accounts))}
	for _, a := range accounts {
		out.LinkedAccounts = append(out.LinkedAccounts, a.Name)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func postLinkedAccountHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, manager FeedbagManager, logger *slog.Logger, intn func(n int) int) {
	sn := state.NewIdentScreenName(r.PathValue("screenname"))

	user, err := userManager.User(r.Context(), sn)
	if err != nil || user == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}
	var body struct {
		LinkedScreenName string `json:"linked_screen_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.LinkedScreenName == "" {
		errorMsg(w, "invalid request body", http.StatusBadRequest)
		return
	}
	linkSn := state.NewIdentScreenName(body.LinkedScreenName)

	if sn == linkSn {
		errorMsg(w, "cannot link an account to itself", http.StatusBadRequest)
		return
	}

	linkedUser, err := userManager.User(r.Context(), linkSn)
	if err != nil {
		logger.Error("error getting linked user", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if linkedUser == nil {
		errorMsg(w, "linked user not found", http.StatusNotFound)
		return
	}

	feedbag, err := manager.Feedbag(r.Context(), user.IdentScreenName)
	if err != nil {
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	fbList := state.NewFeedbagList(feedbag, intn)

	if fbList.HasLinkedScreenName(body.LinkedScreenName) {
		errorMsg(w, "linked account already exists", http.StatusConflict)
		return
	}
	if len(fbList.LinkedScreenNames()) >= state.MaxLinkedScreenNames {
		errorMsg(w, fmt.Sprintf("user already has the maximum of %d linked accounts", state.MaxLinkedScreenNames), http.StatusConflict)
		return
	}
	fbList.AddLinkedScreenName(body.LinkedScreenName)

	if pending := fbList.PendingUpdates(); len(pending) > 0 {
		if err := manager.FeedbagUpsert(r.Context(), user.IdentScreenName, pending); err != nil {
			logger.Error("error inserting feedbag item", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusCreated)
}

func deleteLinkedAccountHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, manager FeedbagManager, logger *slog.Logger, intn func(n int) int) {
	screenName := r.PathValue("screenname")
	linkedScreenName := r.PathValue("linked_screenname")
	user, err := userManager.User(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil || user == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}

	feedbag, err := manager.Feedbag(r.Context(), user.IdentScreenName)
	if err != nil {
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	fbList := state.NewFeedbagList(feedbag, intn)

	if !fbList.HasLinkedScreenName(linkedScreenName) {
		errorMsg(w, "linked account not found", http.StatusNotFound)
		return
	}
	fbList.DeleteLinkedScreenName(linkedScreenName)

	if pending := fbList.PendingDeletes(); len(pending) > 0 {
		if err := manager.FeedbagDelete(r.Context(), user.IdentScreenName, pending); err != nil {
			logger.Error("error inserting feedbag item", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}
	if pending := fbList.PendingUpdates(); len(pending) > 0 {
		if err := manager.FeedbagUpsert(r.Context(), user.IdentScreenName, pending); err != nil {
			logger.Error("error inserting feedbag item", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// errorMsg sends an error response message and code.
func errorMsg(w http.ResponseWriter, error string, code int) {
	msg := messageBody{Message: error}
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(msg); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// BARTAsset represents a BART asset entry.
type BARTAsset struct {
	Hash string `json:"hash"`
	Type uint16 `json:"type"`
}

// getBARTByTypeHandler handles the GET /bart endpoint.
func getBARTByTypeHandler(w http.ResponseWriter, r *http.Request, bartAssetManager BARTAssetManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	// Get type from query parameter (required)
	typeStr := r.URL.Query().Get("type")
	if typeStr == "" {
		errorMsg(w, "type query parameter is required", http.StatusBadRequest)
		return
	}
	typeVal, err := strconv.ParseUint(typeStr, 10, 16)
	if err != nil {
		errorMsg(w, "invalid type ID", http.StatusBadRequest)
		return
	}
	itemType := uint16(typeVal)

	// Get BART items, filtered by type
	items, err := bartAssetManager.ListBARTItems(r.Context(), itemType)
	if err != nil {
		logger.Error("error listing BART items", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// Convert to BARTAsset format
	assets := make([]BARTAsset, 0, len(items))
	for _, item := range items {
		assets = append(assets, BARTAsset{
			Hash: item.Hash,
			Type: item.Type,
		})
	}

	if err := json.NewEncoder(w).Encode(assets); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// getBARTHandler handles the GET /bart/{hash} endpoint.
func getBARTHandler(w http.ResponseWriter, r *http.Request, bartAssetManager BARTAssetManager, logger *slog.Logger) {
	hashStr := r.PathValue("hash")
	if hashStr == "" {
		errorMsg(w, "hash is required", http.StatusBadRequest)
		return
	}

	hashBytes, err := hex.DecodeString(hashStr)
	if err != nil {
		errorMsg(w, "invalid hash format", http.StatusBadRequest)
		return
	}

	body, err := bartAssetManager.BARTItem(r.Context(), hashBytes)
	if err != nil {
		logger.Error("error retrieving BART asset", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if len(body) == 0 {
		errorMsg(w, "BART asset not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}

// postBARTHandler handles the POST /bart endpoint.
func postBARTHandler(w http.ResponseWriter, r *http.Request, bartAssetManager BARTAssetManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	// Extract hash from URL path
	hashStr := r.PathValue("hash")
	if hashStr == "" {
		errorMsg(w, "hash path parameter is required", http.StatusBadRequest)
		return
	}

	hashBytes, err := hex.DecodeString(hashStr)
	if err != nil {
		errorMsg(w, "invalid hash format", http.StatusBadRequest)
		return
	}

	typeStr := r.URL.Query().Get("type")
	if typeStr == "" {
		errorMsg(w, "type query parameter is required", http.StatusBadRequest)
		return
	}
	typeVal, err := strconv.ParseUint(typeStr, 10, 16)
	if err != nil {
		errorMsg(w, "invalid type ID", http.StatusBadRequest)
		return
	}
	bartType := uint16(typeVal)

	data, err := io.ReadAll(r.Body)
	if err != nil {
		errorMsg(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	if err := bartAssetManager.InsertBARTItem(r.Context(), hashBytes, data, bartType); err != nil {
		if errors.Is(err, state.ErrBARTItemExists) {
			errorMsg(w, "BART asset already exists", http.StatusConflict)
			return
		}
		logger.Error("error in POST /bart", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	response := BARTAsset{
		Hash: hex.EncodeToString(hashBytes),
		Type: bartType,
	}
	_ = json.NewEncoder(w).Encode(response)
}

// deleteBARTHandler handles the DELETE /bart/{hash} endpoint.
func deleteBARTHandler(w http.ResponseWriter, r *http.Request, bartAssetManager BARTAssetManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	// Extract hash from URL path
	hashStr := r.PathValue("hash")
	if hashStr == "" {
		errorMsg(w, "hash path parameter is required", http.StatusBadRequest)
		return
	}

	hashBytes, err := hex.DecodeString(hashStr)
	if err != nil {
		errorMsg(w, "invalid hash format", http.StatusBadRequest)
		return
	}

	if err := bartAssetManager.DeleteBARTItem(r.Context(), hashBytes); err != nil {
		if errors.Is(err, state.ErrBARTItemNotFound) {
			errorMsg(w, "BART asset not found", http.StatusNotFound)
			return
		}
		logger.Error("error in DELETE /bart", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	msg := messageBody{Message: "BART asset deleted successfully."}
	_ = json.NewEncoder(w).Encode(msg)
}

// getFeedbagBuddyHandler handles the GET /feedbag/{screen_name}/group endpoint.
func getFeedbagBuddyHandler(w http.ResponseWriter, r *http.Request, feedbagManager FeedbagManager, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}

	items, err := feedbagManager.Feedbag(r.Context(), state.NewIdentScreenName(screenName))
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if len(items) == 0 {
		errorMsg(w, "feedbag not found", http.StatusNotFound)
		return
	}

	buddyMap := make(map[uint16][]*wire.FeedbagItem)

	for _, item := range items {
		switch item.ClassID {
		case wire.FeedbagClassIdBuddy:
			buddyMap[item.GroupID] = append(buddyMap[item.GroupID], &item)
		}
	}

	type buddyItem struct {
		Name   string `json:"name"`
		ItemID uint16 `json:"item_id"`
	}
	type groupItem struct {
		feedbagGroupHandle
		Buddies []buddyItem `json:"buddies"`
	}

	response := make([]groupItem, 0)

	for _, item := range items {
		switch item.ClassID {
		case wire.FeedbagClassIdGroup:
			if item.GroupID == 0 {
				// can't add buddies to the root group
				continue
			}
			group := groupItem{
				feedbagGroupHandle: feedbagGroupFromItem(item),
				Buddies:            make([]buddyItem, 0, len(buddyMap[item.GroupID])),
			}
			for _, buddy := range buddyMap[item.GroupID] {
				group.Buddies = append(group.Buddies, buddyItem{
					Name:   buddy.Name,
					ItemID: buddy.ItemID,
				})
			}
			response = append(response, group)
		}
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// putFeedbagGroupHandler handles the PUT /feedbag/{screen_name}/group/{group_name} endpoint.
func putFeedbagGroupHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, feedbagManager FeedbagManager, messageRelayer MessageRelayer, logger *slog.Logger, intn func(n int) int) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}

	groupName := r.PathValue("group_name")
	if groupName == "" {
		errorMsg(w, "group_name is required", http.StatusBadRequest)
		return
	}

	user := state.NewIdentScreenName(screenName)

	u, err := userManager.User(r.Context(), user)
	if err != nil {
		logger.Error("error retrieving user", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if u == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}

	items, err := feedbagManager.Feedbag(r.Context(), user)
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	var groupItem wire.FeedbagItem
	var alreadyExist bool

	for _, item := range items {
		if item.ClassID == wire.FeedbagClassIdGroup && item.Name == groupName {
			alreadyExist = true
			groupItem = item
			break
		}
	}

	if !alreadyExist {
		fb := state.NewFeedbagList(items, intn)
		groupItem = fb.AddGroup(groupName)
		pending := fb.PendingUpdates()

		if len(pending) > 0 {
			if err := feedbagManager.FeedbagUpsert(r.Context(), user, pending); err != nil {
				logger.Error("error inserting feedbag item", "err", err.Error())
				errorMsg(w, "internal server error", http.StatusInternalServerError)
				return
			}
			messageRelayer.RelayToScreenName(r.Context(), user, wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.Feedbag,
					SubGroup:  wire.FeedbagInsertItem,
					RequestID: wire.ReqIDFromServer,
				},
				Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
					Items: pending,
				},
			})
		}
	}

	if alreadyExist {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusCreated)
	}

	if err := json.NewEncoder(w).Encode(feedbagGroupFromItem(groupItem)); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// putFeedbagBuddyHandler handles the PUT /feedbag/{screen_name}/group/{group_id}/buddy/{buddy_screen_name} endpoint.
func putFeedbagBuddyHandler(w http.ResponseWriter, r *http.Request, buddyBroadcaster BuddyBroadcaster, feedbagManager FeedbagManager, sessionRetriever SessionRetriever, messageRelayer MessageRelayer, logger *slog.Logger, randInt func(n int) int) {
	w.Header().Set("Content-Type", "application/json")

	gid, err := strconv.ParseUint(r.PathValue("group_id"), 10, 16)
	if err != nil {
		errorMsg(w, "invalid group_id", http.StatusBadRequest)
		return
	}
	groupID := uint16(gid)

	if groupID == 0 {
		errorMsg(w, "can't add buddies to root group", http.StatusBadRequest)
		return
	}

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}
	me := state.NewIdentScreenName(screenName)

	buddyScreenName := r.PathValue("buddy_screen_name")
	if buddyScreenName == "" {
		errorMsg(w, "buddy_screen_name is required", http.StatusBadRequest)
		return
	}

	newBuddy := state.DisplayScreenName(buddyScreenName)
	if newBuddy.IsUIN() {
		if err := newBuddy.ValidateUIN(); err != nil {
			errorMsg(w, fmt.Sprintf("invalid uin: %s", err), http.StatusBadRequest)
			return
		}
	} else {
		if err := newBuddy.ValidateAIMHandle(); err != nil {
			errorMsg(w, fmt.Sprintf("invalid screen name: %s", err), http.StatusBadRequest)
			return
		}
	}

	items, err := feedbagManager.Feedbag(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	var group *wire.FeedbagItem

	count := 0
	for _, item := range items {
		switch {
		case item.ClassID == wire.FeedbagClassIdGroup && item.GroupID == groupID:
			group = &item
		case item.ClassID == wire.FeedbagClassIdBuddy && item.GroupID == groupID:
			count++
			if item.Name == newBuddy.IdentScreenName().String() {
				response := struct {
					Name    string `json:"name"`
					GroupID uint16 `json:"group_id"`
					ItemID  uint16 `json:"item_id"`
				}{
					Name:    buddyScreenName,
					GroupID: groupID,
					ItemID:  item.ItemID,
				}
				w.WriteHeader(http.StatusOK)
				if err := json.NewEncoder(w).Encode(response); err != nil {
					logger.Error("error encoding response", "err", err.Error())
				}
				return
			}
		}
	}

	if count >= 30 {
		errorMsg(w, "too many buddies in group. max: 30", http.StatusBadRequest)
		return
	}

	if group == nil {
		errorMsg(w, "group not found", http.StatusNotFound)
		return
	}

	buddyItem := wire.FeedbagItem{
		Name:    buddyScreenName,
		GroupID: groupID,
		ItemID:  randItemID(randInt, items),
		ClassID: wire.FeedbagClassIdBuddy,
	}

	if buddyItem.ItemID == 0 {
		errorMsg(w, "maximum items reached", http.StatusConflict)
		return
	}

	group.AppendOrderMembers(buddyItem.ItemID)

	updates := []wire.FeedbagItem{
		buddyItem,
		*group,
	}
	if err := feedbagManager.FeedbagUpsert(r.Context(), me, updates); err != nil {
		logger.Error("error inserting feedbag item", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	session := sessionRetriever.RetrieveSession(me)
	if session != nil {
		messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagInsertItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
				Items: []wire.FeedbagItem{buddyItem},
			},
		})
		messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagUpdateItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
				Items: []wire.FeedbagItem{*group},
			},
		})
		instances := session.Instances()
		if len(instances) > 0 {
			if err := buddyBroadcaster.BroadcastVisibility(r.Context(), instances[0], []state.IdentScreenName{newBuddy.IdentScreenName()}, false); err != nil {
				logger.Error("error broadcasting visibility", "err", err.Error())
			}
		}
	}

	response := struct {
		Name    string `json:"name"`
		GroupID uint16 `json:"group_id"`
		ItemID  uint16 `json:"item_id"`
	}{
		Name:    buddyItem.Name,
		GroupID: buddyItem.GroupID,
		ItemID:  buddyItem.ItemID,
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// putFeedbagBARTHandler handles the PUT /feedbag/{screen_name}/bart endpoint.
// It points the user's feedbag BART item for the given BART type at an asset
// already in the BART store, and deletes any other feedbag item of that type.
// If the user is online, the item is set on their session, and their clients
// are sent the feedbag changes and their buddies the updated user info. The
// status message type is rejected.
func putFeedbagBARTHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, bartAssetManager BARTAssetManager, feedbagManager FeedbagManager, sessionRetriever SessionRetriever, messageRelayer MessageRelayer, buddyBroadcaster BuddyBroadcaster, logger *slog.Logger, randInt func(n int) int) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}

	var input struct {
		Hash string  `json:"hash"`
		Type *uint16 `json:"type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		errorMsg(w, "malformed input", http.StatusBadRequest)
		return
	}
	if input.Type == nil {
		errorMsg(w, "type is required", http.StatusBadRequest)
		return
	}
	if *input.Type == wire.BARTTypesStatusStr {
		errorMsg(w, "status messages can't be set as a BART item", http.StatusBadRequest)
		return
	}
	bartID := wire.BARTID{
		Type: *input.Type,
		BARTInfo: wire.BARTInfo{
			Flags: wire.BARTFlagsCustom,
		},
	}
	hash, err := hex.DecodeString(input.Hash)
	if err != nil || len(hash) == 0 {
		errorMsg(w, "invalid hash format", http.StatusBadRequest)
		return
	}
	bartID.Hash = hash

	me := state.NewIdentScreenName(screenName)

	user, err := userManager.User(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving user", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}

	asset, err := bartAssetManager.BARTItem(r.Context(), hash)
	if err != nil {
		logger.Error("error retrieving BART asset", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if len(asset) == 0 {
		errorMsg(w, "BART asset not found", http.StatusNotFound)
		return
	}

	items, err := feedbagManager.Feedbag(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	fbList := state.NewFeedbagList(items, randInt)
	_, inserted := fbList.AddBARTItem(bartID)
	dupes := fbList.PendingDeletes()
	pending := fbList.PendingUpdates()

	if len(dupes) > 0 {
		if err := feedbagManager.FeedbagDelete(r.Context(), me, dupes); err != nil {
			logger.Error("error deleting duplicate feedbag item", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}
	if len(pending) > 0 {
		if err := feedbagManager.FeedbagUpsert(r.Context(), me, pending); err != nil {
			logger.Error("error upserting feedbag item", "err", err.Error())
			errorMsg(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	if len(dupes) > 0 || len(pending) > 0 {
		if session := sessionRetriever.RetrieveSession(me); session != nil {
			if len(dupes) > 0 {
				messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.Feedbag,
						SubGroup:  wire.FeedbagDeleteItem,
						RequestID: wire.ReqIDFromServer,
					},
					Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
						Items: dupes,
					},
				})
			}
			if len(pending) > 0 {
				subGroup := wire.FeedbagUpdateItem
				if inserted {
					subGroup = wire.FeedbagInsertItem
				}
				messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.Feedbag,
						SubGroup:  subGroup,
						RequestID: wire.ReqIDFromServer,
					},
					Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
						Items: pending,
					},
				})
			}

			session.SetBARTItem(bartID)
			announceUserInfo(r.Context(), session, me, messageRelayer, buddyBroadcaster, logger)
		}
	}

	if inserted {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	response := BARTAsset{
		Hash: hex.EncodeToString(hash),
		Type: bartID.Type,
	}
	if err := json.NewEncoder(w).Encode(response); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// deleteFeedbagBARTHandler handles the DELETE /feedbag/{screen_name}/bart
// endpoint. It removes the user's feedbag BART item for the BART type given in
// the type query parameter. The BART asset itself is kept. If the user is
// online, their clients are sent the feedbag change. If their session holds the
// removed item, a buddy icon is replaced by the blank icon and any other type is
// removed, and their clients and buddies are sent the updated user info.
func deleteFeedbagBARTHandler(w http.ResponseWriter, r *http.Request, userManager UserManager, feedbagManager FeedbagManager, sessionRetriever SessionRetriever, messageRelayer MessageRelayer, buddyBroadcaster BuddyBroadcaster, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}

	typeStr := r.URL.Query().Get("type")
	if typeStr == "" {
		errorMsg(w, "type query parameter is required", http.StatusBadRequest)
		return
	}
	typeVal, err := strconv.ParseUint(typeStr, 10, 16)
	if err != nil {
		errorMsg(w, "invalid type ID", http.StatusBadRequest)
		return
	}
	bartID := wire.BARTID{Type: uint16(typeVal)}

	me := state.NewIdentScreenName(screenName)

	user, err := userManager.User(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving user", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		errorMsg(w, "user not found", http.StatusNotFound)
		return
	}

	items, err := feedbagManager.Feedbag(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	var bartItem *wire.FeedbagItem
	for i, item := range items {
		if item.ClassID != wire.FeedbagClassIdBart {
			continue
		}
		if t, err := strconv.ParseUint(item.Name, 0, 16); err == nil && uint16(t) == bartID.Type {
			bartItem = &items[i]
			break
		}
	}
	if bartItem == nil {
		errorMsg(w, "BART item not found", http.StatusNotFound)
		return
	}

	if err := feedbagManager.FeedbagDelete(r.Context(), me, []wire.FeedbagItem{*bartItem}); err != nil {
		logger.Error("error deleting feedbag item", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if session := sessionRetriever.RetrieveSession(me); session != nil {
		messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagDeleteItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
				Items: []wire.FeedbagItem{*bartItem},
			},
		})

		var info wire.BARTInfo
		b, hasInfo := bartItem.Bytes(wire.FeedbagAttributesBartInfo)
		if hasInfo && wire.UnmarshalBE(&info, bytes.NewBuffer(b)) == nil {
			if cur, ok := session.BARTItem(bartID.Type); ok && bytes.Equal(cur.Hash, info.Hash) {
				if bartID.IsBuddyIcon() {
					bartID.BARTInfo = wire.BARTInfo{
						Flags: wire.BARTFlagsCustom,
						Hash:  wire.BlankGIFHash(),
					}
					session.SetBARTItem(bartID)
				} else {
					session.RemoveBARTItem(bartID.Type)
				}
				announceUserInfo(r.Context(), session, me, messageRelayer, buddyBroadcaster, logger)
			}
		}
	}

	msg := messageBody{Message: "BART item deleted successfully."}
	if err := json.NewEncoder(w).Encode(msg); err != nil {
		logger.Error("error encoding response", "err", err.Error())
	}
}

// announceUserInfo sends the session's user info, which carries its BART items,
// to the user's clients and to their buddies.
func announceUserInfo(ctx context.Context, session *state.Session, me state.IdentScreenName, messageRelayer MessageRelayer, buddyBroadcaster BuddyBroadcaster, logger *slog.Logger) {
	userInfo := session.TLVUserInfo()
	messageRelayer.RelayToScreenName(ctx, me, wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceUserInfoUpdate,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate{
			UserInfo: []wire.TLVUserInfo{userInfo},
		},
	})
	if err := buddyBroadcaster.BroadcastBuddyArrived(ctx, me, userInfo); err != nil {
		logger.Error("error broadcasting user info", "err", err.Error())
	}
}

func randItemID(randInt func(n int) int, items []wire.FeedbagItem) uint16 {
	num := uint16(randInt(math.MaxUint16))
	for itemID := num; itemID != num-1; itemID++ {
		if itemID == 0 {
			continue
		}
		exists := false
		for _, item := range items {
			if item.GroupID == itemID || item.ItemID == itemID {
				exists = true
				break
			}
		}
		if !exists {
			return itemID
		}
	}
	return 0
}

// deleteFeedbagBuddyHandler handles the DELETE /feedbag/{screen_name}/group/{group_id}/buddy/{buddy_screen_name} endpoint.
func deleteFeedbagBuddyHandler(w http.ResponseWriter, r *http.Request, buddyBroadcaster BuddyBroadcaster, feedbagManager FeedbagManager, sessionRetriever SessionRetriever, messageRelayer MessageRelayer, logger *slog.Logger) {
	gid, err := strconv.ParseUint(r.PathValue("group_id"), 10, 16)
	if err != nil {
		errorMsg(w, "invalid group_id", http.StatusBadRequest)
		return
	}
	groupID := uint16(gid)

	if groupID == 0 {
		errorMsg(w, "can't add buddies to root group", http.StatusBadRequest)
		return
	}

	screenName := r.PathValue("screen_name")
	if screenName == "" {
		errorMsg(w, "screen_name is required", http.StatusBadRequest)
		return
	}
	me := state.NewIdentScreenName(screenName)

	buddyScreenName := r.PathValue("buddy_screen_name")
	if buddyScreenName == "" {
		errorMsg(w, "buddy_screen_name is required", http.StatusBadRequest)
		return
	}
	deleteBuddy := state.NewIdentScreenName(buddyScreenName)

	items, err := feedbagManager.Feedbag(r.Context(), me)
	if err != nil {
		logger.Error("error retrieving feedbag", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	var itemToDelete *wire.FeedbagItem
	var parentGroup *wire.FeedbagItem
	for _, item := range items {
		switch {
		case item.ClassID == wire.FeedbagClassIdGroup && item.GroupID == groupID:
			parentGroup = &item
		case item.ClassID == wire.FeedbagClassIdBuddy && item.Name == buddyScreenName && item.GroupID == groupID:
			itemToDelete = &item
		}
	}

	switch {
	case parentGroup == nil:
		errorMsg(w, "group not found", http.StatusNotFound)
		return
	case itemToDelete == nil:
		errorMsg(w, "buddy not found", http.StatusNotFound)
		return
	}

	// Remove the buddy from the parent group's order TLV (same as TOC feedbag_list.DeleteBuddy).
	parentGroup.RemoveOrderMembers(itemToDelete.ItemID)
	if err := feedbagManager.FeedbagUpsert(r.Context(), me, []wire.FeedbagItem{*parentGroup}); err != nil {
		logger.Error("error updating feedbag group order", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := feedbagManager.FeedbagDelete(r.Context(), me, []wire.FeedbagItem{*itemToDelete}); err != nil {
		logger.Error("error deleting feedbag item", "err", err.Error())
		errorMsg(w, "internal server error", http.StatusInternalServerError)
		return
	}

	session := sessionRetriever.RetrieveSession(me)
	if session != nil {
		messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagDeleteItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x0A_FeedbagDeleteItem{
				Items: []wire.FeedbagItem{*itemToDelete},
			},
		})
		messageRelayer.RelayToScreenName(r.Context(), me, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.Feedbag,
				SubGroup:  wire.FeedbagUpdateItem,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x13_0x09_FeedbagUpdateItem{
				Items: []wire.FeedbagItem{*parentGroup},
			},
		})
		instances := session.Instances()
		if len(instances) > 0 {
			if err := buddyBroadcaster.BroadcastVisibility(r.Context(), instances[0], []state.IdentScreenName{deleteBuddy}, true); err != nil {
				logger.Error("error broadcasting visibility", "err", err.Error())
			}
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// stringValue returns the text of an optional field, or "" without one.
func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
