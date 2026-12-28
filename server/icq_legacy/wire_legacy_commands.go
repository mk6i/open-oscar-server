package icq_legacy

// ICQ Legacy Protocol Command Constants

// Protocol version identifiers
const (
	ICQLegacyVersionV1 uint16 = 0x0001
	ICQLegacyVersionV2 uint16 = 0x0002
	ICQLegacyVersionV3 uint16 = 0x0003
	ICQLegacyVersionV4 uint16 = 0x0004
	ICQLegacyVersionV5 uint16 = 0x0005
)

// Client Commands (received from client)
const (
	// Common commands (V2-V5)
	ICQLegacyCmdAck            uint16 = 0x000A // Acknowledgment
	ICQLegacyCmdThruServer     uint16 = 0x010E // Send message through server
	ICQLegacyCmdReconnect      uint16 = 0x015E // Ask another user to open a peer connection
	ICQLegacyCmdReconnectFail  uint16 = 0x0168 // A requested peer connection failed
	ICQLegacyCmdLogin          uint16 = 0x03E8 // Login request
	ICQLegacyCmdGetDeps        uint16 = 0x03F2 // Pre-auth pseudo-login (historically "get departments list")
	ICQLegacyCmdContactList    uint16 = 0x0406 // Send contact list
	ICQLegacyCmdSearchUIN      uint16 = 0x041A // Search by UIN (old)
	ICQLegacyCmdSearchUser     uint16 = 0x0424 // Search by name/email (old)
	ICQLegacyCmdKeepAlive      uint16 = 0x042E // Keep connection alive (ping)
	ICQLegacyCmdLogoff         uint16 = 0x0438 // Disconnect
	ICQLegacyCmdSysMsgDoneAck  uint16 = 0x0442 // Offline messages acknowledged
	ICQLegacyCmdSysMsgReq      uint16 = 0x044C // Request offline messages
	ICQLegacyCmdAuthorize      uint16 = 0x0456 // Authorize user (V2)
	ICQLegacyCmdInfoReq        uint16 = 0x0460 // Get user info (old)
	ICQLegacyCmdExtInfoReq     uint16 = 0x046A // Get extended info (old)
	ICQLegacyCmdSetPassword    uint16 = 0x049C // Change password
	ICQLegacyCmdUpdateBasic    uint16 = 0x04A6 // Update basic profile (V2)
	ICQLegacyCmdUpdateDetail   uint16 = 0x04B0 // Update extended profile (V2)
	ICQLegacyCmdWatchSignup    uint16 = 0x0474 // Tell me when the user of an email address registers
	ICQLegacyCmdAddMeAtSignup  uint16 = 0x047E // Ask the user of an email address to add me after the registration
	ICQLegacyCmdGetServers     uint16 = 0x04BA // Get the next record of the server list
	ICQLegacyCmdGetPrograms    uint16 = 0x04C4 // Get the next record of the external programs
	ICQLegacyCmdGetTips        uint16 = 0x04CE // Get the next tip
	ICQLegacyCmdGetAnnounce    uint16 = 0x04F6 // Get the announcements after the last one
	ICQLegacyCmdUsageReport    uint16 = 0x0532 // Counts of the events that the user sent and received
	ICQLegacyCmdGetChatGroups  uint16 = 0x0640 // Get the next record of the random chat groups
	ICQLegacyCmdSetStatus      uint16 = 0x04D8 // Change status
	ICQLegacyCmdFirstLogin     uint16 = 0x04EC // Initial login setup
	ICQLegacyCmdUnregister     uint16 = 0x0500 // Delete an account (V2)
	ICQLegacyCmdSetBasicInfo   uint16 = 0x050A // Update basic profile (V4+)
	ICQLegacyCmdSetAuth        uint16 = 0x0514 // Set authorization mode
	ICQLegacyCmdKeepAlive2     uint16 = 0x051E // Alternate keep-alive
	ICQLegacyCmdUserAdd        uint16 = 0x053C // Add user to contacts
	ICQLegacyCmdRandomFind     uint16 = 0x056E // Search for a random chat partner (V3)
	ICQLegacyCmdSetWork        uint16 = 0x0578 // Update work details (Groupware)
	ICQLegacyCmdSetHome        uint16 = 0x0582 // Update home details (Groupware)
	ICQLegacyCmdSetHomeWeb     uint16 = 0x058C // Update home web page (Groupware)
	ICQLegacyCmdSetBoard       uint16 = 0x0596 // Update the own message board (Groupware)
	ICQLegacyCmdGetBoard       uint16 = 0x05AA // Read a message board (Groupware)
	ICQLegacyCmdSetWorkWeb     uint16 = 0x05BE // Update work web page (Groupware)
	ICQLegacyCmdSearchStart    uint16 = 0x05C8 // Begin user search
	ICQLegacyCmdFragment       uint16 = 0x05D2 // Part of a long request (Groupware)
	ICQLegacyCmdGetDeps1       uint16 = 0x05F0 // Pre-auth pseudo-login (alternate)
	ICQLegacyCmdUserGetInfo    uint16 = 0x05FA // Get user info
	ICQLegacyCmdBroadcastsReq  uint16 = 0x0604 // Request stored broadcasts (Groupware)
	ICQLegacyCmdBroadcastAll   uint16 = 0x060E // Broadcast to online users, stored for the others (Groupware)
	ICQLegacyCmdBroadcastOnl   uint16 = 0x0618 // Broadcast to online users (Groupware)
	ICQLegacyCmdWWPMsg         uint16 = 0x0622 // Web pager message
	ICQLegacyCmdInvisibleList  uint16 = 0x06A4 // Set invisible list
	ICQLegacyCmdVisibleList    uint16 = 0x06AE // Set visible list
	ICQLegacyCmdRegisterList   uint16 = 0x0401 // Register a new ActiveList (V5)
	ICQLegacyCmdRegNewUser     uint16 = 0x03FC // Register new user (V5)
	ICQLegacyCmdRegRequestInfo uint16 = 0x05DC // Request registration info (V3/V4)
	ICQLegacyCmdRegNewUserInfo uint16 = 0x05E6 // Send registration form (V3/V4)

	// V5-specific commands
	ICQLegacyCmdMetaUser      uint16 = 0x064A // Meta user commands
	ICQLegacyCmdChangeVILists uint16 = 0x06B8 // Change visible/invisible lists
	ICQLegacyCmdRandomSet     uint16 = 0x0564 // Available for random chat
	ICQLegacyCmdPeerKey       uint16 = 0x06F4 // Request the authentication key for a peer
	ICQLegacyCmdPeerCancel    uint16 = 0x0FAA // Withdraw a peer request (2000a Alpha)
)

// Server Responses (sent to client)
const (
	ICQLegacySrvAck               uint16 = 0x000A // Acknowledgment
	ICQLegacySrvUserLMeta         uint16 = 0x001E // User last meta
	ICQLegacySrvBounce            uint16 = 0x001E // Client request returned as failed (V1)
	ICQLegacySrvSetOffline        uint16 = 0x0028 // Force offline
	ICQLegacySrvUserDepsList      uint16 = 0x0032 // Pre-auth response (historically "departments list")
	ICQLegacySrvPasswordWrong     uint16 = 0x003C // Password check failed
	ICQLegacySrvRegistrationFail  uint16 = 0x0050 // Registration failed
	ICQLegacySrvCatalog           uint16 = 0x0082 // Record of a catalog or the department list
	ICQLegacySrvAnnouncement      uint16 = 0x01C2 // Announcement of the server
	ICQLegacySrvNewUIN            uint16 = 0x0046 // New UIN assigned
	ICQLegacySrvHello             uint16 = 0x005A // Login successful
	ICQLegacySrvWrongPasswd       uint16 = 0x0064 // Invalid password
	ICQLegacySrvUserOnline        uint16 = 0x006E // Contact came online
	ICQLegacySrvUserOffline       uint16 = 0x0078 // Contact went offline
	ICQLegacySrvSearchFound       uint16 = 0x008C // Search result (old)
	ICQLegacySrvSearchDone        uint16 = 0x00A0 // Search complete (old)
	ICQLegacySrvUpdatedBasic      uint16 = 0x00B4 // Basic info updated successfully (V2)
	ICQLegacySrvUpdateBasicFail   uint16 = 0x00BE // Basic info update failed (V2)
	ICQLegacySrvUpdatedDetail     uint16 = 0x00C8 // Detail info updated successfully (V2)
	ICQLegacySrvUpdateDetailFail  uint16 = 0x00D2 // Detail info update failed (V2)
	ICQLegacySrvUpdatedBasicV4    uint16 = 0x01E0 // Basic info updated successfully (V4)
	ICQLegacySrvUpdateBasicFailV4 uint16 = 0x01EA // Basic info update failed (V4)
	ICQLegacySrvSysMsgOffline     uint16 = 0x00DC // Offline message
	ICQLegacySrvSysMsgDone        uint16 = 0x00E6 // End of offline messages
	ICQLegacySrvNotConnected      uint16 = 0x00F0 // Not connected error
	ICQLegacySrvBusy              uint16 = 0x00FA // Server busy
	ICQLegacySrvSysMsgOnline      uint16 = 0x0104 // Online message
	ICQLegacySrvInfoReply         uint16 = 0x0118 // User info response (single)
	ICQLegacySrvExtInfoReply      uint16 = 0x0122 // Extended info response
	ICQLegacySrvInvalidUIN        uint16 = 0x012C // Invalid UIN
	ICQLegacySrvNoExtInfo         uint16 = 0x0136 // No extended info for the user
	ICQLegacySrvPasswordChanged   uint16 = 0x0140 // Password changed
	ICQLegacySrvSetBasicFail      uint16 = 0x0154 // Basic info of a new user refused (V2)
	ICQLegacySrvReconnect         uint16 = 0x015E // Request to open a peer connection
	ICQLegacySrvReconnectFail     uint16 = 0x0168 // A requested peer connection failed
	ICQLegacySrvUserStatus        uint16 = 0x01A4 // Status changed
	ICQLegacySrvAuthNeeded        uint16 = 0x01B8 // No authorization for a contact (V1, V2)
	ICQLegacySrvUnregistered      uint16 = 0x01CC // Account deleted (V2)
	ICQLegacySrvUnregisterFail    uint16 = 0x01D6 // Account not deleted (V2)
	ICQLegacySrvAuthSet           uint16 = 0x01F4 // Authorization mode changed
	ICQLegacySrvAuthSetFail       uint16 = 0x01FE // Authorization mode not changed
	ICQLegacySrvSysMsgDated       uint16 = 0x0208 // Message with a send time (V3)
	ICQLegacySrvUserListDone      uint16 = 0x021C // Contact list processed
	ICQLegacySrvRandomFound       uint16 = 0x024E // Random chat partner (V3)
	ICQLegacySrvWorkWebSet        uint16 = 0x0258 // Work web page updated (Groupware)
	ICQLegacySrvWorkWebFail       uint16 = 0x0262 // Work web page not updated (Groupware)
	ICQLegacySrvWorkSet           uint16 = 0x026C // Work details updated (Groupware)
	ICQLegacySrvWorkFail          uint16 = 0x0276 // Work details not updated (Groupware)
	ICQLegacySrvHomeSet           uint16 = 0x0280 // Home details updated (Groupware)
	ICQLegacySrvHomeFail          uint16 = 0x028A // Home details not updated (Groupware)
	ICQLegacySrvHomeWebSet        uint16 = 0x0294 // Home web page updated (Groupware)
	ICQLegacySrvHomeWebFail       uint16 = 0x029E // Home web page not updated (Groupware)
	ICQLegacySrvBoardSet          uint16 = 0x02A8 // Message board updated (Groupware)
	ICQLegacySrvBoardFail         uint16 = 0x02B2 // Message board not updated (Groupware)
	ICQLegacySrvUserInfoNone      uint16 = 0x02EE // No such user (Groupware)
	ICQLegacySrvBoard             uint16 = 0x0352 // Message board of a user (Groupware)
	ICQLegacySrvBoardNone         uint16 = 0x035C // No such user for a message board (Groupware)
	ICQLegacySrvMultipart         uint16 = 0x0366 // Part of a long reply (Groupware)
	ICQLegacySrvBroadcast         uint16 = 0x038E // Stored broadcast (Groupware)
	ICQLegacySrvBroadcastOnline   uint16 = 0x03A2 // Broadcast to online users (Groupware)
	ICQLegacySrvBroadcastsDone    uint16 = 0x0398 // End of stored broadcasts (Groupware)
	ICQLegacySrvUserInfoBasic     uint16 = 0x02E4 // Basic user info (nick, first, last, email, auth) - from v3_defines.h ICQ_CMDxSND_USERxINFO_BASIC
	ICQLegacySrvUserInfoWork      uint16 = 0x02F8 // Work info - from v3_defines.h ICQ_CMDxSND_USERxINFO_WORK
	ICQLegacySrvUserInfoWWeb      uint16 = 0x030C // Work web page - from v3_defines.h ICQ_CMDxSND_USERxINFO_WWEB
	ICQLegacySrvUserInfoHome      uint16 = 0x0320 // Home info - from v3_defines.h ICQ_CMDxSND_USERxINFO_HOME
	ICQLegacySrvUserInfoHWeb      uint16 = 0x0334 // Home web page - from v3_defines.h ICQ_CMDxSND_USERxINFO_HWEB
	ICQLegacySrvRegisterInfo      uint16 = 0x037A // Registration info (admin notes)
	ICQLegacySrvLoginErr          uint16 = 0x0370 // Login error
	ICQLegacySrvRegistrationOK    uint16 = 0x0384 // Registration successful with new UIN
	ICQLegacySrvMetaUser          uint16 = 0x03DE // Meta user response
	ICQLegacySrvPeerKey           uint16 = 0x06F4 // Authentication key for a peer
	ICQLegacySrvAckNewUIN         uint16 = 0x03FC // Registration successful
)

// META_USER Sub-Commands (V5)
const (
	// Set commands
	ICQLegacyMetaSetBasic        uint16 = 0x03E8 // Set basic info
	ICQLegacyMetaSetBasic2       uint16 = 0x03E9 // Set basic info (alt)
	ICQLegacyMetaSetWork         uint16 = 0x03F2 // Set work info
	ICQLegacyMetaSetWork2        uint16 = 0x03F3 // Set work info (alt)
	ICQLegacyMetaSetMore         uint16 = 0x03FC // Set more info
	ICQLegacyMetaSetMore2        uint16 = 0x03FD // Set more info (alt)
	ICQLegacyMetaSetAbout        uint16 = 0x0406 // Set about text
	ICQLegacyMetaSetInterests    uint16 = 0x0410 // Set interests
	ICQLegacyMetaSetAffiliations uint16 = 0x041A // Set affiliations
	ICQLegacyMetaSetSecurity     uint16 = 0x0424 // Set security options
	ICQLegacyMetaSetPass         uint16 = 0x042E // Change password
	ICQLegacyMetaSetHPCat        uint16 = 0x0442 // Set homepage category

	// Get commands
	ICQLegacyMetaUserFullInfo  uint16 = 0x04B0 // Request full user info
	ICQLegacyMetaUserFullInfo2 uint16 = 0x04B1 // Request full user info (alt)
	ICQLegacyMetaUserInfo      uint16 = 0x04BA // Request short user info
	ICQLegacyMetaUserUnreg     uint16 = 0x04C4 // Unregister account
	ICQLegacyMetaLoginInfo     uint16 = 0x04CE // Login info
	ICQLegacyMetaLoginInfo2    uint16 = 0x04CF // Login info (alt)

	// Search commands
	ICQLegacyMetaSearchName   uint16 = 0x0514 // Search by name
	ICQLegacyMetaSearchName2  uint16 = 0x0515 // Search by name (alt)
	ICQLegacyMetaSearchUIN    uint16 = 0x051E // Search by UIN
	ICQLegacyMetaSearchUIN2   uint16 = 0x051F // Search by UIN (alt)
	ICQLegacyMetaSearchEmail  uint16 = 0x0528 // Search by email
	ICQLegacyMetaSearchEmail2 uint16 = 0x0529 // Search by email (alt)
	ICQLegacyMetaSearchWhite  uint16 = 0x0532 // White pages search
	ICQLegacyMetaSearchWhite2 uint16 = 0x0533 // White pages search (alt)

	// Other
	ICQLegacyMetaUsageStats uint16 = 0x06B8 // Usage statistics
	ICQLegacyMetaLogin      uint16 = 0x07D0 // Meta login
)

// META_USER Server Response Sub-Commands
const (
	ICQLegacySrvMetaSetBasicAck     uint16 = 0x0064 // Set basic ack
	ICQLegacySrvMetaSetWorkAck      uint16 = 0x006E // Set work ack
	ICQLegacySrvMetaSetMoreAck      uint16 = 0x0078 // Set more ack
	ICQLegacySrvMetaSetAboutAck     uint16 = 0x0082 // Set about ack
	ICQLegacySrvMetaSetInterestsAck uint16 = 0x008C // Set interests ack
	ICQLegacySrvMetaSetAffilAck     uint16 = 0x0096 // Set affiliations ack
	ICQLegacySrvMetaSetSecureAck    uint16 = 0x00A0 // Set security ack
	ICQLegacySrvMetaSetPassAck      uint16 = 0x00AA // Set password ack
	ICQLegacySrvMetaUnregAck        uint16 = 0x00B4 // Unregister ack
	ICQLegacySrvMetaSetHPCatAck     uint16 = 0x00BE // Set homepage cat ack
	ICQLegacySrvMetaUserInfo2       uint16 = 0x00C8 // User info response
	ICQLegacySrvMetaInfoWork        uint16 = 0x00D2 // Work info response
	ICQLegacySrvMetaInfoMore        uint16 = 0x00DC // More info response
	ICQLegacySrvMetaInfoAbout       uint16 = 0x00E6 // About response
	ICQLegacySrvMetaInfoInterests   uint16 = 0x00F0 // Interests response
	ICQLegacySrvMetaInfoAffil       uint16 = 0x00FA // Affiliations response
	ICQLegacySrvMetaUserInfo        uint16 = 0x0104 // Short user info
	ICQLegacySrvMetaInfoHPCat       uint16 = 0x010E // Homepage category
	ICQLegacySrvMetaUserFound       uint16 = 0x0190 // Search result
	ICQLegacySrvMetaUserLastFound   uint16 = 0x019A // Last search result
	ICQLegacySrvMetaWhiteFound      uint16 = 0x01A4 // White pages result
	ICQLegacySrvMetaWhiteLastFound  uint16 = 0x01AE // Last white pages result
)

// Message Types
const (
	ICQLegacyMsgText       uint16 = 0x0001 // Plain text message
	ICQLegacyMsgChat       uint16 = 0x0002 // Chat request
	ICQLegacyMsgFile       uint16 = 0x0003 // File transfer request
	ICQLegacyMsgURL        uint16 = 0x0004 // URL with description
	ICQLegacyMsgRegistered uint16 = 0x0005 // A watched email address was registered
	ICQLegacyMsgAuthReq    uint16 = 0x0006 // Authorization request
	ICQLegacyMsgAuthDeny   uint16 = 0x0007 // Authorization denied
	ICQLegacyMsgAuthGrant  uint16 = 0x0008 // Authorization granted
	ICQLegacyMsgServer     uint16 = 0x0009 // Server message
	ICQLegacyMsgBroadcast  uint16 = 0x0017 // Broadcast
	ICQLegacyMsgAddMe      uint16 = 0x000B // Request to add the sender as a contact
	ICQLegacyMsgAdded      uint16 = 0x000C // "You were added" notification
	ICQLegacyMsgWWP        uint16 = 0x000D // Web pager message
	ICQLegacyMsgEmailPager uint16 = 0x000E // Email pager message
	ICQLegacyMsgContacts   uint16 = 0x0013 // Contact list sharing
	ICQLegacyMsgPlugin     uint16 = 0x001A // Plugin message
	ICQLegacyMsgAutoAway   uint16 = 0x00E8 // Auto-away message
	ICQLegacyMsgAutoOcc    uint16 = 0x00E9 // Auto-occupied message
	ICQLegacyMsgAutoNA     uint16 = 0x00EA // Auto-NA message
	ICQLegacyMsgAutoDND    uint16 = 0x00EB // Auto-DND message
	ICQLegacyMsgAutoFFC    uint16 = 0x00EC // Auto-FFC message
)

// User Status Codes
const (
	ICQLegacyStatusOnline    uint32 = 0x00000000 // Available
	ICQLegacyStatusAway      uint32 = 0x00000001 // Away from computer
	ICQLegacyStatusDND       uint32 = 0x00000002 // Do not disturb
	ICQLegacyStatusNA        uint32 = 0x00000004 // Not available
	ICQLegacyStatusOccupied  uint32 = 0x00000010 // Busy/Occupied
	ICQLegacyStatusFFC       uint32 = 0x00000020 // Free for chat
	ICQLegacyStatusInvisible uint32 = 0x00000100 // Hidden from others
)

// Status Flags (can be combined with status)
const (
	ICQLegacyStatusFlagWebAware uint32 = 0x00010000 // Web aware
	ICQLegacyStatusFlagHideIP   uint32 = 0x00020000 // Own IP address hidden from others
	ICQLegacyStatusFlagBirthday uint32 = 0x00080000 // Birthday flag
	ICQLegacyStatusFlagWebFront uint32 = 0x00200000 // Web front
	ICQLegacyStatusFlagDCAuth   uint32 = 0x10000000 // DC requires auth
	ICQLegacyStatusFlagDCCont   uint32 = 0x20000000 // DC only contacts
)

// Login Error Codes
const (
	ICQLegacyLoginErrSuccess       uint8 = 0x00 // Success
	ICQLegacyLoginErrBadPassword   uint8 = 0x01 // Invalid password
	ICQLegacyLoginErrBadUIN        uint8 = 0x02 // Invalid UIN
	ICQLegacyLoginErrNotRegistered uint8 = 0x03 // UIN not registered
	ICQLegacyLoginErrBusy          uint8 = 0x04 // Server busy
	ICQLegacyLoginErrRateLimit     uint8 = 0x05 // Rate limited
	ICQLegacyLoginErrOldVersion    uint8 = 0x06 // Client too old
	ICQLegacyLoginErrDualLogin     uint8 = 0x07 // Already logged in
	ICQLegacyLoginErrTryAgain      uint8 = 0x08 // Try again later
)

// Search Result Codes
const (
	ICQLegacySearchSuccess  uint8 = 0x00 // Search successful
	ICQLegacySearchNotFound uint8 = 0x01 // No results found
	ICQLegacySearchTooMany  uint8 = 0x02 // Too many results
	ICQLegacySearchError    uint8 = 0x03 // Search error
)

// Authorization Modes
const (
	ICQLegacyAuthNone     uint8 = 0x00 // No authorization required
	ICQLegacyAuthRequired uint8 = 0x01 // Authorization required
)

// Gender Codes
const (
	ICQLegacyGenderUnspecified uint8 = 0x00
	ICQLegacyGenderFemale      uint8 = 0x01
	ICQLegacyGenderMale        uint8 = 0x02
)
