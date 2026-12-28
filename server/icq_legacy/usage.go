package icq_legacy

import (
	"context"
	"time"

	"github.com/mk6i/open-oscar-server/state"
)

// Sizes of the usage reports in bytes. A report starts with the same fields in
// all versions, and later versions append more.
const (
	usageSizeV2        = 62
	usageSizeGroupware = 68
	usageSize98a       = 200
	usageSize98aLong   = 218
	usageSize99a       = 232
	usageSize99b       = 242
)

const (
	// surveyAgreed is set in the login flags of a user who takes part in the
	// anonymous usage survey.
	surveyAgreed uint32 = 0x10
	// surveyOptedOut is set in the build number of a report without counts. The
	// client of a user who does not take part sends its negative build number.
	surveyOptedOut uint16 = 0x8000
)

// surveyOccupations and surveyPlaces are the survey answers in the bits 5 to 6
// and 7 to 9 of the login flags.
var (
	surveyOccupations = [4]string{"", "student or not employed", "employed or self employed", "retired"}
	surveyPlaces      = [8]string{"", "at home only", "at work only", "primarily at home", "primarily at work"}
)

// parseUsageReport reads a usage report. It returns false for a report of a user
// who does not take part, and for one of an unknown size.
func parseUsageReport(block []byte) (report state.ICQUsageReport, ok bool) {
	switch len(block) {
	case usageSizeV2, usageSizeGroupware, usageSize98a, usageSize98aLong, usageSize99a, usageSize99b:
	default:
		return report, false
	}
	r := bodyReader{data: block}
	report.Build = r.uint16()
	if report.Build&surveyOptedOut != 0 {
		return report, false
	}
	report.PeriodStart = time.Unix(int64(r.uint32()), 0).UTC()

	report.Events = map[string]state.ICQUsageCounts{}
	count := func(events ...string) {
		for _, event := range events {
			report.Events[event] = state.ICQUsageCounts{
				Opened: int(r.uint16()), Sent: int(r.uint16()), Received: int(r.uint16()), Seconds: int(r.uint32()),
			}
		}
	}
	count("message", "chat", "file", "url", "program")
	for _, event := range []string{"web_pager", "email_express", "email"} {
		report.Events[event] = state.ICQUsageCounts{Received: int(r.uint16())}
	}
	if len(block) == usageSizeV2 {
		// This client never sets the times back, so they do not belong to the period.
		for event, counts := range report.Events {
			counts.Seconds = 0
			report.Events[event] = counts
		}
		return report, true
	}

	report.ChatWindows, report.ChatSeconds = int(r.uint16()), int(r.uint32())
	if len(block) == usageSizeGroupware {
		return report, true
	}
	count("contacts", "phone")
	r.uint32() // time of the report
	// Four rows by the state of the user, each with six kinds of windows. The
	// second row is for a connected user, and its first column for any window.
	r.take(6 * 4)
	report.WindowSeconds = int(r.uint32())
	r.take(17 * 4)
	r.uint16() // returns after a longer absence
	r.take(8)  // times of the last changes of the status and the connection
	report.Contacts = int(r.uint16())
	if len(block) > usageSize98a {
		report.ConnectedSeconds = int(r.uint32())
	}
	return report, true
}

// setSurvey keeps the login flags with the survey answers of the user.
func (s *LegacySession) setSurvey(flags uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.surveyFlags = flags
}

// survey returns the login flags of a user who takes part in the usage survey,
// or 0 for any other.
func (s *LegacySession) survey() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.surveyFlags&surveyAgreed == 0 {
		return 0
	}
	return s.surveyFlags
}

// saveUsageReport stores the usage report that starts with its size.
func (h *BaseHandler) saveUsageReport(session *LegacySession, data []byte) {
	r := bodyReader{data: data}
	block := r.take(int(r.uint16()))
	if r.failed {
		h.logger.Debug("malformed usage report", "uin", session.UIN)
		return
	}
	report, ok := parseUsageReport(block)
	if !ok {
		h.logger.Debug("usage report not stored", "uin", session.UIN, "size", len(block))
		return
	}
	report.UIN = session.UIN
	if flags := session.survey(); flags != 0 {
		report.Occupation, report.UsedAt = surveyOccupations[flags>>5&3], surveyPlaces[flags>>7&7]
	}
	if err := h.service.SaveUsageReport(context.Background(), report); err != nil {
		h.logger.Error("failed to save usage report", "uin", session.UIN, "err", err)
	}
}
