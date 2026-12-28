package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"

	"github.com/mk6i/open-oscar-server/state"
)

// Texts of the server for users without an account.
const (
	groupwareNoRegistration     = "Ask the administrator of this server for an account."
	groupwareRegistration       = "The administrator of this server reads your request and gives you a number and a password."
	groupwareRegistrationOK     = "Registration OK"
	groupwareRegistrationDenied = "Registration Denied"
)

// sendRegistrationInfo tells a client whether the server takes requests for an
// account, and sends the list of departments (0x037A). The client accepts this
// packet only in parts.
func (h *GroupwareHandler) sendRegistrationInfo(addr *net.UDPAddr, pkt *v3Packet) error {
	text, accept := groupwareNoRegistration, byte(0)
	var list state.ICQDepartmentList
	if h.service.TakesRegistrationRequests() {
		text, accept = groupwareRegistration, 1
		list = h.departments(context.Background())
	}
	notice := append(appendString(nil, text), accept)
	notice = appendString(notice, groupwareNoCompany)

	if len(list.Departments) == 0 {
		list.Version = 0
	}
	departments := binary.LittleEndian.AppendUint32(nil, list.Version)
	departments = binary.LittleEndian.AppendUint32(departments, uint32(len(list.Departments)))
	pieces := [][]byte{notice}
	for _, department := range list.Departments {
		entry := binary.LittleEndian.AppendUint32(nil, department.Code)
		entry = appendString(entry, encodeLegacyText(h.charset, department.Name))
		if len(departments)+len(entry) > groupwarePartLen {
			pieces, departments = append(pieces, departments), nil
		}
		departments = append(departments, entry...)
	}

	var defaults []byte
	for range 4 {
		defaults = appendString(defaults, "") // address, city, state and company
	}
	defaults = binary.LittleEndian.AppendUint32(defaults, 0) // zip code
	defaults = binary.LittleEndian.AppendUint16(defaults, 0) // country
	defaults = appendString(defaults, "")                    // web page
	if len(departments)+len(defaults) <= groupwarePartLen {
		pieces = append(pieces, append(departments, defaults...))
	} else {
		pieces = append(pieces, departments, defaults)
	}

	for i, part := range groupwareParts(ICQLegacySrvRegisterInfo, pkt.RequestID, 0, pieces) {
		packet := buildV3Packet(ICQLegacySrvMultipart, uint16(i), pkt.RequestID, 0, part)
		if err := h.sender.SendPacket(addr, packet); err != nil {
			return err
		}
	}
	return nil
}

// handleRegistrationRequest stores a request for an account (0x05E6) and returns
// the reply.
func (h *GroupwareHandler) handleRegistrationRequest(ctx context.Context, addr *net.UDPAddr, pkt *v3Packet) []byte {
	result := groupwareRegistrationDenied
	request, err := h.parseRegistrationRequest(ctx, pkt.Data)
	if err == nil {
		request.Address = addr.IP.String()
		err = h.service.RequestRegistration(ctx, request)
	}
	switch {
	case err == nil:
		result = groupwareRegistrationOK
	case !errors.Is(err, errRegistrationDisabled):
		h.logger.Info("registration request refused", "addr", addr.String(), "err", err)
	}
	return buildV3Packet(ICQLegacySrvRegistrationOK, pkt.SeqNum, pkt.RequestID, 0, appendString(nil, result))
}

func (h *GroupwareHandler) parseRegistrationRequest(ctx context.Context, data []byte) (state.ICQRegistrationRequest, error) {
	var request state.ICQRegistrationRequest
	r := bodyReader{data: data}
	text := func() string { return decodeLegacyText(h.charset, r.string()) }
	country := func() uint16 {
		if code := r.uint16(); code != profileNotEntered {
			return code
		}
		return 0
	}
	basic, more, work := &request.Profile.Basic, &request.Profile.More, &request.Profile.Work

	r.uint16() // build
	basic.Nickname, basic.FirstName, basic.LastName, basic.EmailAddress = text(), text(), text(), text()
	basic.PublishEmail = basic.EmailAddress != ""
	request.Profile.Permissions.AuthRequired = r.uint8() == 0
	basic.Address, basic.City, basic.State, basic.CountryCode = text(), text(), text(), country()
	basic.Phone, basic.Fax, basic.CellPhone = text(), text(), text()
	basic.ZIPCode = changedZIP("", r.uint32())
	if gender := r.uint8(); gender <= ICQLegacyGenderMale {
		more.Gender = uint16(gender)
	}
	age, day, month, year := r.uint16(), r.uint8(), r.uint8(), r.uint16()
	setGroupwareBirthday(more, day, month, year, age)
	more.HomePageAddr = text()
	work.Address, work.City, work.State, work.CountryCode = text(), text(), text(), country()
	work.Company, work.Position = text(), text()
	department := r.uint32()
	work.Phone, work.Fax, work.Pager = text(), text(), text()
	work.ZIPCode = changedZIP("", r.uint32())
	work.WebPage = text()
	request.Reason = text()
	if r.failed {
		return request, errMalformedRequest
	}
	if name, ok := h.departments(ctx).Name(department); ok {
		work.Department, work.DepartmentCode = name, department
	}
	return request, nil
}
