package foodgroup

import (
	"context"
	"errors"
	"fmt"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// NewUserLookupService returns a new instance of UserLookupService.
func NewUserLookupService(profileManager ProfileManager) UserLookupService {
	return UserLookupService{
		profileManager: profileManager,
	}
}

// UserLookupService implements the UserLookup food group.
type UserLookupService struct {
	profileManager ProfileManager
}

// FindByEmail searches for a user by email address. A user is found only if
// their regStatus allows full disclosure.
func (s UserLookupService) FindByEmail(ctx context.Context, inFrame wire.SNACFrame, inBody wire.SNAC_0x0A_0x02_UserLookupFindByEmail) (wire.SNACMessage, error) {
	user, err := s.profileManager.FindByAIMEmail(ctx, string(inBody.Email))
	if err != nil {
		if errors.Is(err, state.ErrNoUser) {
			return wire.SNACMessage{
				Frame: wire.SNACFrame{
					FoodGroup: wire.UserLookup,
					SubGroup:  wire.UserLookupErr,
					RequestID: inFrame.RequestID,
				},
				Body: wire.UserLookupErrNoUserFound,
			}, nil
		}
		return wire.SNACMessage{}, fmt.Errorf("error looking up user by email: %w", err)
	}

	if uint16(user.RegStatus) == wire.AdminInfoRegStatusNoDisclosure ||
		uint16(user.RegStatus) == wire.AdminInfoRegStatusLimitDisclosure {
		return wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.UserLookup,
				SubGroup:  wire.UserLookupErr,
				RequestID: inFrame.RequestID,
			},
			Body: wire.UserLookupErrNoUserFound,
		}, nil
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.UserLookup,
			SubGroup:  wire.UserLookupFindReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x0A_0x03_UserLookupFindReply{
			TLVRestBlock: wire.TLVRestBlock{
				TLVList: wire.TLVList{
					wire.NewTLVBE(wire.UserLookupTLVEmailAddress, user.DisplayScreenName),
				},
			},
		},
	}, nil
}
