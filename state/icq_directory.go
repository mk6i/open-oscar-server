package state

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ICQDirectoryField is a profile field that a directory search compares.
type ICQDirectoryField uint8

const (
	// ICQDirectoryNothing is a field that no user has.
	ICQDirectoryNothing ICQDirectoryField = iota
	ICQDirectoryUIN
	ICQDirectoryAge
	ICQDirectoryNickname
	ICQDirectoryFirstName
	ICQDirectoryLastName
	ICQDirectoryEmail
	ICQDirectoryCity
	ICQDirectoryState
	ICQDirectoryCountry
	ICQDirectoryCompany
	ICQDirectoryPosition
	ICQDirectoryWorkCity
	ICQDirectoryWorkState
	ICQDirectoryWorkCountry
	ICQDirectoryDepartment
	ICQDirectoryDepartmentCode
	ICQDirectoryGender
	ICQDirectoryOccupation
	ICQDirectoryLanguage
	ICQDirectoryPastAffiliation
	ICQDirectoryInterest
	ICQDirectoryAffiliation
	ICQDirectoryHomepage
)

// ICQDirectoryMatch says how a field is compared with a value.
type ICQDirectoryMatch uint8

const (
	ICQDirectoryContains ICQDirectoryMatch = iota
	ICQDirectoryLacks
	ICQDirectoryIs
	ICQDirectoryIsNot
	ICQDirectoryBeginsWith
	ICQDirectoryEndsWith
	// ICQDirectoryPattern compares the whole text. In the value, * stands for any
	// characters.
	ICQDirectoryPattern
	// ICQDirectoryAtLeast and ICQDirectoryAtMost compare numbers.
	ICQDirectoryAtLeast
	ICQDirectoryAtMost
)

// ICQDirectoryCriterion is one condition of a directory search. Text is compared
// without regard to case. Numbers and codes are compared for equality, unless
// Match names a limit.
//
// Affiliations, interests and the homepage have a category and a text. They match
// when the category is equal and Value occurs in the text, whatever Match says.
type ICQDirectoryCriterion struct {
	Field    ICQDirectoryField
	Match    ICQDirectoryMatch
	Value    string
	Category uint16 // 0 = any category
}

// icqDirectoryNumbers are the SQL expressions of the numeric fields. The
// expression is NULL for a user who has not entered the number.
var icqDirectoryNumbers = map[ICQDirectoryField]string{
	ICQDirectoryNothing: `NULL`,
	ICQDirectoryUIN:     `CAST(identScreenName AS INTEGER)`,
	ICQDirectoryAge: `CASE WHEN icq_moreInfo_birthYear > 0 THEN
		CAST(strftime('%Y', 'now') AS INTEGER) - icq_moreInfo_birthYear -
		(icq_moreInfo_birthMonth > 0 AND icq_moreInfo_birthDay > 0 AND
			strftime('%m%d', 'now') < printf('%02d%02d', icq_moreInfo_birthMonth, icq_moreInfo_birthDay))
		END`,
	ICQDirectoryCountry:        `NULLIF(icq_basicInfo_countryCode, 0)`,
	ICQDirectoryWorkCountry:    `NULLIF(icq_workInfo_countryCode, 0)`,
	ICQDirectoryGender:         `NULLIF(icq_moreInfo_gender, 0)`,
	ICQDirectoryDepartmentCode: `NULLIF(icq_workInfo_departmentCode, 0)`,
	ICQDirectoryOccupation:     `NULLIF(icq_workInfo_occupationCode, 0)`,
}

// icqDirectoryTexts are the SQL expressions of the text fields. An email address
// is searched only when its user publishes it; %s stands for its column.
var icqDirectoryTexts = map[ICQDirectoryField]string{
	ICQDirectoryNickname:   `icq_basicInfo_nickName`,
	ICQDirectoryFirstName:  `icq_basicInfo_firstName`,
	ICQDirectoryLastName:   `icq_basicInfo_lastName`,
	ICQDirectoryEmail:      `CASE WHEN icq_basicInfo_publishEmail = 1 THEN %s ELSE '' END`,
	ICQDirectoryCity:       `icq_basicInfo_city`,
	ICQDirectoryState:      `icq_basicInfo_state`,
	ICQDirectoryCompany:    `icq_workInfo_company`,
	ICQDirectoryPosition:   `icq_workInfo_position`,
	ICQDirectoryWorkCity:   `icq_workInfo_city`,
	ICQDirectoryWorkState:  `icq_workInfo_state`,
	ICQDirectoryDepartment: `icq_workInfo_department`,
}

// icqDirectoryEmails are the columns that a search for an email address compares.
var icqDirectoryEmails = []string{
	`icq_basicInfo_emailAddress`, `icq_basicInfo_secondEmail`, `icq_basicInfo_oldEmail`,
}

// icqDirectoryCategories are the pairs of a category and a text of the fields
// that have both.
var icqDirectoryCategories = map[ICQDirectoryField][][2]string{
	ICQDirectoryPastAffiliation: {
		{"icq_affiliations_pastCode1", "icq_affiliations_pastKeyword1"},
		{"icq_affiliations_pastCode2", "icq_affiliations_pastKeyword2"},
		{"icq_affiliations_pastCode3", "icq_affiliations_pastKeyword3"},
	},
	ICQDirectoryAffiliation: {
		{"icq_affiliations_currentCode1", "icq_affiliations_currentKeyword1"},
		{"icq_affiliations_currentCode2", "icq_affiliations_currentKeyword2"},
		{"icq_affiliations_currentCode3", "icq_affiliations_currentKeyword3"},
	},
	ICQDirectoryInterest: {
		{"icq_interests_code1", "icq_interests_keyword1"},
		{"icq_interests_code2", "icq_interests_keyword2"},
		{"icq_interests_code3", "icq_interests_keyword3"},
		{"icq_interests_code4", "icq_interests_keyword4"},
	},
	ICQDirectoryHomepage: {
		{"icq_homepageCategory_index", "icq_homepageCategory_description"},
	},
}

// likePattern escapes a text for LIKE ... ESCAPE '\', with * for any characters.
func likePattern(text string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`, `*`, `%`).Replace(text)
}

// whereCategory returns the SQL condition for a field with categories. Every
// pair whose category is not 0 is compared.
func (c ICQDirectoryCriterion) whereCategory(pairs [][2]string) (string, []any) {
	var clauses []string
	var args []any
	for _, pair := range pairs {
		clause := fmt.Sprintf(`(IFNULL(%s, 0) != 0 AND LOWER(IFNULL(%s, '')) LIKE LOWER(?) ESCAPE '\'`, pair[0], pair[1])
		args = append(args, "%"+likePattern(c.Value)+"%")
		if c.Category != 0 {
			clause += fmt.Sprintf(" AND %s = ?", pair[0])
			args = append(args, c.Category)
		}
		clauses = append(clauses, clause+")")
	}
	return "(" + strings.Join(clauses, " OR ") + ")", args
}

// where returns the SQL condition of the criterion and its arguments.
func (c ICQDirectoryCriterion) where() (string, []any, error) {
	if pairs, ok := icqDirectoryCategories[c.Field]; ok {
		clause, args := c.whereCategory(pairs)
		return clause, args, nil
	}
	numberExpr, isNumber := icqDirectoryNumbers[c.Field]
	if isNumber || c.Field == ICQDirectoryLanguage {
		number, err := strconv.ParseUint(strings.TrimSpace(c.Value), 10, 32)
		if err != nil {
			return "", nil, fmt.Errorf("search value is not a number: %w", err)
		}
		switch {
		case !isNumber:
			return `? IN (icq_moreInfo_lang1, icq_moreInfo_lang2, icq_moreInfo_lang3)`, []any{number}, nil
		case c.Match == ICQDirectoryAtLeast:
			return fmt.Sprintf("(%s) >= ?", numberExpr), []any{number}, nil
		case c.Match == ICQDirectoryAtMost:
			return fmt.Sprintf("(%s) <= ?", numberExpr), []any{number}, nil
		}
		return fmt.Sprintf("(%s) = ?", numberExpr), []any{number}, nil
	}

	expr, ok := icqDirectoryTexts[c.Field]
	if !ok {
		return "", nil, fmt.Errorf("unknown directory field %d", c.Field)
	}
	if c.Field != ICQDirectoryEmail {
		return c.whereText(expr)
	}

	var args []any
	var clauses []string
	for _, column := range icqDirectoryEmails {
		clause, clauseArgs, err := c.whereText(fmt.Sprintf(expr, column))
		if err != nil {
			return "", nil, err
		}
		clauses = append(clauses, clause)
		args = append(args, clauseArgs...)
	}
	operator := " OR "
	if c.Match == ICQDirectoryLacks || c.Match == ICQDirectoryIsNot {
		operator = " AND "
	}
	return "(" + strings.Join(clauses, operator) + ")", args, nil
}

// whereText returns the SQL condition that the text of an expression matches the
// value of the criterion.
func (c ICQDirectoryCriterion) whereText(expr string) (string, []any, error) {
	expr = fmt.Sprintf("LOWER(IFNULL(%s, ''))", expr)
	value := []any{c.Value}
	switch c.Match {
	case ICQDirectoryContains:
		return fmt.Sprintf("INSTR(%s, LOWER(?)) > 0", expr), value, nil
	case ICQDirectoryLacks:
		return fmt.Sprintf("INSTR(%s, LOWER(?)) = 0", expr), value, nil
	case ICQDirectoryIs:
		return fmt.Sprintf("%s = LOWER(?)", expr), value, nil
	case ICQDirectoryIsNot:
		return fmt.Sprintf("%s != LOWER(?)", expr), value, nil
	case ICQDirectoryBeginsWith:
		return fmt.Sprintf("SUBSTR(%s, 1, LENGTH(?)) = LOWER(?)", expr), append(value, c.Value), nil
	case ICQDirectoryEndsWith:
		return fmt.Sprintf("(LENGTH(?) = 0 OR SUBSTR(%s, -LENGTH(?)) = LOWER(?))", expr),
			append(value, c.Value, c.Value), nil
	case ICQDirectoryPattern:
		return fmt.Sprintf(`%s LIKE LOWER(?) ESCAPE '\'`, expr), []any{likePattern(c.Value)}, nil
	}
	return "", nil, fmt.Errorf("unknown directory match %d", c.Match)
}

// SearchICQDirectory returns up to limit ICQ users for whom all criteria of at
// least one alternative hold, in the order of their UINs. Without criteria it
// returns [ErrICQSearchEmptyCriteria].
func (f SQLiteUserStore) SearchICQDirectory(ctx context.Context, alternatives [][]ICQDirectoryCriterion, limit int) ([]User, error) {
	var args []any
	var choices []string
	for _, criteria := range alternatives {
		var clauses []string
		for _, criterion := range criteria {
			clause, clauseArgs, err := criterion.where()
			if err != nil {
				return nil, fmt.Errorf("SearchICQDirectory: %w", err)
			}
			clauses = append(clauses, clause)
			args = append(args, clauseArgs...)
		}
		if len(clauses) > 0 {
			choices = append(choices, "("+strings.Join(clauses, " AND ")+")")
		}
	}
	if len(choices) == 0 {
		return nil, ErrICQSearchEmptyCriteria
	}

	// queryActiveUsers appends its own condition, so the limit is part of a subquery
	where := fmt.Sprintf(`identScreenName IN (
		SELECT identScreenName FROM users
		WHERE isICQ = 1 AND (%s)
		ORDER BY CAST(identScreenName AS INTEGER)
		LIMIT %d)`, strings.Join(choices, " OR "), limit)
	users, err := f.queryActiveUsers(ctx, where, args)
	if err != nil {
		return nil, fmt.Errorf("SearchICQDirectory: %w", err)
	}
	return users, nil
}
