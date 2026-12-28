package icq_legacy

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// latinPunctuation holds the plain forms of punctuation and signs.
var latinPunctuation = map[rune]string{
	'“': "\"", '”': "\"", '„': "\"", '«': "\"", '»': "\"", '‘': "'", '’': "'", '‚': "'",
	'–': "-", '—': "-", '…': "...", '€': "EUR", '№': "No", '•': "*", '™': "(TM)", '©': "(C)",
	'®': "(R)", '\u00a0': " ", '·': ".",
}

// latinWordStarts holds the Ukrainian letters with another form at the start of a word.
var latinWordStarts = map[rune]string{
	'є': "ye", 'ї': "yi", 'й': "y", 'ю': "yu", 'я': "ya",
}

// latinCyrillic follows the Ukrainian national system of 2010.
var latinCyrillic = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "h", 'ґ': "g", 'д': "d", 'е': "e", 'є': "ie",
	'ж': "zh", 'з': "z", 'и': "y", 'і': "i", 'ї': "i", 'й': "i", 'к': "k", 'л': "l",
	'м': "m", 'н': "n", 'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t", 'у': "u",
	'ф': "f", 'х': "kh", 'ц': "ts", 'ч': "ch", 'ш': "sh", 'щ': "shch", 'ь': "", 'ю': "iu",
	'я': "ia", 'ʼ': "", 'ё': "io", 'ы': "y", 'э': "e", 'ъ': "", 'ў': "u", 'ђ': "dj",
	'ј': "j", 'љ': "lj", 'њ': "nj", 'ћ': "c", 'џ': "dz", 'ѓ': "gj", 'ќ': "kj", 'ѕ': "dz",
}

// latinGreek holds the Latin forms of Greek letters.
var latinGreek = map[rune]string{
	'α': "a", 'β': "v", 'γ': "g", 'δ': "d", 'ε': "e", 'ζ': "z", 'η': "i", 'θ': "th",
	'ι': "i", 'κ': "k", 'λ': "l", 'μ': "m", 'ν': "n", 'ξ': "x", 'ο': "o", 'π': "p",
	'ρ': "r", 'σ': "s", 'ς': "s", 'τ': "t", 'υ': "y", 'φ': "f", 'χ': "ch", 'ψ': "ps",
	'ω': "o",
}

// latinArmenian holds the Latin forms of Armenian letters.
var latinArmenian = map[rune]string{
	'ա': "a", 'բ': "b", 'գ': "g", 'դ': "d", 'ե': "e", 'զ': "z", 'է': "e", 'ը': "y",
	'թ': "t'", 'ժ': "zh", 'ի': "i", 'լ': "l", 'խ': "kh", 'ծ': "ts", 'կ': "k", 'հ': "h",
	'ձ': "dz", 'ղ': "gh", 'ճ': "ch", 'մ': "m", 'յ': "y", 'ն': "n", 'շ': "sh", 'ո': "o",
	'չ': "ch'", 'պ': "p", 'ջ': "j", 'ռ': "r", 'ս': "s", 'վ': "v", 'տ': "t", 'ր': "r",
	'ց': "ts'", 'ւ': "w", 'փ': "p'", 'ք': "k'", 'օ': "o", 'ֆ': "f", 'և': "ev",
}

// latinGeorgian holds the Latin forms of Georgian letters.
var latinGeorgian = map[rune]string{
	'ა': "a", 'ბ': "b", 'გ': "g", 'დ': "d", 'ე': "e", 'ვ': "v", 'ზ': "z", 'თ': "t",
	'ი': "i", 'კ': "k'", 'ლ': "l", 'მ': "m", 'ნ': "n", 'ო': "o", 'პ': "p'", 'ჟ': "zh",
	'რ': "r", 'ს': "s", 'ტ': "t'", 'უ': "u", 'ფ': "p", 'ქ': "k", 'ღ': "gh", 'ყ': "q'",
	'შ': "sh", 'ჩ': "ch", 'ც': "ts", 'ძ': "dz", 'წ': "ts'", 'ჭ': "ch'", 'ხ': "kh", 'ჯ': "j",
	'ჰ': "h",
}

// latinHebrew holds the Latin forms of Hebrew letters.
var latinHebrew = map[rune]string{
	'\u05d0': "'", '\u05d1': "b", '\u05d2': "g", '\u05d3': "d", '\u05d4': "h", '\u05d5': "v", '\u05d6': "z", '\u05d7': "kh",
	'\u05d8': "t", '\u05d9': "y", '\u05db': "k", '\u05da': "k", '\u05dc': "l", '\u05de': "m", '\u05dd': "m", '\u05e0': "n",
	'\u05df': "n", '\u05e1': "s", '\u05e2': "'", '\u05e4': "p", '\u05e3': "p", '\u05e6': "ts", '\u05e5': "ts", '\u05e7': "k",
	'\u05e8': "r", '\u05e9': "sh", '\u05ea': "t",
}

// latinArabic holds the Latin forms of Arabic and Persian letters and digits.
var latinArabic = map[rune]string{
	'\u0627': "a", '\u0623': "a", '\u0625': "i", '\u0622': "a", '\u0628': "b", '\u062a': "t", '\u062b': "th", '\u062c': "j",
	'\u062d': "h", '\u062e': "kh", '\u062f': "d", '\u0630': "dh", '\u0631': "r", '\u0632': "z", '\u0633': "s", '\u0634': "sh",
	'\u0635': "s", '\u0636': "d", '\u0637': "t", '\u0638': "z", '\u0639': "'", '\u063a': "gh", '\u0641': "f", '\u0642': "q",
	'\u0643': "k", '\u0644': "l", '\u0645': "m", '\u0646': "n", '\u0647': "h", '\u0648': "w", '\u064a': "y", '\u0649': "a",
	'\u0629': "h", '\u0621': "'", '\u0624': "'", '\u0626': "'", '\u067e': "p", '\u0686': "ch", '\u0698': "zh", '\u06af': "g",
	'\u06a9': "k", '\u06cc': "y", '\u060c': ",", '\u061b': ";", '\u061f': "?", '\u0660': "0", '\u0661': "1", '\u0662': "2",
	'\u0663': "3", '\u0664': "4", '\u0665': "5", '\u0666': "6", '\u0667': "7", '\u0668': "8", '\u0669': "9", '\u06f0': "0",
	'\u06f1': "1", '\u06f2': "2", '\u06f3': "3", '\u06f4': "4", '\u06f5': "5", '\u06f6': "6", '\u06f7': "7", '\u06f8': "8",
	'\u06f9': "9",
}

// latinOther holds Latin letters that do not consist of a letter and a mark.
var latinOther = map[rune]string{
	'ł': "l", 'đ': "d", 'ø': "o", 'ß': "ss", 'æ': "ae", 'œ': "oe", 'þ': "th", 'ð': "d",
	'ı': "i",
}

// latinLetters lists the tables of letters.
var latinLetters = []map[rune]string{
	latinCyrillic, latinGreek, latinArmenian, latinGeorgian, latinHebrew, latinArabic, latinOther,
}

// latinForm returns the Latin form of a character that a code page lacks.
// previous is the character before it in the text, or 0.
func latinForm(r, previous rune) (string, bool) {
	if form, ok := latinPunctuation[r]; ok {
		return form, true
	}
	lower := unicode.ToLower(r)
	if form, ok := latinWordStarts[lower]; ok && !unicode.IsLetter(previous) {
		return likeCase(form, r), true
	}
	if lower == 'г' && unicode.ToLower(previous) == 'з' {
		return likeCase("gh", r), true
	}
	for _, letters := range latinLetters {
		if form, ok := letters[lower]; ok {
			return likeCase(form, r), true
		}
	}

	parts := norm.NFKD.String(string(r))
	if parts == string(r) {
		return "", false
	}
	var sb strings.Builder
	for _, part := range parts {
		switch {
		case unicode.Is(unicode.Mn, part):
		case part <= unicode.MaxASCII:
			sb.WriteRune(part)
		default:
			form, ok := latinForm(part, previous)
			if !ok {
				return "", false
			}
			sb.WriteString(form)
		}
	}
	return sb.String(), true
}

// likeCase returns a Latin form with a capital first letter for a capital.
func likeCase(form string, r rune) string {
	if form == "" || !unicode.IsUpper(r) {
		return form
	}
	return strings.ToUpper(form[:1]) + form[1:]
}
