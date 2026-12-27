package config

import "strings"

// SupportedLanguages lists all UI language codes in display order.
var SupportedLanguages = []string{"en", "ar", "ru", "fa", "zh-CN", "zh-TW"}

// NormalizeLanguage maps any BCP-47 tag or legacy value to a supported UI language code.
func NormalizeLanguage(tag string) string {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tag), "_", "-"))
	if norm == "" {
		return "en"
	}
	if norm == "en" || strings.HasPrefix(norm, "en-") {
		return "en"
	}
	if norm == "ar" || strings.HasPrefix(norm, "ar-") {
		return "ar"
	}
	if norm == "ru" || strings.HasPrefix(norm, "ru-") {
		return "ru"
	}
	if norm == "fa" || strings.HasPrefix(norm, "fa-") ||
		norm == "pes" || strings.HasPrefix(norm, "pes-") ||
		norm == "prs" || strings.HasPrefix(norm, "prs-") {
		return "fa"
	}
	if strings.HasPrefix(norm, "zh-hant") ||
		norm == "zh-tw" || strings.HasPrefix(norm, "zh-tw-") ||
		norm == "zh-hk" || strings.HasPrefix(norm, "zh-hk-") ||
		norm == "zh-mo" || strings.HasPrefix(norm, "zh-mo-") {
		return "zh-TW"
	}
	if norm == "zh" ||
		strings.HasPrefix(norm, "zh-hans") ||
		norm == "zh-cn" || strings.HasPrefix(norm, "zh-cn-") ||
		norm == "zh-sg" || strings.HasPrefix(norm, "zh-sg-") {
		return "zh-CN"
	}
	return "en"
}

// IsRtlLanguage reports whether the normalized language uses right-to-left layout.
func IsRtlLanguage(lang string) bool {
	code := NormalizeLanguage(lang)
	return code == "ar" || code == "fa"
}
