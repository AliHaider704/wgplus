package org.telegram.wgplus.module.i18n;

import android.os.Build;

import java.util.Collections;
import java.util.IllegalFormatException;
import java.util.Locale;
import java.util.Map;

/**
 * Central locale dispatcher for the 6 supported UI languages:
 * English (en), Arabic (ar), Russian (ru), Persian (fa),
 * Simplified Chinese (zh-CN), and Traditional Chinese (zh-TW).
 */
public final class WgLocale {

    public static final String LANG_EN = "en";
    public static final String LANG_AR = "ar";
    public static final String LANG_RU = "ru";
    public static final String LANG_FA = "fa";
    public static final String LANG_ZH_CN = "zh-CN";
    public static final String LANG_ZH_TW = "zh-TW";

    public static final String[] SUPPORTED_LANGS = new String[]{
            LANG_EN, LANG_AR, LANG_RU, LANG_FA, LANG_ZH_CN, LANG_ZH_TW
    };

    private WgLocale() {
    }

    /**
     * Wraps technical LTR tokens (IP, CIDR, host:port, Latin identifiers) in Unicode
     * Left-to-Right Isolate so punctuation never flips inside RTL text.
     */
    public static String ltr(String token) {
        if (token == null || token.isEmpty()) {
            return "";
        }
        return "\u2066" + token + "\u2069";
    }

    public static String normalize(String tag) {
        if (tag == null) {
            return LANG_EN;
        }
        String clean = tag.trim().replace('_', '-').toLowerCase(Locale.ROOT);
        if (clean.isEmpty()) {
            return LANG_EN;
        }
        String[] parts = clean.split("-");
        String primary = parts[0];
        if (primary.equals("ar")) {
            return LANG_AR;
        }
        if (primary.equals("ru")) {
            return LANG_RU;
        }
        if (primary.equals("fa") || primary.equals("pes") || primary.equals("prs")) {
            return LANG_FA;
        }
        if (primary.equals("zh")) {
            boolean hasHans = false;
            boolean hasHant = false;
            boolean hasTradRegion = false;
            for (int i = 1; i < parts.length; i++) {
                String sub = parts[i];
                if (sub.isEmpty()) {
                    continue;
                }
                // Stop before BCP 47 extension / private-use singletons (e.g. zh-x-tw)
                if (sub.length() == 1) {
                    break;
                }
                if (sub.equals("hans")) {
                    hasHans = true;
                } else if (sub.equals("hant")) {
                    hasHant = true;
                } else if (sub.equals("tw") || sub.equals("hk") || sub.equals("mo")) {
                    hasTradRegion = true;
                }
            }
            if (hasHans) {
                return LANG_ZH_CN;
            }
            if (hasHant || hasTradRegion) {
                return LANG_ZH_TW;
            }
            return LANG_ZH_CN;
        }
        if (primary.equals("en")) {
            return LANG_EN;
        }
        return LANG_EN;
    }

    public static String fromLocale(Locale locale) {
        if (locale == null) {
            return LANG_EN;
        }
        String language = locale.getLanguage();
        String langLower = language == null ? "" : language.trim().toLowerCase(Locale.ROOT);
        if (langLower.isEmpty()) {
            return LANG_EN;
        }
        if (langLower.equals("ar")) {
            return LANG_AR;
        }
        if (langLower.equals("ru")) {
            return LANG_RU;
        }
        if (langLower.equals("fa") || langLower.equals("pes") || langLower.equals("prs")) {
            return LANG_FA;
        }
        if (langLower.equals("zh")) {
            String script = "";
            if (Build.VERSION.SDK_INT >= 21) {
                try {
                    String s = locale.getScript();
                    if (s != null) {
                        script = s.trim().toLowerCase(Locale.ROOT);
                    }
                } catch (Throwable ignored) {
                }
            }
            String repr = locale.toString().toLowerCase(Locale.ROOT);
            if ("hant".equals(script) || repr.contains("#hant") || repr.contains("-hant") || repr.contains("_hant")) {
                return LANG_ZH_TW;
            }
            if ("hans".equals(script) || repr.contains("#hans") || repr.contains("-hans") || repr.contains("_hans")) {
                return LANG_ZH_CN;
            }
            String country = locale.getCountry();
            String countryUpper = country == null ? "" : country.trim().toUpperCase(Locale.ROOT);
            if ("TW".equals(countryUpper) || "HK".equals(countryUpper) || "MO".equals(countryUpper)) {
                return LANG_ZH_TW;
            }
            if ("CN".equals(countryUpper) || "SG".equals(countryUpper)) {
                return LANG_ZH_CN;
            }
            return LANG_ZH_CN;
        }
        return normalize(locale.toString());
    }

    public static boolean isRtl(String lang) {
        String norm = normalize(lang);
        return LANG_AR.equals(norm) || LANG_FA.equals(norm);
    }

    public static String nativeName(String lang) {
        String norm = normalize(lang);
        switch (norm) {
            case LANG_AR:
                return "\u0627\u0644\u0639\u0631\u0628\u064A\u0629";
            case LANG_RU:
                return "\u0420\u0443\u0441\u0441\u043A\u0438\u0439";
            case LANG_FA:
                return "\u0641\u0627\u0631\u0633\u06CC";
            case LANG_ZH_CN:
                return "\u7B80\u4F53\u4E2D\u6587";
            case LANG_ZH_TW:
                return "\u7E41\u9AD4\u4E2D\u6587";
            case LANG_EN:
            default:
                return "English";
        }
    }

    public static String get(String lang, String key) {
        if (key == null || key.isEmpty()) {
            return "";
        }
        Map<String, String> map = localeStrings(lang);
        String val = map.get(key);
        if (val != null && !val.isEmpty()) {
            return val;
        }
        String fallback = WgLocaleEn.STRINGS.get(key);
        return fallback != null ? fallback : "";
    }

    public static String format(String lang, String key, Object... args) {
        String template = get(lang, key);
        if (template.isEmpty()) {
            return "";
        }
        if (args == null || args.length == 0) {
            return template;
        }
        try {
            return String.format(Locale.US, template, args);
        } catch (IllegalFormatException ignored) {
            String enTemplate = WgLocaleEn.STRINGS.get(key);
            if (enTemplate != null && !enTemplate.isEmpty()) {
                try {
                    return String.format(Locale.US, enTemplate, args);
                } catch (IllegalFormatException ignored2) {
                    return enTemplate;
                }
            }
            return template;
        }
    }

    public static String countryName(String lang, String isoCode) {
        if (isoCode == null || isoCode.trim().isEmpty()) {
            return get(lang, "countryUnknown");
        }
        String upper = isoCode.trim().toUpperCase(Locale.ROOT);
        String norm = normalize(lang);
        Map<String, String> countries = localeCountries(norm);
        String mapped = countries.get(upper);
        if (mapped != null && !mapped.isEmpty()) {
            return mapped;
        }
        if (LANG_EN.equals(norm)) {
            String displayEn = new Locale("", upper).getDisplayCountry(Locale.ENGLISH);
            if (displayEn == null || displayEn.trim().isEmpty() || displayEn.equalsIgnoreCase(upper)) {
                return upper;
            }
            return displayEn + " (" + upper + ")";
        }
        if (LANG_AR.equals(norm)) {
            String display = new Locale("", upper).getDisplayCountry(new Locale("ar"));
            if (display != null && !display.trim().isEmpty() && !display.equalsIgnoreCase(upper)) {
                return display;
            }
            return get(norm, "countryOther");
        }
        return upper;
    }

    public static Map<String, String> localeStrings(String lang) {
        String norm = normalize(lang);
        switch (norm) {
            case LANG_AR:
                return Collections.unmodifiableMap(WgLocaleAr.STRINGS);
            case LANG_RU:
                return Collections.unmodifiableMap(WgLocaleRu.STRINGS);
            case LANG_FA:
                return Collections.unmodifiableMap(WgLocaleFa.STRINGS);
            case LANG_ZH_CN:
                return Collections.unmodifiableMap(WgLocaleZhCn.STRINGS);
            case LANG_ZH_TW:
                return Collections.unmodifiableMap(WgLocaleZhTw.STRINGS);
            case LANG_EN:
            default:
                return Collections.unmodifiableMap(WgLocaleEn.STRINGS);
        }
    }

    public static Map<String, String> localeCountries(String lang) {
        String norm = normalize(lang);
        switch (norm) {
            case LANG_AR:
                return Collections.unmodifiableMap(WgLocaleAr.COUNTRIES);
            case LANG_RU:
                return Collections.unmodifiableMap(WgLocaleRu.COUNTRIES);
            case LANG_FA:
                return Collections.unmodifiableMap(WgLocaleFa.COUNTRIES);
            case LANG_ZH_CN:
                return Collections.unmodifiableMap(WgLocaleZhCn.COUNTRIES);
            case LANG_ZH_TW:
                return Collections.unmodifiableMap(WgLocaleZhTw.COUNTRIES);
            case LANG_EN:
            default:
                return Collections.unmodifiableMap(WgLocaleEn.COUNTRIES);
        }
    }
}
