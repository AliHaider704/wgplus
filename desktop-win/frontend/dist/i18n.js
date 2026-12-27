import { lri } from "./i18n/lri.js";
import { en } from "./i18n/en.js";
import { ar } from "./i18n/ar.js";
import { ru } from "./i18n/ru.js";
import { fa } from "./i18n/fa.js";
import { zhCN } from "./i18n/zh-CN.js";
import { zhTW } from "./i18n/zh-TW.js";

export { lri };

export const SUPPORTED_LANGUAGES = ["en", "ar", "ru", "fa", "zh-CN", "zh-TW"];

export const LANGUAGE_META = {
  en: { code: "en", nativeName: "English", dir: "ltr" },
  ar: { code: "ar", nativeName: "العربية", dir: "rtl" },
  ru: { code: "ru", nativeName: "Русский", dir: "ltr" },
  fa: { code: "fa", nativeName: "فارسی", dir: "rtl" },
  "zh-CN": { code: "zh-CN", nativeName: "简体中文", dir: "ltr" },
  "zh-TW": { code: "zh-TW", nativeName: "繁體中文", dir: "ltr" },
};

export const STRINGS = {
  en,
  ar,
  ru,
  fa,
  "zh-CN": zhCN,
  "zh-TW": zhTW,
};

export function normalizeLanguage(tag) {
  if (typeof tag !== "string") return "en";
  const norm = tag.trim().toLowerCase().replace(/_/g, "-");
  if (!norm) return "en";
  if (norm === "en" || norm.startsWith("en-")) return "en";
  if (norm === "ar" || norm.startsWith("ar-")) return "ar";
  if (norm === "ru" || norm.startsWith("ru-")) return "ru";
  if (
    norm === "fa" || norm.startsWith("fa-") ||
    norm === "pes" || norm.startsWith("pes-") ||
    norm === "prs" || norm.startsWith("prs-")
  ) {
    return "fa";
  }
  if (
    norm.startsWith("zh-hant") ||
    norm === "zh-tw" || norm.startsWith("zh-tw-") ||
    norm === "zh-hk" || norm.startsWith("zh-hk-") ||
    norm === "zh-mo" || norm.startsWith("zh-mo-")
  ) {
    return "zh-TW";
  }
  if (
    norm === "zh" ||
    norm.startsWith("zh-hans") ||
    norm === "zh-cn" || norm.startsWith("zh-cn-") ||
    norm === "zh-sg" || norm.startsWith("zh-sg-")
  ) {
    return "zh-CN";
  }
  return "en";
}

export function isRtlLanguage(lang) {
  const code = normalizeLanguage(lang);
  return code === "ar" || code === "fa";
}

export function detectSystemLanguage() {
  if (typeof navigator === "undefined") return "en";
  const candidates = [];
  if (Array.isArray(navigator.languages)) {
    candidates.push(...navigator.languages);
  }
  if (navigator.language) {
    candidates.push(navigator.language);
  }
  for (const tag of candidates) {
    const raw = String(tag || "").trim().toLowerCase().replace(/_/g, "-");
    if (!raw) continue;
    const isKnown =
      raw === "en" || raw.startsWith("en-") ||
      raw === "ar" || raw.startsWith("ar-") ||
      raw === "ru" || raw.startsWith("ru-") ||
      raw === "fa" || raw.startsWith("fa-") ||
      raw === "pes" || raw.startsWith("pes-") ||
      raw === "prs" || raw.startsWith("prs-") ||
      raw === "zh" || raw.startsWith("zh-");
    if (isKnown) {
      return normalizeLanguage(raw);
    }
  }
  return "en";
}

export function getStrings(lang) {
  const code = normalizeLanguage(lang);
  const base = STRINGS.en;
  if (code === "en") return base;
  const target = STRINGS[code];
  if (!target) return base;
  const out = { ...base };
  for (const key of Object.keys(base)) {
    const val = target[key];
    if (typeof val === "function") {
      out[key] = val;
    } else if (typeof val === "string" && val.length > 0) {
      out[key] = val;
    }
  }
  return out;
}
