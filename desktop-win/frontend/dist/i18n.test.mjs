import test from "node:test";
import assert from "node:assert/strict";
import {
  SUPPORTED_LANGUAGES,
  LANGUAGE_META,
  STRINGS,
  getStrings,
  normalizeLanguage,
  isRtlLanguage,
  lri,
} from "./i18n.js";

const EXPECTED_LANGS = ["en", "ar", "ru", "fa", "zh-CN", "zh-TW"];
const ZHTW_MAINLAND_LEAKS = [
  "软件", "网络", "设置", "默认", "文件", "数据", "服务器", "内存",
  "缓存", "支持", "性能", "运行", "信息", "哈希", "签名", "通过",
  "本地", "连接", "数据包", "带宽", "客户端", "剪贴板", "窗口",
  "密钥", "链接", "检测", "刷新", "诊断", "报告", "导入", "导出",
  "复制", "粘贴", "删除", "编辑", "扫描", "备份", "高级", "回环", "便携",
];

const RE_LRI_SPAN = /\u2066[^\u2069]*\u2069/g;
const RE_LATIN = /[A-Za-z]/;
const RE_ARABIC = /[\u0600-\u06FF]/;
const RE_EMOJI = /[\p{Extended_Pictographic}]/u;

test("supported languages list and metadata", () => {
  assert.deepEqual(SUPPORTED_LANGUAGES, EXPECTED_LANGS);
  for (const lang of EXPECTED_LANGS) {
    assert.ok(LANGUAGE_META[lang], `missing LANGUAGE_META for ${lang}`);
    assert.equal(LANGUAGE_META[lang].code, lang);
    assert.ok(LANGUAGE_META[lang].nativeName.length > 0);
    assert.equal(LANGUAGE_META[lang].dir, isRtlLanguage(lang) ? "rtl" : "ltr");
  }
});

test("normalization and RTL rules", () => {
  const cases = [
    ["en", "en"],
    ["en-US", "en"],
    ["EN_GB", "en"],
    ["ar", "ar"],
    ["ar-IQ", "ar"],
    ["ru", "ru"],
    ["ru-RU", "ru"],
    ["fa", "fa"],
    ["fa-IR", "fa"],
    ["pes", "fa"],
    ["prs-AF", "fa"],
    ["zh", "zh-CN"],
    ["zh-CN", "zh-CN"],
    ["zh_SG", "zh-CN"],
    ["zh-Hans", "zh-CN"],
    ["zh-Hans-CN", "zh-CN"],
    ["zh-TW", "zh-TW"],
    ["zh_HK", "zh-TW"],
    ["zh-MO", "zh-TW"],
    ["zh-Hant", "zh-TW"],
    ["zh-Hant-TW", "zh-TW"],
    ["fr-FR", "en"],
    ["de", "en"],
    ["", "en"],
    [null, "en"],
    [undefined, "en"],
  ];
  for (const [input, expected] of cases) {
    assert.equal(normalizeLanguage(input), expected, `normalizeLanguage(${String(input)})`);
  }
  assert.equal(isRtlLanguage("ar"), true);
  assert.equal(isRtlLanguage("fa"), true);
  assert.equal(isRtlLanguage("en"), false);
  assert.equal(isRtlLanguage("ru"), false);
  assert.equal(isRtlLanguage("zh-CN"), false);
  assert.equal(isRtlLanguage("zh-TW"), false);
  assert.equal(lri("127.0.0.1"), "\u2066127.0.0.1\u2069");
});

test("exact 1:1 key parity and zero empty values across all 6 languages", () => {
  const baseKeys = Object.keys(STRINGS.en).sort();
  assert.ok(baseKeys.length >= 200, `expected >= 200 keys, got ${baseKeys.length}`);

  for (const lang of EXPECTED_LANGS) {
    const dict = STRINGS[lang];
    assert.ok(dict, `missing STRINGS[${lang}]`);
    const keys = Object.keys(dict).sort();
    const missing = baseKeys.filter((k) => !(k in dict));
    const extra = keys.filter((k) => !(k in STRINGS.en));
    assert.deepEqual(missing, [], `${lang} missing keys`);
    assert.deepEqual(extra, [], `${lang} extra keys`);

    for (const k of baseKeys) {
      assert.equal(typeof dict[k], typeof STRINGS.en[k], `${lang}.${k} type mismatch`);
      if (typeof dict[k] === "string") {
        assert.ok(dict[k].trim().length > 0, `${lang}.${k} is empty`);
      }
    }
  }
});

test("every function-valued key invokes cleanly in all 6 languages", () => {
  const sampleArgs = {
    quickBindText: ["Telegram Desktop"],
    toastQuickWarpApplied: ["Telegram, AyuGram"],
    handshakeAge: [12],
    clientConns: [3],
    mtuTag: [1280],
    mtuLiveTag: [1360],
    confirmDelete: ["Server 1"],
    guardModeDesc: [4],
    socksAuthDesc: ["wguser"],
    toastApplied: ["Telegram Desktop"],
    toastAppliedCopy: ["Telegram Portable"],
    toastMtuFound: [1380],
  };

  const fnKeys = Object.keys(STRINGS.en).filter((k) => typeof STRINGS.en[k] === "function");
  for (const k of fnKeys) {
    assert.ok(k in sampleArgs, `add sample args for function key ${k}`);
  }

  for (const lang of EXPECTED_LANGS) {
    const dict = getStrings(lang);
    for (const k of fnKeys) {
      const out = dict[k](...sampleArgs[k]);
      assert.equal(typeof out, "string", `${lang}.${k} must return string`);
      assert.ok(out.length > 0, `${lang}.${k} returned empty string`);
      assert.equal(out.includes("\u2014"), false, `${lang}.${k} contains U+2014`);
      assert.equal(RE_EMOJI.test(out), false, `${lang}.${k} contains emoji`);
    }
    // Also exercise falsy branch of socksAuthDesc
    const emptyAuth = dict.socksAuthDesc("");
    assert.equal(typeof emptyAuth, "string");
    assert.ok(emptyAuth.length > 0);
  }
});

test("deterministic missing-key fallback to English", () => {
  const orig = STRINGS.ru.appTitle;
  try {
    delete STRINGS.ru.appTitle;
    const resolved = getStrings("ru");
    assert.equal(resolved.appTitle, STRINGS.en.appTitle);
    assert.equal(resolved.connect, STRINGS.ru.connect);
  } finally {
    STRINGS.ru.appTitle = orig;
  }
  assert.equal(getStrings("unknown-XX").appTitle, STRINGS.en.appTitle);
});

test("linguistic purity: zero em-dash, zero emoji, Arabic/Persian/zh-TW rules", () => {
  for (const lang of EXPECTED_LANGS) {
    const dict = STRINGS[lang];
    let faHasZwnj = false;
    for (const [k, raw] of Object.entries(dict)) {
      const val = typeof raw === "function" ? raw("sample") : raw;
      assert.equal(val.includes("\u2014"), false, `${lang}.${k} contains U+2014`);
      assert.equal(RE_EMOJI.test(val), false, `${lang}.${k} contains emoji`);

      if (lang === "en" && k !== "langToggle") {
        assert.equal(RE_ARABIC.test(val), false, `en.${k} contains Arabic text`);
      }

      if (lang === "ar") {
        assert.equal(val.includes("\u0627\u064B"), false, `ar.${k} malformed tanween`);
        assert.equal(val.includes("تليجرام"), false, `ar.${k} bad Telegram spelling`);
        assert.equal(val.includes("تيليغرام"), false, `ar.${k} bad Telegram spelling`);
        if (k !== "langToggle") {
          const checkVal = typeof raw === "function" ? raw("Server-Test") : raw;
          const stripped = checkVal.replace(RE_LRI_SPAN, "");
          assert.equal(RE_LATIN.test(stripped), false, `ar.${k} un-isolated Latin: ${stripped}`);
        }
      }

      if (lang === "fa") {
        if (val.includes("\u200C")) faHasZwnj = true;
        assert.equal(val.includes("تيليجرام"), false, `fa.${k} must use تلگرام`);
        assert.equal(val.includes("تليجرام"), false, `fa.${k} must use تلگرام`);
        assert.equal(val.includes("تيليغرام"), false, `fa.${k} must use تلگرام`);
        if (k !== "langToggle") {
          const checkVal = typeof raw === "function" ? raw("Server-Test") : raw;
          const stripped = checkVal.replace(RE_LRI_SPAN, "");
          assert.equal(RE_LATIN.test(stripped), false, `fa.${k} un-isolated Latin: ${stripped}`);
        }
      }

      if (lang === "zh-TW") {
        for (const leak of ZHTW_MAINLAND_LEAKS) {
          assert.equal(val.includes(leak), false, `zh-TW.${k} contains Mainland leak "${leak}": ${val}`);
        }
      }
    }
    if (lang === "fa") {
      assert.equal(faHasZwnj, true, "fa dictionary must use ZWNJ (U+200C)");
    }
  }
});
