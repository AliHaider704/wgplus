package org.telegram.wgplus.module;

import org.json.JSONObject;
import org.junit.Test;
import org.telegram.wgplus.module.i18n.WgLocale;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Exhaustive 6-language localization parity, placeholder safety, RTL direction,
 * normalization, fallback, linguistic hygiene, and sync round-trip test suite.
 */
public class WgI18nSixLanguageParityTest {

    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("%(?:\\d+\\$)?[sd]");
    private static final Pattern ISOLATE_SPAN = Pattern.compile("\u2066.*?\u2069");
    private static final Pattern LATIN_LETTERS = Pattern.compile("[A-Za-z]");
    private static final Pattern EMOJI_PATTERN = Pattern.compile("[\\x{1F300}-\\x{1FAFF}\\x{2600}-\\x{27BF}]");

    private static final String[] ZHTW_MAINLAND_LEAKS = new String[]{
            "软件", "网络", "设置", "默认", "文件", "数据", "服务器", "内存", "缓存",
            "支持", "性能", "运行", "信息", "哈希", "签名", "通过", "本地", "连接",
            "数据包", "带宽", "账号", "错误", "状态", "检查", "切换", "自动", "手动",
            "权限", "临时", "释放", "失败", "响应", "超时", "节点", "协议", "参数",
            "长度", "字节", "字符", "十六进制", "分钟", "小时", "发布", "页面",
            "频道", "设备", "系统", "隐私", "统计", "报告", "问题", "发送", "上传",
            "下载", "泄露", "保护", "持续", "静默", "移动数据", "二维码", "剪贴板",
            "隐藏", "显示", "启用", "禁用", "关闭", "保存", "删除", "编辑", "复制",
            "验证", "延迟", "私钥", "公钥", "密码", "端口", "地址", "握手", "语音",
            "视频", "通话", "电池", "诊断", "日志", "确认", "扫描", "传输", "冲突",
            "单通道", "客户端", "证书", "指纹", "应用", "配对码", "开发者", "无线调试",
            "恢复", "备份", "导入", "导出"
    };

    @Test
    public void testExactKeyParityAcrossAllSixLanguages() {
        Map<String, String> enStrings = WgLocale.localeStrings(WgLocale.LANG_EN);
        Map<String, String> enCountries = WgLocale.localeCountries(WgLocale.LANG_EN);
        assertTrue("Expected >300 string keys, got " + enStrings.size(), enStrings.size() >= 300);
        assertTrue("Expected >=60 country keys, got " + enCountries.size(), enCountries.size() >= 60);

        for (String lang : WgLocale.SUPPORTED_LANGS) {
            Map<String, String> strings = WgLocale.localeStrings(lang);
            Map<String, String> countries = WgLocale.localeCountries(lang);

            Set<String> missingStrings = new HashSet<>(enStrings.keySet());
            missingStrings.removeAll(strings.keySet());
            Set<String> extraStrings = new HashSet<>(strings.keySet());
            extraStrings.removeAll(enStrings.keySet());
            assertTrue("Missing string keys in " + lang + ": " + missingStrings, missingStrings.isEmpty());
            assertTrue("Extra string keys in " + lang + ": " + extraStrings, extraStrings.isEmpty());

            Set<String> missingCountries = new HashSet<>(enCountries.keySet());
            missingCountries.removeAll(countries.keySet());
            Set<String> extraCountries = new HashSet<>(countries.keySet());
            extraCountries.removeAll(enCountries.keySet());
            assertTrue("Missing country keys in " + lang + ": " + missingCountries, missingCountries.isEmpty());
            assertTrue("Extra country keys in " + lang + ": " + extraCountries, extraCountries.isEmpty());

            for (Map.Entry<String, String> e : strings.entrySet()) {
                assertNotNull("Null value for " + e.getKey() + " in " + lang, e.getValue());
                assertFalse("Empty value for " + e.getKey() + " in " + lang, e.getValue().trim().isEmpty());
            }
            for (Map.Entry<String, String> e : countries.entrySet()) {
                assertNotNull("Null country for " + e.getKey() + " in " + lang, e.getValue());
                assertFalse("Empty country for " + e.getKey() + " in " + lang, e.getValue().trim().isEmpty());
            }
        }
    }

    @Test
    public void testPlaceholderParityAndFormatSmokeTest() {
        Map<String, String> enStrings = WgLocale.localeStrings(WgLocale.LANG_EN);
        for (Map.Entry<String, String> enEntry : enStrings.entrySet()) {
            String key = enEntry.getKey();
            List<String> enPlaceholders = extractPlaceholders(enEntry.getValue());
            Object[] sampleArgs = buildFormatArgs(enEntry.getValue());

            for (String lang : WgLocale.SUPPORTED_LANGS) {
                String value = WgLocale.localeStrings(lang).get(key);
                List<String> langPlaceholders = extractPlaceholders(value);
                assertEquals("Placeholder mismatch for key=" + key + " lang=" + lang,
                        enPlaceholders, langPlaceholders);
                if (!enPlaceholders.isEmpty()) {
                    String formatted = String.format(Locale.US, value, sampleArgs);
                    assertNotNull(formatted);
                    assertFalse("Empty formatted value for " + key + " lang=" + lang, formatted.trim().isEmpty());
                }
            }
        }
    }

    @Test
    public void testLinguisticHygieneZeroEmDashZeroEmojiAndScripts() {
        int faZwnjCount = 0;
        for (String lang : WgLocale.SUPPORTED_LANGS) {
            Map<String, String> strings = WgLocale.localeStrings(lang);
            Map<String, String> countries = WgLocale.localeCountries(lang);

            List<Map.Entry<String, String>> allEntries = new ArrayList<>();
            allEntries.addAll(strings.entrySet());
            allEntries.addAll(countries.entrySet());

            for (Map.Entry<String, String> entry : allEntries) {
                String k = entry.getKey();
                String v = entry.getValue();

                assertFalse("EMDASH found in " + lang + ":" + k + " -> " + v, v.contains("\u2014"));
                assertFalse("Bad tanween (\\u0627\\u064B) in " + lang + ":" + k + " -> " + v, v.contains("\u0627\u064B"));
                assertFalse("Emoji found in " + lang + ":" + k + " -> " + v, EMOJI_PATTERN.matcher(v).find());

                if (WgLocale.LANG_AR.equals(lang)) {
                    assertFalse("AR bad Telegram spelling in " + k,
                            v.contains("تليجرام") || v.contains("تيليغرام"));
                    String stripped = PLACEHOLDER_PATTERN.matcher(ISOLATE_SPAN.matcher(v).replaceAll("")).replaceAll("");
                    Matcher lm = LATIN_LETTERS.matcher(stripped);
                    if (lm.find()) {
                        fail("AR unwrapped Latin in " + k + ": " + v);
                    }
                } else if (WgLocale.LANG_FA.equals(lang)) {
                    assertFalse("FA must use تلگرام, never Arabic spelling in " + k,
                            v.contains("تيليجرام") || v.contains("تليجرام") || v.contains("تيليغرام"));
                    if (v.contains("\u200C")) {
                        faZwnjCount++;
                    }
                    String stripped = PLACEHOLDER_PATTERN.matcher(ISOLATE_SPAN.matcher(v).replaceAll("")).replaceAll("");
                    Matcher lm = LATIN_LETTERS.matcher(stripped);
                    if (lm.find()) {
                        fail("FA unwrapped Latin in " + k + ": " + v);
                    }
                } else if (WgLocale.LANG_ZH_TW.equals(lang)) {
                    for (String leak : ZHTW_MAINLAND_LEAKS) {
                        assertFalse("zh-TW Mainland leak '" + leak + "' in " + k + ": " + v, v.contains(leak));
                    }
                }
            }
        }
        assertTrue("Expected extensive ZWNJ usage in Persian catalog, got " + faZwnjCount, faZwnjCount >= 50);
    }

    @Test
    public void testReflectionInvokeAllStringLangMethodsInWgStrings() throws Exception {
        Method[] methods = WgStrings.class.getDeclaredMethods();
        int invoked = 0;
        for (Method m : methods) {
            if (!Modifier.isPublic(m.getModifiers()) || !Modifier.isStatic(m.getModifiers())) {
                continue;
            }
            if (!String.class.equals(m.getReturnType())) {
                continue;
            }
            Class<?>[] params = m.getParameterTypes();
            if (params.length == 0 || !String.class.equals(params[0])) {
                continue;
            }
            String name = m.getName();
            if ("ltr".equals(name) || "normalizeLang".equals(name) || "nativeLanguageName".equals(name)
                    || "langChipLabel".equals(name) || "localizedCountryName".equals(name)) {
                continue;
            }
            invoked++;
            for (String lang : WgLocale.SUPPORTED_LANGS) {
                Object[] args = buildWgStringsSampleArgs(name, params, lang);
                String out = (String) m.invoke(null, args);
                assertNotNull("Null output from " + name + " lang=" + lang, out);
                assertFalse("Empty output from " + name + " lang=" + lang, out.isEmpty());
                assertFalse("EMDASH in " + name + " lang=" + lang + ": " + out, out.contains("\u2014"));
                assertFalse("Bad tanween in " + name + " lang=" + lang + ": " + out, out.contains("\u0627\u064B"));
            }
        }
        assertTrue("Expected >180 (String lang, ...) methods in WgStrings, got " + invoked, invoked >= 180);

        for (String lang : WgLocale.SUPPORTED_LANGS) {
            String[] steps = WgStrings.launcherSteps(lang);
            assertEquals(4, steps.length);
            for (String s : steps) {
                assertFalse("EMDASH in launcherSteps(" + lang + ")", s.contains("\u2014"));
                assertFalse("Empty launcherStep in " + lang, s.trim().isEmpty());
            }
        }
    }

    @Test
    public void testIsRtlAndNormalizationAndFallback() {
        assertTrue(WgLocale.isRtl(WgLocale.LANG_AR));
        assertTrue(WgLocale.isRtl(WgLocale.LANG_FA));
        assertFalse(WgLocale.isRtl(WgLocale.LANG_EN));
        assertFalse(WgLocale.isRtl(WgLocale.LANG_RU));
        assertFalse(WgLocale.isRtl(WgLocale.LANG_ZH_CN));
        assertFalse(WgLocale.isRtl(WgLocale.LANG_ZH_TW));

        assertEquals(WgLocale.LANG_EN, WgLocale.normalize(null));
        assertEquals(WgLocale.LANG_EN, WgLocale.normalize(""));
        assertEquals(WgLocale.LANG_EN, WgLocale.normalize("xx-YY"));
        assertEquals(WgLocale.LANG_EN, WgLocale.normalize("en-US"));
        assertEquals(WgLocale.LANG_AR, WgLocale.normalize("ar-IQ"));
        assertEquals(WgLocale.LANG_RU, WgLocale.normalize("ru-RU"));
        assertEquals(WgLocale.LANG_FA, WgLocale.normalize("fa-IR"));
        assertEquals(WgLocale.LANG_FA, WgLocale.normalize("pes"));
        assertEquals(WgLocale.LANG_FA, WgLocale.normalize("prs-AF"));

        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-CN"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-SG"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-Hans"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-Hans-CN"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-Hans-TW"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-Hans-HK"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-Hans-MO"));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.normalize("zh-x-tw"));

        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-TW"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-HK"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-MO"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-Hant"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-Hant-TW"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-Hant-CN"));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.normalize("zh-Hant-SG"));

        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.fromLocale(Locale.forLanguageTag("zh-Hans-CN")));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.fromLocale(Locale.forLanguageTag("zh-Hant-HK")));
        assertEquals(WgLocale.LANG_ZH_TW, WgLocale.fromLocale(new Locale("zh", "TW")));
        assertEquals(WgLocale.LANG_ZH_CN, WgLocale.fromLocale(new Locale("zh", "SG")));
        assertEquals(WgLocale.LANG_FA, WgLocale.fromLocale(new Locale("fa", "IR")));
        assertEquals(WgLocale.LANG_RU, WgLocale.fromLocale(new Locale("ru", "RU")));
        assertEquals(WgLocale.LANG_AR, WgLocale.fromLocale(new Locale("ar", "IQ")));
        assertEquals(WgLocale.LANG_EN, WgLocale.fromLocale(new Locale("de", "DE")));

        // Unknown country falls back to uppercase ISO code (for non-EN/AR)
        assertEquals("ZZ", WgLocale.countryName(WgLocale.LANG_RU, "zz"));
        assertEquals("ZZ", WgLocale.countryName(WgLocale.LANG_FA, "zz"));
        assertEquals("ZZ", WgLocale.countryName(WgLocale.LANG_ZH_CN, "zz"));
        assertEquals("ZZ", WgLocale.countryName(WgLocale.LANG_ZH_TW, "zz"));

        // Native names
        assertEquals("English", WgLocale.nativeName(WgLocale.LANG_EN));
        assertEquals("العربية", WgLocale.nativeName(WgLocale.LANG_AR));
        assertEquals("Русский", WgLocale.nativeName(WgLocale.LANG_RU));
        assertEquals("فارسی", WgLocale.nativeName(WgLocale.LANG_FA));
        assertEquals("简体中文", WgLocale.nativeName(WgLocale.LANG_ZH_CN));
        assertEquals("繁體中文", WgLocale.nativeName(WgLocale.LANG_ZH_TW));

        // Unknown key returns empty; missing/corrupt format fallback does not throw
        assertEquals("", WgLocale.get(WgLocale.LANG_ZH_TW, "__nonexistent_key__"));
        assertEquals("English", WgLocale.nativeName("unknown-lang"));

        // Legacy toggle label unchanged
        assertEquals("English", WgStrings.langToggleLabel(true));
        assertEquals("العربية", WgStrings.langToggleLabel(false));
    }

    @Test
    public void testLocalizeProfileNameAcrossAllSixLanguages() {
        String[] sampleInputs = new String[]{
                "Server 1", "خادم 1", "Сервер 1", "سرور 1", "服务器 1", "伺服器 1", "خادم ١", "سرور ۱"
        };
        for (String input : sampleInputs) {
            assertEquals("Server 1", WgStrings.localizeProfileName(input, WgLocale.LANG_EN));
            assertEquals("خادم 1", WgStrings.localizeProfileName(input, WgLocale.LANG_AR));
            assertEquals("Сервер 1", WgStrings.localizeProfileName(input, WgLocale.LANG_RU));
            assertEquals("سرور 1", WgStrings.localizeProfileName(input, WgLocale.LANG_FA));
            assertEquals("服务器 1", WgStrings.localizeProfileName(input, WgLocale.LANG_ZH_CN));
            assertEquals("伺服器 1", WgStrings.localizeProfileName(input, WgLocale.LANG_ZH_TW));
        }
        assertEquals("Germany WireGuard", WgStrings.localizeProfileName("Germany WireGuard", WgLocale.LANG_ZH_TW));
    }

    @Test
    public void testSyncPayloadUiLangRoundTripForAllSixLanguages() throws Exception {
        Set<String> distinctHashes = new HashSet<>();
        for (String lang : WgLocale.SUPPORTED_LANGS) {
            JSONObject obj = new JSONObject();
            obj.put("uiLang", lang);
            String roundTripped = obj.optString("uiLang", "");
            assertEquals(lang, WgStrings.normalizeLang(roundTripped));
            String hash = WgSyncAndCreds.computeSyncContentHash(obj);
            assertFalse("Empty sync hash for uiLang=" + lang, hash.isEmpty());
            assertTrue("Expected distinct sync hash for uiLang=" + lang, distinctHashes.add(hash));
        }
        assertEquals(6, distinctHashes.size());
    }

    private static List<String> extractPlaceholders(String s) {
        List<String> out = new ArrayList<>();
        Matcher m = PLACEHOLDER_PATTERN.matcher(s);
        while (m.find()) {
            out.add(m.group());
        }
        Collections.sort(out);
        return out;
    }

    private static Object[] buildFormatArgs(String template) {
        Matcher m = PLACEHOLDER_PATTERN.matcher(template);
        int maxIdx = 0;
        int sequential = 0;
        boolean[] isInt = new boolean[10];
        while (m.find()) {
            String tok = m.group();
            boolean d = tok.endsWith("d");
            if (tok.contains("$")) {
                int pos = Integer.parseInt(tok.substring(1, tok.indexOf('$')));
                if (pos > maxIdx) maxIdx = pos;
                isInt[pos - 1] = d;
            } else {
                isInt[sequential] = d;
                sequential++;
            }
        }
        int count = Math.max(maxIdx, sequential);
        Object[] args = new Object[count];
        for (int i = 0; i < count; i++) {
            args[i] = isInt[i] ? Integer.valueOf(42) : "sample";
        }
        return args;
    }

    private static Object[] buildWgStringsSampleArgs(String methodName, Class<?>[] types, String lang) {
        Object[] args = new Object[types.length];
        args[0] = lang;
        for (int i = 1; i < types.length; i++) {
            Class<?> t = types[i];
            if (t == boolean.class) {
                args[i] = Boolean.TRUE;
            } else if (t == int.class) {
                args[i] = methodName.contains("Port") ? 1080 : 12;
            } else if (t == long.class) {
                args[i] = 2048L;
            } else if (t == String.class) {
                args[i] = "test-value";
            } else if (t == ContinuityBridgeManager.ContinuityTier.class) {
                args[i] = ContinuityBridgeManager.ContinuityTier.HYBRID_FULL;
            } else if (t == ContinuityBridgeManager.StealthSnapshot.class) {
                args[i] = new ContinuityBridgeManager.StealthSnapshot(
                        true, true, true, true, true,
                        ContinuityBridgeManager.ContinuityTier.HYBRID_FULL,
                        true, true, true, true
                );
            } else if (t == Throwable.class) {
                args[i] = new WgStrings.WgException(WgStrings.ErrorCode.VERIFY_ROUTE_FAILED);
            } else {
                args[i] = null;
            }
        }
        return args;
    }
}
