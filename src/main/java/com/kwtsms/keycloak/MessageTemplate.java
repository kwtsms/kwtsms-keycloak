/*
 * FILE:      src/main/java/com/kwtsms/keycloak/MessageTemplate.java
 * CREATED:   2026-11-09 17:13 +03
 * TASK:      int-new W4
 * AUTHOR:    M Alhassoun
 * WHAT:      Picks the English or Arabic SMS template by locale and fills {code}, {ttl_minutes}, {ttl_text} and {realm}.
 * WHY:       Users whose Keycloak locale is Arabic get the SMS in Arabic; everyone else gets English.
 * USAGE:     String t = MessageTemplate.pick(locale, s.templateEn, s.templateAr);
 *            String sms = MessageTemplate.render(t, code, 5, "My Realm");
 * DEPENDS:   Java 17 only.
 */
package com.kwtsms.keycloak;

import java.util.Locale;

public final class MessageTemplate {

    private MessageTemplate() {
    }

    /** Arabic template when the locale language starts with "ar", else English. */
    public static String pick(Locale locale, String templateEn, String templateAr) {
        return isArabic(locale) ? templateAr : templateEn;
    }

    public static boolean isArabic(Locale locale) {
        return locale != null && locale.getLanguage() != null
                && locale.getLanguage().toLowerCase(Locale.ROOT).startsWith("ar");
    }

    /**
     * Replace the placeholders. The code is inserted last so a realm name that contains "{code}" cannot
     * repeat or move the code.
     */
    public static String render(String template, String code, int ttlMinutes, String realm, boolean arabic) {
        String t = template == null ? "" : template;
        String r = realm == null ? "" : realm.replace("{code}", "");
        String ttlText = arabic ? arabicCount(ttlMinutes, "دقيقة", "دقيقتين", "دقائق")
                : ttlMinutes + (ttlMinutes == 1 ? " minute" : " minutes");
        return t.replace("{ttl_text}", ttlText)
                .replace("{ttl_minutes}", Integer.toString(ttlMinutes))
                .replace("{realm}", r)
                .replace("{code}", code);
    }

    /**
     * A number with its Arabic noun, for use after a preposition: 1 and 2 are written as words, 3 to 10 take the
     * plural, 11 and more take the singular. From 100 the last two digits decide.
     */
    static String arabicCount(long n, String one, String two, String few) {
        if (n == 1) return one + " واحدة";
        if (n == 2) return two;
        long last = n % 100;
        return n + " " + (last >= 3 && last <= 10 ? few : one);
    }

    /** Seconds in Arabic, for the wait message. */
    static String arabicSeconds(long n) {
        return arabicCount(n, "ثانية", "ثانيتين", "ثوانٍ");
    }
}
