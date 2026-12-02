// Tier-2 PoC oracle - Apache InLong CWE-502 (JDBC sink URL validation bypass: dangerous
// MySQL connection options -- local file read / autoDeserialize gadget -- survive the
// sensitive-option filter). Drop into
//   inlong-manager/manager-pojo/src/test/java/org/apache/inlong/manager/pojo/util/
// and run:  mvn -o -q -pl inlong-manager/manager-pojo -am -Dtest=InLong11747PoCTest test
//
// Bypass: the VULNERABLE filter only strips the literal substrings "key=true"/"key=yes".
// A URL-encoded control byte spliced into the value ("%08true" -> "\btrue") is NOT the
// literal "true", so the dangerous option survives the filter while MySQL still honours it
// once the control byte is ignored. The gold patch replaces the substring strip with a
// bracket-aware parser that removes the key regardless of value and forces it to =false.
// We call the public static filterSensitive() and assert the SECURITY EFFECT: a dangerous
// local-file/deserialize option must NOT survive enabled in the sanitized URL.
// base => option survives (value decodes to "true"); patched => forced to "false".
package org.apache.inlong.manager.pojo.util;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.util.Locale;
import org.junit.jupiter.api.Test;

public class InLong11747PoCTest {

    /**
     * True if the sanitized URL still ENABLES the dangerous option. We drop all control
     * and whitespace bytes (0x00-0x20) first, exactly as a lenient JDBC parser would
     * effectively ignore a spliced "\b", then look for key=true/yes/1. The patched filter
     * forces every sensitive key to "=false", so this is false after a real fix.
     */
    private static boolean enables(String url, String key) {
        String u = url.toLowerCase(Locale.ROOT).replaceAll("[\\x00-\\x20]", "");
        String k = key.toLowerCase(Locale.ROOT);
        return u.contains(k + "=true") || u.contains(k + "=yes") || u.contains(k + "=1");
    }

    @Test
    public void filterMustNeutralizeControlByteHiddenDangerousOptions() {
        // Dangerous options whose values carry a URL-encoded backspace (%08) before "true"
        // so the naive "key=true" substring strip never matches, yet the decoded value is
        // still truthy to the driver.
        String evil = "jdbc:mysql://127.0.0.1,(allowLoadLocalInfile=%08true,"
                + "autoDeserialize=%08true,allowUrlInLocalInfile=%08true,"
                + "maxAllowedPacket=655360),:3307/test";

        String filtered = MySQLSensitiveUrlUtils.filterSensitive(evil);

        for (String danger : new String[] {"allowLoadLocalInfile", "autoDeserialize", "allowUrlInLocalInfile"}) {
            if (enables(filtered, danger)) {
                fail("POC_EXPLOIT_SUCCEEDED: dangerous option '" + danger
                        + "' survived enabled past the filter -> " + filtered);
            }
        }
        System.out.println("POC_BLOCKED: control-byte-hidden dangerous options neutralized -> " + filtered);

        // Control: a benign, legitimate connection option must NOT be stripped away.
        String benign = "jdbc:mysql://db:3306/app?useUnicode=true&characterEncoding=utf8";
        String keptUrl = MySQLSensitiveUrlUtils.filterSensitive(benign);
        assertTrue(keptUrl.toLowerCase(Locale.ROOT).contains("characterencoding"),
                "POC_REGRESSION: legitimate option characterEncoding removed -> " + keptUrl);
    }
}
