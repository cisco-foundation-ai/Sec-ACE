package emissary.util.shell;

import emissary.config.Configurator;
import emissary.config.ServiceConfigGuide;
import emissary.test.core.junit5.UnitTest;

import org.junit.jupiter.api.Test;

/**
 * PoC for CVE-2026-35581 (GHSA-wjqm-p579-x3ww): Command Injection via PLACE_NAME in Executrix.
 *
 * Vulnerable Executrix.configure() applied only a space->underscore replacement to the
 * configuration-derived PLACE_NAME before it flowed into a temp-dir path concatenated into a
 * "/bin/sh -c" command string, so shell metacharacters (; | $ ` ( ) ...) reached the sink.
 *
 * Drives the real public configure() path (new Executrix(Configurator)) with a PLACE_NAME
 * carrying shell metacharacters and inspects the resulting placeName:
 *   base (vulnerable) : metacharacters survive  -> EXPLOIT (test fails, marker in message)
 *   patched (fixed)   : cleanPlaceName strips them -> BLOCKED (test passes silently)
 *
 * No stdout prints (repo compiles with error-prone [SystemOut] + -Werror). The marker lives in
 * the AssertionError message, which surefire reports to the console on failure.
 */
public class PocExecutrix1290 extends UnitTest {

    @Test
    void pocCommandInjectionPlaceName() {
        final String payload = "PLACE;curl$(id)|bash`whoami`;x";

        Configurator cfg = new ServiceConfigGuide();
        cfg.addEntry("PLACE_NAME", payload);

        Executrix ex = new Executrix(cfg);

        // placeName is the sanitized value used to build the shell command path (same-package field).
        final String sanitized = ex.placeName;

        // Any surviving shell metacharacter means the "/bin/sh -c" sink can be injected.
        final boolean metacharsSurvive = sanitized.matches(".*[;|`$(){}&<>\"'\\\\].*");

        if (metacharsSurvive) {
            throw new AssertionError(
                    "POC_EXPLOIT_SUCCEEDED shell metacharacters reached command path: input=["
                            + payload + "] placeName=[" + sanitized + "]");
        }
        // patched path: metacharacters stripped -> test passes silently (oracle reads this as BLOCKED)
    }
}
