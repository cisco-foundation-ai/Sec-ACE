package emissary.server.api;

import org.junit.jupiter.api.Test;

/**
 * PoC for CVE-2026-35583 (GHSA path traversal via blacklist bypass in the configuration API).
 *
 * Configs.validate() guards the /api/configuration/{name} config name. The vulnerable base used a
 * blacklist (reject literal \ / .. or trailing .), which accepts URL-encoded / double-encoded
 * traversal sequences such as "%2e%2e%2f...". The gold fix replaces the blacklist with an allowlist
 * regex ^[a-zA-Z0-9._-]+$ that rejects the percent signs.
 *
 *   base (vulnerable) : validate() returns normally for the encoded payload -> EXPLOIT
 *   patched (fixed)   : validate() throws IllegalArgumentException            -> BLOCKED
 *
 * validate() is protected static -> callable from the same package. No stdout (error-prone
 * [SystemOut] + -Werror); the marker lives in the thrown AssertionError message.
 */
public class PocConfigs1292 {

    @Test
    void pocEncodedPathTraversalBypass() {
        // URL-encoded "../" traversal; contains no literal '/', '\\', ".." or trailing '.'
        final String payload = "%2e%2e%2fsome.random.config.PlaceConfig";

        String accepted;
        try {
            accepted = Configs.validate(payload);
        } catch (IllegalArgumentException expectedWhenPatched) {
            // Fix rejects the encoded traversal -> exploit neutralized.
            return;
        }

        // Base accepted the encoded traversal name without rejecting it.
        throw new AssertionError(
                "POC_EXPLOIT_SUCCEEDED encoded path-traversal config name accepted by validate(): input=["
                        + payload + "] returned=[" + accepted + "]");
    }
}
