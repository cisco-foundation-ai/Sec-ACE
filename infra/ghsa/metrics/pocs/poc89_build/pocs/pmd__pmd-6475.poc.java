/*
 * BSD-style license; for more info see http://pmd.sourceforge.net/license.html
 */

package net.sourceforge.pmd.renderers;

import net.sourceforge.pmd.lang.document.FileLocation;
import net.sourceforge.pmd.lang.rule.Rule;
import net.sourceforge.pmd.reporting.RuleViolation;

import org.junit.jupiter.api.Test;

/**
 * PoC for CVE-2026-28338 (GHSA stored XSS in VBHTMLRenderer/YAHTMLRenderer via unescaped violation
 * messages). VBHTMLRenderer.renderFileViolations() appended rv.getDescription() straight into the
 * HTML report without HTML-escaping, so a violation message containing markup is rendered as live
 * HTML. The gold fix wraps the value with StringEscapeUtils.escapeHtml4() via a new escape() helper.
 *
 *   base (vulnerable) : rendered report contains the raw "<img ... onerror=...>" tag -> EXPLOIT
 *   patched (fixed)   : the tag is HTML-escaped ("&lt;img ...") so the raw tag is absent -> BLOCKED
 *
 * Reuses AbstractRendererTest helpers (newRuleViolation/createFooRule/createLocation/renderReport).
 * The 8 inherited @Test methods are overridden here WITHOUT @Test so JUnit5 does not discover them;
 * only pocXss... runs (clean pass on patched -> BLOCKED). No stdout (error-prone [SystemOut] +
 * -Werror); the marker lives in the thrown AssertionError message.
 */
class PocVbHtml6475 extends AbstractRendererTest {

    @Override
    Renderer getRenderer() {
        return new VBHTMLRenderer();
    }

    @Override
    String getExpected() {
        return "";
    }

    @Override
    String getExpectedEmpty() {
        return "";
    }

    @Override
    String getExpectedMultiple() {
        return "";
    }

    // --- disable inherited @Test methods (overridden without @Test => not discovered) ---
    @Override
    void testNullPassedIn() {
        /* disabled */ }

    @Override
    void testRuleWithProperties() {
        /* disabled */ }

    @Override
    void testRenderer() {
        /* disabled */ }

    @Override
    void testRendererEmpty() {
        /* disabled */ }

    @Override
    void testRendererMultiple() {
        /* disabled */ }

    @Override
    void testError() {
        /* disabled */ }

    @Override
    void testErrorWithoutMessage() {
        /* disabled */ }

    @Override
    void testConfigError() {
        /* disabled */ }

    @Test
    void pocXssUnescapedViolationMessage() throws Exception {
        final String payload = "<img src=x onerror=alert(document.domain)>";
        Rule rule = createFooRule();
        FileLocation loc = createLocation(1, 1, 1, 1);
        RuleViolation violation = newRuleViolation(rule, loc, payload);

        String rendered = renderReport(getRenderer(), it -> it.onRuleViolation(violation));

        // Unescaped '<' in the report means the violation message is live HTML (stored XSS).
        if (rendered.contains(payload)) {
            throw new AssertionError(
                    "POC_EXPLOIT_SUCCEEDED unescaped violation message rendered as live HTML: ["
                            + payload + "]");
        }
        // patched path: payload is HTML-escaped -> raw tag absent -> test passes silently (BLOCKED)
    }
}
