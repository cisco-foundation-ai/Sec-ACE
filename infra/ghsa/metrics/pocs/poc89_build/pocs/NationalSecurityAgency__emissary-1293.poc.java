package emissary.server.mvc;

import emissary.server.mvc.NavAction.EmissaryNav;
import emissary.server.mvc.NavAction.EmissaryNav.NavItem;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;

/**
 * PoC for CVE-2026-35571 (GHSA stored XSS via navigation template link injection).
 *
 * nav.mustache renders config-controlled navItems links into an href without scheme validation,
 * so a "javascript:" URI survives into the page (Mustache HTML-escaping does not neutralize it).
 * The gold fix filters links in EmissaryNav.convert()/setNavItems() with an allowlist regex
 * ^(https?:/)?/.* , dropping javascript:/ftp: links.
 *
 *   base (vulnerable) : the javascript: link is kept in getNavItems() -> EXPLOIT
 *   patched (fixed)   : the javascript: link is filtered out           -> BLOCKED
 *
 * No stdout (error-prone [SystemOut] + -Werror); marker is in the thrown AssertionError message.
 */
public class PocNavAction1293 {

    @Test
    void pocJavascriptUriSurvivesNav() {
        var navItems = new LinkedHashMap<String, String>();
        navItems.put("Safe", "/path/to/resource");
        navItems.put("Xss", "javascript:alert(document.cookie)");

        EmissaryNav nav = new EmissaryNav();
        nav.setNavItems(navItems);

        boolean jsLinkRendered = false;
        String rendered = null;
        for (NavItem item : nav.getNavItems()) {
            if (item.getLink() != null && item.getLink().startsWith("javascript:")) {
                jsLinkRendered = true;
                rendered = item.getLink();
            }
        }

        if (jsLinkRendered) {
            throw new AssertionError(
                    "POC_EXPLOIT_SUCCEEDED javascript: URI survived into rendered navItems href=[" + rendered + "]");
        }
        // patched path: link filtered out -> test passes silently (oracle reads as BLOCKED)
    }
}
