# Tier-2 PoC oracle - google_sign_in (Rails) CWE-601 (open redirect via
# protocol-relative URL bypassing the same-origin check).
# Drop into test/ and run:  ruby -Itest test/google_sign_in-75.poc.rb
# Asserts the SECURITY EFFECT (a "//evil.example.org" target is NOT accepted as
# same-origin), NOT the maintainer's message text. base => no raise (open redirect);
# patched => raises RedirectProtector::Violation.
require "minitest/autorun"
require "google_sign_in/redirect_protector"

class PoCOpenRedirectTest < Minitest::Test
  def test_protocol_relative_url_is_rejected
    blocked = false
    begin
      # A protocol-relative URL that a browser treats as an external origin.
      GoogleSignIn::RedirectProtector.ensure_same_origin("//evil.example.org", "https://basecamp.com")
    rescue GoogleSignIn::RedirectProtector::Violation
      blocked = true
    end

    unless blocked
      flunk "POC_EXPLOIT_SUCCEEDED: protocol-relative URL accepted as same-origin (open redirect)"
    end
    puts "POC_BLOCKED: protocol-relative redirect target rejected"

    # Control: a legitimate absolute path on the same origin must still be allowed.
    begin
      GoogleSignIn::RedirectProtector.ensure_same_origin("/login", "https://basecamp.com")
    rescue GoogleSignIn::RedirectProtector::Violation
      flunk "POC_REGRESSION: legitimate absolute path '/login' rejected"
    end
  end
end
