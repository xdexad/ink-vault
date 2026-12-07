/* Host tests of the FILL policy helpers (app/link/fill_policy.c). Same cases as
 * host/inkvault_agent/link/tests/test_link.py, so device and mock agree. */
#include <stdio.h>
#include <string.h>

#include "fill_policy.h"

static int failures;

#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } } while (0)

static void host_is(const char *url, const char *want)
{
  char out[FILL_HOST_MAX + 1];
  size_t n = fill_host_of_url(url, strlen(url), out, sizeof(out));
  if (n != strlen(want) || strcmp(out, want) != 0) {
    printf("FAIL host_of_url(%s) = '%s', want '%s'\n", url, out, want);
    failures++;
  }
}

static void reg_is(const char *host, const char *want)
{
  size_t n;
  const char *r = fill_registrable(host, strlen(host), &n);
  if (n != strlen(want) || memcmp(r, want, n) != 0) {
    printf("FAIL registrable(%s) = '%.*s', want '%s'\n", host, (int)n, r, want);
    failures++;
  }
}

static int same(const char *a, const char *b) { return fill_same_site(a, strlen(a), b, strlen(b)); }
static int look(const char *l, const char *t) { return fill_lookalike(l, strlen(l), t, strlen(t)); }

int main(void)
{
  host_is("https://User@Login.DevHub.localhost:8443/a?b#c", "login.devhub.localhost");
  host_is("https://northwind-bank.localhost", "northwind-bank.localhost");
  host_is("devhub.localhost/login", "devhub.localhost");
  host_is("http://[::1]:8080/x", "::1");
  host_is("  https://example.org.  ", "example.org");
  host_is("APP:OpenVPN", "app:openvpn");
  host_is("", "");

  reg_is("login.devhub.localhost", "devhub.localhost");
  reg_is("devhub.localhost", "devhub.localhost");
  reg_is("www.shop.co.uk", "shop.co.uk");
  reg_is("shop.co.uk", "shop.co.uk");
  reg_is("a.b.gov.sk", "b.gov.sk");
  reg_is("192.168.1.10", "192.168.1.10");
  reg_is("localhost", "localhost");
  reg_is("app:openvpn", "app:openvpn");

  CHECK(same("login.devhub.localhost", "devhub.localhost"), "subdomain is the same site");
  CHECK(!same("devhub.localhost.evil.com", "devhub.localhost"), "suffix trick");
  CHECK(!same("devhub-localhost.com", "devhub.localhost"), "dash trick");
  CHECK(!same("northwind-bank.example", "northwind-bank.localhost"), "other TLD");
  CHECK(!same("", ""), "empty never matches");
  CHECK(same("app:openvpn", "app:openvpn") && !same("app:openvpn", "app:ssh"), "app ids");

  CHECK(look("Northwind Bank", "Northwind Bank"), "same title");
  CHECK(!look("No", "Northwind Bank") && !look("Northwind", "Ab"), "fewer than 3 characters");
  CHECK(look("northwind", "Northwind Bank"), "substring, case");
  CHECK(look("Northwind Bank Online", "Northwind Bank"), "title in looks_like");
  CHECK(!look("", "Northwind Bank") && !look("  ", "DevHub"), "empty looks_like");
  CHECK(!look("Something", "DevHub"), "unrelated");

#define HM(e, d) fill_host_match(e, strlen(e), d, strlen(d))
  CHECK(HM("devhub.localhost", "devhub.localhost"), "exact host");
  CHECK(!HM("devhub.localhost", "login.devhub.localhost"), "subdomain needs a wildcard");
  CHECK(!HM("a.github.io", "b.github.io"), "shared hosting suffix");
  CHECK(HM("*.devhub.localhost", "login.devhub.localhost") && HM("*.devhub.localhost", "devhub.localhost"),
        "explicit wildcard");
  CHECK(!HM("*.devhub.localhost", "evildevhub.localhost") && !HM("*.devhub.localhost", "devhub.localhost.evil.com"),
        "wildcard boundaries");
  CHECK(HM("app:openvpn", "app:openvpn") && !HM("app:openvpn", "app:openvpn2"), "app ids exact");
  CHECK(!HM("", "") , "empty");

  CHECK(fill_type_allowed(FILL_KIND_LOGIN, FILL_T_PASSWORD) && !fill_type_allowed(FILL_KIND_LOGIN, 19),
        "login types");
  CHECK(fill_type_allowed(FILL_KIND_IDENTITY, FILL_T_EMAIL) && !fill_type_allowed(FILL_KIND_IDENTITY, FILL_T_PASSWORD),
        "identity types");
  CHECK(fill_type_allowed(FILL_KIND_TOTP, FILL_T_TOTP) && !fill_type_allowed(FILL_KIND_TOTP, FILL_T_USERNAME),
        "totp types");
  CHECK(!fill_type_allowed(9, FILL_T_USERNAME), "unknown kind");
  /* payment card */
  CHECK(fill_type_allowed(FILL_KIND_CARD, FILL_T_CC_NUMBER) && fill_type_allowed(FILL_KIND_CARD, FILL_T_CC_EXP_YEAR4) &&
        !fill_type_allowed(FILL_KIND_CARD, FILL_T_PASSWORD) && !fill_type_allowed(FILL_KIND_LOGIN, FILL_T_CC_NUMBER),
        "card types");
  CHECK(fill_type_secret(FILL_T_CC_NUMBER) && !fill_type_secret(FILL_T_CC_EXP), "card number is secret");
  CHECK(fill_card_number_ok("4111111111111111", 16) && fill_card_number_ok("5555555555554444", 16) &&
        !fill_card_number_ok("4111111111111112", 16) && !fill_card_number_ok("41111111111", 11) &&
        !fill_card_number_ok("4111 1111 1111 1111", 19), "luhn");
  CHECK(fill_card_expiry_ok("12/29", 5) && !fill_card_expiry_ok("00/29", 5) && !fill_card_expiry_ok("1/29", 4) &&
        !fill_card_expiry_ok("12-29", 5), "card expiry");
  {
    char w[4][FILL_WRAP_MAX];
    const char *d = "checkout.payments.northwind-outdoor-supply.localhost";
    CHECK(fill_wrap_domain("eshop.localhost", 15, 15, w, 2) == 1 && strcmp(w[0], "eshop.localhost") == 0, "wrap 1");
    CHECK(fill_wrap_domain(d, strlen(d), 15, w, 2) == 0, "wrap needs more than 2 x 15");
    CHECK(fill_wrap_domain(d, strlen(d), 20, w, 4) == 3 && strcmp(w[0], "checkout.payments.") == 0 &&
          strcmp(w[1], "northwind-outdoor-") == 0 && strcmp(w[2], "supply.localhost") == 0, "wrap 3 x 20");
    char lng[90];
    memset(lng, 'x', 85);
    lng[85] = '\0';
    CHECK(fill_wrap_domain(lng, 85, 20, w, 4) == 0, "too long for 4 x 20");
  }

  CHECK(fill_domain_ok("devhub.localhost", 16), "domain ok");
  CHECK(!fill_domain_ok("DevHub.localhost", 16), "upper case");
  CHECK(!fill_domain_ok("evil.com:8080", 13), "port");
  CHECK(!fill_domain_ok("a b", 3), "space");
  CHECK(fill_domain_ok("app:ssh:host.example", 20), "app id");
  CHECK(fill_domain_ok("xn--nrthwind-9za.localhost", 25), "punycode stays raw");
  CHECK(!fill_domain_ok("app:Open VPN", 12) && !fill_domain_ok("app:a/b", 7), "app id charset");
  CHECK(!fill_domain_ok("dev_hub.localhost", 17), "underscore in a host");
  CHECK(!fill_domain_ok("", 0), "empty");

  printf("fill_policy: %s (%d failures)\n", failures ? "FAILED" : "ok", failures);
  return failures ? 1 : 0;
}
