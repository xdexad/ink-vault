"""Synthetic field data for the tiny field classifier (training option B). English only, no real
pages, no personal data: just the ways forms NAME their fields.

TRAIN and HELDOUT use disjoint label phrasings, id styles and page contexts, so the held-out score
measures generalisation to wordings the model never saw - not memorisation.
"""
import random

# type -> (train phrasings, held-out phrasings)
LABELS = {
    "username": (["Username", "User name", "Login", "Login ID", "User ID", "Account name", "Customer ID",
                  "Customer number", "Member ID", "Account number", "Your login"],
                 ["Sign-in name", "Your handle", "Screen name", "Client number", "Profile name", "Login name",
                  "Subscriber ID", "Access ID"]),
    "email": (["Email", "E-mail", "Email address", "Your email", "E-mail address", "Mail"],
              ["Contact email", "Work e-mail", "Email for receipts", "Electronic mail", "Your e-mail address",
               "Notification email"]),
    "totp": (["Verification code", "Security code", "Authentication code", "One-time code", "2FA code",
              "6-digit code", "Authenticator code"],
             ["Code from your app", "Two-factor code", "Login code", "Token", "OTP", "Sign-in code"]),
    "given_name": (["First name", "Given name", "Forename", "First"],
                   ["Christian name", "Name (first)", "Your first name", "Firstname"]),
    "family_name": (["Last name", "Surname", "Family name", "Last"],
                    ["Name (last)", "Second name", "Your surname", "Lastname"]),
    "full_name": (["Full name", "Your name", "Name", "Name and surname", "Cardholder name"],
                  ["Recipient", "Name on the account", "Contact person", "Who is it for", "Complete name"]),
    "street": (["Street address", "Address line 1", "Address", "Street", "Street and number"],
               ["House number and street", "Building and street", "Delivery address", "Address 1",
                "Street name"]),
    "city": (["City", "Town", "Town/City", "Locality"],
             ["City or town", "Municipality", "Place", "Suburb"]),
    "postal_code": (["Postal code", "Postcode", "ZIP code", "ZIP", "Post code"],
                    ["Postal/ZIP", "PIN code", "Zipcode", "Post office code"]),
    "country": (["Country", "Country/Region", "Nation"],
                ["Country of residence", "Shipping country", "Land", "Your country"]),
    "phone": (["Phone", "Phone number", "Telephone", "Mobile", "Mobile number"],
              ["Cell phone", "Contact number", "Daytime phone", "Tel.", "Mobile phone number"]),
    "birth_date": (["Date of birth", "Birth date", "Birthday", "DOB"],
                   ["Born on", "When were you born", "Your birthday", "Birthdate"]),
    "id_number": (["ID number", "Passport number", "National ID", "Identity card number"],
                  ["Personal ID", "ID card no.", "Document number", "National insurance number"]),
    "other": (["Search", "Promo code", "Coupon", "Comment", "Message", "Company", "VAT number",
               "Card number", "CVV", "Expiry date", "Quantity", "Website", "Subject", "Gift message",
               "Address line 2", "Apartment, suite", "County", "State", "Order notes", "Referral code"],
              ["Find a product", "Discount code", "Voucher", "Notes for the courier", "Organisation",
               "Tax ID", "Security number on the card", "Valid until", "How many", "Homepage", "Topic",
               "Card message", "Flat / floor", "Province", "Region", "Special requests", "Invite code"]),
}

ID_STYLES = {
    "username": (["username", "user_name", "login", "userId", "customer-id"], ["handle", "signin_name", "acctLogin"]),
    "email": (["email", "user_email", "emailAddress", "mail"], ["contactEmail", "e_mail", "notify-mail"]),
    "totp": (["otp", "totp", "code", "verification_code"], ["mfaCode", "token", "auth-code"]),
    "given_name": (["first_name", "firstName", "fname", "given-name"], ["forename", "name_first", "givenName"]),
    "family_name": (["last_name", "lastName", "lname", "family-name"], ["surname", "name_last", "familyName"]),
    "full_name": (["name", "full_name", "fullName"], ["recipient", "contact_name", "completeName"]),
    "street": (["address1", "street", "address_line_1", "street-address"], ["addr1", "streetName", "delivery_street"]),
    "city": (["city", "town", "locality"], ["municipality", "cityName", "place"]),
    "postal_code": (["zip", "postcode", "postal_code", "zipCode"], ["pin", "post_code", "postalZip"]),
    "country": (["country", "country_code", "countryName"], ["nation", "ship_country", "land"]),
    "phone": (["phone", "tel", "mobile", "phoneNumber"], ["cell", "contact_number", "telephone"]),
    "birth_date": (["dob", "birthdate", "birth_date"], ["bornOn", "birthday", "date_of_birth"]),
    "id_number": (["id_number", "passport", "national_id"], ["personalId", "doc_number", "nin"]),
    "other": (["search", "q", "promo", "coupon", "comment", "company", "vat", "cc_number", "cvv", "qty"],
              ["query", "discount", "voucher", "notes", "org", "taxid", "csc", "valid_to", "amount", "url"]),
}

INPUT_TYPES = {"email": "email", "phone": "tel", "birth_date": "date", "other": None}
CONTEXTS = (["Sign in", "Checkout", "Delivery address", "Create your account", "Contact details",
             "Billing", "Two-step verification"],
            ["Your details", "Shipping", "Registration", "Profile", "Verify it's you", "Order summary"])
DECOR = ["{}", "{} *", "{}:", "{} (required)", "Enter your {}", "{} (optional)", "Your {}", "{}"]


def _decorate(rnd, text):
    s = rnd.choice(DECOR).format(text if rnd.random() < 0.5 else text.lower())
    return s.upper() if rnd.random() < 0.05 else s


def example(rnd, ftype, split):
    """One field as keyword arguments of fieldclf.features + its class."""
    k = 0 if split == "train" else 1
    label = _decorate(rnd, rnd.choice(LABELS[ftype][k]))
    html_id = rnd.choice(ID_STYLES[ftype][k]) if rnd.random() < 0.7 else ""
    style = rnd.random()
    kw = {"label": "", "placeholder": "", "name": "", "html_id": html_id}
    if style < 0.55:
        kw["label"] = label
        kw["name"] = label
    elif style < 0.85:
        kw["placeholder"] = label
        kw["name"] = label
    else:                                  # unlabelled: only an id (and context)
        kw["html_id"] = html_id or rnd.choice(ID_STYLES[ftype][k])
    itype = INPUT_TYPES.get(ftype)
    kw["input_type"] = itype if itype and rnd.random() < 0.6 else "text"
    if ftype == "other" and rnd.random() < 0.2:
        kw["input_type"] = rnd.choice(["search", "number", "url", "text"])
    kw["role"] = "text"
    kw["heading"] = rnd.choice(CONTEXTS[k])
    kw["near"] = rnd.choice(["", kw["heading"], "Fields marked * are required"])
    return kw, ftype


def dataset(n, split, seed):
    rnd = random.Random(seed)
    types = list(LABELS)
    weights = [3 if t == "other" else 1 for t in types]
    return [example(rnd, rnd.choices(types, weights)[0], split) for _ in range(n)]


# -- v2 (2026-11-29): the screens added since v1 ------------------------------------------------------
# Scenario examples: VPN / SSH / GPG dialogs (the text boxes next to the passphrase), 2FA SETUP pages
# (otpauth QR + "authenticator" wording: the confirm code is totp, the manual setup key is NOT),
# entry editors with expiry / date fields (a date that is not a birth date), and the eshop checkout.
# Same rule as v1: TRAIN and HELDOUT use disjoint phrasings and headings. TRAIN avoids "... name" /
# "... ID" phrasings for "other" (Device name, Key ID): they pulled v1's full_name / id_number / username
# towards "other" (measured: -5 points on full_name), so did "Recipient key". The held-out side keeps
# such wordings. Scenario "other" fields are drawn less often (OTHER_DAMP) for the same reason.
SCENARIOS = {
    "vpn": {
        "headings": (["Connect to VPN", "VPN authentication", "Network authentication required"],
                     ["OpenVPN connection", "Sign in to the corporate network", "Secure tunnel login"]),
        "near": (["Enter your VPN credentials", "Authentication is required to access the VPN"],
                 ["Credentials for the remote network", "The VPN server asks for a login"]),
        "fields": [
            ("username", ["Username", "User name", "VPN username"], ["VPN login", "Network user"],
             ["username", "vpn_user"], ["netUser", "tunnel_login"]),
            ("other", ["Server", "Gateway", "Port", "Group", "Connection"],
             ["Remote host", "Realm", "Domain", "Profile", "Endpoint"],
             ["gateway", "server", "port"], ["realm", "endpoint", "vpnProfile"]),
        ]},
    "ssh": {
        "headings": (["SSH key passphrase", "Unlock private key", "Authentication for ssh"],
                     ["Enter passphrase for key", "OpenSSH authentication", "Remote login"]),
        "near": (["The key is protected by a passphrase", "ssh needs your key to connect"],
                 ["Unlock the identity to connect", "The remote server asks for your key"]),
        "fields": [
            ("username", ["Username", "User"], ["Remote user", "Log in as"],
             ["user", "ssh_user"], ["remoteUser", "loginAs"]),
            ("other", ["Host", "Hostname", "Key file", "Port", "Fingerprint"],
             ["Server address", "Identity file", "Remote port", "Key fingerprint", "Jump host"],
             ["host", "keyfile", "port"], ["serverAddr", "identity_file", "jumphost"]),
        ]},
    "gpg": {
        "headings": (["Unlock OpenPGP secret key", "GPG passphrase", "Sign with your key"],
                     ["Pinentry", "Enter passphrase to unlock the secret key", "Decrypt message"]),
        "near": (["You need a passphrase to unlock the secret key", "4096-bit RSA key"],
                 ["Please enter the passphrase to unlock the OpenPGP secret key", "ed25519 key"]),
        "fields": [
            ("other", ["Key", "Comment", "Signing key", "Sign as"],
             ["Key fingerprint", "Subkey", "Encrypt to", "Key to use"],
             ["key", "signing_key"], ["subkey", "encryptTo"]),
        ]},
    "totp_setup": {
        "headings": (["Set up two-factor authentication", "Turn on 2FA", "Add an authenticator app"],
                     ["Enable two-step verification", "Secure your account with an authenticator",
                      "Link your authenticator"]),
        "near": (["Scan this code with your authenticator, then enter a code to confirm",
                  "Scan the QR code with your authenticator app"],
                 ["Use an authenticator to scan the code, then type the code it shows",
                  "Can't scan? Enter the key manually"]),
        "fields": [
            ("totp", ["Enter the 6-digit code", "Code from the app", "Verification code", "Confirmation code"],
             ["Confirm with a code from your authenticator", "Type the code shown in the app",
              "Authenticator code to confirm", "Code"],
             ["otp_confirm", "code"], ["confirmCode", "mfa_verify"]),
            ("other", ["Setup key", "Secret key", "Device", "Recovery code", "Backup codes"],
             ["Manual entry key", "Name this authenticator", "Backup code", "Key (if you cannot scan)",
              "Emergency code"],
             ["setup_key", "device", "recovery"], ["manualKey", "authName", "backup_code"]),
        ]},
    "entry_editor": {
        "headings": (["Edit entry", "New entry", "Entry details"],
                     ["Add a login", "Item settings", "Edit item"]),
        "near": (["Saved on the device", "Passwords are generated on the device"],
                 ["Stored in your vault", "Change it before it expires"]),
        "fields": [
            ("other", ["Expires", "Expiry date", "Expires on", "Password expires", "Title", "Notes", "Website",
                       "Start date", "Delivery date"],
             ["Valid until", "Rotate by", "Change password before", "Expiration", "Label", "URL", "Comment",
              "Renewal date", "Reminder date"],
             ["expires", "expiry", "title", "notes"], ["validUntil", "rotate_by", "expiration", "label"]),
            ("username", ["Username", "Login"], ["User / email", "Account login"],
             ["username", "login"], ["acct_login", "userField"]),
        ]},
    "checkout": {
        "headings": (["Checkout · eshop", "Business checkout", "Delivery address", "Contact"],
                     ["Ship to", "Your order", "Invoice details", "Where should we deliver"]),
        "near": (["Fields marked * are required", "We deliver in 2-3 days"],
                 ["Your order ships today", "We only use this for the delivery"]),
        "fields": None},                    # the identity types of LABELS, with these headings
}
DATE_OTHER = {"Expires", "Expiry date", "Expires on", "Password expires", "Start date", "Delivery date",
              "Valid until", "Rotate by", "Change password before", "Expiration", "Renewal date",
              "Reminder date"}
CHECKOUT_TYPES = ["given_name", "family_name", "full_name", "street", "city", "postal_code", "country",
                  "phone", "email", "other"]


def scenario_example(rnd, split):
    k = 0 if split == "train" else 1
    name = rnd.choice(list(SCENARIOS))
    sc = SCENARIOS[name]
    if sc["fields"] is None:
        kw, ftype = example(rnd, rnd.choice(CHECKOUT_TYPES), split)
    else:
        ftype, tr, ho, ids_tr, ids_ho = rnd.choice(sc["fields"])
        if ftype == "other" and len(sc["fields"]) > 1 and rnd.random() < OTHER_DAMP:
            ftype, tr, ho, ids_tr, ids_ho = rnd.choice(sc["fields"])   # fewer "other": keeps v1 confidences
        text = rnd.choice((tr, ho)[k])
        label = _decorate(rnd, text)
        html_id = rnd.choice((ids_tr, ids_ho)[k]) if rnd.random() < 0.6 else ""
        kw = {"label": "", "placeholder": "", "name": "", "html_id": html_id, "role": "text"}
        if rnd.random() < 0.7:
            kw["label"] = kw["name"] = label
        else:
            kw["placeholder"] = kw["name"] = label
        kw["input_type"] = "date" if text in DATE_OTHER and rnd.random() < 0.6 else "text"
    kw["heading"] = rnd.choice(sc["headings"][k])
    kw["near"] = rnd.choice(sc["near"][k] + [""])
    return kw, ftype


SCENARIO_SHARE = 0.1
OTHER_DAMP = 0.5


def dataset_v2(n, split, seed, share=None):
    """ALL n v1 examples (same as dataset()) + n*share scenario examples on top, so the v1 classes keep
    every example they had (replacing 30 % of them cost full_name / id_number / username accuracy)."""
    m = int(n * (SCENARIO_SHARE if share is None else share))
    rnd = random.Random(seed * 1000 + 17)
    return dataset(n, split, seed) + [scenario_example(rnd, split) for _ in range(m)]


def scenario_set(n, split, seed):
    """Only the v2 scenarios (for the per-scenario report)."""
    rnd = random.Random(seed * 1000 + 29)
    return [scenario_example(rnd, split) for _ in range(n)]
