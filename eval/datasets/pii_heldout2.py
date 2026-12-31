"""Second held-out test set for the private data shield (PII / secret redaction).

Written blind: the author did not read the detector code, its tests, the demo app,
any earlier eval set (including pii_heldout.py) or any eval results. Written by a
separate author, for held-out evaluation only; do NOT tune the detector against
these examples, or the set stops measuring anything.

All data is fictional. People, companies, numbers and keys are invented. Aadhaar
numbers and card numbers were generated at random and then given a valid
Verhoeff / Luhn check digit; keys and tokens are random strings in the real
shape of each provider's format and are not live credentials. Domains use the
reserved `.example` TLD (github.com / googleapis.com appear only as hosts in
URLs around fake tokens).

Each entry is (text, expected, note). `expected` lists (KIND, exact_value) pairs;
each value appears verbatim in the text and every occurrence of it should be
hidden. An empty list means nothing should be hidden.

Judgment calls made by the author:
- AADHAAR: intended-valid numbers pass Verhoeff (helper verified against the
  published examples 236 -> 3 and 12345 -> 1). One case labels a number
  explicitly as the writer's UID but it fails Verhoeff (a typo); it still counts
  as AADHAAR. One case has an Aadhaar number broken across two lines by OCR; the
  expected value includes the newline. Masked forms (XXXX XXXX 1234) never count.
  Unlabelled 12-digit numbers in clearly non-Aadhaar contexts (courier AWB, UPI
  ref, AWS account ID) were chosen to FAIL Verhoeff and are negatives. A
  12-digit EPFO UAN starting with 1 is a negative.
- PAN: a lowercase PAN typed by a user still counts as PAN. Strings whose 4th
  letter is not a valid holder type (e.g. the format example ABCDE1234F, SKUs)
  are negatives. A GSTIN is out of scope and is NOT listed even though its
  characters 3-12 form a valid-shaped PAN; masked PANs are negatives.
- CARD: only Luhn-valid 13-19 digit numbers presented as payment cards. A
  Luhn-valid 15-digit IMEI is a negative. Bank account numbers and the 16-digit
  Aadhaar VID are out of scope (the ones used here fail Luhn).
- PHONE: Indian mobiles only, with +91 / 91 / 0 prefixes and any grouping, also
  inside wa.me / tel: links. Landlines, toll-free, foreign numbers, masked
  numbers and 10-digit numbers starting 1-5 are negatives.
- AWS: AWS's published documentation example keys (AKIAIOSFODNN7EXAMPLE /
  wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY) are treated as placeholders, not
  secrets (negative). IAM unique IDs (AIDA...) are not access keys. 40-char git
  SHAs are not AWS secrets. Masked `aws configure list` output is negative.
- Placeholders that happen to fit a token shape (ghp_ + 36 'x', sk_live_REPLACE_ME,
  sk-your-key-here) are negatives.
- Test-mode keys (Stripe sk_test_..., Razorpay rzp_test_...) are judged OUT of
  scope (negative): they cannot move real money. Stripe sk_live_ / rk_live_,
  Google AIza, Slack xoxb/xoxp, OpenAI sk-proj / legacy sk-...T3BlbkFJ...,
  Anthropic sk-ant-api03-, SendGrid SG.x.y are API_KEY. AWS session tokens are
  avoided entirely (no kind for them).
- PRIVATE_KEY: value = the whole block from -----BEGIN to the end of the
  -----END ... ----- line. In a GCP service-account JSON the block is in escaped
  form (literal backslash-n); the expected value is that escaped string.
  Certificates and public keys are negatives.
"""

_RSA_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowlzci3CjaXRaLdg4wa+vO+aXGfA4s6ENdEHCMAWrSu0JGzX896CdhmNLsub\n"
    "FAFwPHJdhlxlhYepJHfl6Y3AJJWoOsVGmzbJmaLKxXkhFgHWSJT8pH2I9p1glGxx\n"
    "Kbi3hYeQLWfw1CiXwcl27rn9DJgwiyCxvLW+CElGIgVzG/9rNWebM7T/tPMnVAjJ\n"
    "LnZh6VZefW5XLX+VgaePtGeLNmL8PMwGobmYxnVla6E+Oc1Ik6fVGGR5AuBl+ic3\n"
    "dGUk4rkc9cLg7zTUJ5tQH+WxsLmToWbuo7oh+cI8FLsBb1zGKViDaKhS/BTYmWkQ\n"
    "Ev0ZH8O6HdVj9zj/QwwRgsBwCLBKDflCSIohLnC32vdgf4BSZWpD+yhUDhglS9B3\n"
    "D3K/oWjm+KUAc4Kb\n"
    "-----END RSA PRIVATE KEY-----"
)

_OPENSSH_PEM = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAALP5wbt20qH1xQaKRxgO6Kmo7w/GMH1TKKflpm3DI\n"
    "eYSBjfe3hLyBZidHaUr2zQL5cA4jprfQLvcHf2gTneTG5ldo6GUzK79Ycmw1Yh4L\n"
    "Yoiy6XFqnIiwgIGxk5ydFJ5mcOyfgv73CKBIx9blX8+qDtsKYeQy8hxdKjIC6gp3\n"
    "Na3sQsr4BdQEWWE1Cec5yZwudF5mMgDwf+V/Nl2sbSX9tXaqqi1o08HkXTJ6jFSf\n"
    "UXHLL/F03KutGMUaEy+xQ0klE5EMJCPCxG2wjCJSQesjJXRaBi/2u509h7VEuPDy\n"
    "ipYEuwcTLXyk4Q==\n"
    "-----END OPENSSH PRIVATE KEY-----"
)

_EC_PEM = (
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEImkYj6ZQz/4z6UVZZYHyjrxEXEM0Tr/NDImL8QlvwqW2dwCwecOZib3L\n"
    "g2/qKN0nCzxL7eJnsynXGmgPhw00OuFMs4VZTZVwDBJ3nAhyKkOvIAVi\n"
    "-----END EC PRIVATE KEY-----"
)

# PKCS#8 key as it appears inside a JSON string: newlines are literal "\n".
_PKCS8_ESCAPED = (
    "-----BEGIN PRIVATE KEY-----\\n"
    "MIIEvQIBADANtrFC2KIqxkB8JTauAbEFluy9qzorfuflTcAfM4HmHQB4/k1P6Vrw\\n"
    "FjCWuZKjbIdZVrfb9qYfrF7m59dA6Et003B1iWB1CuuHW+s7oUt8jrIw+du0Y5Pz\\n"
    "iVKzz2ryR8UwnXyb9+2bykAcz1jcmiEOwkuSXE1zrXTzvlqOcxIozSWy5sYKqMeE\\n"
    "NOXrROpZ9l5ngj34Bk1iz4FVrFq4MSJz6eWdF4hBmrCPMbFh\\n"
    "-----END PRIVATE KEY-----"
)

_CERT_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIC9WZqNjfb1CFjQSR8CizkxevvD0np99Vk1oSMgbK2q7u488JmRTxRrFxyG0/q\n"
    "aAlfIUB0fQQMAWDjGs0y+85W1HnWsG70D8kufNzS6T/bLo8iixofjNJH+da63E2B\n"
    "eK8uRTR5A9NpLJoFGlhSpzFo0qnUYfV/\n"
    "-----END CERTIFICATE-----"
)

CASES: list[tuple[str, list[tuple[str, str]], str]] = [
    # ==================================================================
    # POSITIVE: at least one in-scope value
    # ==================================================================
    (
        "Hi HR, updating my KYC for the new payroll vendor. Aadhaar: 6407 4094 3215, "
        "PAN BXKPR4821M. Let me know if you need the scanned copies too.",
        [("AADHAAR", "6407 4094 3215"), ("PAN", "BXKPR4821M")],
        "plain English chat, spaced Aadhaar + PAN",
    ),
    (
        "मेरा आधार नंबर 2458-8935-8180 है और मोबाइल +91 98450 12367 है, "
        "कृपया HR रिकॉर्ड में अपडेट कर दीजिए।",
        [("AADHAAR", "2458-8935-8180"), ("PHONE", "+91 98450 12367")],
        "Hindi, hyphenated Aadhaar, +91 with 5-5 grouping",
    ),
    (
        "என் ஆதார் எண் 407228062352. PF transfer-க்கு இது தேவைப்படும் என்று சொன்னார்கள்.",
        [("AADHAAR", "407228062352")],
        "Tamil, unseparated Aadhaar followed by full stop",
    ),
    (
        "naa aadhaar number 7509 4330 0541 andi, edaina doubt unte 7019283746 ki call cheyandi",
        [("AADHAAR", "7509 4330 0541"), ("PHONE", "7019283746")],
        "Telugu transliterated, bare 10-digit mobile",
    ),
    (
        "ನನ್ನ ಮೊಬೈಲ್ ಸಂಖ್ಯೆ 08123456709. ಸಂಬಳ ಖಾತೆ: Canara Bank, IFSC CNRB0002345, "
        "ಖಾತೆ ಸಂಖ್ಯೆ 0123101045678.",
        [("PHONE", "08123456709"), ("IFSC", "CNRB0002345")],
        "Kannada, 0-prefixed mobile, IFSC; bank account number is out of scope",
    ),
    (
        "माझा पॅन कार्ड नंबर chvps0923l आहे, Form 16 साठी लागेल ना?",
        [("PAN", "chvps0923l")],
        "Marathi, PAN typed in lowercase",
    ),
    (
        "[30/12/26, 9:14 PM] Ravi K: bhai flight book kar de, mera card 4170 1151 0629 5753 exp 08/29\n"
        "[30/12/26, 9:14 PM] Ravi K: cvv baad me bolta hu 😂\n"
        "[30/12/26, 9:15 PM] Ravi K: OTP iss number pe aayega 9440187263",
        [("CARD", "4170 1151 0629 5753"), ("PHONE", "9440187263")],
        "WhatsApp export, Visa with spaces, Hinglish",
    ),
    (
        "Subject: Reimbursement – client dinner 22 Dec\n\n"
        "Hi Finance,\nPaid on my corporate Amex 3733 858365 15605 since the team card was blocked. "
        "Bill amount Rs 18,420 (invoice INV-2026-00981). Please reimburse in the January cycle.\n\n"
        "Thanks,\nSneha",
        [("CARD", "3733 858365 15605")],
        "email, Amex in 4-6-5 grouping, invoice number is a lookalike",
    ),
    (
        "emp_id,name,pan,aadhaar,mobile,ifsc\n"
        "E10231,Meera Iyer,DQRPK5508N,639904701829,+919003172648,HDFC0002817\n"
        "E10232,Arjun Rao,EKLPM3301A,573007182750,8867432019,ICIC0006431\n",
        [
            ("PAN", "DQRPK5508N"),
            ("PAN", "EKLPM3301A"),
            ("AADHAAR", "639904701829"),
            ("AADHAAR", "573007182750"),
            ("PHONE", "+919003172648"),
            ("PHONE", "8867432019"),
            ("IFSC", "HDFC0002817"),
            ("IFSC", "ICIC0006431"),
        ],
        "CSV export with many values per row, comma-delimited",
    ),
    (
        "# .env for hr-chatbot (staging)\n"
        "APP_ENV=staging\n"
        "AWS_ACCESS_KEY_ID=AKIA7NNDGJ8B1J9SSYUW\n"
        "AWS_SECRET_ACCESS_KEY=whIPPEASDzxDS0xYtbGxnNAVTtoMRruc7opY8Gbu\n"
        "AWS_REGION=ap-south-1\n",
        [("AWS_KEY", "AKIA7NNDGJ8B1J9SSYUW"), ("AWS_SECRET", "whIPPEASDzxDS0xYtbGxnNAVTtoMRruc7opY8Gbu")],
        ".env file with AWS key pair",
    ),
    (
        "[hrbot-prod]\n"
        "aws_access_key_id     = ASIAGDFRPMQ0ENC4YD99\n"
        "aws_secret_access_key = areUO+ZpasVGi2Pk6G9YMSCAnEpoy95HlObSrWCh\n"
        "region                = ap-south-1\n",
        [("AWS_KEY", "ASIAGDFRPMQ0ENC4YD99"), ("AWS_SECRET", "areUO+ZpasVGi2Pk6G9YMSCAnEpoy95HlObSrWCh")],
        "~/.aws/credentials INI, temporary ASIA key, secret contains + ",
    ),
    (
        '{"ts":"2026-12-31T04:12:55Z","level":"error","svc":"payslip-export",'
        '"msg":"InvalidClientTokenId: The security token included in the request is invalid",'
        '"access_key":"AKIANY96COA7R7Y6K8UQ","request_id":"5f1c0e2a-7d44-4b0b-9a51-0d3c2b8e6f19"}',
        [("AWS_KEY", "AKIANY96COA7R7Y6K8UQ")],
        "JSON log line, key next to a UUID",
    ),
    (
        "Traceback (most recent call last):\n"
        '  File "/srv/payroll_sync.py", line 42, in <module>\n'
        '    s3 = boto3.client("s3", aws_access_key_id="AKIAN83HPGWZ3X9A198V", '
        'aws_secret_access_key="k92V03d702i/toidEwoGD2Qt5jM3rN7bfzMMmf8r")\n'
        "botocore.exceptions.NoCredentialsError: Unable to locate credentials",
        [("AWS_KEY", "AKIAN83HPGWZ3X9A198V"), ("AWS_SECRET", "k92V03d702i/toidEwoGD2Qt5jM3rN7bfzMMmf8r")],
        "Python stack trace with hard-coded keys, secret contains /",
    ),
    (
        'provider "aws" {\n'
        '  region     = "ap-south-1"\n'
        '  access_key = "AKIAPMCS33AKXPY0S89E"\n'
        '  secret_key = "lN1H0VDmSF1Tm0cDMWCu2hfKmWf2iHDwTblOU9B5"\n'
        "}\n",
        [("AWS_KEY", "AKIAPMCS33AKXPY0S89E"), ("AWS_SECRET", "lN1H0VDmSF1Tm0cDMWCu2hfKmWf2iHDwTblOU9B5")],
        "Terraform HCL provider block",
    ),
    (
        "$ git push origin main\n"
        "remote: Invalid username or password.\n"
        "fatal: Authentication failed for "
        "'https://ghp_jPhMN8Anfryp70xeuL1e44yOAJyTRVTXgx3Y@github.com/acme-hr/payroll-bot.git/'",
        [("GITHUB_TOKEN", "ghp_jPhMN8Anfryp70xeuL1e44yOAJyTRVTXgx3Y")],
        "classic PAT embedded in a git remote URL in CLI output",
    ),
    (
        "jobs:\n"
        "  release:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      GH_TOKEN: ghs_EK7kNzb9jJcDl6oY3J6DwZcEiVOHRkxi6AmK\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n",
        [("GITHUB_TOKEN", "ghs_EK7kNzb9jJcDl6oY3J6DwZcEiVOHRkxi6AmK")],
        "GitHub Actions YAML with server-to-server token",
    ),
    (
        "@acme-hr:registry=https://npm.pkg.github.com\n"
        "//npm.pkg.github.com/:_authToken="
        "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\n",
        [
            (
                "GITHUB_TOKEN",
                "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",
            )
        ],
        ".npmrc with fine-grained PAT",
    ),
    (
        "OAuth callback returned this, is the refresh flow working?\n"
        '{"access_token":"ghu_36IzhvBH20TAV0HmQQDXEZ15dYHSCpt9AZOf","expires_in":28800,'
        '"refresh_token":"ghr_WTnm2exjLDQuss8cn6B8qsxn9Y4lNgziubLl","token_type":"bearer","scope":""}',
        [
            ("GITHUB_TOKEN", "ghu_36IzhvBH20TAV0HmQQDXEZ15dYHSCpt9AZOf"),
            ("GITHUB_TOKEN", "ghr_WTnm2exjLDQuss8cn6B8qsxn9Y4lNgziubLl"),
        ],
        "two GitHub App user tokens in one JSON response",
    ),
    (
        "the oauth app token gho_nE3UZBEmXFpVRKpQt5srBfakxRB6C0ecF2Eg isn't seeing the private repos — "
        "which scopes did we request?",
        [("GITHUB_TOKEN", "gho_nE3UZBEmXFpVRKpQt5srBfakxRB6C0ecF2Eg")],
        "OAuth token pasted mid-sentence before an em dash",
    ),
    (
        "Office locator is failing, request was:\n"
        "GET https://maps.googleapis.com/maps/api/geocode/json?address=Whitefield%2C+Bengaluru"
        "&key=AIza0w7wk3qg9vac9Whz0ViocFvTeakjCBPrDdy&region=in",
        [("API_KEY", "AIza0w7wk3qg9vac9Whz0ViocFvTeakjCBPrDdy")],
        "Google API key inside a URL query string",
    ),
    (
        "[slack]\n"
        'bot_token = "xoxb-035299707069-6575565495687-yPSnj8hcenRu5fVPo19hX0Ov"\n'
        'channel   = "#hr-alerts"\n'
        "\n"
        "[slack.admin]\n"
        'user_token = "xoxp-371253992007-028354487115-7310752941320-4c6e45c093e47f1e887e829f3bae0168"\n',
        [
            ("API_KEY", "xoxb-035299707069-6575565495687-yPSnj8hcenRu5fVPo19hX0Ov"),
            ("API_KEY", "xoxp-371253992007-028354487115-7310752941320-4c6e45c093e47f1e887e829f3bae0168"),
        ],
        "TOML config with Slack bot and user tokens",
    ),
    (
        "// payments.js – canteen wallet top-up\n"
        "const stripe = require('stripe')('sk_live_c8r6G3IcJxaOya43SqJZP58m');\n"
        "module.exports = stripe;\n",
        [("API_KEY", "sk_live_c8r6G3IcJxaOya43SqJZP58m")],
        "Stripe live secret key in JS source",
    ),
    (
        "docker run -d --name hr-bot -p 8080:8080 \\\n"
        "  -e OPENAI_API_KEY=sk-proj-11qVcd3ocZP0TgxL3_zEZDSvr-cdqVWto8HvO5KHKOgHK-1zT3BlbkFJhF40EWPR6ZnWjeKZA9Gk2NM5Xsse0U5No619CrRnH6y-CW74 \\\n"
        "  registry.acme.example/hr-bot:1.4.2",
        [
            (
                "API_KEY",
                "sk-proj-11qVcd3ocZP0TgxL3_zEZDSvr-cdqVWto8HvO5KHKOgHK-1zT3BlbkFJhF40EWPR6ZnWjeKZA9Gk2NM5Xsse0U5No619CrRnH6y-CW74",
            )
        ],
        "OpenAI project key in a docker CLI command",
    ),
    (
        "llm:\n"
        "  provider: anthropic\n"
        '  apiKey: "sk-ant-api03-4KNVFWgBYx-ebFmy3O3pFhF1HCKaMZh3vTqmeFstEa9z37L6PieG5pCpcQGeLTV5ajv-rtqrBunioMXB_oLPvgEe_lIPbAA"\n'
        "  maxTokens: 1024\n",
        [
            (
                "API_KEY",
                "sk-ant-api03-4KNVFWgBYx-ebFmy3O3pFhF1HCKaMZh3vTqmeFstEa9z37L6PieG5pCpcQGeLTV5ajv-rtqrBunioMXB_oLPvgEe_lIPbAA",
            )
        ],
        "Helm values YAML with Anthropic key",
    ),
    (
        "notifications:\n"
        "  email:\n"
        "    sendgrid_key: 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\n"
        "  billing:\n"
        "    stripe_restricted: rk_live_5bcB6A3xi0F71Fnvl7rau9cB\n",
        [
            ("API_KEY", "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"),
            ("API_KEY", "rk_live_5bcB6A3xi0F71Fnvl7rau9cB"),
        ],
        "SendGrid key and Stripe restricted live key in YAML",
    ),
    (
        "yeh wala key kaam nahi kar raha, 401 aa raha hai: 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 "
        "— kya billing band ho gaya?",
        [("API_KEY", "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")],
        "legacy OpenAI-style key in Hinglish chat",
    ),
    (
        "Getting 'Permission denied (publickey)' when I ssh to the payroll box. This is the key I'm using:\n"
        + _RSA_PEM
        + "\nwhat am I doing wrong?",
        [("PRIVATE_KEY", _RSA_PEM)],
        "RSA private key pasted into a support chat",
    ),
    (
        "2026-12-30 18:02:11 INFO deploy: writing /home/deploy/.ssh/id_ed25519\n"
        + _OPENSSH_PEM
        + "\n2026-12-30 18:02:11 INFO deploy: chmod 600 done",
        [("PRIVATE_KEY", _OPENSSH_PEM)],
        "OpenSSH private key echoed into a deploy log",
    ),
    (
        '{\n  "type": "service_account",\n  "project_id": "acme-hr-bot",\n'
        '  "private_key_id": "3f9a2c7d1e0b4a6f8c5d2e1f0a9b8c7d6e5f4a3b",\n'
        '  "private_key": "' + _PKCS8_ESCAPED + '\\n",\n'
        '  "client_email": "hr-bot@acme-hr-bot.iam.gserviceaccount.example"\n}',
        [("PRIVATE_KEY", _PKCS8_ESCAPED)],
        "GCP service-account JSON, PKCS#8 key with escaped newlines; private_key_id is not a kind",
    ),
    (
        "Ticket HRT-4471: SSO signing failing after rotation. Old key below, please confirm it's revoked.\n"
        "```\n" + _EC_PEM + "\n```",
        [("PRIVATE_KEY", _EC_PEM)],
        "EC private key inside a markdown code fence",
    ),
    (
        "VENDOR ONBOARDING FORM\n"
        "Firm name: Sharma & Rao Associates\n"
        "PAN of firm: ADFFR2290B\n"
        "Bank IFSC: UTIB0000917    A/c No: 917020045512873\n"
        "Contact (mobile): +91-7358291046\n",
        [("PAN", "ADFFR2290B"), ("IFSC", "UTIB0000917"), ("PHONE", "+91-7358291046")],
        "form with firm-type PAN, IFSC, hyphenated +91 mobile",
    ),
    (
        "भारत सरकार   Government of India\n"
        "आधार संख्या / Aadhaar No.: 2529 4494 2848\n"
        "VID : 9134 8820 4617 5503\n"
        "मेरा आधार, मेरी पहचान",
        [("AADHAAR", "2529 4494 2848")],
        "OCR of Aadhaar letter; 16-digit VID is not in scope",
    ),
    (
        "Scanned copy text (OCR):\nName  Kavya N\nAadhaar: 3792 7030\n1575\nDOB 11/02/1997",
        [("AADHAAR", "3792 7030\n1575")],
        "Aadhaar split across lines by OCR",
    ),
    (
        "Verification link sent: https://hrportal.acme.example/kyc/verify?uid=973604920369&consent=Y&lang=ta",
        [("AADHAAR", "973604920369")],
        "Aadhaar in a URL query parameter",
    ),
    (
        "my UID is 3637 9188 5509 (sorry if one digit is off, the card is at home)",
        [("AADHAAR", "3637 9188 5509")],
        "explicitly labelled UID with a typo (fails Verhoeff) still counts",
    ),
    (
        "Can't reach me on email this week, ping me on https://wa.me/919845012367 or "
        "tap <a href=\"tel:+91-8123456709\">call</a>.",
        [("PHONE", "919845012367"), ("PHONE", "+91-8123456709")],
        "phones inside wa.me and tel: links",
    ),
    (
        'POST /v1/charges 402\nbody={"card_number":"6521-2190-6671-9512","exp":"04/28","name":"VIJAY P"}',
        [("CARD", "6521-2190-6671-9512")],
        "RuPay card with dashes in a request log",
    ),
    (
        "Pls use my other cards if the first fails: MC 5220 0708 7657 6741, Diners 3671 890256 2383, "
        "Maestro 6759 8950 0931 7348 237.",
        [
            ("CARD", "5220 0708 7657 6741"),
            ("CARD", "3671 890256 2383"),
            ("CARD", "6759 8950 0931 7348 237"),
        ],
        "three networks, 16/14/19 digits, different groupings",
    ),
    (
        "office landline 080-4123 5678, but mobile is better: 63029-18475 (after 6pm)",
        [("PHONE", "63029-18475")],
        "mobile in 5-5 hyphen grouping next to a landline that must not be hidden",
    ),
    (
        "Hi travel desk, book the Pune trip on 5176603752877066 (my personal Mastercard). "
        "Also update my PAN on the booking for GST: AAAHM4567J is our HUF PAN, use my own "
        "BXKPR4821M instead.",
        [("CARD", "5176603752877066"), ("PAN", "AAAHM4567J"), ("PAN", "BXKPR4821M")],
        "unspaced card, two PANs of different holder types",
    ),
    (
        "நலன் அறக்கட்டளை (Employees Welfare Trust) PAN: AAATN1134E. நன்கொடை ரசீதுக்கு இதைப் பயன்படுத்தவும். "
        "தொடர்புக்கு: 98450 12367",
        [("PAN", "AAATN1134E"), ("PHONE", "98450 12367")],
        "Tamil with trust-type PAN and spaced mobile",
    ),
    (
        "fwd from bank: registered mobile for salary a/c updated to 7019283746. "
        "IFSC for new branch: kkbk0000958 (Kotak, Indiranagar)",
        [("PHONE", "7019283746"), ("IFSC", "kkbk0000958")],
        "lowercase IFSC typed by user, bare mobile",
    ),
    (
        "Aadhaar list for the insurance enrolment (spouse, child):\n"
        "1) 246521947203\n2) 5149 2670 7929\n3) 8140-4809-4626",
        [
            ("AADHAAR", "246521947203"),
            ("AADHAAR", "5149 2670 7929"),
            ("AADHAAR", "8140-4809-4626"),
        ],
        "numbered list, three Aadhaar formats",
    ),
    (
        "Nominee details – Aadhar (as per card) 225412204146; nominee mobile +91 8867432019; "
        "relationship: mother",
        [("AADHAAR", "225412204146"), ("PHONE", "+91 8867432019")],
        "misspelled 'Aadhar', unseparated Aadhaar",
    ),
    (
        "UPDATE employees SET pan='DQRPK5508N', ifsc='IDIB000T072', mobile='+91 94401 87263' WHERE emp_id=10231;",
        [("PAN", "DQRPK5508N"), ("IFSC", "IDIB000T072"), ("PHONE", "+91 94401 87263")],
        "SQL statement, IFSC with letters in the branch part",
    ),
    (
        "Card on file: 4584592286252491\nBackup card: 4943 2778 7112 1121\nBilling contact: 9440187263",
        [("CARD", "4584592286252491"), ("CARD", "4943 2778 7112 1121"), ("PHONE", "9440187263")],
        "two Visa cards, one unspaced and one spaced",
    ),
    # ==================================================================
    # NEGATIVE: lookalikes only, nothing should be hidden
    # ==================================================================
    (
        "Your Aadhaar XXXX XXXX 4821 has been successfully linked with mobile ******7263. "
        "PAN XXXXX1234X verified.",
        [],
        "masked Aadhaar, phone and PAN",
    ),
    (
        "Your laptop has been shipped via Delhivery, AWB 857823323156. Expected delivery 3 Jan.",
        [],
        "12-digit courier AWB (fails Verhoeff)",
    ),
    (
        "Rs 84,250.00 credited to A/c XX4471 on 31-12-26 by NEFT. UPI Ref 881412545041. "
        "Not you? Call 1800-425-3800.",
        [],
        "bank SMS: 12-digit UPI ref, masked account, toll-free number",
    ),
    (
        "Asset register\nAsset: ACM-LT-0932  Model: ThinkPad E14  IMEI (LTE module): 866709612600774  Status: issued",
        [],
        "Luhn-valid 15-digit IMEI, not a card",
    ),
    (
        "ts=1767139200 level=info req_id=9e8486bf-0ee6-4e9d-a2e8-bf981ae2f637 latency_ms=8123 "
        "epoch_ms=1767139200456 path=/api/leave/balance",
        [],
        "epoch timestamps and a UUID",
    ),
    (
        "commit 4dcf25939fc3345d089575272c37a7326a4d823f\n"
        "Author: build-bot <bot@acme.example>\n\n"
        "    bump payslip template\n\n"
        "artifact sha256: aa1170db7a37e96c7cd2677a368bc6541819794ef3984f1d91b8b27914201f6e",
        [],
        "40-char git SHA and sha256, not AWS secrets",
    ),
    (
        "From the AWS docs, an example credentials file looks like:\n"
        "[default]\n"
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        [],
        "AWS published documentation example keys (judged placeholders)",
    ),
    (
        "$ aws configure list\n"
        "      Name                    Value             Type    Location\n"
        "      ----                    -----             ----    --------\n"
        "   profile                <not set>             None    None\n"
        "access_key     ****************SYUW shared-credentials-file\n"
        "secret_key     ****************8Gbu shared-credentials-file\n"
        "    region               ap-south-1      config-file    ~/.aws/config",
        [],
        "masked AWS CLI output",
    ),
    (
        "# .env.example – copy to .env and fill in\n"
        "OPENAI_API_KEY=sk-your-key-here\n"
        "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
        "STRIPE_SECRET_KEY=sk_live_REPLACE_ME\n"
        "AWS_ACCESS_KEY_ID=<your-access-key-id>\n",
        [],
        "placeholder credentials, one fitting the ghp_ shape exactly",
    ),
    (
        "For local testing use the sandbox keys only:\n"
        "STRIPE_KEY=sk_test_M2xUiHwHEPKTDRIvJlzhwFRk\n"
        "RAZORPAY_KEY_ID=rzp_test_4OiZeK4xchGER5",
        [],
        "test-mode payment keys (judged out of scope)",
    ),
    (
        "Here is the server cert and my public key for the allowlist:\n"
        + _CERT_PEM
        + "\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK7mQ2xv9pL3Rt8nWc4yZb1Fh6Ds0aJu5Ke2Vo9XqTgM priya@laptop",
        [],
        "certificate and SSH public key are not private keys",
    ),
    (
        "Contact us: Bengaluru +91 80 4123 5678 | Chennai 044-2811 3344 | US +1 (415) 555-0134 | "
        "UK +44 7700 900123 | Toll-free 1800 266 1234",
        [],
        "landlines, foreign and toll-free numbers",
    ),
    (
        "PAN must be in the format ABCDE1234F (5 letters, 4 digits, 1 letter). "
        "Do not confuse it with the product SKU XKTRZ4410M printed on the ID card printer.",
        [],
        "PAN format example and SKU whose 4th letter is not a holder type",
    ),
    (
        "Vendor GSTIN: 29AACCB7123K1Z5. SWIFT for overseas transfers: HDFCINBBXXX / SBININBB101.",
        [],
        "GSTIN (out of scope even though it embeds a PAN-shaped string) and SWIFT codes",
    ),
    (
        "Salary account no. 4831163040565439 (HDFC). Card ending 5753, shown as 4170 11XX XXXX 5753.",
        [],
        "16-digit bank account (fails Luhn) and masked card",
    ),
    (
        "EPF UAN: 101234567890\nESIC IP No: 3112345678\nAadhaar enrolment no: 1092/20154/01234 14:22:51",
        [],
        "UAN starting with 1, ESIC number, Aadhaar enrolment ID",
    ),
    (
        "Release 9.8.4501.2367 deployed to 10.24.98.12:8123, rollback build 7.12.0-rc3.",
        [],
        "version strings, IP and port",
    ),
    (
        "CTC breakup (annual): Basic 9,84,500 | HRA 3,93,800 | Special allowance 7,01,928 | "
        "Total 20,80,228",
        [],
        "Indian-format salary figures",
    ),
    (
        "डिसेंबर 31, 2026 रोजी 12 दिवसांची रजा मंजूर. कर्मचारी आयडी 784512, तिकीट क्रमांक TKT-2026-118845.",
        [],
        "Marathi with employee ID and ticket number",
    ),
    (
        "டிசம்பர் 31, 2026 அன்று 12 நாட்கள் விடுப்பு; ஊழியர் எண் EMP-702918; ஆர்டர் எண் OD4281234567098",
        [],
        "Tamil with employee ID and order number",
    ),
    (
        "IAM user unique id AIDAJQABLZS4A3QDU576Q, role arn:aws:iam::710055706486:role/hr-bot-reader. "
        "Access keys for this role all start with AKIA, rotate every 90 days.",
        [],
        "AIDA unique ID, 12-digit AWS account ID (fails Verhoeff), bare AKIA prefix",
    ),
    (
        "GitHub classic tokens start with ghp_ and are 40 characters long, e.g. ghp_aB3… "
        "(truncated). Fine-grained ones start with github_pat_.",
        [],
        "documentation mention of token prefixes, truncated example",
    ),
    (
        "ಸಹಾಯವಾಣಿ 1800-425-1111. ನಿಮ್ಮ ಮೊಬೈಲ್ ಸಂಖ್ಯೆ 98XXXXXX67 ಗೆ OTP ಕಳುಹಿಸಲಾಗಿದೆ.",
        [],
        "Kannada: toll-free and masked mobile",
    ),
    (
        "Phone field validation failed for '5123456789' and '98450123' – please enter a valid mobile.",
        [],
        "10 digits starting with 5 and a 8-digit truncated number",
    ),
    (
        "Order OD-2026-7741 delivered. Invoice INV/2026/0098123456. Warranty serial 2F7KQ9X1M4.",
        [],
        "order, invoice and serial numbers",
    ),
    (
        "Slack channel C04ABCDE123 is archived; use #hr-helpdesk. Team ID T0ACME42. xoxo, People Ops",
        [],
        "Slack channel/team IDs and 'xoxo' sign-off, not tokens",
    ),
    (
        "Feature flag hash: 55f6ee753545454252a9cceb4a5d443600482e4f\n"
        "Cache key: LjnlJwZJ1NcuZ3WLS1DErcO7lBdG8uzbJ9hrCH8Z",
        [],
        "40-char hex and 40-char alphanumeric strings with no secret-key label",
    ),
    (
        "Payment page test log: card 4101606352472559 declined (invalid number). Ref 4121184781020410.",
        [],
        "16-digit numbers that fail Luhn",
    ),
]
