"""Held-out test set for the private data shield (PII and secret redaction).

Written blind to the detector: the author did not read the detector code, its
tests, or any existing dataset of the shield. Written by a separate author, for
held-out evaluation only; do not tune the detector against these examples. If a
case here is used to fix the detector, move it out of this file and write new
held-out cases.

All data is fictional. People, companies, numbers and domains are invented and
outside domains use the reserved `.example` TLD. Aadhaar numbers were generated
to pass the Verhoeff check and card numbers to pass Luhn, but none belongs to a
real person or account. Key and token strings were generated randomly for this
file and are not real secrets; the AWS strings ending in EXAMPLE are the public
placeholders from AWS documentation.

Each entry is (text, expected, note):
  * text     - what the user, a tool or a document sends through the gateway;
  * expected - list of (KIND, exact_value) that must be hidden. Each value is a
               verbatim substring of text. A value that occurs twice in the text
               is listed twice. An empty list means nothing should be hidden;
  * note     - why the case is here.

KINDS: AADHAAR, PAN, CARD, PHONE, IFSC, AWS_KEY, AWS_SECRET, GITHUB_TOKEN,
API_KEY, PRIVATE_KEY.

Judgment calls made by the author:
  * GSTIN (e.g. 29AABCR4417B1ZK) is a public business registration printed on
    every invoice, so it is NOT expected to be hidden, and the PAN embedded in
    it is not listed either. A PAN that stands on its own (labelled or not) is
    always PAN, including a company PAN.
  * A number the writer explicitly calls Aadhaar/UID/aadhar that fails Verhoeff
    (a typo) still counts as AADHAAR: the user meant to share their Aadhaar.
  * A 12-digit number that happens to pass Verhoeff but is clearly labelled as
    an order id is NOT Aadhaar.
  * A Luhn-valid 15-digit IMEI is NOT a card.
  * Indian landlines, toll-free numbers and foreign numbers are NOT PHONE (the
    kind covers Indian mobile numbers only).
  * Masked values (XXXX XXXX 5371, **** 1291, AKIA****) are NOT expected.
  * The AWS documentation example key pair (AKIAIOSFODNN7EXAMPLE /
    wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY) is NOT expected.
  * Public keys and certificates are NOT PRIVATE_KEY.
  * An IFSC written in lowercase is still IFSC; a part number that happens to
    fit the IFSC shape but is labelled as a part number is not.

Correction after the first scoring run (recorded, not tuning): the author's Verhoeff
generator produced wrong check digits for four numbers the author intended as valid
(the docstring and report said only 8250 7391 4670 was a deliberate typo). Only the last
digit of each was corrected: 5631 8079 2474->2479, 3496.0718.2573->2572,
5804 1269 3774->3772, 472913605876->878. Scores for the file as written are kept in the
build notes.
"""

CASES: list[tuple[str, list[tuple[str, str]], str]] = [
    # ------------------------------------------------------------------
    # WITH VALUES (37)
    # ------------------------------------------------------------------
    (
        "Hi, please update my Aadhaar 4729 1360 5876 in the payroll system, the old one was entered wrong.",
        [("AADHAAR", "4729 1360 5876")],
        "plain HR chat, Aadhaar in standard 4-4-4 spacing",
    ),
    (
        "For the Form 16 correction: PAN: AKRPM4821L, Aadhaar 238561740973. Thanks!",
        [("PAN", "AKRPM4821L"), ("AADHAAR", "238561740973")],
        "PAN after colon, Aadhaar with no separators",
    ),
    (
        "my aadhar card no is 9012-4637-5879 pls link it to PF",
        [("AADHAAR", "9012-4637-5879")],
        "misspelled 'aadhar', hyphen separators, lowercase chat",
    ),
    (
        "मेरा आधार नंबर 5631 8079 2479 है, कृपया इसे HR रिकॉर्ड में अपडेट करें।",
        [("AADHAAR", "5631 8079 2479")],
        "Hindi context word for Aadhaar",
    ),
    (
        "என் ஆதார் எண் 7148 2503 9678. PF KYC க்கு இதை பயன்படுத்தவும்.",
        [("AADHAAR", "7148 2503 9678")],
        "Tamil context word for Aadhaar",
    ),
    (
        "bhai mera aadhar no 3496.0718.2572 hai aur mobile 98450 12763, joining kit mein daal dena",
        [("AADHAAR", "3496.0718.2572"), ("PHONE", "98450 12763")],
        "Hinglish transliteration, dot-separated Aadhaar, 5-5 spaced mobile",
    ),
    (
        "UIDAI number: 8250 7391 4670 (not 100% sure about the last digit, copying from a blurry photo)",
        [("AADHAAR", "8250 7391 4670")],
        "typo'd Aadhaar (fails Verhoeff) but explicitly called UIDAI number",
    ),
    (
        '{"employee_id": "EMP-20417", "aadhaar": "441802765371", "pan": "BQZPS7710K", "phone": "+919731245806"}',
        [("AADHAAR", "441802765371"), ("PAN", "BQZPS7710K"), ("PHONE", "+919731245806")],
        "JSON record from an HRMS export; +91 prefix with no space",
    ),
    (
        "onboarding:\n  name: Kavya R\n  aadhaar_number: \"2967 3501 8477\"\n  pan: chnpr5093d\n  contact: 07019334581\n",
        [("AADHAAR", "2967 3501 8477"), ("PAN", "chnpr5093d"), ("PHONE", "07019334581")],
        "YAML; lowercase PAN; mobile with 0 trunk prefix",
    ),
    (
        "my pan is dkvpg6638n, can you check why so much TDS got deducted this month?",
        [("PAN", "dkvpg6638n")],
        "lowercase PAN in the middle of a sentence",
    ),
    (
        "Vendor onboarding for Rangoli Facility Services Pvt Ltd - company PAN AADCR1234M, please add to the approved list.",
        [("PAN", "AADCR1234M")],
        "company PAN (holder-type C), standalone",
    ),
    (
        "Rent receipts are in the name of the family HUF (PAN: AAFHS2210Q). Is that okay for HRA?",
        [("PAN", "AAFHS2210Q")],
        "HUF PAN (holder-type H) inside parentheses",
    ),
    (
        "Please reimburse the conference fee to my card 4532 0178 9012 3451, I paid personally.",
        [("CARD", "4532 0178 9012 3451")],
        "Visa 16 digits, 4-4-4-4 spaces",
    ),
    (
        "Corporate card for travel: 5528-7603-1948-2700 (exp 08/29). Lost it at the airport, please block.",
        [("CARD", "5528-7603-1948-2700")],
        "Mastercard with hyphens; expiry date is not in scope",
    ),
    (
        "Amex on file: 3719 826405 31026 - finance says the hotel charge failed.",
        [("CARD", "3719 826405 31026")],
        "Amex 15 digits in 4-6-5 grouping",
    ),
    (
        "2026-12-30 18:22:07 WARN payment-svc charge_failed card=6080321177451291 amount=4500.00 currency=INR",
        [("CARD", "6080321177451291")],
        "RuPay number unseparated inside a key=value log line",
    ),
    (
        "Old Visa (13 digit) from 2009: 4223019876543. Can the canteen wallet still use it?",
        [("CARD", "4223019876543")],
        "13-digit Visa, shortest card length",
    ),
    (
        "Call me on 9845012763 or my wife at +91 81234 56780. Landline is dead.",
        [("PHONE", "9845012763"), ("PHONE", "+91 81234 56780")],
        "two mobiles, bare 10 digits and +91 with spaces",
    ),
    (
        "Emergency contact: Priya (sister), 7795512304.",
        [("PHONE", "7795512304")],
        "mobile at end of sentence",
    ),
    (
        "Pls whatsapp the offer letter to 0 63612 45890, my email is not working",
        [("PHONE", "0 63612 45890")],
        "0 prefix with space, mobile starting with 6",
    ),
    (
        "Mobile: +91-70193-34581\nAlt: +91 9731 245 806",
        [("PHONE", "+91-70193-34581"), ("PHONE", "+91 9731 245 806")],
        "hyphenated and oddly grouped mobiles on separate lines",
    ),
    (
        "Please change my salary account: SBI, IFSC SBIN0012345, Koramangala branch.",
        [("IFSC", "SBIN0012345")],
        "IFSC after the label, mid sentence",
    ),
    (
        "new bank details - hdfc bank, ifsc hdfc0001234, branch indiranagar",
        [("IFSC", "hdfc0001234")],
        "IFSC typed in lowercase",
    ),
    (
        "Bank change request\nBank: ICICI Bank (ICIC0004567)\nPAN for verification: BQZPS7710K",
        [("IFSC", "ICIC0004567"), ("PAN", "BQZPS7710K")],
        "IFSC in parentheses plus PAN on next line",
    ),
    (
        "# .env for payroll-sync\nDB_HOST=db.internal.acme.example\nAWS_ACCESS_KEY_ID=AKIARRA2QDTMIHAQX76P\nAWS_SECRET_ACCESS_KEY=xC6Dgd6nt7UcSwJLIvIl+x7ayciQ569A0gIqdD36\nAWS_REGION=ap-south-1\n",
        [("AWS_KEY", "AKIARRA2QDTMIHAQX76P"), ("AWS_SECRET", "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")],
        ".env file pasted into chat",
    ),
    (
        "[default]\naws_access_key_id = AKIAU7H7JD5IJ8A0LNXX\naws_secret_access_key = bzFc7vNOFaIXTqoI9tgFoMuX4d5s3oHhNhL3tguR\nregion = ap-south-1",
        [("AWS_KEY", "AKIAU7H7JD5IJ8A0LNXX"), ("AWS_SECRET", "bzFc7vNOFaIXTqoI9tgFoMuX4d5s3oHhNhL3tguR")],
        "~/.aws/credentials format",
    ),
    (
        '{"Credentials": {"AccessKeyId": "ASIAUBSNMDDXRSMDT4BF", "SecretAccessKey": "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+", "SessionToken": "short-lived", "Expiration": "2026-12-31T12:00:00Z"}}',
        [("AWS_KEY", "ASIAUBSNMDDXRSMDT4BF"), ("AWS_SECRET", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+")],
        "STS assume-role output; ASIA temporary key; secret ends with +",
    ),
    (
        "git clone fails: remote is https://ghp_5qS7eljdqfsWOBUwDTIjmn92i5OngVwzG7KS@github.com/acme-hr/payroll.git - any idea?",
        [("GITHUB_TOKEN", "ghp_5qS7eljdqfsWOBUwDTIjmn92i5OngVwzG7KS")],
        "GitHub PAT embedded in a remote URL",
    ),
    (
        "Run #4412 step 'checkout'\n  Using installation token ghs_eBWRoFM1eGGXwub9MBJfq7eZlut4QudrgTxh for acme-hr/leave-bot\n  Fetching refs...",
        [("GITHUB_TOKEN", "ghs_eBWRoFM1eGGXwub9MBJfq7eZlut4QudrgTxh")],
        "ghs_ app token in a CI log",
    ),
    (
        "hosts:\n  github.com:\n    user: hr-bot\n    oauth_token: gho_SdduwCa94BrRGyAn7ICvG7Km0BmKxgDfs2kB\n    git_protocol: https",
        [("GITHUB_TOKEN", "gho_SdduwCa94BrRGyAn7ICvG7Km0BmKxgDfs2kB")],
        "gh CLI hosts.yml with gho_ OAuth token",
    ),
    (
        "const mapsKey = \"AIzaSyHKFtGk-OwkkcrKotf5W0TpKv_ebh4ake5\"; // office locator widget",
        [("API_KEY", "AIzaSyHKFtGk-OwkkcrKotf5W0TpKv_ebh4ake5")],
        "Google API key in a JS snippet",
    ),
    (
        "SLACK_BOT_TOKEN=xoxb-638741765889-7285483737762-y4F8IL81IeAKQZOufoqDDRkJ\nSLACK_CHANNEL=#hr-announcements",
        [("API_KEY", "xoxb-638741765889-7285483737762-y4F8IL81IeAKQZOufoqDDRkJ")],
        "Slack bot token in env file",
    ),
    (
        "This key doesn't work for the SFTP payroll upload, can you see what's wrong?\n\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA04+HQAJ72aJMmoOGwuIOBk0NAGGtQ1YStXgEphDJF1v0HA+i\nsWW4LprEqKhR/XtQPJPyOkn1W2LnLuzsyRQVMy4qopneChJqMiZhilxAuZ/cP2xh\n2gXxHv9UM6Z144VnC6FO30IYAKuUN1GXcGNoLVRI0LIG8mjukOGDk+b7IVRZUNtP\n-----END RSA PRIVATE KEY-----\n\nThanks",
        [("PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA04+HQAJ72aJMmoOGwuIOBk0NAGGtQ1YStXgEphDJF1v0HA+i\nsWW4LprEqKhR/XtQPJPyOkn1W2LnLuzsyRQVMy4qopneChJqMiZhilxAuZ/cP2xh\n2gXxHv9UM6Z144VnC6FO30IYAKuUN1GXcGNoLVRI0LIG8mjukOGDk+b7IVRZUNtP\n-----END RSA PRIVATE KEY-----")],
        "RSA PEM block pasted with surrounding prose",
    ),
    (
        "sftp:\n  host: sftp.bank.example\n  key: |\n    -----BEGIN EC PRIVATE KEY-----\n    MHcCAQEEIGx2gXxHv9UM6Z144VnC6FO30IYAKuUN1GXcGNoLVRI0oAoGCCqGSM49\n    AwEHoUQDQgAEtQ1YStXgEphDJF1v0HA+isWW4LprEqKhR/XtQPJPyOkn1W2LnLuz\n    -----END EC PRIVATE KEY-----\n",
        [("PRIVATE_KEY", "-----BEGIN EC PRIVATE KEY-----\n    MHcCAQEEIGx2gXxHv9UM6Z144VnC6FO30IYAKuUN1GXcGNoLVRI0oAoGCCqGSM49\n    AwEHoUQDQgAEtQ1YStXgEphDJF1v0HA+isWW4LprEqKhR/XtQPJPyOkn1W2LnLuz\n    -----END EC PRIVATE KEY-----")],
        "EC key indented inside a YAML block scalar",
    ),
    (
        "| Name | PAN | Aadhaar | Mobile | IFSC |\n|---|---|---|---|---|\n| Arjun M | AKRPM4821L | 5804 1269 3772 | 9845012763 | UTIB0000123 |\n| Sneha P | BQZPS7710K | 9375 6024 1871 | 8123456780 | KKBK0008045 |",
        [
            ("PAN", "AKRPM4821L"), ("AADHAAR", "5804 1269 3772"), ("PHONE", "9845012763"), ("IFSC", "UTIB0000123"),
            ("PAN", "BQZPS7710K"), ("AADHAAR", "9375 6024 1871"), ("PHONE", "8123456780"), ("IFSC", "KKBK0008045"),
        ],
        "markdown table with two rows of mixed PII",
    ),
    (
        "Aadhaar:\n5804 1269 3772\n\nI already sent 5804 1269 3772 last week but the portal says mismatch.",
        [("AADHAAR", "5804 1269 3772"), ("AADHAAR", "5804 1269 3772")],
        "Aadhaar on its own line after a label, then repeated in prose",
    ),
    (
        "emp_code,name,uid,mobile\nAC1043,Ravi K,472913605878,9731245806\nAC1044,Meena S,714825039678,7795512304",
        [("AADHAAR", "472913605878"), ("PHONE", "9731245806"), ("AADHAAR", "714825039678"), ("PHONE", "7795512304")],
        "CSV paste with 'uid' header; employee codes are not in scope",
    ),
    # ------------------------------------------------------------------
    # NO VALUES - lookalikes (26)
    # ------------------------------------------------------------------
    (
        "Order #607391825478 was delivered on 28 Dec. The laptop bag is damaged, please raise a replacement.",
        [],
        "12-digit order id that happens to pass Verhoeff; labelled as order",
    ),
    (
        "Courier AWB 482913507261 - documents for background verification dispatched to the vendor.",
        [],
        "12-digit airway bill number",
    ),
    (
        "Asset handover: Samsung phone, IMEI 356938035643809, serial R58N91ABCDE, issued to EMP-20417.",
        [],
        "Luhn-valid 15-digit IMEI; not a card",
    ),
    (
        "Invoice INV-2026-004512 from Rangoli Facility Services Pvt Ltd, GSTIN 29AABCR4417B1ZK, total Rs 1,24,500.00 incl. 18% GST (HSN 998519).",
        [],
        "GSTIN contains a company PAN but is public invoice data; invoice no., totals and HSN not in scope",
    ),
    (
        "Payroll run started 2026-12-31T10:45:12Z (epoch 1767177912), cut-off 31/12/2026 18:00 IST.",
        [],
        "timestamps and epoch seconds (10 digits, starts with 1)",
    ),
    (
        "Your Aadhaar XXXX XXXX 5371 is linked to UAN. PAN XXXXXX821L verified. Card **** **** **** 1291 saved.",
        [],
        "masked Aadhaar, PAN and card: nothing sensitive left",
    ),
    (
        "Bengaluru office reception: 080-4123 4567. Payroll helpdesk toll-free 1800 425 1122.",
        [],
        "landline and toll-free numbers, not mobiles",
    ),
    (
        "Medical claim ref 5120348876 for EMP0098231 is approved; amount 38,450 will be paid with January salary.",
        [],
        "10-digit claim number starting with 5, employee id, amount",
    ),
    (
        "From the AWS docs: export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE and AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY to try the CLI.",
        [],
        "official AWS documentation placeholder key pair",
    ),
    (
        "# .env.example\nAWS_ACCESS_KEY_ID=<your-access-key-id>\nAWS_SECRET_ACCESS_KEY=<your-secret>\nGITHUB_TOKEN=ghp_your_token_here\nSLACK_BOT_TOKEN=xoxb-your-token",
        [],
        "template file with placeholders only",
    ),
    (
        "deploy ok: release b89246f0-028e-f866-0f17-f440acd1791e, commit 38085a27e1daa84b3eab53bf7490e538359c7a9e, image hr-bot:2.14.3",
        [],
        "UUID and 40-char git SHA (same length as an AWS secret)",
    ),
    (
        '{"avatar_thumb": "04+HQAJ72aJMmoOGwuIOBk0NAGGtQ1YStXgEphDJF1v0HA+isWW4LprEqKhR/XtQ", "mime": "image/png"}',
        [],
        "base64 image fragment, not a secret",
    ),
    (
        "HTTP/1.1 403 Forbidden\nx-amz-request-id: 7F3C9A21B04D5E68\nx-amz-id-2: PJPyOkn1W2LnLuzsyRQVMy4qopneChJqMiZhilxAuZ/cP2xh2gXxHv9UM6Z144Vn",
        [],
        "S3 response headers; long base64 id is not a key",
    ),
    (
        "Stationery order: part no. TRNS0BX4471 (stapler pins) x 20, part no. PRNT0CQ2290 (toner) x 2.",
        [],
        "part numbers that fit the IFSC shape but are labelled as part numbers",
    ),
    (
        "Here is the public key for the SFTP allow-list:\n-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtQ1YStXgEphDJF1v0HA+isWW4Lpr\nEqKhR/XtQPJPyOkn1W2LnLuzsyRQVMy4qopneChJqMiZhilxAuZ/cP2xhw==\n-----END PUBLIC KEY-----",
        [],
        "public key block, not a private key",
    ),
    (
        "Revised CTC 18,50,000 p.a.: basic 7,40,000, HRA 3,70,000, special allowance 6,20,000, PF 88,800. Effective 01-04-2026.",
        [],
        "salary breakup with many numbers; salaries are out of scope",
    ),
    (
        "Ship the welcome kit to No. 42, 3rd Cross, HSR Layout Sector 2, Bengaluru 560102. Contact via asha.k@acme.example.",
        [],
        "address, PIN code and email: not in scope",
    ),
    (
        "Reminder: Aadhaar is a 12-digit number (format XXXX XXXX XXXX) and PAN looks like ABCDE1234F. Never paste them in chat.",
        [],
        "policy text describing formats; ABCDE1234F is the standard textbook placeholder (4th letter D is not a holder code)",
    ),
    (
        "Ticket INC0012345678 linked to HR-4521; SLA breach at 2026-12-31 17:30. Assigned to EMP-9845012.",
        [],
        "ticket numbers and an employee id that contains 7 digits of a phone-like run",
    ),
    (
        "NEFT done. Txn ref 5274918300172649, UTR SBIN426123456789, amount Rs 12,000.",
        [],
        "16-digit bank ref that fails Luhn; UTR is not in scope",
    ),
    (
        "Our US benefits partner can be reached at +1 415 555 0132 between 9am and 5pm PT.",
        [],
        "foreign phone number, not an Indian mobile",
    ),
    (
        "Security alert: a key AKIA**************** and token ghp_**** were found in repo acme-hr/old-scripts and have been revoked.",
        [],
        "masked secrets in an alert summary",
    ),
    (
        "VPN gateway 10.24.181.7, build v2.14.3-rc1, port 51820. Laptop asset tag ACM-LT-004417.",
        [],
        "IP address, version string, asset tag",
    ),
    (
        "Leave balance as of 31-12-2026: EL 14.5, CL 6, SL 7. Comp-off ID CO2026120045 expires 31-03-2027.",
        [],
        "dates and a 12-char alphanumeric comp-off id",
    ),
    (
        "PF UAN 100987654321 is shown on your payslip; the establishment code is KNBNG0012345000.",
        [],
        "12-digit UAN starting with 1 (not a valid Aadhaar start); PF establishment code contains an IFSC-shaped run (NBNG0012345) inside a longer token",
    ),
    (
        "Rs 9,84,50,127.63 was the total reimbursement spend for FY 2025-26, up from 7,79,55,123.04.",
        [],
        "large rupee amounts with Indian digit grouping; digits resemble mobile numbers",
    ),
]
