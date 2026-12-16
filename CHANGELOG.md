# [2.5.0](https://github.com/tales-bluecrocus/bc-security/compare/v2.4.0...v2.5.0) (2026-12-17)


### Features

* add a `[bc_year]` shortcode that prints the current year in the site's own timezone, so a footer copyright line no longer has to be retyped every January
* accept `since="2019"` to print a range, with an optional `sep` attribute for the separator
* register `[current_year]` and `[year]` as aliases, skipping either one a theme or another plugin has already defined


### Upgrade Notes

* nothing changes on a site until a footer actually uses the shortcode: it registers on `init` and renders nothing by itself
* the Heading widget in some page builders does not run shortcodes; use a text or rich-text widget for the copyright line
* this is not a security feature, and `src/DynamicYear.php` says why it ships here anyway


# [2.4.0](https://github.com/tales-bluecrocus/bc-security/compare/v2.3.0...v2.4.0) (2026-10-14)


### Features

* block contact-form submissions containing Russian/Ukrainian (Cyrillic), Chinese or Arabic text, with a tick box per language under Spam Protection
* add 20 spam keywords found in an audit of received spam (AI agent pitches, lead-data sellers, fake Trezor downloads, "rank higher" offers, virtual assistant and proxy services)
* add new built-in keywords to a site's saved keyword list once, so they reach sites that have already saved their settings


### Bug Fixes

* match keywords as whole words, so "ico" no longer blocks Nicole or Mexico, "defi" no longer blocks "definitely" and "act now" no longer blocks "contact now"
* show the same built-in keyword list on the settings page that the filter uses; saving the page used to replace the full list with a 13-word one
* check Formidable Forms answers and checkbox groups, which the keyword filter was skipping


### Upgrade Notes

* the language block is on for all three languages on every site; untick a language under Spam Protection on a site whose customers write in it
* blocked submissions stay readable in the Logs tab, with the reason shown as `language:cyrillic`, `language:han` or `language:arabic`
* a keyword glued inside a longer word is no longer caught: "crypto" does not block "cryptocurrency", so "cryptocurrency" is added to saved lists
* "web design", "website design", "outreach", "outsourcing" and "proxies" are deliberately not built in, because they block real enquiries on some sites; add them per site where wanted


# [2.3.0](https://github.com/tales-bluecrocus/bc-security/compare/v2.2.3...v2.3.0) (2026-09-11)


### Features

* throttle lost-password requests per IP and send at most one reset email per account every 15 minutes
* return the same confirmation for unknown accounts on the lost-password form
* log password reset attempts to the existing form logs table
* add a Password Reset Protection settings section to the admin page
* show the same login error whether or not the username or email exists
* stop author pages answering differently for real and made-up author names
* remove the author page link (which reveals the login) from oEmbed data, keeping the author's name
* remove WordPress's built-in users sitemap
* add a visible "I'm not a robot" check (Google reCAPTCHA v2 or Cloudflare Turnstile) to the lost password form
* show that check to a connection that hit the login limit, instead of the 15-minute lockout, so CAPTCHA can never lock anyone out
* choose contact-form CAPTCHA per site: off (default), the same checkbox, or invisible reCAPTCHA v3 with its own keys
* test keys with a genuine token from the administrator's browser; keys only take effect once they pass on this site's address
* warn on every admin screen when tested keys start failing, and when saved keys have not been tested
* leave Elementor forms that carry their own configured reCAPTCHA (v2 or v3) to Elementor
* warn in the admin when another active plugin is also serving a CAPTCHA


### Bug Fixes

* stop the keyword filter scanning CAPTCHA tokens, which blocked roughly one in four real enquiries on sites using CAPTCHA
* leave an administrator's "Send password reset" from the Users screen alone instead of throttling it
* count a login with an unknown username as one failed attempt, not two
* intercept reCAPTCHA v3 submissions in the capture phase so forms submit on the first click
* clear the CAPTCHA token after each submit so AJAX forms stop replaying a spent token
* stop a failed CAPTCHA script from leaving forms permanently unsubmittable
* shape-check tokens locally so bad-request cannot be provoked into a bypass
* use IpResolver for the provider remoteip parameter instead of the CDN edge address


### Upgrade Notes

* contact-form CAPTCHA is switched off on every site; switch it back on per site under "CAPTCHA — Contact forms"
* existing reCAPTCHA v3 keys move to the contact-form Invisible slot; existing Turnstile keys stay for login and password reset. Neither is used until it passes Test Keys
* the old "Protect Login Page" option is replaced by the login check for flagged connections; reCAPTCHA v3 is no longer offered for login or password reset
* sites that used CAPTCHA see a one-time notice explaining the change
* after pushing staging to live, run Test Keys again on the live site


## [2.2.3](https://github.com/tales-bluecrocus/bc-security/compare/v2.2.2...v2.2.3) (2026-03-30)


### Bug Fixes

* use button click instead of form.submit() for reCAPTCHA re-submission ([e0dedac](https://github.com/tales-bluecrocus/bc-security/commit/e0dedaccaee93e3eec09b3ba4b9e0903db15b404))

## [2.2.2](https://github.com/tales-bluecrocus/bc-security/compare/v2.2.1...v2.2.2) (2026-03-26)


### Bug Fixes

* handle blocked_keywords as array or string in sanitize_settings ([6cc29ff](https://github.com/tales-bluecrocus/bc-security/commit/6cc29ff5c3b86dfd97d9f1d79c33cfb789fee56b))

## [2.2.1](https://github.com/tales-bluecrocus/bc-security/compare/v2.2.0...v2.2.1) (2026-03-26)


### Bug Fixes

* guard sanitize_settings against null input ([fc6625b](https://github.com/tales-bluecrocus/bc-security/commit/fc6625b7685fa405b9e8c7aaac4ef1d29a5cb65c))

# [2.2.0](https://github.com/tales-bluecrocus/bc-security/compare/v2.1.1...v2.2.0) (2026-03-26)


### Features

* add CAPTCHA settings section to admin page ([773eefa](https://github.com/tales-bluecrocus/bc-security/commit/773eefa1cf7903c4f9c65b876d9cf7875a199658))
* add CaptchaProvider class with reCAPTCHA v3 and Turnstile support ([47e8001](https://github.com/tales-bluecrocus/bc-security/commit/47e80014e2dc2dc7097c5426a7de3dfc7c8d3bdc))
* add optional CAPTCHA verification to login authentication ([44273b4](https://github.com/tales-bluecrocus/bc-security/commit/44273b498093da2fa65abbc99ca17933373b4ddb))
* block non-existent username login attempts immediately ([c13642d](https://github.com/tales-bluecrocus/bc-security/commit/c13642dcb4e0a2c861d74ee3720dc7c8fb8f7123))
* integrate CAPTCHA verification into SpamFilter validation flow ([e57f425](https://github.com/tales-bluecrocus/bc-security/commit/e57f425890241b035f9b5d368055d2ff7de80c40))
* wire CaptchaProvider into bootstrap and update documentation ([dfe0642](https://github.com/tales-bluecrocus/bc-security/commit/dfe0642107db7448085a060b14f673072853ac05))

## [2.1.1](https://github.com/tales-bluecrocus/bc-security/compare/v2.1.0...v2.1.1) (2026-03-26)


### Features

* expand default blocked keywords to 140+ spam patterns ([7fb0b49](https://github.com/tales-bluecrocus/bc-security/commit/7fb0b49983ff87d481fc243427199ca5efba84dd))

# [2.1.0](https://github.com/tales-bluecrocus/bc-security/compare/v2.0.1...v2.1.0) (2026-03-26)


### Features

* add AdminPage class with settings and logs tabs ([e22deb2](https://github.com/tales-bluecrocus/bc-security/commit/e22deb2962fdd9d5eca3f855fe05613bf55038c6))
* add Database class for bc_form_logs table migration ([2ecca96](https://github.com/tales-bluecrocus/bc-security/commit/2ecca96fca32f46cdf593760f53c2c5386a109a7))
* add FormLogger class for form submission logging ([9cc5821](https://github.com/tales-bluecrocus/bc-security/commit/9cc58219409be9318f8b681af06ec53dd1d129cb))
* add LogsTable class for admin log display ([bd72313](https://github.com/tales-bluecrocus/bc-security/commit/bd72313be9b0265983f6d65519388d539f28b362))
* add SpamFilter class with honeypot and keyword filtering ([16c0b81](https://github.com/tales-bluecrocus/bc-security/commit/16c0b81bf34169586de15a6a340ed798e67bd32b))
* wire spam protection into bootstrap ([0fa32d8](https://github.com/tales-bluecrocus/bc-security/commit/0fa32d85376c05b5201e0d1ae65eaeb9f889059a))

## [2.0.1](https://github.com/tales-bluecrocus/bc-security/compare/81f80fc8f7a600b70d8704122e9a05f0a7fe615b...v2.0.1) (2026-03-25)


### Features

* add BruteForce class for login rate limiting ([27552db](https://github.com/tales-bluecrocus/bc-security/commit/27552dbf5f66894762ca401e2d1ad9a68fd903ba))
* add CHANGELOG.md check to create-release.sh ([01345ac](https://github.com/tales-bluecrocus/bc-security/commit/01345acc848011ba0cabd27bd505d019d5e31ad6))
* add Composer PSR-4 autoload config ([81f80fc](https://github.com/tales-bluecrocus/bc-security/commit/81f80fc8f7a600b70d8704122e9a05f0a7fe615b))
* add IpResolver class for client IP detection ([9234c0f](https://github.com/tales-bluecrocus/bc-security/commit/9234c0f123d0a79c03c3f7862de2be97bdef5494))
* add release flow with GitHub Actions and auto-update ([44c8aa4](https://github.com/tales-bluecrocus/bc-security/commit/44c8aa44ca4b490c5b7d80d80895b7b25783d491))
* add UserEnumeration class for user discovery protection ([8394cee](https://github.com/tales-bluecrocus/bc-security/commit/8394ceeaa4cf0871eaa2d8f9d665af709090bd8d))
