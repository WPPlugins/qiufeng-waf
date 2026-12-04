=== Qiufeng WAF ===
Contributors: qq2944371492
Tags: firewall, waf, security, sql injection, xss
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.0.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight application-layer firewall for WordPress: blocks SQL injection, XSS, common vulnerability scanners and sensitive path probing.

== Description ==

Qiufeng WAF inspects every request before WordPress renders the page. When a request matches a rule, the plugin returns a 403 block page and the request never reaches your theme or plugins.

**Protection included**

* SQL injection: union queries, boolean-based and time-based blind injection
* Cross-site scripting: script tags, event handler attributes, javascript: URLs
* Vulnerability scanners: sqlmap, nikto, wpscan, nuclei and similar tools
* Sensitive path probing: .env, .git, wp-config.php backups and similar files

**What else you get**

* Observation mode and blocking mode, switchable with one click
* Request log with the matched rule, source IP, method and URL (kept for 7 days)
* URL allow list, so you can skip the firewall for specific paths
* No external requests, no account required, no tracking

**About the premium edition**

A separate premium edition adds CC rate limiting, email and webhook alerts, IP deny lists, per-path rate limits, custom regular expression rules, log export and a regularly updated rule library. This free edition works on its own and never expires.

== Installation ==

1. Go to Plugins, click Add New, then Upload Plugin and choose the zip file
2. Activate the plugin
3. Open the Qiufeng WAF menu and review the current mode (observation mode by default)
4. Watch the log for a day, then switch to blocking mode

== Frequently Asked Questions ==

= Will this break my site? =

No. Any internal error makes the plugin step aside instead of returning a 500 error. If the log table does not exist yet, the plugin skips logging and keeps blocking.

= What is the difference between observation and blocking mode? =

Observation mode records matching requests without blocking them. Blocking mode returns a 403 page. Start with observation mode.

= Does it work behind a CDN? =

Yes. Requests are matched on the URL and User-Agent, so a CDN in front of your site does not affect detection. Enabling the CDN option on the settings page improves the accuracy of the logged IP address.

= Do I still need web server rules? =

Recommended. Static files such as .env, .git or wp-config.php backups never reach PHP, so only your web server can block them.

= Could it block legitimate visitors? =

Rules match well-known attack patterns only. Normal text, search terms and comments are not affected. Every block records the matched rule, so you can see exactly why a request was rejected.

= Where can I get more features? =

The premium edition adds rate limiting, alerts, IP lists, custom rules and a maintained rule library. The free edition stays usable either way.

== Screenshots ==

1. Blocked request log
2. Settings page

== Changelog ==

= 2.0.8 =
* All request data is read through a single sanitizing helper, so no template or admin file reads a superglobal directly


= 2.0.7 =
* Removed the alert queue and every outbound notification channel from the free build; the plugin performs no HTTP request


= 2.0.6 =
* IP fields are validated and sanitized before they reach the database or a flash message
* Request method, path, query string, user agent, cookies and forwarded-for headers are sanitized at intake
* Logged URIs now store the sanitized query string instead of the raw one


= 2.0.3 =
* Tested up to WordPress 7.1
* Escaped the challenge token in the JavaScript output
* CSV export no longer uses direct file handles; cells are sanitized and formula injection is blocked


= 2.1.0 =
* New "Tools & Diagnostics" screen: log retention setting, one-click cleanup, CSV export
* Custom block page title and message, with {ip} / {rule} placeholders
* Built-in self-check: tables, enabled rules, protection mode, log retention


= 2.0.2 =
* Admin CSS/JS are now loaded through admin_enqueue_scripts; the inline script was removed from the settings view
* All PHP symbols, options and hooks use the qiufwa_ / QIUFWA_ prefix
* Short description trimmed to fit the 150-character limit


= 2.0.0 =
* Free edition is now a focused build: four rule groups (SQL injection, XSS, scanners, sensitive paths) and a 7-day request log
* Removed the unused license module, so the plugin makes no external requests at all
* Added a mobile-friendly log layout

= 1.0.8 =
* Improvement: mobile-friendly log panel

= 1.0.6 =
* Improvement: asynchronous processing for internal tasks

= 1.0.5 =
* Fixed: empty log on some installations
* Fixed: blank admin page after clicking some buttons

= 1.0.0 =
* First release

== Upgrade Notice ==

= 2.0.0 =
Focused free edition with a smaller footprint and no external requests.

== External services ==

This plugin does not send any data to external servers.

All data stays in your own WordPress database.
