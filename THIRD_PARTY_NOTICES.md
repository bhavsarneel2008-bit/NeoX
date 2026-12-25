# Third-party notices

## Mozilla Public Suffix List

File: `security/public-suffix-rules.js`

Source: https://publicsuffix.org/list/public_suffix_list.dat  
Upstream repository: https://github.com/publicsuffix/list  
Upstream snapshot commit: `fb7b2f6c14cfb03225337305b59adbc9a0fadc1e`

The Public Suffix List is distributed under the Mozilla Public License 2.0 (MPL-2.0). The complete licence text is included in `LICENSES/MPL-2.0.txt`.

NeoX uses the ICANN and PRIVATE sections to prevent users from accidentally blocking an entire public suffix or hosted-service namespace. Unicode rules are converted to ASCII hostname form using the browser URL parser. The vendored data is a snapshot and is not refreshed at runtime; it must be updated from the official Public Suffix List through a controlled review process.
