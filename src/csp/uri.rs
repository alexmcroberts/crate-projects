//! CSP 0.19.0 URI, TypeID, DateTime, Extension, Digest, and FilePath validators & normalizers.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use chrono::NaiveDateTime;
use fancy_regex::Regex as FancyRegex;
use icu_casemap::CaseMapper;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::is_nfc;

use super::{CRAFT_DOCUMENT_FILENAME, CRAFT_MANIFEST_FILENAME};

pub const AT_SPACE_SCHEME: &str = "csp+at-space";
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;
pub const MAX_EXTENSION_DOMAIN_LENGTH: usize = 253;
pub const MAX_EXTENSION_NAME_LENGTH: usize = 63;
pub const MAX_TAG_LENGTH: usize = 50;
pub const HTTPS_PORT: u16 = 443;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const UNRESERVED: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
const EVERYTHING_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
// Python quote_from_bytes(..., safe="") encodes everything except? No, safe="" keeps ONLY A-Za-z0-9_.-~ in urllib.parse?
// Wait: Python urllib.parse.quote_from_bytes(b, safe=""): _ALWAYS_SAFE = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~" !
const FILE_PATH_SAFE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_')
    .remove(b'.')
    .remove(b'-')
    .remove(b'~');

const CRAFT_ID_PATTERN: &str =
    r"^craft_[0-7][0-9abcdefghjkmnpqrstvwxyz]{9}[89][0-9abcdefghjkmnpqrstvwxyz]{2}[89abrstv][0-9abcdefghjkmnpqrstvwxyz]{12}$";
const DIGEST_PATTERN: &str = r"^sha256:[0-9a-f]{64}$";
const NAME_PATTERN: &str = r"^[a-z][a-z0-9]*(-[a-z0-9]+)*(__[a-z][a-z0-9]*(-[a-z0-9]+)*)?$";
const USER_URI_PATTERN: &str = r"^[^/\x00-\x20\x7f\x85\xa0\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}]+/[^/\x00-\x20\x7f\x85\xa0\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}]+$";
const TIMESTAMP_PATTERN: &str = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9]\.[0-9]{3}Z$";
const EXTENSION_PATTERN: &str =
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*/[A-Za-z0-9](?:[-A-Za-z0-9_.]*[A-Za-z0-9])?$";
const TAG_PATTERN: &str =
    r"^[^\x00-\x20\x7f-\x9f\xa0\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}](?:[^\x00-\x1f\x7f-\x9f\u{2028}\u{2029}]*[^\x00-\x20\x7f-\x9f\xa0\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}])?$";
const DESCRIPTION_PATTERN: &str = r"^[^\n\x0b\x0c\r\x1c-\x1e\x85\u{2028}\u{2029}]+$";
const MEDIA_TYPE_PATTERN: &str =
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}$";

const FILE_SEGMENT_LOOKAHEAD: &str = r#"(?!\.)(?!(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][1-9¹²³]|[Ll][Pp][Tt][1-9¹²³]) *(?:\.|/|$))(?![^/]*[. ](?:/|$))[^/\\<>:"|?*\x00-\x1f\x7f-\x9f\u{061c}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}\u{2066}-\u{2069}\u{feff}]{1,255}"#;

// Regexes compiled once from common.schema.json / _uri_patterns.py
const STORE_URI_REGEX: &str = r"^(?:[cC][sS][pP]\+[fF][iI][lL][eE]:(?://(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[(?:(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,0}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\]))?)?/(?:(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+(?:/(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+)*)?|[cC][sS][pP]\+[hH][tT][tT][pP][sS]://(?=[^/:])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[(?:(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,0}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\])(?::[0-9]+)?/(?:(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+(?:/(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+)*)?|(?![cC][sS][pP]\+[fF][iI][lL][eE]:|[cC][sS][pP]\+[hH][tT][tT][pP][sS]:)[cC][sS][pP]\+[A-Za-z][A-Za-z0-9+.-]*://(?:(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})*/)+(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})*)$";
const STORE_URI_PREFIX_REGEX: &str = r"^(?:[cC][sS][pP]\+[fF][iI][lL][eE]://(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[(?:(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,0}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\]))?/(?:(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+(?:/(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+)*/?)?|[cC][sS][pP]\+[hH][tT][tT][pP][sS]://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[(?:(?:(?:[0-9A-Fa-f]{1,4}:){6}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|::(?:[0-9A-Fa-f]{1,4}:){5}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,0}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){4}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,1}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){3}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,2}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:){2}(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,3}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,4}[0-9A-Fa-f]{1,4})?::(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))|(?:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}|(?:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})?::)|[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+)\])(?::[0-9]+)?(?:/(?!(?:\.|%2[eE]){1,2}(?:/|#|$))(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%(?!2[fF]|5[cC]|00)[0-9A-Fa-f]{2})+)*/?|(?:[cC][sS][pP]\+[fF][iI][lL][eE]:|[cC][sS][pP]\+[hH][tT][tT][pP][sS]:)//|(?![cC][sS][pP]\+[fF][iI][lL][eE]:|[cC][sS][pP]\+[hH][tT][tT][pP][sS]:)[cC][sS][pP]\+[A-Za-z][A-Za-z0-9+.-]*://(?:(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})+(?:/(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})+)*/?)?)$";

pub fn check_craft_id(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(CRAFT_ID_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid CraftId: {value}"))
    }
}

pub fn new_craft_id() -> String {
    let uuid = uuid::Uuid::new_v4();
    let mut num = u128::from_be_bytes(*uuid.as_bytes());
    let mut chars = [0u8; 26];
    for i in (0..26).rev() {
        chars[i] = CROCKFORD_ALPHABET[(num & 31) as usize];
        num >>= 5;
    }
    let suffix = std::str::from_utf8(&chars).expect("ascii");
    format!("craft_{suffix}")
}

pub fn check_digest(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(DIGEST_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid digest: {value}"))
    }
}

pub fn check_name(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(NAME_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid name: {value}"))
    }
}

pub fn check_user_uri(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(USER_URI_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid UserUri: {value}"))
    }
}

pub fn check_datetime(value: &str) -> Result<NaiveDateTime, String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(TIMESTAMP_PATTERN).unwrap());
    if !re.is_match(value) {
        return Err(format!("invalid CSP DateTime format: {value}"));
    }
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.3fZ")
        .map_err(|err| format!("invalid calendar DateTime '{value}': {err}"))
}

pub fn check_extension(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(EXTENSION_PATTERN).unwrap());
    if !re.is_match(value) {
        return Err(format!("invalid extension identifier: {value}"));
    }
    if let Some((domain, name)) = value.split_once('/') {
        if domain.len() > MAX_EXTENSION_DOMAIN_LENGTH || name.len() > MAX_EXTENSION_NAME_LENGTH {
            return Err("extension domain or name exceeds length limit".to_string());
        }
        Ok(())
    } else {
        Err("extension missing '/'".to_string())
    }
}

pub fn check_tag(value: &str) -> Result<(), String> {
    let char_len = value.chars().count();
    if !(1..=MAX_TAG_LENGTH).contains(&char_len) {
        return Err(format!("tag must contain 1..={MAX_TAG_LENGTH} code points"));
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(TAG_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid tag: {value}"))
    }
}

pub fn check_description(value: &str) -> Result<(), String> {
    let char_len = value.chars().count();
    if !(1..=1024).contains(&char_len) {
        return Err("description must contain 1..=1024 code points".to_string());
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(DESCRIPTION_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err("description contains forbidden line breaks or separators".to_string())
    }
}

pub fn check_media_type(value: &str) -> Result<(), String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(MEDIA_TYPE_PATTERN).unwrap());
    if re.is_match(value) {
        Ok(())
    } else {
        Err(format!("invalid media_type: {value}"))
    }
}

pub fn check_file_path(value: &str) -> Result<(), String> {
    static RE: OnceLock<FancyRegex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        let pat = format!("^{FILE_SEGMENT_LOOKAHEAD}(?:/{FILE_SEGMENT_LOOKAHEAD})*$");
        FancyRegex::new(&pat).expect("valid FILE_PATH regex")
    });
    if value.len() > MAX_PATH_BYTES || !is_nfc(value) {
        return Err(format!("unsafe or non-NFC path: {value}"));
    }
    if value.split('/').any(|seg| seg.len() > MAX_SEGMENT_BYTES) {
        return Err(format!("path segment exceeds {MAX_SEGMENT_BYTES} bytes: {value}"));
    }
    match re.is_match(value) {
        Ok(true) => Ok(()),
        _ => Err(format!("unsafe bundle-relative path: {value}")),
    }
}

/// Unicode Default Case Folding (matching Python `str.casefold()`).
pub fn casefold(value: &str) -> String {
    CaseMapper::new().fold_string(value).into_owned()
}

/// Check path safety, case-fold uniqueness, and file-vs-directory conflicts.
pub fn check_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let mut folded = HashSet::new();
    for path in paths {
        check_file_path(path)?;
        let key = casefold(path);
        if !folded.insert(key) {
            return Err(format!("duplicate or case-fold collision for path: {path}"));
        }
    }
    for key in &folded {
        let parts: Vec<&str> = key.split('/').collect();
        for i in 1..parts.len() {
            let prefix = parts[..i].join("/");
            if folded.contains(&prefix) {
                return Err(format!("file cannot also be a directory: {prefix}"));
            }
        }
    }
    Ok(())
}

pub fn check_manifest_profile_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let list: Vec<&str> = paths.into_iter().collect();
    let mut with_reserved = Vec::with_capacity(list.len() + 2);
    with_reserved.extend(list.iter().copied());
    with_reserved.push(CRAFT_MANIFEST_FILENAME);
    if !list.contains(&CRAFT_DOCUMENT_FILENAME) {
        with_reserved.push(CRAFT_DOCUMENT_FILENAME);
    }
    check_paths(with_reserved)?;
    for p in &list {
        if *p != CRAFT_DOCUMENT_FILENAME && *p != CRAFT_MANIFEST_FILENAME && !p.contains('/') {
            return Err(format!("asset path must be inside a folder: {p}"));
        }
    }
    Ok(())
}

fn compressed_ipv6(addr: Ipv6Addr) -> String {
    if let Some(v4) = addr.to_ipv4_mapped() {
        let oct = v4.octets();
        let hi = u16::from_be_bytes([oct[0], oct[1]]);
        let lo = u16::from_be_bytes([oct[2], oct[3]]);
        return format!("::ffff:{hi:x}:{lo:x}");
    }
    addr.to_string()
}

fn canonical_host(host: &str) -> Result<String, String> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        static IP_FUTURE: OnceLock<Regex> = OnceLock::new();
        let ip_future = IP_FUTURE.get_or_init(|| {
            Regex::new(r"^[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$").unwrap()
        });
        if ip_future.is_match(inner) {
            return Ok(format!("[{}]", inner.to_ascii_lowercase()));
        }
        let addr: Ipv6Addr = inner
            .parse()
            .map_err(|_| format!("invalid IPv6 host literal: {host}"))?;
        return Ok(format!("[{}]", compressed_ipv6(addr)));
    }
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    let re = HOST_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$").unwrap());
    if !re.is_match(host) {
        return Err(format!("expected ASCII host without percent encoding: {host}"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid host label in {host}"));
        }
    }
    Ok(host.to_ascii_lowercase())
}

fn canonical_uri_path(path: &str, file_mode: bool) -> Result<String, String> {
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    if path != "/" && parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return Err("empty and dot path segments are forbidden in StoreUri".to_string());
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let decoded = percent_decode_str(part).collect::<Vec<u8>>();
        if decoded.contains(&b'/')
            || decoded.contains(&b'\\')
            || decoded.contains(&0)
            || decoded == b"."
            || decoded == b".."
        {
            return Err("encoded separators, NUL, and dot segments are forbidden in StoreUri".to_string());
        }
        if file_mode {
            // Match Python urllib.parse.quote_from_bytes(decoded, safe="") -> keeps A-Za-z0-9_.-~?
            // Wait: in Python stdlib urllib.parse, quote_from_bytes(b, safe='') actually DOES NOT keep '/' but keeps _ALWAYS_SAFE_BYTES = A-Za-z0-9_.-~?
            // Let's check: quote_from_bytes(b"foo bar", safe="") -> "foo%20bar", quote_from_bytes(b"foo_bar-1.txt~", safe="") -> "foo_bar-1.txt~"!
            let encoded = percent_encoding::percent_encode(&decoded, FILE_PATH_SAFE).to_string();
            out.push(encoded);
        } else {
            // Canonicalize %XX escapes on non-file URIs: unreserved -> literal char, else %XX uppercase
            let bytes = part.as_bytes();
            let mut buf = String::with_capacity(part.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    let hex_str = &part[i + 1..i + 3];
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        let ch = val as char;
                        if UNRESERVED.contains(ch) {
                            buf.push(ch);
                        } else {
                            buf.push('%');
                            buf.push_str(&hex_str.to_ascii_uppercase());
                        }
                        i += 3;
                        continue;
                    }
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            out.push(buf);
        }
    }
    Ok(format!("/{}", out.join("/")))
}

pub fn normalize_uri_scheme(value: &str) -> String {
    if let Some((scheme, rest)) = value.split_once(':') {
        format!("{}:{rest}", scheme.to_ascii_lowercase())
    } else {
        value.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StoreUri(String);

impl StoreUri {
    pub fn parse(raw: &str) -> Result<Self, String> {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        let re = RE.get_or_init(|| FancyRegex::new(STORE_URI_REGEX).expect("valid STORE_URI_REGEX"));
        if !matches!(re.is_match(raw), Ok(true)) {
            return Err(format!("invalid StoreUri syntax: {raw}"));
        }
        let scheme = raw
            .split_once(':')
            .map(|(s, _)| s.to_ascii_lowercase())
            .ok_or_else(|| format!("missing scheme in StoreUri: {raw}"))?;

        if scheme == "csp+file" {
            let after = &raw["csp+file:".len()..];
            let (host, path) = if let Some(rest) = after.strip_prefix("//") {
                match rest.find('/') {
                    Some(idx) => {
                        let h = &rest[..idx];
                        let p = &rest[idx..];
                        let ch = if h.is_empty() {
                            String::new()
                        } else {
                            let c = canonical_host(h)?;
                            if c == "localhost" { String::new() } else { c }
                        };
                        (ch, p)
                    }
                    None => return Err("csp+file URI missing path".to_string()),
                }
            } else {
                (String::new(), after)
            };
            let norm_path = canonical_uri_path(path, true)?;
            return Ok(Self(format!("csp+file://{host}{norm_path}")));
        }

        if scheme == "csp+https" {
            let after = raw["csp+https://".len()..].to_string();
            let (authority_raw, path) = match after.find('/') {
                Some(idx) => (&after[..idx], &after[idx..]),
                None => (after.as_str(), "/"),
            };
            let (host_raw, port_opt) = if authority_raw.starts_with('[') {
                let end = authority_raw
                    .find(']')
                    .ok_or_else(|| "unclosed IPv6 literal".to_string())?;
                let h = &authority_raw[..=end];
                let rest = &authority_raw[end + 1..];
                let p = if rest.is_empty() {
                    None
                } else if let Some(digits) = rest.strip_prefix(':') {
                    Some(
                        digits
                            .parse::<u16>()
                            .map_err(|_| "invalid HTTPS port".to_string())?,
                    )
                } else {
                    return Err("invalid authority after IPv6 host".to_string());
                };
                (h, p)
            } else if let Some((h, digits)) = authority_raw.split_once(':') {
                let p = digits
                    .parse::<u16>()
                    .map_err(|_| "invalid HTTPS port".to_string())?;
                (h, Some(p))
            } else {
                (authority_raw, None)
            };
            if port_opt == Some(0) {
                return Err("port 0 is forbidden in StoreUri".to_string());
            }
            let mut authority = canonical_host(host_raw)?;
            if let Some(p) = port_opt
                && p != HTTPS_PORT
            {
                authority.push(':');
                authority.push_str(&p.to_string());
            }
            let norm_path = canonical_uri_path(path, false)?;
            return Ok(Self(format!("csp+https://{authority}{norm_path}")));
        }

        Ok(Self(raw.to_string()))
    }

    pub fn scheme(&self) -> &str {
        self.0.split(':').next().unwrap_or("")
    }

    pub fn exact_identity(&self) -> Self {
        let lower_scheme = normalize_uri_scheme(&self.0);
        if self.scheme().eq_ignore_ascii_case("csp+https")
            && let Some(rest) = lower_scheme.strip_prefix("csp+https://")
        {
            let (auth, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            return Self(format!("csp+https://{}{}", auth.to_ascii_lowercase(), path));
        }
        Self(lower_scheme)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for StoreUri {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<StoreUri> for String {
    fn from(value: StoreUri) -> Self {
        value.0
    }
}

/// Parsed AT Protocol Spaces Store URI: `csp+at-space://<authority_did>/<skey>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AtSpaceRef {
    pub authority_did: String,
    pub skey: String,
    pub canonical_uri: StoreUri,
}

impl AtSpaceRef {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let store = StoreUri::parse(raw)?.exact_identity();
        let rest = store
            .as_str()
            .strip_prefix("csp+at-space://")
            .ok_or_else(|| format!("expected csp+at-space:// URI: {raw}"))?;
        let (did, skey) = rest
            .split_once('/')
            .ok_or_else(|| format!("csp+at-space URI must have <authority_did>/<skey>: {raw}"))?;
        if skey.contains('/') || skey.is_empty() || skey == "." || skey == ".." {
            return Err(format!("invalid AT Space store key in {raw}"));
        }
        if !skey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
            || skey.len() > 255
        {
            return Err(format!("invalid AT Space skey characters in {raw}"));
        }
        crate::shared::check_did(did).map_err(|err| format!("invalid DID in {raw}: {err}"))?;
        let canonical_uri = StoreUri::parse(&format!("{AT_SPACE_SCHEME}://{did}/{skey}"))?;
        Ok(Self {
            authority_did: did.to_string(),
            skey: skey.to_string(),
            canonical_uri,
        })
    }

    pub fn from_parts(authority_did: &str, skey: &str) -> Result<Self, String> {
        Self::parse(&format!("{AT_SPACE_SCHEME}://{authority_did}/{skey}"))
    }

    pub fn atproto_space_uri(&self) -> String {
        format!(
            "at:space/{}/{}/{}",
            self.authority_did,
            crate::csp::auth::CSP_SPACE_TYPE,
            self.skey
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreUriPrefix(String);

impl StoreUriPrefix {
    pub fn parse(raw: &str) -> Result<Self, String> {
        static RE: OnceLock<FancyRegex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            FancyRegex::new(STORE_URI_PREFIX_REGEX).expect("valid STORE_URI_PREFIX_REGEX")
        });
        if raw.is_empty() || !matches!(re.is_match(raw), Ok(true)) {
            return Err(format!("invalid StoreUriPrefix: {raw}"));
        }
        let lower = normalize_uri_scheme(raw);
        if lower.starts_with("csp+https://") {
            let rest = &lower["csp+https://".len()..];
            let (auth, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            return Ok(Self(format!("csp+https://{}{}", auth.to_ascii_lowercase(), path)));
        }
        Ok(Self(lower))
    }

    pub fn matches_store(&self, store: &StoreUri) -> bool {
        let store_canon = store.exact_identity().0;
        if let Ok(prefix_file) = StoreUri::parse(&self.0)
            && self.0.starts_with("csp+file://")
            && store_canon.starts_with("csp+file://")
        {
            let p = prefix_file.as_str();
            if self.0.ends_with('/') {
                let trimmed = p.trim_end_matches('/');
                return store_canon == trimmed || store_canon.starts_with(p);
            }
            return store_canon.starts_with(p);
        }
        if self.0.ends_with("://") {
            return store_canon.starts_with(&self.0);
        }
        if self.0.ends_with('/') {
            let trimmed = self.0.trim_end_matches('/');
            return store_canon == trimmed || store_canon.starts_with(&self.0);
        }
        store_canon.starts_with(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CraftUri {
    pub store: StoreUri,
    pub id: String,
    pub digest: Option<String>,
}

impl CraftUri {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (store_str, fragment) = raw
            .split_once('#')
            .ok_or_else(|| format!("CraftUri missing '#' fragment: {raw}"))?;
        let store = StoreUri::parse(store_str)?;
        let (id_str, digest_opt) = match fragment.split_once('@') {
            Some((id, dig)) => (id, Some(dig)),
            None => (fragment, None),
        };
        check_craft_id(id_str)?;
        let digest = if let Some(dig) = digest_opt {
            check_digest(dig)?;
            Some(dig.to_string())
        } else {
            None
        };
        Ok(Self {
            store,
            id: id_str.to_string(),
            digest,
        })
    }

    pub fn exact_identity(&self) -> Self {
        Self {
            store: self.store.exact_identity(),
            id: self.id.clone(),
            digest: self.digest.clone(),
        }
    }
}

impl fmt::Display for CraftUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.digest {
            Some(dig) => write!(f, "{}#{}@{}", self.store, self.id, dig),
            None => write!(f, "{}#{}", self.store, self.id),
        }
    }
}

impl TryFrom<String> for CraftUri {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<CraftUri> for String {
    fn from(value: CraftUri) -> Self {
        value.to_string()
    }
}

/// Percent-encode a string identically to Python `urllib.parse.quote(s, safe="-._~")`.
pub fn encode_unreserved(s: &str) -> String {
    utf8_percent_encode(s, EVERYTHING_SET).to_string()
}
