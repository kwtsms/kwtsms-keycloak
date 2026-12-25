# Changelog

## [Unreleased]

## [0.1.1] - 2026-12-26

### Changed
- Minutes and seconds are written in correct Arabic in the SMS and on the code page.
- New `{ttl_text}` placeholder for the SMS text. `{ttl_minutes}` still works.

## [0.1.0] - 2026-11-09

### Added
- "kwtSMS SMS code" login step for Keycloak 26.
- Code page in English and Arabic with a Resend code button.
- Configurable limits.
- Test mode.
- Realm-wide and per-IP hourly SMS limits.

### Changed
- Step can be Required or Disabled.
- Bug fixes.
