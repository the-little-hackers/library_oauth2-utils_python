# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Changed

- **Breaking:** The root package is `thelittlehackers`.
- The library is released under the MIT license, and it no longer
  depends on `tendkid-core`.

## [0.0.6] - 2026-12-06

### Changed

- `ErrorCodeException` of `thelittlehackers-core` (1.6.0 or later)
  replaces `TendKidBaseException`, which `tendkid-core` no longer
  provides.

## [0.0.5] - 2026-06-21

### Changed

- Allow specifying user's first name and last name independently of the ID token

## [0.0.4] - 2026-06-17

### Changed

- OAuth provider may not provide user's name, email address, and locale 

## [0.0.3] - 2026-06-15

### Fixed

- The function `apple_utils.verify_apple_oauth2_token` returns an 
  instance `OAuth2TokenPayload`.

## [0.0.2] - 2025-11-27

### Added

- Add supported OAuth2 Identity Providers (i.e., Apple, Google).

## [0.0.1] - 2025-10-01

### Added

- Initial import.
