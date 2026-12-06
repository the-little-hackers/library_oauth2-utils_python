# MIT License
#
# Copyright (C) 2026 The Little Hackers.  All rights reserved.
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
# IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
# CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
# TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
# SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

from thelittlehackers.exceptions import ErrorCodeException

from thelittlehackers.utils.oauth2.constants import OAuth2ErrorCode


class ApplePublicKeyFetchFailureException(ErrorCodeException):
    """
    Raised when Apple's public keys cannot be retrieved from the Apple
    Identity Services endpoint.

    This may occur if:
      - Apple servers temporarily fail (HTTP 5xx),
      - the URL or hostname is incorrect,
      - network connectivity is unavailable,
      - or Apple rejects the request.
    """
    def __init__(self, status_code: int):
        super().__init__(
            f"Failed to fetch Apple public keys (HTTP {status_code}).",
            OAuth2ErrorCode.APPLE_PUBLIC_KEY_FETCH_FAILURE
        )


class ApplePublicKeyListEmptyException(ErrorCodeException):
    """
    Raised when Apple successfully responds to the public key request but
    the returned JWK set does not contain any keys.

    This indicates an unexpected response format, a temporary server-side
    issue, or an upstream parsing failure.
    """

    def __init__(self):
        super().__init__(
            "Apple returned an empty public key list.",
            OAuth2ErrorCode.APPLE_PUBLIC_KEY_LIST_EMPTY
        )


class ApplePublicKeyUndefinedException(ErrorCodeException):
    """
    Raised when the JWT's key identifier (``kid``) does not match any of
    the public keys currently published by Apple.

    This typically occurs when Apple rotates its signing keys and the
    token was signed with an outdated or unknown key.
    """
    def __init__(self, kid: str | None = None):
        message = f"The Apple public key used to sign this token is no longer valid."
        if kid:
            message += f" (kid=\"{kid}\")"

        super().__init__(
            message,
            OAuth2ErrorCode.APPLE_PUBLIC_KEY_UNDEFINED
        )


class GoogleInvalidValueIdTokenException(ErrorCodeException):
    """
    Raised when an ID token is syntactically valid but fails one or more
    semantic or cryptographic validation checks.

    This exception is used for ID tokens that cannot be accepted due to
    invalid claims or verification errors, including but not limited to:
    - The token has expired.
    - The token is not yet valid (e.g., due to client clock skew).
    - The token audience or issuer does not match the expected values.
    - The token signature cannot be verified or uses an unsupported
      signature algorithm.
    """
    def __init__(self, message: str):
        super().__init__(
            message,
            OAuth2ErrorCode.GOOGLE_INVALID_VALUE_ID_TOKEN
        )


class GoogleInvalidOAuthClientIdException(ErrorCodeException):
    """
    Raised when an ID token signed with an OAuth 2.0 client ID does not
    match the one registered in the Google Cloud Console.

    This exception indicates a configuration issue, where the client ID
    used to sign the token is incorrect or unrecognized by the system.
    Typically, this error requires investigation and resolution by the
    engineering team.
    """
    def __init__(self):
        super().__init__(
            "Wrong OAuth 2.0 client ID; please contact the engineering team",
            OAuth2ErrorCode.GOOGLE_INVALID_OAUTH_CLIENT_ID
        )


class GoogleMalformedIdTokenException(ErrorCodeException):
    """
    Raised when there are an incorrect amount of segments in the token or
    segments of the wrong type.
    """
    def __init__(self, message):
        super().__init__(
            f"Malformed ID token: {message}",
            OAuth2ErrorCode.GOOGLE_MALFORMED_OAUTH_ID_TOKEN
        )
