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

from enum import StrEnum
from enum import auto
from typing import Any
from typing import Mapping


type OAuth2TokenPayload = Mapping[str, Any]


class OAuth2IdentityProvider(StrEnum):
    """
    The supported OAuth 2.0 / OpenID Connect identity providers.

    This enum identifies the external Identity Providers (IdPs) that can
    be used for user authentication via OAuth 2.0 or OpenID Connect during
    a sign-in process (e.g., “Sign in with Apple”, “Sign in with Google”).
    """
    APPLE = auto()
    GOOGLE = auto()


class OAuth2ErrorCode(StrEnum):
    APPLE_PUBLIC_KEY_FETCH_FAILURE = auto()
    APPLE_PUBLIC_KEY_LIST_EMPTY = auto()
    APPLE_PUBLIC_KEY_UNDEFINED = auto()
    GOOGLE_INVALID_OAUTH_CLIENT_ID = auto()
    GOOGLE_INVALID_VALUE_ID_TOKEN = auto()
    GOOGLE_MALFORMED_OAUTH_ID_TOKEN = auto()
