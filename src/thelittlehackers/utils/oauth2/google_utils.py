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

from google.auth import exceptions as google_exceptions
from google.auth.transport import requests
from google.oauth2 import id_token

from thelittlehackers.utils.oauth2 import constants as oauth2_constants
from thelittlehackers.utils.oauth2 import exceptions as oauth2_exceptions
from thelittlehackers.utils.oauth2 import models as oauth2_models


def verify_google_oauth2_token(
        oauth2_token: str,
        oauth2_client_id: str
) -> oauth2_models.OAuth2Account:
    """
    Verify the ID token issued by Google's OAuth 2.0 authorization
    server and return its validated payload.


    :param oauth2_token: An ID token issued by Google's OAuth 2.0
        authorization server.

        Google ID Tokens may contain the following fields (known as
        _claims_):

        - ``aud``: The audience that this ID token is intended for.  It must be
           one of the OAuth 2.0 client IDs of our app.

        - ``exp``: The expiration time on or after which the ID token must not
          be accepted.  Represented in Unix time (integer seconds).

        - ``iat`` : The time the ID token was issued. Represented in Unix time
          (integer seconds).

        - ``iss``: The Issuer Identifier for the Issuer of the response.  Always
          ``https://accounts.google.com`` or ``accounts.google.com`` for Google
          ID tokens.

        - ``sub``: An identifier for the user, unique among all Google accounts
          and never reused.  A Google account can have multiple email addresses
          at different points in time, but the sub value is never changed.  Use
          sub within our app as the unique-identifier key for the user.
          Maximum length of 255 case-sensitive ASCII characters.

        Reference:

        - https://developers.google.com/identity/openid-connect/openid-connect

    :param oauth2_client_id: The OAuth 2.0 client ID of the app that
        signed the user in with their Google account.


    :return: The Google Account ID of the user.


    :raise: GoogleInvalidOAuthClientIdException: If the ID token signed
        with an OAuth 2.0 client ID does not match the one registered in
        the Google Cloud Console.

    :raise: GoogleInvalidValueIdTokenException: If the ID token is
        syntactically valid but fails one or more semantic or
        cryptographic validation checks.

    :raise: GoogleMalformedIdTokenException: If there are an incorrect
        amount of segments in the token or segments of the wrong type.
    """
    # Verify the ID token providing the OAuth 2.0 client ID of the app that
    # signed the user in with their Google account, and that accesses the
    # backend:
    try:
        token_info = id_token.verify_oauth2_token(
            oauth2_token,
            requests.Request(),
            audience=oauth2_client_id
        )
    except google_exceptions.MalformedError as error:
        raise oauth2_exceptions.GoogleMalformedIdTokenException(str(error))
    except google_exceptions.InvalidValue as error:
        raise oauth2_exceptions.GoogleInvalidValueIdTokenException(str(error))

    if token_info['aud'] != oauth2_client_id:
        raise oauth2_exceptions.GoogleInvalidOAuthClientIdException()

    # The ID token is valid.  Get the Google account information from
    # the decoded token.
    oauth2_account = oauth2_models.OAuth2Account.from_token_info(
        oauth2_constants.OAuth2IdentityProvider.GOOGLE,
        token_info
    )

    return oauth2_account
