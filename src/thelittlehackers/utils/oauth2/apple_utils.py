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

import json
import http.client

import jwt
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm

from thelittlehackers.utils.oauth2 import constants as oauth2_constants
from thelittlehackers.utils.oauth2 import exceptions as oauth2_exceptions
from thelittlehackers.utils.oauth2 import models as oauth2_models


APPLE_PUBLIC_KEYS_HOSTNAME = 'appleid.apple.com'
APPLE_PUBLIC_KEYS_URL_PATH = '/auth/keys'
APPLE_PUBLIC_KEYS: list[dict[str, str]] | None = None


def __fetch_apple_public_keys_info(
        apple_public_keys_hostname: str | None = None,
        apple_public_keys_url_path: str | None = None
) -> list[dict[str, str]]:
    """
    Fetch the list of the Apple's public keys from Apple servers.


    :param apple_public_keys_hostname: The hostname of the Apple's servers
        that delivers the Apple's public keys.

    :param apple_public_keys_url_path: The path of the endpoint that
        returns the Apple's public keys.


    :return: A list of `Apple's public keys <https://developer.apple.com/documentation/sign_in_with_apple/jwkset/keys>`_,
        where each key corresponds to a dictionary of the following
        attributes:

        - ``alg: string`` (required): The encryption algorithm used to encrypt
          the token.

        - ``e: string`` (required): The exponent value for the RSA public key.

        - ``kid: string`` (required): A 10-character identifier key, obtained
          from your developer account.

        - ``kty: string`` (required): The key type parameter setting. It is set
          to "RSA".

        - ``n: string`` (required): The modulus value for the RSA public key.

        - ``use: string`` (required): The intended use for the public key.
    """
    # Fetch fresh keys from Apple.
    connection = http.client.HTTPSConnection(
        apple_public_keys_hostname or APPLE_PUBLIC_KEYS_HOSTNAME,
        443
    )

    connection.request(
        'GET',
        apple_public_keys_url_path or APPLE_PUBLIC_KEYS_URL_PATH,
        headers={"Content-type": "application/json"}
    )

    response = connection.getresponse()

    if response.status != 200:
        raise oauth2_exceptions.ApplePublicKeyFetchFailureException(response.status)

    # The Apple's servers returns a JSON of the following structure:
    #
    # ```json
    # {
    #   "keys": [
    #     {
    #       "alg": string,
    #       "e": string,
    #       "kid": string,
    #       "kty": string,
    #       "n": string,
    #       "use": string
    #     },
    #     ...
    #   ]
    # }
    data = json.loads(response.read().decode('utf8'))

    connection.close()

    keys = data.get('keys', [])
    if not keys:
        raise oauth2_exceptions.ApplePublicKeyListEmptyException()

    return keys


def __get_apple_public_key_info(
        jwt_header: dict[str, str],
        apple_public_keys_hostname: str | None = None,
        apple_public_keys_url_path: str | None = None
) -> dict[str, str]:
    """
    Return the Apple public key that corresponds to the ``kid`` specified
    in the JWT header.

    Apple signs each JWT using one of several rotating public keys.  Each
    key is identified by a ``kid`` (key identifier) included in the
    token's JOSE header.  This function locates the matching key from the
    list of public keys fetched from Apple.


    :param jwt_header: The JWT header (JOSE header) extracted from the
        token.  Must contain the ``kid`` parameter that identifies the
        signing key.

    :param apple_public_keys_hostname: The hostname of the Apple's servers
        that delivers the Apple's public keys.

    :param apple_public_keys_url_path: The path of the endpoint that
        returns the Apple's public keys.


    :return: The Apple public key (as a dictionary) that corresponds to
        the ``kid`` used to sign the JWT
        (https://developer.apple.com/documentation/signinwithapplerestapi/jwkset/keys).


    :raise UndefinedApplePublicKeyException: If the ``kid`` from the JWT
        header does not match any of the public keys currently published
        by Apple.  This may occur if Apple has rotated its keys or if the
        token is invalid.
    """
    global APPLE_PUBLIC_KEYS

    request_kid = jwt_header['kid']

    # Since Apple may rotate keys at any moment, this function implements a
    # resilient lookup strategy:
    #
    # 1. If the key identifier exists in the in-memory cache, the matching
    # key is returned immediately.  This allows tokens signed just before a
    # key rotation to remain verifiable.
    if APPLE_PUBLIC_KEYS is not None:
        for apple_public_key_info in APPLE_PUBLIC_KEYS:
            if apple_public_key_info['kid'] == request_kid:
                return apple_public_key_info

    # 2. If the ``kid`` is not found in the cached set, the function
    # fetches the latest list of Apple public keys and retries the lookup
    # once.
    APPLE_PUBLIC_KEYS = __fetch_apple_public_keys_info(
        apple_public_keys_hostname=apple_public_keys_hostname,
        apple_public_keys_url_path=apple_public_keys_url_path
    )

    for apple_public_key_info in APPLE_PUBLIC_KEYS:
        if apple_public_key_info['kid'] == request_kid:
            return apple_public_key_info

    # 3. If the refreshed key set does not contain the requested ``kid``,
    # the token cannot be verified and an exception is raised.
    raise oauth2_exceptions.ApplePublicKeyUndefinedException(request_kid)


def verify_apple_oauth2_token(
        oauth2_token: str,
        audience: str | list[str] | None = None,
        first_name: str | None = None,
        last_name: str | None = None
) -> oauth2_models.OAuth2Account:
    """
    Verify an Apple identity token (JWT) and return its validated payload.

    This function fetches the current Apple public keys, selects the key
    corresponding to the token's ``kid``, verifies the signature, and
    validates standard JWT claims including audience, issuer, and
    expiration time.


    :param oauth2_token: The Apple identity token (JWT) returned by the
        Sign in with Apple flow.

    :param audience: The expected audience value(s) for this token.  This
        must match the ``aud`` claim embedded in the JWT
        (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3).  It
        is typically the app's Service ID, Client ID, or Bundle Identifier.

    :param first_name: The user's first name from their Apple Account.
        Apple provides this value only during the first successful
        authorization of an application and does not include it in the ID
        token (JWT).

    :param last_name: The user's last name from their Apple Account.
        Apple provides this value only during the first successful
        authorization of an application and does not include it in the ID
        token (JWT).


    :return: A dictionary containing the verified payload of the Apple
        identity token, which may include the following claims
        (https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple#3383773):

        - ``aud`` (str, required): The audience for which the token is
          intended (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3).
          Must match the ``audience`` parameter.

        - ``auth_time`` (int, optional): The time at which the user
          authenticated, represented as seconds since
          ``1970-01-01T00:00:00Z`` (UTC).

        - ``c_hash`` (str, optional): The hash of the authorization code
          returned during an authorization flow.  Its value is the base64url
          encoding of the left-most half of the hash of the octets of the
          ASCII representation of the code value, where the hash algorithm
          used is the hash algorithm used in the ``alg`` Header Parameter of
          the ID Token's JOSE Header.

        - ``email`` (str, optional): The user's email address, formatted
          according to RFC 5322.

        - ``email_verified`` (bool, optional): Indicate whether Apple has
          verified the user's email address.

        - ``exp`` (int, required): The expiration timestamp (UTC seconds)
          after which the JWT must not be accepted
          (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4).

        - ``iat`` (int, required): The timestamp (UTC seconds) when the
          token was issued (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.6).

        - ``iss`` (str, required): The issuer of the token
          (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.1>).  For
          Apple identity tokens, this must be ``https://appleid.apple.com``.

        - ``nonce_supported`` (bool, optional): Indicate whether the platform
          supports nonce validation.  If ``True`` and the client provided a
          nonce, the JWT must contain a matching ``nonce`` claim.

        - ``sub`` (str, required): A unique stable identifier for the user
          within your app’s ecosystem
          (https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.2).


    :raise jwt.exceptions.InvalidTokenError: If the token fails signature
        verification, contains invalid claims, or does not meet JWT
        validation requirements.

    :raise UndefinedApplePublicKeyException: If the token’s ``kid`` does
        not match any of Apple’s published public keys, which may occur
        after a key rotation or if the token is invalid.
    """
    # Select the Apple public that was used to sign this JWT.
    # Read the unverified JWT header.  This step extracts the JOSE header,
    # which includes metadata such as the signing algorithm (``alg``) and
    # the key identifier (``kid``).  We do NOT verify the signature at thi
    # s stage; we only inspect the header to determine which Apple public
    # key was used.
    unverified_header = jwt.get_unverified_header(oauth2_token)

    # Select the Apple public key matching the ``kid`` used to sign the
    # token.  If no matching key exists, Apple has likely rotated its keys
    # and the token refers to an outdated key.  In that case, the helper
    # function already raises an exception.
    apple_public_key_info = __get_apple_public_key_info(unverified_header)

    # Convert the JWK (JSON Web Key) structure into a PEM-encoded RSA public
    # key.  PyJWT requires PEM format for signature verification.  The
    # RSAAlgorithm helper performs the JWK → RSA key conversion.
    apple_public_key = RSAAlgorithm.from_jwk(json.dumps(apple_public_key_info))

    apple_public_key_as_string = apple_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Verify the JWT.  This validates:
    #
    # - The signature (using the derived RSA public key)
    # - The issuer (``iss``)
    # - The audience (``aud``)
    # - Token expiration (``exp``)
    # - Token issuance time (``iat``)
    #
    # Note: The argument `algorithms` ensures that only the algorithm
    # specified by Apple is accepted when verifying the signature.
    verified_payload = jwt.decode(
        oauth2_token,
        apple_public_key_as_string,
        audience=audience,
        algorithms=[apple_public_key_info['alg']]
    )

    # The verified payload now contains all trusted claims from Apple.  Get
    # the Apple account information from the decoded token.
    oauth2_account = oauth2_models.OAuth2Account.from_token_info(
        oauth2_constants.OAuth2IdentityProvider.APPLE,
        verified_payload,
        first_name=first_name,
        last_name=last_name
    )

    return oauth2_account
