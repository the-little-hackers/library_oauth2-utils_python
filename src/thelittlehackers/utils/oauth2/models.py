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

from __future__ import annotations

from typing import Optional

from loguru import logger
from pydantic import BaseModel
from pydantic import Field
from pydantic import field_validator
from thelittlehackers.constants.contact import ContactName
from thelittlehackers.models.contact import Contact
from thelittlehackers.models.locale import DEFAULT_LOCALE
from thelittlehackers.models.locale import Locale
from thelittlehackers.utils import string_utils

from thelittlehackers.utils.oauth2.constants import OAuth2IdentityProvider
from thelittlehackers.utils.oauth2.constants import OAuth2TokenPayload


class OAuth2Account(BaseModel):
    """
    Represent an OAuth user account with essential attributes retrieved
    from an OAuth identity provider.  This class encapsulates user-related
    information necessary for account identification, display, and
    localization preferences.
    """
    contact: Optional[Contact] = Field(
        default=None,
        description="The primary email address associated with the user’s account."
    )

    first_name: Optional[str] = Field(
        default=None,
        description="The user's forename, also known as *given name*."
    )

    full_name: Optional[str] = Field(
        default=None,
        description=(
            "The complete name by which the user is known, typically a combination "
            "of the first name and the last name written in the lexical order of "
            "the user's culture."
        )
    )

    last_name: Optional[str] = Field(
        default=None,
        description="The user's surname, also known as *family name*."
    )

    picture_url: Optional[str] = Field(
        default=None,
        description=(
            "The Uniform Resource Locator (URL) that specifies the location of the "
            "user's profile picture."
        )
    )

    preferred_language: Optional[Locale] = Field(
        default=None,
        description=(
            "The preferred language of the user, specified as a 3-letter ISO 639-3 "
            "language code, optionally followed by a 2-letter ISO 3166-1 country "
            "code to specify regional variations (e.g., 'eng' for English, "
            "'eng-US' for American English)."
        )
    )

    provider: OAuth2IdentityProvider = Field(
        ...,
        description=(
            "The OAuth 2.0 / OpenID Connect Identity Provider (IdP) from which "
            "this account was authenticated, such as ``OAuth2IdentityProvider.GOOGLE`` "
            "or ``OAuth2IdentityProvider.APPLE``."
        )
    )

    sub: str = Field(
        ...,
        description=(
            "A unique identifier assigned by the OAuth provider for the user.  This "
            "identifier, known as `sub`, is guaranteed to be unique among all "
            "accounts for that provider and is not reused.  The `sub` value remains "
            "constant even if the user's email address or other account details "
            "change.  It serves as the primary key for identifying the user within "
            "the context of this OAuth provider."
        )
    )

    class Config:
        extra = 'allow'  # Allow extra fields in input JSON, such as ``email_verified``.

    @staticmethod
    def from_token_info(
            provider: OAuth2IdentityProvider,
            token_info: OAuth2TokenPayload,
            first_name: str | None = None,
            last_name: str | None = None
    ) -> OAuth2Account:
        """
        Return an OAuth user account with essential attributes retrieved from
        an OAuth identity provider.  This class encapsulates user-related
        information necessary for account identification, display, and
        localization preferences.


        :param provider: The OAuth 2.0 / OpenID Connect identity provider.

        :param token_info: The identity token (JWT) returned by the Sign in with
            the OAuth provider flow.

        :param first_name: The user's first name from their OAuth account.
            Some OAuth providers, such as Apple, provide this value only during
            the first successful authorization of an application and does not
            include it in the ID token (JWT).

        :param last_name: The user's last name from their OAuth account.  Some
            OAuth providers, such as Apple, provide this value only during the
            first successful authorization of an application and does not
            include it in the ID token (JWT).


        :return: An OAuth account instance.
        """
        email_address = token_info.get('email')
        is_email_verified = token_info.get('email_verified') or False

        contact = email_address and Contact(
            property_name=ContactName.EMAIL,
            property_parameters=None,
            property_value=email_address,
            is_primary=True,
            is_verified=is_email_verified
        )

        locale = token_info.get('locale')
        preferred_language = locale and Locale.from_string(locale)

        first_name = first_name or token_info.get('first_name')
        last_name = last_name or token_info.get('last_name')

        full_name = token_info.get('name')
        if not full_name and first_name and last_name:
            full_name = f"{first_name} {last_name}"

        return OAuth2Account(
            contact=contact,
            first_name=first_name,
            full_name=full_name,
            last_name=last_name,
            picture_url=token_info.get('picture'),
            preferred_language=preferred_language,
            provider=provider,
            sub=token_info['sub']
        )

    @field_validator('preferred_language', mode='before')
    @classmethod
    def validate_preferred_language(cls, value: str | None) -> Locale:
        """
        Validate and convert the user's preferred language from a string into
        a ``Locale`` instance.


        :param value: An ISO 639-3 alpha-3 code (e.g., 'eng' for English) or
            an ISO 639-1 alpha-2 code (e.g., 'en' for English), which will be
            converted to its equivalent ISO 639-3 code.


        :return: A locale representing the preferred language of the user.


        :raise ValueError: If `value` is not a recognized ISO 639-3 or
            ISO 639-1 code.
        """
        if string_utils.is_empty_or_none(value):
            return DEFAULT_LOCALE

        if value is not None and not isinstance(value, str):
            raise ValueError(
                f"Invalid type for the preferred language: {value.__class__.__name__}"
            )

        return Locale.from_string(value)
