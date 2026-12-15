<?php

namespace Deron\Keycloak;

/**
 * Every failure this package reports. The code tells callers what to do:
 * INVALID_STATE → start the login again; UNVERIFIED_EMAIL → 403; anything else → error.
 */
final class KeycloakException extends \RuntimeException
{
    public const INVALID_STATE = 1;

    public const UNVERIFIED_EMAIL = 2;

    public const INVALID_TOKEN = 3;

    public const LOGIN_FAILED = 4;
}
