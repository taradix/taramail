"""Unit tests for the api_token module."""

import pytest

from taramail.api_token import (
    ApiTokenAlreadyExistsError,
    ApiTokenCreate,
    ApiTokenManager,
    ApiTokenNotFoundError,
    ApiTokenValidationError,
    hash_api_token,
)


@pytest.fixture
def tokens(db_session):
    return ApiTokenManager(db_session)


def test_api_token_manager_create_token(tokens):
    """A new token should be stored by its hash, never as itself."""
    model, token = tokens.create_token(ApiTokenCreate(name="laptop"))
    assert model.token_hash == hash_api_token(token)
    assert model.token_hash != token
    assert [m.name for m in tokens.get_tokens()] == ["laptop"]


def test_api_token_manager_create_token_unique(tokens):
    """New tokens should differ, even with the same access."""
    _, first = tokens.create_token(ApiTokenCreate(name="first"))
    _, second = tokens.create_token(ApiTokenCreate(name="second"))
    assert first != second


def test_api_token_manager_create_token_duplicate_name(tokens):
    """Creating a token with the name of another should raise."""
    tokens.create_token(ApiTokenCreate(name="laptop"))
    with pytest.raises(ApiTokenAlreadyExistsError):
        tokens.create_token(ApiTokenCreate(name="laptop"))


def test_api_token_manager_create_token_empty_name(tokens):
    """Creating a token without a name should raise."""
    with pytest.raises(ApiTokenValidationError):
        tokens.create_token(ApiTokenCreate(name=" "))


def test_api_token_manager_delete_token_unknown(tokens):
    """Deleting an unknown token should raise."""
    with pytest.raises(ApiTokenNotFoundError):
        tokens.delete_token(0)


def test_api_token_manager_use_token(tokens):
    """Using a token should record when."""
    model, token = tokens.create_token(ApiTokenCreate(name="laptop"))
    assert model.last_used is None
    assert tokens.use_token(token) is model
    assert model.last_used is not None


def test_api_token_manager_use_token_unknown(tokens):
    """Using an unknown token should return None."""
    assert tokens.use_token("unknown") is None
