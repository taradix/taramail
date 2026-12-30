"""Unit tests for the domain module."""

import pytest

from taramail.domain import (
    DomainAlreadyExistsError,
    DomainCreate,
    DomainNotFoundError,
    DomainUpdate,
)
from taramail.models import (
    AliasDomainModel,
    DomainModel,
)


def test_domain_manager_get_origin_domain_without_alias(domain_manager, unique):
    """Getting an origin domain without an alias should return the domain."""
    domain = unique("domain")
    result = domain_manager.get_origin_domain(domain)
    assert result == domain


def test_domain_manager_get_origin_domain_with_alias(domain_manager, db_model, unique):
    """Getting an origin domain with an alias should return the alias."""
    alias_domain, target_domain = unique("domain"), unique("domain")
    db_model(AliasDomainModel, alias_domain=alias_domain, target_domain=target_domain)
    result = domain_manager.get_origin_domain(alias_domain)
    assert result == target_domain


def test_domain_manager_get_domain_details(db_model, domain_manager, unique):
    """Getting domain details should at least include the domain name."""
    domain = unique("domain")
    db_model(DomainModel, domain=domain)
    result = domain_manager.get_domain_details(domain)
    assert result.domain == domain


def test_domain_manager_create_domain(domain_manager, unique):
    """Creating a domain should make the details available."""
    domain = unique("domain")
    domain_create = DomainCreate(domain=domain)
    domain_manager.create_domain(domain_create)

    result = domain_manager.get_domain_details(domain)
    assert result.domain == domain


def test_domain_manager_create_domain_twice(domain_manager, unique):
    """Creating a domain twice should raise."""
    domain = unique("domain")
    domain_create = DomainCreate(domain=domain)
    domain_manager.create_domain(domain_create)

    with pytest.raises(DomainAlreadyExistsError):
        domain_manager.create_domain(domain_create)


def test_domain_manager_update_domain(db_model, domain_manager, unique):
    """Updating a domain should return the updated details."""
    domain = unique("domain")
    db_model(DomainModel, domain=domain)
    domain_update = DomainUpdate(active=False)
    result = domain_manager.update_domain(domain, domain_update)
    assert result.active is False


def test_domain_manager_delete_domain(db_model, domain_manager, unique):
    """Deleting a domain should delete it from everywhere."""
    domain = unique("domain")
    db_model(DomainModel, domain=domain)
    domain_manager.delete_domain(domain)
    with pytest.raises(DomainNotFoundError):
        domain_manager.get_domain_details(domain)
