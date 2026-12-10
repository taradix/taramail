"""Unit tests for the DockerapiService action allow-list."""

from unittest.mock import AsyncMock

import pytest

from taramail.dockerapi import DockerapiNotFoundError, DockerapiService


async def test_allowed_action_is_executed():
    container = AsyncMock()
    service = DockerapiService(name="svc", containers=[container])

    await service.call("restart")

    container.restart.assert_awaited_once_with()


async def test_forbidden_action_is_rejected_without_executing():
    container = AsyncMock()
    service = DockerapiService(name="svc", containers=[container])

    with pytest.raises(DockerapiNotFoundError):
        await service.call("delete")

    container.delete.assert_not_awaited()
