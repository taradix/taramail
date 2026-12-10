"""Unit tests for the DockerapiService action allow-list."""

import pytest

from taramail.dockerapi import DockerapiNotFoundError, DockerapiService


class FakeContainer:
    def __init__(self):
        self.called = []

    async def restart(self):
        self.called.append("restart")

    async def delete(self):
        self.called.append("delete")


async def test_allowed_action_is_executed():
    container = FakeContainer()
    service = DockerapiService(name="svc", containers=[container])

    await service.call("restart")

    assert container.called == ["restart"]


async def test_forbidden_action_is_rejected_without_executing():
    container = FakeContainer()
    service = DockerapiService(name="svc", containers=[container])

    with pytest.raises(DockerapiNotFoundError):
        await service.call("delete")

    assert container.called == []
