"""Unit tests for the netfilter module."""

import time
from pathlib import Path
from unittest.mock import ANY, AsyncMock, Mock, call, patch

import aiodocker
import pytest
from hamcrest import (
    assert_that,
    empty,
    has_item,
    has_items,
)

from taramail.netfilter import (
    ContainerLogs,
    Netfilter,
    NetfilterService,
    NetfilterTables,
    get_ip,
    is_ip,
    main,
    parse_timestamp,
    resolve_addresses,
)


def test_get_ip():
    """Getting an IP should return an IP object or None."""
    ip = get_ip("8.8.8.8")
    assert str(ip) == "8.8.8.8"


@pytest.mark.parametrize(
    "address, expected",
    [
        ("127.0.0.1", True),
        ("127.0.0.1/24", True),
        ("192.168.0.0/24", True),
        ("github.com", False),
    ],
)
def test_is_ip(address, expected):
    """Checking an address should return whether it's an IP."""
    assert is_ip(address) is expected


@pytest.mark.parametrize(
    "addresses, matches",
    [
        ([], empty()),
        (["192.168.0.1"], has_item("192.168.0.1")),
        (["localhost"], has_item("127.0.0.1")),
        (["192.168.0.1", "localhost"], has_items("192.168.0.1", "127.0.0.1")),
    ],
)
async def test_resolve_addresses(addresses, matches):
    """Resolving addresses should only return IP adresses."""
    result = await resolve_addresses(addresses)
    assert_that(result, matches)


@pytest.mark.parametrize(
    "ban_counter, net_ban_time",
    [
        (1, 3600),
        (2, 7200),
        (10, 10000),
    ],
)
def test_netfilter_calc_net_ban_time(ban_counter, net_ban_time):
    """Calculating the net ban time should return the seconds to ban for a given counter."""
    netfilter = Netfilter(None, None, None)
    result = netfilter.calc_net_ban_time(ban_counter)
    assert result == net_ban_time


def test_netfilter_tables_init_chains():
    """Initializing chains should set names with lowest priority."""
    nft = Mock(
        json_cmd=Mock(
            return_value=(
                0,
                {
                    "nftables": [
                        {"chain": {"name": "a", "table": "filter", "hook": "input", "prio": 2}},
                        {"chain": {"name": "b", "table": "filter", "hook": "input", "prio": 1}},
                    ],
                },
                None,
            )
        )
    )
    netfilter = NetfilterTables(None, None, None, nft).init_chains()
    assert netfilter.chains["filter"]["input"] == "b"


def test_netfilter_tables_get_chain_handle():
    """Getting netfilter rule handles should return a list of handles."""
    nft = Mock(
        json_cmd=Mock(
            return_value=(
                0,
                {
                    "nftables": [
                        {
                            "chain": {
                                "family": "family",
                                "table": "table",
                                "name": "name",
                                "handle": "handle",
                            },
                        },
                    ],
                },
                None,
            )
        )
    )
    netfilter = NetfilterTables(None, None, "family", nft)
    result = netfilter.get_chain_handle("table", "name")
    assert result == "handle"


def test_netfilter_tables_get_rule_handles():
    """Getting netfilter rule handles should return a list of handles."""
    nft = Mock(
        json_cmd=Mock(
            return_value=(
                0,
                {
                    "nftables": [
                        {
                            "rule": {
                                "family": "family",
                                "table": "table",
                                "chain": "chain",
                                "comment": "comment",
                                "handle": "handle",
                            },
                        },
                    ],
                },
                None,
            )
        )
    )
    netfilter = NetfilterTables(None, None, "family", nft)
    result = netfilter.get_rule_handles("table", "chain", "comment")
    assert result == ["handle"]


def test_netfilter_tables_ban():
    """Banning should insert a filter rule."""
    netfilter = NetfilterTables(None, None, "family")
    with patch.object(NetfilterTables, "insert_rule") as insert_rule:
        netfilter.ban("127.0.0.1")
        insert_rule.assert_called_once_with("filter", netfilter.name, ANY)


def test_netfilter_tables_flush_chain():
    """Flushing a netfilter chain should run a flush command."""
    nft = Mock(json_cmd=Mock(return_value=(0, None, None)))
    netfilter = NetfilterTables(None, None, "family", nft)
    netfilter.flush_chain()
    nft.json_cmd.assert_called_once_with(
        {
            "nftables": [
                {
                    "metainfo": {
                        "json_schema_version": 1,
                    },
                },
                {
                    "flush": {
                        "chain": {
                            "family": "family",
                        },
                    },
                },
            ]
        }
    )


def test_netfilter_tables_list_chains():
    """Listing netfilter chains should run a list command."""
    nft = Mock(json_cmd=Mock(return_value=(0, None, None)))
    netfilter = NetfilterTables(None, None, "family", nft)
    netfilter.list_chains()
    nft.json_cmd.assert_called_once_with(
        {
            "nftables": [
                {
                    "metainfo": {
                        "json_schema_version": 1,
                    },
                },
                {
                    "list": {
                        "chains": {
                            "family": "family",
                        },
                    },
                },
            ]
        }
    )


def test_netfilter_tables_list_table():
    """Listing a netfilter table should run a list command."""
    nft = Mock(json_cmd=Mock(return_value=(0, None, None)))
    netfilter = NetfilterTables(None, None, "family", nft)
    netfilter.list_table()
    nft.json_cmd.assert_called_once_with(
        {
            "nftables": [
                {
                    "metainfo": {
                        "json_schema_version": 1,
                    },
                },
                {
                    "list": {
                        "table": {
                            "family": "family",
                        },
                    },
                },
            ]
        }
    )


def test_netfilter_tables_delete_chain():
    """Deleting a netfilter chain should run a delete command."""
    nft = Mock(json_cmd=Mock(return_value=(0, None, None)))
    netfilter = NetfilterTables(None, None, "family", nft)
    netfilter.delete_chain("table", "name", "handle")
    nft.json_cmd.assert_called_once_with({
        "nftables": [
            {
                "metainfo": {
                    "json_schema_version": 1,
                },
            },
            {
                "delete": {
                    "chain": {
                        "family": "family",
                        "table": "table",
                        "name": "name",
                        "handle": "handle",
                    },
                },
            },
        ]
    })


def test_netfilter_tables_delete_rule():
    """Deleting a netfilter rule should run a delete command."""
    nft = Mock(json_cmd=Mock(return_value=(0, None, None)))
    netfilter = NetfilterTables(None, None, "family", nft)
    netfilter.delete_rule("table", "chain", "handle")
    nft.json_cmd.assert_called_once_with({
        "nftables": [
            {
                "metainfo": {
                    "json_schema_version": 1,
                },
            },
            {
                "delete": {
                    "rule": {
                        "family": "family",
                        "table": "table",
                        "chain": "chain",
                        "handle": "handle",
                    },
                },
            },
        ]
    })


def test_netfilter_tables_run_cmd():
    """Running a command should at least specify the JSON schema version."""
    nft = Mock(json_cmd=Mock(return_value=(0, "", {"nftables": []})))
    netfilter = NetfilterTables(None, None, None, nft)
    netfilter.run_cmd()
    nft.json_cmd.assert_called_once_with(
        {
            "nftables": [
                {
                    "metainfo": {
                        "json_schema_version": 1,
                    },
                },
            ]
        }
    )


async def test_netfilter_update_blacklist(redis_store):
    """Updating the blacklist should get from F2B_BLACKLIST."""
    redis_store.hset("F2B_BLACKLIST", "127.0.0.1", 1)
    netfilter = Netfilter(redis_store, None, None)
    assert netfilter.whitelist == set()

    with patch.object(Netfilter, "perm_ban", new_callable=AsyncMock) as perm_ban:
        await netfilter.update_blacklist()
        perm_ban.assert_called_once_with(net="127.0.0.1")

    assert netfilter.blacklist == {"127.0.0.1"}


async def test_netfilter_update_whitelist(redis_store):
    """Updating the whitelist should get from F2B_WHITELIST."""
    redis_store.hset("F2B_WHITELIST", "127.0.0.1", 1)
    netfilter = Netfilter(redis_store, None, None)
    assert netfilter.whitelist == set()

    await netfilter.update_whitelist()
    assert netfilter.whitelist == {"127.0.0.1"}


async def test_netfilter_update_whitelist_static(redis_store):
    """Updating the whitelist should add the EXTERNAL_RELAY_IPS addresses to F2B_WHITELIST."""
    redis_store.hset("F2B_WHITELIST", "127.0.0.1", 1)
    netfilter = Netfilter(redis_store, None, None, static_whitelist={"192.0.2.1", "2001:db8::/64"})

    await netfilter.update_whitelist()
    assert netfilter.whitelist == {"127.0.0.1", "192.0.2.1", "2001:db8::/64"}


@patch("taramail.netfilter.NetfilterTables")
def test_netfilter_from_env_whitelist(tables):
    """EXTERNAL_RELAY_IPS should be whitelisted, separated by commas or spaces like in rspamd."""
    netfilter = Netfilter.from_env({"REDIS_PASSWORD": "x", "EXTERNAL_RELAY_IPS": "192.0.2.1, 2001:db8::1 a.example"})
    assert netfilter.static_whitelist == {"192.0.2.1", "2001:db8::1", "a.example"}


async def test_netfilter_update_whitelist_unbans(redis_store):
    """Updating the whitelist should lift the active bans of whitelisted addresses, e.g. restored at start."""
    netfilter = make_netfilter(redis_store)
    netfilter.banned = {"192.0.2.1/32": time.time() + 60, "198.51.100.1/32": time.time() + 60}
    netfilter.static_whitelist = {"192.0.2.0/24"}

    await netfilter.update_whitelist()
    assert list(netfilter.banned) == ["198.51.100.1/32"]


async def test_netfilter_service_snat4():
    """Calling the service snat4 should call on the ipv4 tables."""
    netfilter = Mock(lock=AsyncMock())
    service = NetfilterService(netfilter, None)

    netfilter.ipv4_tables.snat.side_effect = lambda *_: service.stop_event.set()

    await service.snat4(None, 0)

    netfilter.ipv4_tables.snat.assert_called_once()


async def test_netfilter_service_snat6():
    """Calling the service snat6 should call on the ipv6 tables."""
    netfilter = Mock(lock=AsyncMock())
    service = NetfilterService(netfilter, None)

    netfilter.ipv6_tables.snat.side_effect = lambda *_: service.stop_event.set()

    await service.snat6(None, 0)

    netfilter.ipv6_tables.snat.assert_called_once()


async def test_netfilter_service_autopurge():
    """Calling the service autopurge should autopurge the netfilter."""
    netfilter = AsyncMock()
    service = NetfilterService(netfilter, None)

    netfilter.autopurge.side_effect = lambda: service.stop_event.set()

    await service.autopurge(0)

    netfilter.autopurge.assert_called_once()


async def test_netfilter_service_whitelist():
    """Calling the service whitelist should update the netfilter whitelist."""
    netfilter = AsyncMock()
    service = NetfilterService(netfilter, None)

    netfilter.update_whitelist.side_effect = lambda: service.stop_event.set()

    await service.whitelist(0.1)

    netfilter.update_whitelist.assert_called_once()


async def test_netfilter_service_blacklist():
    """Calling the service blacklist should update the netfilter blacklist."""
    netfilter = AsyncMock()
    service = NetfilterService(netfilter, None)

    netfilter.update_blacklist.side_effect = lambda: service.stop_event.set()

    await service.blacklist(0.1)

    netfilter.update_blacklist.assert_called_once()


async def test_netfilter_service_before_exit():
    """The service should unsubscribe before exit."""
    queue = AsyncMock()
    await NetfilterService(None, queue).before_exit()
    queue.unsubscribe.assert_called_once()


async def test_netfilter_service_before_exit_clear():
    """The service should clear when asked before exit."""
    netfilter, queue = AsyncMock(), AsyncMock()
    await NetfilterService(netfilter, queue, clear_before_exit=True).before_exit()
    netfilter.clear.assert_called_once()


async def test_netfilter_service_watch(memory_queue):
    """Watching should ban when a message matches on the F2B_CHANNEL."""
    netfilter = AsyncMock()
    service = NetfilterService(netfilter, memory_queue)

    netfilter.ban.side_effect = lambda _: service.stop_event.set()
    await memory_queue.subscribe("F2B_CHANNEL")
    await memory_queue.publish(
        "F2B_CHANNEL",
        "mail UI: Invalid password for .+ by 1.2.3.4",
    )

    await service.watch()

    netfilter.ban.assert_called_once()


@patch("sys.stdout")
def test_main_help(stdout):
    """The main function should output usage when asked for --help."""
    with pytest.raises(SystemExit):
        main(["--help"])

    assert "usage" in stdout.write.call_args[0][0]


def read_log_fixtures():
    """Yield the source, expected rule id and line of the captured container logs."""
    for path in sorted((Path(__file__).parent / "logs").glob("*.log")):
        for fixture in path.read_text().splitlines():
            if not fixture.startswith("#"):
                rule_id, line = fixture.split(" ", 1)
                yield pytest.param(path.stem, None if rule_id == "-" else int(rule_id), line, id=f"{path.stem}-{rule_id}")


@pytest.mark.parametrize("source, rule_id, line", list(read_log_fixtures()))
def test_netfilter_service_match_container_logs(source, rule_id, line):
    """Real container log lines should match their rule with the client address, other lines should not."""
    result = NetfilterService(None, None).match(line, source)
    assert result == (None if rule_id is None else (rule_id, "203.0.113.1"))


@pytest.mark.parametrize(
    "source, message",
    [
        ("dovecot", "Nov 30 12:00:00 test postfix/smtpd[1]: warning: non-SMTP command from unknown[1.2.3.4]: GET /"),
        ("F2B_CHANNEL", "2026-11-30 12:00:00 imap-login: Info: Login aborted: Logged out (auth failed, 1 attempts"
         " in 2 secs) (auth_failed): user=<x>, method=PLAIN, rip=1.2.3.4, lip=5.6.7.8, TLS, session=<x>"),
    ],
)
def test_netfilter_service_match_other_source(source, message):
    """A line should only match the rules of the source that logs it."""
    assert NetfilterService(None, None).match(message, source) is None


@pytest.mark.parametrize(
    "source, message, expected",
    [
        (
            "dovecot",
            "2026-11-30 12:00:00 imap-login: Info: Login aborted: Logged out (auth failed, 1 attempts in 6 secs)"
            " (auth_failed): user=<x@y, method=PLAIN, rip=9.9.9.9, lip=1.1.1.1, >, method=PLAIN, rip=1.2.3.4,"
            " lip=5.6.7.8, TLS, session=<duL3JIFhBtmsFgEI>",
            "1.2.3.4",
        ),
        (
            "postfix",
            "Nov 30 12:00:00 test postfix/submission/smtpd[1]: warning: unknown[1.2.3.4]: SASL PLAIN authentication"
            " failed: (reason unavailable), sasl_username=x warning: unknown[9.9.9.9]: SASL PLAIN authentication failed: y",
            "1.2.3.4",
        ),
        (
            "postfix",
            "Nov 30 12:00:00 test postfix/smtpd[1]: warning: non-SMTP command from unknown[1.2.3.4]:"
            " mail UI: Invalid password for x by 9.9.9.9",
            "1.2.3.4",
        ),
        (
            "postfix",
            "Nov 30 12:00:00 test postfix/smtpd[1]: warning: non-SMTP command from unknown[1.2.3.4]: x [9.9.9.9]: y",
            "1.2.3.4",
        ),
        (
            "F2B_CHANNEL",
            "mail UI: Invalid password for admin\n by 1.2.3.4",
            "1.2.3.4",
        ),
        (
            "F2B_CHANNEL",
            "mail UI: Invalid password for x@y by 1.2.3.4",
            "1.2.3.4",
        ),
        (
            "F2B_CHANNEL",
            "Rspamd UI: Invalid password by 1.2.3.4",
            "1.2.3.4",
        ),
        (
            "F2B_CHANNEL",
            "mail UI: Invalid password for x by 9.9.9.9\nmail UI: Invalid password for y by 1.2.3.4",
            "1.2.3.4",
        ),
    ],
)
def test_netfilter_service_match(source, message, expected):
    """Matching a failed login should return the address the server logged, not one in client text."""
    result = NetfilterService(None, None).match(message, source)
    assert result[1] == expected


@pytest.mark.parametrize(
    "source, message",
    [
        ("postfix", "Nov 30 12:00:00 test postfix/submission/smtpd[1]: warning: unknown[1.2.3.4]: SASL LOGIN"
         " authentication failed: Connection lost to authentication server"),
        ("dovecot", "2026-11-30 12:00:00 imap-login: Info: Login aborted: Connection closed (no auth attempts in 0"
         " secs) (no_auth_attempts): user=<>, rip=1.2.3.4, lip=5.6.7.8, session=<x>"),
        ("postfix", "Nov 30 12:00:00 test postfix/smtpd[1]: x: warning: unknown[1.2.3.4]: SASL PLAIN authentication"
         " failed: y"),
        ("postfix", "warning: unknown[1.2.3.4]: SASL PLAIN authentication failed: y"),
        ("postfix", "Nov 30 12:00:00 test postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[1.2.3.4]: 554 5.7.1"
         " Relay access denied; from=<NOQUEUE: reject: RCPT from [9.9.9.9] Protocol error x>"),
        ("postfix", "Nov 30 12:00:00 test postfix/smtpd[1]: improper command pipelining after EHLO from"
         " unknown[1.2.3.4]: warning: unknown[9.9.9.9]: SASL PLAIN authentication failed: x"),
        ("nginx", "1.2.3.4 - - [01/Dec/2026:12:25:44 +0000] \"GET /SOGo login failed from 9.9.9.9 HTTP/2.0\" 404"),
    ],
)
def test_netfilter_service_match_none(source, message):
    """Lines that are not a failed login, or that only quote one, should not match."""
    assert NetfilterService(None, None).match(message, source) is None


async def test_netfilter_service_ignores_forged_sogo_lines():
    """A login name with newlines forges whole SOGo log lines, so no rule should ever read the sogo log."""
    netfilter = AsyncMock()
    service = NetfilterService.from_env(netfilter, {"REDIS_PASSWORD": "x"})
    await service.logs[0].docker.close()
    assert [logs.service for logs in service.logs] == ["dovecot", "nginx", "postfix"]

    lines = (Path(__file__).parent / "logs" / "forged" / "sogo.log").read_text().splitlines()
    for source in service.f2bregex:
        for line in lines:
            await service.handle(line, source)

    netfilter.ban.assert_not_called()


def make_netfilter(store):
    """Return a netfilter with mock tables."""
    return Netfilter(store, Mock(enabled=True), Mock(enabled=True))


async def test_netfilter_ban_once(redis_store):
    """Attempts of a banned network should not ban it again nor extend the ban."""
    netfilter = make_netfilter(redis_store)
    for _ in range(netfilter.f2boptions["max_attempts"]):
        await netfilter.ban("1.2.3.4")
    expires = redis_store.hget("F2B_ACTIVE_BANS", "1.2.3.4/32")

    await netfilter.ban("1.2.3.4")

    netfilter.ipv4_tables.ban.assert_called_once_with("1.2.3.4/32")
    assert redis_store.hget("F2B_ACTIVE_BANS", "1.2.3.4/32") == expires
    redis_store.delete("F2B_ACTIVE_BANS")


async def test_netfilter_autopurge_expired(redis_store):
    """Autopurging should unban networks whose ban expired, whatever their attempts."""
    netfilter = make_netfilter(redis_store)
    redis_store.hset("F2B_ACTIVE_BANS", "1.2.3.4/32", 1)
    netfilter.banned["1.2.3.4/32"] = 1
    netfilter.banned["5.6.7.8/32"] = time.time() + 600

    await netfilter.autopurge()

    netfilter.ipv4_tables.unban.assert_called_once_with("1.2.3.4/32")
    assert list(netfilter.banned) == ["5.6.7.8/32"]
    assert redis_store.hget("F2B_ACTIVE_BANS", "1.2.3.4/32") is None


async def test_netfilter_restore(redis_store):
    """Restoring should apply the unexpired bans of Redis and drop the expired or invalid ones."""
    netfilter = make_netfilter(redis_store)
    future = round(time.time() + 600)
    redis_store.hset("F2B_ACTIVE_BANS", "1.2.3.4/32", future)
    redis_store.hset("F2B_ACTIVE_BANS", "2001:db8::/64", future)
    redis_store.hset("F2B_ACTIVE_BANS", "5.6.7.8/32", 1)
    redis_store.hset("F2B_ACTIVE_BANS", "invalid", future)

    await netfilter.restore()

    assert netfilter.banned == {"1.2.3.4/32": future, "2001:db8::/64": future}
    netfilter.ipv4_tables.ban.assert_called_once_with("1.2.3.4/32")
    netfilter.ipv6_tables.ban.assert_called_once_with("2001:db8::/64")
    assert set(redis_store.hgetall("F2B_ACTIVE_BANS")) == {"1.2.3.4/32", "2001:db8::/64"}
    redis_store.delete("F2B_ACTIVE_BANS")


async def test_netfilter_clear_keeps_active_bans(redis_store):
    """Clearing should remove the firewall rules but keep the active bans for the next start."""
    netfilter = make_netfilter(redis_store)
    redis_store.hset("F2B_ACTIVE_BANS", "1.2.3.4/32", round(time.time() + 600))

    await netfilter.clear()

    netfilter.ipv4_tables.clear.assert_called_once()
    assert redis_store.hget("F2B_ACTIVE_BANS", "1.2.3.4/32")
    redis_store.delete("F2B_ACTIVE_BANS")


async def test_netfilter_chain_order_reapply(redis_store):
    """Recreating the mail chain should apply the isolation rule, the bans and the blacklist again."""
    netfilter = make_netfilter(redis_store)
    netfilter.ipv4_tables.repair_chain_order.return_value = True
    netfilter.ipv6_tables.repair_chain_order.return_value = False
    netfilter.banned["1.2.3.4/32"] = time.time() + 600
    netfilter.blacklist = {"5.6.7.8/32", "2001:db8::/64"}

    await netfilter.chain_order()

    netfilter.ipv4_tables.create_isolation_rule.assert_called_once()
    netfilter.ipv4_tables.ban.assert_has_calls([call("1.2.3.4/32"), call("5.6.7.8/32")], any_order=True)
    netfilter.ipv6_tables.ban.assert_not_called()


def test_netfilter_tables_insert_mail_chains_disabled():
    """Without filter chains, e.g. no ip6 filter table, inserting chains should not run nft."""
    nft = Mock()
    NetfilterTables("MAIL", "mail", "ip6", nft).insert_mail_chains()
    nft.json_cmd.assert_not_called()


@pytest.mark.parametrize(
    "chain_handle, position, created",
    [
        ("handle", 2, False),
        ("handle", -1, False),
        (None, -1, True),
    ],
)
def test_netfilter_tables_repair_chain_order(chain_handle, position, created):
    """Repairing should move the jump back to the top, and create the mail chain when it is missing."""
    tables = NetfilterTables("MAIL", "mail", "ip")
    tables.chains["filter"]["input"] = "INPUT"
    with (
        patch.object(NetfilterTables, "get_chain_handle", return_value=chain_handle),
        patch.object(NetfilterTables, "check", side_effect=[position, 0]),
        patch.object(NetfilterTables, "get_rule_handles", return_value=["old"]),
        patch.object(NetfilterTables, "add_chain") as add_chain,
        patch.object(NetfilterTables, "delete_rule") as delete_rule,
        patch.object(NetfilterTables, "insert_mail_rule") as insert_mail_rule,
    ):
        assert tables.repair_chain_order() is created

    assert add_chain.called is created
    delete_rule.assert_called_once_with("filter", "INPUT", "old")
    insert_mail_rule.assert_called_once_with("INPUT")


class FakeContainer:
    """Container whose follow stream yields the given chunks, then ends like a stopped container."""

    def __init__(self, *chunks):
        self.chunks = chunks
        self.log_kwargs = []

    async def log(self, **kwargs):
        self.log_kwargs.append(kwargs)
        for chunk in self.chunks:
            yield chunk


def make_docker(*results):
    """Docker client whose list of running containers returns or raises each result in turn."""
    docker = Mock()
    docker.containers.list = AsyncMock(side_effect=[[r] if isinstance(r, FakeContainer) else r for r in results])
    return docker


async def take(lines, count):
    result = []
    async for line in lines:
        result.append(line)
        if len(result) == count:
            return result


@pytest.mark.parametrize(
    "timestamp, expected",
    [
        ("1970-01-01T00:00:01Z", 10**9),
        ("1970-01-01T00:00:01.5Z", 10**9 + 500_000_000),
        ("1970-01-01T00:00:01.000000001Z", 10**9 + 1),
    ],
)
def test_parse_timestamp(timestamp, expected):
    """Docker timestamps should parse to nanoseconds, trailing zeros are trimmed by Docker."""
    assert parse_timestamp(timestamp) == expected


async def test_container_logs_follow_splits_lines():
    """Following should yield whole lines from chunks split anywhere, without the tty carriage return."""
    container = FakeContainer("1970-01-01T00:00:02Z a\r\n1970-01-01T00:00:03Z b", "c\n")
    logs = ContainerLogs(None, "taramail", "dovecot", since=10**9)

    result = [line async for line in logs.follow(container)]

    assert result == ["a", "bc"]
    assert logs.since == 3 * 10**9
    assert container.log_kwargs[0]["since"] == "1.000000000"
    assert container.log_kwargs[0]["follow"] is True


async def test_container_logs_follow_skips_old_lines():
    """Following should skip lines logged before or at since, so a restart does not replay them."""
    container = FakeContainer(
        "1970-01-01T00:00:01Z old\n",
        "1970-01-01T00:00:02Z seen\n",
        "1970-01-01T00:00:02.000000001Z new\n",
    )
    logs = ContainerLogs(None, "taramail", "dovecot", since=2 * 10**9)

    result = [line async for line in logs.follow(container)]

    assert result == ["new"]


async def test_container_logs_lines_reconnects():
    """Lines should keep following a recreated container, from the last line seen, and survive errors."""
    first = FakeContainer("1970-01-01T00:00:02Z a\n")
    second = FakeContainer("1970-01-01T00:00:02Z a\n1970-01-01T00:00:03Z b\n")
    docker = make_docker(first, [], aiodocker.DockerError(500, {"message": "down"}), second)
    logs = ContainerLogs(docker, "taramail", "dovecot", since=10**9, retry_delay=0)

    result = await take(logs.lines(), 2)

    assert result == ["a", "b"]
    assert second.log_kwargs[0]["since"] == "2.000000000"


async def test_container_logs_lines_warns_once_when_missing(caplog):
    """Lines should warn once while there is no running container, so a wrong project is not silent."""
    docker = make_docker([], [], FakeContainer("1970-01-01T00:00:02Z a\n"))
    logs = ContainerLogs(docker, "wrong", "dovecot", since=10**9, retry_delay=0)

    assert await take(logs.lines(), 1) == ["a"]
    assert caplog.text.count("No running dovecot container in project wrong") == 1


async def test_container_logs_get_container_filters():
    """The container should be found by its compose project and service labels."""
    docker = make_docker([])
    logs = ContainerLogs(docker, "taramail", "dovecot")

    assert await logs.get_container() is None
    filters = docker.containers.list.call_args.kwargs["filters"]
    assert "com.docker.compose.project=taramail" in filters
    assert "com.docker.compose.service=dovecot" in filters


async def test_netfilter_service_watch_logs():
    """Watching container logs should ban the address of a matching line from that service."""
    netfilter = AsyncMock()
    logs = Mock(service="postfix")

    async def lines():
        yield "Nov 30 12:00:00 test.local postfix/smtpd[1]: warning: non-SMTP command from unknown[1.2.3.4]: GET /"

    logs.lines = lines
    service = NetfilterService(netfilter, None)
    await service.watch_logs(logs)

    netfilter.ban.assert_called_once_with("1.2.3.4")
