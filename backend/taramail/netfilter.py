"""Network filtering."""

import asyncio
import calendar
import ipaddress
import json
import logging
import os
import re
import signal
import sys
import time
import uuid
from argparse import ArgumentParser
from collections import defaultdict
from itertools import product

import aiodocker
import aiohttp
import dns.asyncresolver
import dns.exception
import dns.resolver
from attrs import define, field
from more_itertools import partition
from nftables import Nftables
from taralog import (
    LoggerHandlerAction,
    LoggerLevelAction,
    setup_logger,
)
from taraqueue.redis import RedisQueue

from taramail.store import (
    RedisStore,
)

logger = logging.getLogger(__name__)


def get_ip(address):
    ip = ipaddress.ip_address(address)
    if type(ip) is ipaddress.IPv6Address and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_private or ip.is_loopback:
        return None

    return ip


def is_ip(address):
    """Return whether the given address is an IP."""
    try:
        ipaddress.ip_network(address, False)
    except ValueError:
        return False
    return True


async def resolve_addresses(addresses):
    """Return IPs from a list of addresses that might be host names."""
    resolver = dns.asyncresolver.Resolver()
    hostnames, ips = map(list, partition(is_ip, addresses))
    for hostname, rdtype in product(hostnames, ["A", "AAAA"]):
        try:
            answer = await resolver.resolve(qname=hostname, rdtype=rdtype, lifetime=3)
        except dns.exception.Timeout:
            logger.info("Hostname %(hostname)s timedout on resolve", {"hostname": hostname})
            continue
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.DNSException:
            logger.exception("DNS error")
            continue

        for rdata in answer:
            ips.append(rdata.to_text())

    return set(ips)


# Written by the servers before the message, so client text cannot come first.
POSTFIX_PREFIX = r"^\w{3} [ \d]\d \d\d:\d\d:\d\d(?:\.\d+)? \S+ [\w/-]+\[\d+\]: "
DOVECOT_PREFIX = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d "


class NetfilterError(Exception):
    """Raised when an unexpected error happens."""


@define(frozen=True)
class NetfilterTables:

    name = field()
    comment = field()
    family = field()
    nft = field(factory=Nftables)
    chains = field(
        factory=lambda: {
            "filter": {
                "input": "",
                "forward": "",
            },
            "nat": {
                "postrouting": "",
            },
        }
    )

    @classmethod
    def from_current_chains(cls, name, family):
        nft = Nftables()
        nft.set_json_output(True)
        nft.set_handle_output(True)
        return cls(name, family, nft)

    def init_chains(self):
        saved_priorities = defaultdict(dict)
        kernel_ruleset = self.list_chains()
        for obj in kernel_ruleset["nftables"]:
            if chain := obj.get("chain"):
                table = chain["table"]
                hook = chain.get("hook")
                priority = chain.get("prio")

                if priority is not None and table in self.chains and hook in self.chains[table]:
                    saved_priority = saved_priorities[table].get(hook)
                    if saved_priority is None or priority < saved_priority:
                        saved_priorities[table][hook] = priority
                        self.chains[table][hook] = chain["name"]

        return self

    @property
    def enabled(self):
        """Whether the family has filter chains to hook into, e.g. there is no ip6 filter table without IPv6."""
        return bool(self.chains["filter"]["input"] or self.chains["filter"]["forward"])

    def insert_mail_chains(self):
        if not self.enabled:
            return

        input_chain = self.chains["filter"]["input"]
        forward_chain = self.chains["filter"]["forward"]

        kernel_ruleset = self.list_table(name="filter")
        if all(obj.get("chain", {}).get("name") != self.name for obj in kernel_ruleset["nftables"]):
            self.add_chain(table="filter", name=self.name)

        input_jump_found, forward_jump_found = False, False
        for obj in kernel_ruleset["nftables"]:
            if rule := obj.get("rule"):
                if input_chain and rule["chain"] == input_chain and rule.get("comment") == self.comment:
                    input_jump_found = True
                if forward_chain and rule["chain"] == forward_chain and rule.get("comment") == self.comment:
                    forward_jump_found = True

        if input_chain and not input_jump_found:
            self.insert_mail_rule(input_chain)

        if forward_chain and not forward_jump_found:
            self.insert_mail_rule(forward_chain)

    def insert_mail_rule(self, chain: str):
        expr = [
            {
                "counter": {
                    "family": self.family,
                    "table": "filter",
                    "packets": 0,
                    "bytes": 0,
                },
            },
            {
                "jump": {
                    "target": self.name,
                },
            },
        ]

        self.insert_rule("filter", chain, expr, comment=self.comment)

    def repair_chain_order(self):
        """Move the jumps to the mail chain back to the top, return whether the mail chain had to be created."""
        if not self.enabled:
            return False

        created = not self.get_chain_handle("filter", self.name)
        if created:
            logger.critical("Chain %(name)s is missing in %(family)s, creating it", {
                "name": self.name,
                "family": self.family,
            })
            self.add_chain(table="filter", name=self.name)

        for chain in ["input", "forward"]:
            position = self.check(chain)
            if position in (None, 0):
                continue

            chain_name = self.chains["filter"][chain]
            logger.critical("Target is in position %(position)s in the %(family)s %(chain)s chain, moving it to the top", {
                "position": position,
                "family": self.family,
                "chain": chain,
            })
            for handle in self.get_rule_handles("filter", chain_name, self.comment):
                self.delete_rule("filter", chain_name, handle)
            self.insert_mail_rule(chain_name)

        return created

    def check(self, chain: str):
        chain_name = self.chains["filter"][chain]
        if not chain_name:
            return None

        kernel_ruleset = self.list_chain(table="filter", name=chain_name)
        position = 0
        for obj in kernel_ruleset["nftables"]:
            if "rule" not in obj:
                continue
            if obj["rule"].get("comment") == self.comment:
                return position
            position += 1

        return -1

    def create_isolation_rule(self, interface: str, dports: list):
        table = "filter"
        comment_filter_drop = "mail isolation"

        # Delete old isolation rules
        handles = self.get_rule_handles(table, self.name, comment_filter_drop)
        for handle in handles:
            self.delete_rule(table, self.name, handle)

        # Insert isolation rules
        expr = [
            {
                "match": {
                    "op": "!=",
                    "left": {"meta": {"key": "iifname"}},
                    "right": interface,
                },
            },
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "oifname"}},
                    "right": interface,
                },
            },
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                    "right": {"set": dports},
                }
            },
            {
                "counter": {"packets": 0, "bytes": 0},
            },
            {
                "drop": None,
            },
        ]
        self.insert_rule(table, self.name, expr, comment=comment_filter_drop)

    def clear(self):
        chain_handle = self.get_chain_handle("filter", self.name)
        if chain_handle:
            self.flush_chain(table="filter", name=self.name)

        for chain_base in [
            self.chains["filter"]["input"],
            self.chains["filter"]["forward"],
        ]:
            if not chain_base:
                continue

            for rule_handle in self.get_rule_handles("filter", chain_base, self.comment):
                self.delete_rule("filter", chain_base, rule_handle)

        if chain_handle:
            self.delete_chain("filter", self.name, chain_handle)

    def snat(self, snat_target: str, source_address: str):
        chain_name = self.chains["nat"]["postrouting"]

        # no postrouting chain, may occur if docker has ipv6 disabled.
        if not chain_name:
            return

        # Command: nft list chain <family> nat <chain_name>
        rule_position = 0
        rule_handle = None
        rule_found = False
        kernel_ruleset = self.list_chain(table="nat", name=chain_name)
        for obj in kernel_ruleset["nftables"]:
            if not obj.get("rule"):
                continue

            rule = obj["rule"]
            if rule.get("comment") != self.comment:
                rule_position += 1
                continue
            rule_found = True
            rule_handle = rule["handle"]
            break

        dest_net = ipaddress.ip_network(source_address, strict=False)
        target_net = ipaddress.ip_network(snat_target, strict=False)

        if rule_found:
            saddr_ip = rule["expr"][0]["match"]["right"]["prefix"]["addr"]
            saddr_len = int(rule["expr"][0]["match"]["right"]["prefix"]["len"])

            daddr_ip = rule["expr"][1]["match"]["right"]["prefix"]["addr"]
            daddr_len = int(rule["expr"][1]["match"]["right"]["prefix"]["len"])

            target_ip = rule["expr"][3]["snat"]["addr"]

            saddr_net = ipaddress.ip_network(f"{saddr_ip}/{saddr_len}", strict=False)
            daddr_net = ipaddress.ip_network(f"{daddr_ip}/{daddr_len}", strict=False)
            current_target_net = ipaddress.ip_network(target_ip, strict=False)

            if rule_position == 0:
                if not all([
                    dest_net == saddr_net,
                    dest_net == daddr_net,
                    target_net == current_target_net,
                ]):
                    # Position 0 , it is a mail rule , but it does not have the same parameters
                    self.delete_rule("nat", chain_name, rule_handle)
                    logger.info(
                        "Remove rule for source network %(saddr_net)s to SNAT target %(target_net)s from"
                        " %(family)s nat %(chain_name)s chain, rule does not match configured parameters",
                        {
                            "family": self.family,
                            "saddr_net": saddr_net,
                            "target_net": target_net,
                            "chain_name": chain_name,
                        },
                    )
            else:
                # Position > 0 and is mail rule
                self.delete_rule("nat", chain_name, rule_handle)
                logger.info(
                    "Remove rule for source network %(saddr_net)s to SNAT target %(target_net)s from %(family)s"
                    " nat %(chain_name)s chain, rule is at position %(rule_position)s",
                    {
                        "family": self.family,
                        "saddr_net": saddr_net,
                        "target_net": target_net,
                        "chain_name": chain_name,
                        "rule_position": rule_position,
                    },
                )

        else:
            expr = [
                {
                    "match": {
                        "op": "==",
                        "left": {
                            "payload": {
                                "protocol": self.family,
                                "field": "saddr",
                            },
                        },
                        "right": {
                            "prefix": {
                                "addr": str(dest_net.network_address),
                                "len": int(dest_net.prefixlen),
                            },
                        },
                    },
                },
                {
                    "match": {
                        "op": "!=",
                        "left": {
                            "payload": {
                                "protocol": self.family,
                                "field": "daddr",
                            },
                        },
                        "right": {
                            "prefix": {
                                "addr": str(dest_net.network_address),
                                "len": int(dest_net.prefixlen),
                            },
                        },
                    },
                },
                {
                    "snat": {
                        "addr": str(target_net.network_address),
                    },
                },
                {
                    "counter": {
                        "family": self.family,
                        "table": "nat",
                        "packets": 0,
                        "bytes": 0,
                    },
                },
            ]
            self.insert_rule("nat", chain_name, expr, comment=self.comment)
            logger.info(
                "Added %(family)s nat %(chain_name)s rule for source network %(dest_net)s to %(target_net)s",
                {
                    "family": self.family,
                    "chain_name": chain_name,
                    "dest_net": dest_net,
                    "target_net": target_net,
                },
            )

    def get_chain_handle(self, table: str, name: str):
        expected = {
            "family": self.family,
            "table": table,
            "name": name,
        }
        kernel_ruleset = self.list_chains()
        for obj in kernel_ruleset["nftables"]:
            if "chain" in obj and all(obj["chain"][k] == v for k, v in expected.items()):
                return obj["chain"]["handle"]

    def get_rule_handles(self, table: str, chain: str, comment: str):
        expected = {
            "family": self.family,
            "table": table,
            "chain": chain,
            "comment": comment,
        }
        kernel_ruleset = self.list_chain(table=table, name=chain)
        return [
            obj["rule"]["handle"]
            for obj in kernel_ruleset["nftables"]
            if "rule" in obj and all(obj["rule"].get(k) == v for k, v in expected.items())
        ]

    def ban(self, ipaddr: str):
        ipaddr_net = ipaddress.ip_network(ipaddr, strict=False)
        expr = [
            {
                "match": {
                    "op": "==",
                    "left": {
                        "payload": {
                            "protocol": self.family,
                            "field": "saddr",
                        },
                    },
                    "right": {
                        "prefix": {
                            "addr": str(ipaddr_net.network_address),
                            "len": int(ipaddr_net.prefixlen),
                        },
                    },
                },
            },
            {
                "counter": {
                    "family": self.family,
                    "table": "filter",
                    "packets": 0,
                    "bytes": 0,
                },
            },
            {"drop": "null"},
        ]

        self.insert_rule("filter", self.name, expr)
        return True

    def unban(self, ipaddr: str):
        kernel_ruleset = self.list_chain(table="filter", name=self.name)
        for obj in kernel_ruleset["nftables"]:
            if not obj.get("rule"):
                continue

            rule = obj["rule"]["expr"][0]["match"]
            if "payload" not in rule["left"]:
                continue
            left_opt = rule["left"]["payload"]
            if left_opt["protocol"] != self.family:
                continue
            if left_opt["field"] != "saddr":
                continue

            # ip currently banned
            rule_right = rule["right"]
            if isinstance(rule_right, dict):
                current_rule_ip = rule_right["prefix"]["addr"] + "/" + str(rule_right["prefix"]["len"])
            else:
                current_rule_ip = rule_right
            current_rule_net = ipaddress.ip_network(current_rule_ip)

            # ip to unban
            candidate_net = ipaddress.ip_network(ipaddr, strict=False)
            if current_rule_net == candidate_net:
                rule_handle = obj["rule"]["handle"]
                self.delete_rule("filter", self.name, rule_handle)
                return True

        return False

    def add_chain(self, **kwargs):
        return self.run_cmd({
            "add": {
                "chain": {
                    "family": self.family,
                    **kwargs,
                },
            },
        })

    def flush_chain(self, **kwargs):
        return self.run_cmd({
            "flush": {
                "chain": {
                    "family": self.family,
                    **kwargs,
                },
            },
        })

    def insert_rule(self, table: str, chain: str, expr, **kwargs):
        return self.run_cmd({
            "insert": {
                "rule": {
                    "family": self.family,
                    "table": table,
                    "chain": chain,
                    "expr": expr,
                    **kwargs,
                },
            },
        })

    def list_chain(self, **kwargs):
        return self.run_cmd({
            "list": {
                "chain": {
                    "family": self.family,
                    **kwargs,
                },
            },
        })

    def list_chains(self):
        return self.run_cmd({
            "list": {
                "chains": {
                    "family": self.family,
                },
            },
        })

    def list_table(self, **kwargs):
        return self.run_cmd({
            "list": {
                "table": {
                    "family": self.family,
                    **kwargs,
                },
            },
        })

    def delete_chain(self, table: str, name: str, handle: str):
        return self.run_cmd({
            "delete": {
                "chain": {
                    "family": self.family,
                    "table": table,
                    "name": name,
                    "handle": handle,
                },
            },
        })

    def delete_rule(self, table: str, chain: str, handle: str):
        return self.run_cmd({
            "delete": {
                "rule": {
                    "family": self.family,
                    "table": table,
                    "chain": chain,
                    "handle": handle,
                },
            },
        })

    def run_cmd(self, *obj):
        cmd = {"nftables": [{"metainfo": {"json_schema_version": 1}}, *obj]}
        logger.info("Running nft commands: %(obj)s", {"obj": obj})
        rc, output, error = self.nft.json_cmd(cmd)
        if rc != 0:
            logger.critical(
                "Nftables error for %(cmd)s: %(error)s",
                {
                    "cmd": cmd,
                    "error": error,
                },
            )
            raise NetfilterError(error)

        return output


@define
class Netfilter:

    store = field()
    ipv4_tables = field()
    ipv6_tables = field()
    bans = field(factory=dict)
    banned = field(factory=dict)
    blacklist = field(factory=set)
    whitelist = field(factory=set)
    # Addresses or host names from NETFILTER_WHITELIST, never banned in addition to F2B_WHITELIST.
    static_whitelist = field(factory=set)
    lock = field(factory=asyncio.Lock)

    @classmethod
    def from_env(cls, env=os.environ):
        store = RedisStore.from_env(env)
        name = env.get("NETFILTER_CHAIN_NAME", "MAIL")
        comment = env.get("NETFILTER_CHAIN_COMMENT", "mail")
        ipv4_tables = NetfilterTables(name, comment, "ip").init_chains()
        ipv6_tables = NetfilterTables(name, comment, "ip6").init_chains()
        static_whitelist = set(env.get("NETFILTER_WHITELIST", "").replace(",", " ").split())
        return cls(store, ipv4_tables, ipv6_tables, static_whitelist=static_whitelist)

    @property
    def f2boptions(self):
        return {
            "ban_time": 1800,
            "max_ban_time": 10000,
            "ban_time_increment": True,
            "max_attempts": 10,
            "retry_window": 600,
            "netban_ipv4": 32,
            "netban_ipv6": 128,
            "banlist_id": str(uuid.uuid4()),
            "manage_external": 0,
        }

    def calc_net_ban_time(self, ban_counter):
        ban_time = self.f2boptions["ban_time"]
        max_ban_time = self.f2boptions["max_ban_time"]
        ban_time_increment = self.f2boptions["ban_time_increment"]
        net_ban_time = ban_time if not ban_time_increment else ban_time * 2**ban_counter
        net_ban_time = max([ban_time, min([net_ban_time, max_ban_time])])
        return net_ban_time

    def get_tables(self, net):
        if type(ipaddress.ip_network(net, strict=False)) is ipaddress.IPv4Network:
            return self.ipv4_tables
        return self.ipv6_tables

    def apply(self, net, unban=False):
        """Add or remove the firewall rule of a network, the caller holds the lock."""
        tables = self.get_tables(net)
        if self.f2boptions["manage_external"] == 1 or not tables.enabled:
            return False
        return tables.unban(net) if unban else tables.ban(net)

    def isolate(self):
        """Drop traffic to Redis that does not come from the mail network, the caller holds the lock."""
        if self.ipv4_tables.enabled:
            self.ipv4_tables.create_isolation_rule("br-taramail", [6379])

    async def ban(self, address):
        max_attempts = self.f2boptions["max_attempts"]
        retry_window = self.f2boptions["retry_window"]
        netban_ipv4 = f"/{self.f2boptions['netban_ipv4']}"
        netban_ipv6 = f"/{self.f2boptions['netban_ipv6']}"

        ip = get_ip(address)
        if not ip:
            return

        address = str(ip)
        self_network = ipaddress.ip_network(address)

        async with self.lock:
            whitelist = self.whitelist

        if whitelist:
            for wl_key in whitelist:
                wl_net = ipaddress.ip_network(wl_key, False)
                if wl_net.overlaps(self_network):
                    logger.info(
                        "Address %(network)s is whitelisted by rule %(rule)s",
                        {
                            "network": self_network,
                            "rule": wl_net,
                        },
                    )
                    return

        net = ipaddress.ip_network(
            (address + (netban_ipv4 if type(ip) is ipaddress.IPv4Address else netban_ipv6)), strict=False
        )
        net = str(net)
        if net in self.banned:
            # Log lines of connections from before the ban, or from behind a proxy.
            return

        if net not in self.bans:
            self.bans[net] = {"attempts": 0, "last_attempt": 0, "ban_counter": 0}

        current_attempt = time.time()
        if current_attempt - self.bans[net]["last_attempt"] > retry_window:
            self.bans[net]["attempts"] = 0

        self.bans[net]["attempts"] += 1
        self.bans[net]["last_attempt"] = current_attempt

        if self.bans[net]["attempts"] >= max_attempts:
            net_ban_time = self.calc_net_ban_time(self.bans[net]["ban_counter"])
            logger.critical(
                "Banning %(net)s for %(minutes)d minutes",
                {
                    "net": net,
                    "minutes": net_ban_time / 60,
                },
            )
            # Redis first, so a firewall rule never outlives its expiry.
            expires = round(current_attempt + net_ban_time)
            self.store.hset("F2B_ACTIVE_BANS", net, expires)
            self.banned[net] = expires
            async with self.lock:
                self.apply(net)
        else:
            logger.warning(
                "%(attempts)d more attempts in the next %(seconds)d seconds until %(net)s is banned",
                {
                    "attempts": max_attempts - self.bans[net]["attempts"],
                    "seconds": retry_window,
                    "net": net,
                },
            )

    async def unban(self, net):
        if net not in self.banned:
            logger.info("%(net)s is not banned, skipping unban and deleting from queue (if any)", {"net": net})
            self.store.hdel("F2B_QUEUE_UNBAN", net)
            return

        logger.info(
            "Unbanning %(net)s",
            {
                "net": net,
            },
        )
        async with self.lock:
            self.apply(net, unban=True)

        self.store.hdel("F2B_ACTIVE_BANS", net)
        self.store.hdel("F2B_QUEUE_UNBAN", net)
        del self.banned[net]
        counter = self.bans.setdefault(net, {"attempts": 0, "last_attempt": 0, "ban_counter": 0})
        counter["attempts"] = 0
        counter["ban_counter"] += 1

    async def restore(self):
        """Apply the unexpired bans of Redis again after a start, drop the expired ones."""
        now = time.time()
        for net, expires in list(self.store.hgetall("F2B_ACTIVE_BANS").items()):
            try:
                ipaddress.ip_network(net)
                expires = float(expires)
            except ValueError:
                expires = 0

            if expires <= now:
                self.store.hdel("F2B_ACTIVE_BANS", net)
                continue

            self.banned[net] = expires
            async with self.lock:
                self.apply(net)

        if self.banned:
            logger.info("Restored %(count)d active bans", {"count": len(self.banned)})

    async def perm_ban(self, net, unban=False):
        async with self.lock:
            changed = self.apply(net, unban=unban)

        if changed and unban:
            self.store.hdel("F2B_PERM_BANS", net)
            logger.critical(
                "Removed host/network %(net)s from blacklist",
                {
                    "net": net,
                },
            )
        elif changed:
            self.store.hset("F2B_PERM_BANS", net, round(time.time()))
            logger.critical(
                "Added host/network %(net)s to blacklist",
                {
                    "net": net,
                },
            )

    async def autopurge(self):
        queue_unban = self.store.hgetall("F2B_QUEUE_UNBAN")
        if queue_unban:
            for net in queue_unban:
                await self.unban(str(net))

        now = time.time()
        for net, expires in list(self.banned.items()):
            if expires <= now:
                await self.unban(net)

    async def chain_order(self):
        async with self.lock:
            for tables in [self.ipv4_tables, self.ipv6_tables]:
                if not tables.repair_chain_order():
                    continue

                # The mail chain was recreated empty: isolation and bans are gone.
                if tables is self.ipv4_tables:
                    self.isolate()
                for net in [*self.banned, *self.blacklist]:
                    if self.get_tables(net) is tables:
                        self.apply(net)

    async def update_blacklist(self):
        blacklist = set(self.store.hgetall("F2B_BLACKLIST"))
        new_blacklist = await resolve_addresses(blacklist)
        if new_blacklist != self.blacklist:
            addban = new_blacklist.difference(self.blacklist)
            delban = self.blacklist.difference(new_blacklist)
            self.blacklist = new_blacklist
            logger.info(
                "Blacklist was changed, it has %(num)s entries",
                {
                    "num": len(self.blacklist),
                },
            )
            for net in addban:
                await self.perm_ban(net=net)
            for net in delban:
                await self.perm_ban(net=net, unban=True)

    async def update_whitelist(self):
        whitelist = set(self.store.hgetall("F2B_WHITELIST")) | self.static_whitelist
        new_whitelist = await resolve_addresses(whitelist)
        async with self.lock:
            if new_whitelist != self.whitelist:
                self.whitelist = new_whitelist
                logger.info(
                    "Whitelist was changed, it has %(num)s entries",
                    {
                        "num": len(self.whitelist),
                    },
                )

        # Bans restored at start, or from before an address was whitelisted.
        networks = [ipaddress.ip_network(net, False) for net in new_whitelist]
        for net in list(self.banned):
            if any(network.overlaps(ipaddress.ip_network(net)) for network in networks):
                await self.unban(net)

    async def clear(self):
        """Remove the firewall rules, the active bans stay in Redis and are restored on the next start."""
        logger.info("Clearing all firewall rules")
        async with self.lock:
            self.ipv4_tables.clear()
            self.ipv6_tables.clear()
            try:
                self.store.delete("F2B_PERM_BANS")
            except Exception:
                logger.exception("Error clearing store key F2B_PERM_BANS")


def parse_timestamp(timestamp):
    """Return the nanoseconds since the epoch of a Docker RFC 3339 timestamp, e.g. 2026-11-30T12:00:00.5Z."""
    date, _, fraction = timestamp.removesuffix("Z").partition(".")
    seconds = calendar.timegm(time.strptime(date, "%Y-%m-%dT%H:%M:%S"))
    return seconds * 10**9 + int(fraction.ljust(9, "0")[:9])


@define
class ContainerLogs:
    """Follow the log lines of a compose service, across container restarts and recreations."""

    docker = field()
    project = field()
    service = field()
    # Lines logged at or before this time in nanoseconds are skipped, so a restart does not replay them.
    since = field(factory=time.time_ns)
    retry_delay = field(default=1.0)

    async def get_container(self):
        filters = json.dumps({
            "label": [
                f"com.docker.compose.project={self.project}",
                f"com.docker.compose.service={self.service}",
            ],
            "status": ["running"],
        })
        # shortcut: follows one container per service, follow all of them if a service is ever scaled.
        containers = await self.docker.containers.list(filters=filters)
        return containers[0] if containers else None

    async def lines(self):
        """Yield new lines forever, waiting for a running container when there is none."""
        missing = False
        while True:
            try:
                if container := await self.get_container():
                    missing = False
                    async for line in self.follow(container):
                        yield line
                elif not missing:
                    # Warn once, a wrong project name would otherwise stop the bans silently.
                    missing = True
                    logger.warning(
                        "No running %(service)s container in project %(project)s, waiting",
                        {"service": self.service, "project": self.project},
                    )
            except (aiodocker.DockerError, aiohttp.ClientError):
                logger.exception("Error following the %(service)s logs", {"service": self.service})
            await asyncio.sleep(self.retry_delay)

    async def follow(self, container):
        """Yield the lines of a container until it stops."""
        since = f"{self.since // 10**9}.{self.since % 10**9:09d}"
        chunks = container.log(stdout=True, stderr=True, follow=True, timestamps=True, since=since)
        buffer = ""
        async for chunk in chunks:
            # Chunks are not lines with a tty, nor when a line is too long.
            *lines, buffer = (buffer + chunk).split("\n")
            for line in lines:
                timestamp, _, message = line.partition(" ")
                if (nanoseconds := parse_timestamp(timestamp)) > self.since:
                    self.since = nanoseconds
                    yield message.removesuffix("\r")


@define
class NetfilterService:

    netfilter = field()
    queue = field()
    logs = field(factory=list)
    stop_event = field(factory=asyncio.Event)
    exit_code = field(default=0)
    clear_before_exit = field(default=False)

    @classmethod
    def from_env(cls, netfilter: Netfilter, env=os.environ):
        queue = RedisQueue.from_env(env)
        docker = aiodocker.Docker()
        project = env.get("COMPOSE_PROJECT_NAME", "taramail")
        logs = [ContainerLogs(docker, project, service) for service in ["dovecot", "nginx", "postfix"]]
        return cls(netfilter, queue, logs)

    @property
    def f2bregex(self):
        """Rules by source, the Redis F2B_CHANNEL or the compose service whose container logs the line.

        Anchored to the line start so text that clients control (login names) cannot plant an address.
        Where client text comes first, the greedy match takes the last address, the one the server added.
        """
        return {
            "F2B_CHANNEL": {
                1: r"^mail UI: Invalid password for .+ by ([0-9a-f\.:]+)$",
                2: r"^Rspamd UI: Invalid password by ([0-9a-f\.:]+)$",
            },
            "postfix": {
                3: (
                    POSTFIX_PREFIX + r"warning: [^\[\]\s]*\[([0-9a-f\.:]+)\]: SASL \S+ authentication failed:"
                    r" (?!Connection lost to authentication server)"
                ),
                4: POSTFIX_PREFIX + r"warning: non-SMTP command from [^\[\]\s]*\[([0-9a-f\.:]+)\]:.+",
                5: POSTFIX_PREFIX + r"NOQUEUE: reject: RCPT from \[([0-9a-f\.:]+)].+Protocol error.+",
            },
            "dovecot": {
                6: (
                    DOVECOT_PREFIX + r"[\w-]+-login: Info: Login aborted: .+"
                    r" \(auth failed, \d+ attempts in \d+ secs\) \(auth_failed\):"
                    r" user=<.*>, method=[^,]+, rip=([0-9a-f\.:]+), lip=[0-9a-f\.:]+,"
                ),
            },
            # SOGo logs login names raw, a newline in one forges a whole line: nginx logs the failure instead.
            "nginx": {
                7: r"^SOGo login failed from ([0-9a-f\.:]+)$",
            },
        }

    def match(self, message, source):
        """Return the rule id and the address of the first source rule that matches the message, None otherwise."""
        message = re.sub(r"[\x00-\x1f\x7f]", "_", message)
        for rule_id, rule_regex in self.f2bregex[source].items():
            if result := re.search(rule_regex, message):
                return rule_id, result.group(1)
        return None

    async def handle(self, message, source):
        if (match := self.match(message, source)) and get_ip(match[1]):
            rule_id, addr = match
            logger.warning(
                "%(addr)s matched rule id %(rule_id)s (%(data)s)",
                {
                    "addr": addr,
                    "rule_id": rule_id,
                    "data": message,
                },
            )
            await self.netfilter.ban(addr)

    async def watch(self):
        logger.info("Watching Redis channel F2B_CHANNEL")
        await self.queue.subscribe("F2B_CHANNEL")

        while not self.stop_event.is_set():
            try:
                while True:
                    if message := await self.queue.receive(timeout=60):
                        await self.handle(message, "F2B_CHANNEL")

                    if self.stop_event.is_set():
                        break
            except Exception:
                logger.exception("Watch error")
                self.stop_event.set()
                self.exit_code = 2

    async def watch_logs(self, logs):
        logger.info("Watching the %(service)s container logs", {"service": logs.service})
        try:
            async for line in logs.lines():
                await self.handle(line, logs.service)
        except Exception:
            logger.exception("Watch error")
            self.stop_event.set()
            self.exit_code = 2

    async def chain_order(self):
        while not self.stop_event.is_set():
            await asyncio.sleep(10)
            try:
                await self.netfilter.chain_order()
            except NetfilterError:
                logger.exception("Chain order repair failed, retrying")

    async def snat4(self, snat_target, delay=10):
        while not self.stop_event.is_set():
            await asyncio.sleep(delay)
            async with self.netfilter.lock:
                self.netfilter.ipv4_tables.snat(snat_target, os.getenv("IPV4_NETWORK", "172.22.1") + ".0/24")

    async def snat6(self, snat_target, delay=10):
        while not self.stop_event.is_set():
            await asyncio.sleep(delay)
            async with self.netfilter.lock:
                self.netfilter.ipv6_tables.snat(snat_target, os.getenv("IPV6_NETWORK", "fd4d:6169:6c63:6f77::/64"))

    async def autopurge(self, delay=10):
        while not self.stop_event.is_set():
            await asyncio.sleep(delay)
            await self.netfilter.autopurge()

    async def whitelist(self, delay=60.0):
        while not self.stop_event.is_set():
            start_time = time.time()
            await self.netfilter.update_whitelist()
            await asyncio.sleep(delay - ((time.time() - start_time) % delay))

    async def blacklist(self, delay=60.0):
        while not self.stop_event.is_set():
            start_time = time.time()
            await self.netfilter.update_blacklist()
            await asyncio.sleep(delay - ((time.time() - start_time) % delay))

    def handle_sigterm(self):
        self.clear_before_exit = True
        self.stop_event.set()

    async def before_exit(self):
        if self.clear_before_exit:
            await self.netfilter.clear()
        await self.queue.unsubscribe("F2B_CHANNEL")


def main(argv=None):  # pragma: no cover
    sys.exit(asyncio.run(_main(argv)))


async def _main(argv=None):  # pragma: no cover
    parser = ArgumentParser()
    parser.add_argument(
        "--log-file",
        action=LoggerHandlerAction,
    )
    parser.add_argument(
        "--log-level",
        action=LoggerLevelAction,
    )
    args = parser.parse_args(argv)

    setup_logger(args.log_level, args.log_file)

    netfilter = Netfilter.from_env()
    await netfilter.clear()

    service = NetfilterService.from_env(netfilter)

    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, service.handle_sigterm)

    netfilter.ipv4_tables.insert_mail_chains()
    netfilter.ipv6_tables.insert_mail_chains()
    netfilter.isolate()
    await netfilter.restore()

    tasks = [
        asyncio.create_task(service.watch()),
        *[asyncio.create_task(service.watch_logs(logs)) for logs in service.logs],
        asyncio.create_task(service.autopurge()),
        asyncio.create_task(service.chain_order()),
        asyncio.create_task(service.blacklist()),
        asyncio.create_task(service.whitelist()),
    ]

    if snat4_ip := os.getenv("SNAT_TO_SOURCE"):
        snat4_ipo = ipaddress.ip_address(snat4_ip)
        if type(snat4_ipo) is ipaddress.IPv4Address:
            tasks.append(asyncio.create_task(service.snat4(snat4_ip)))

    if snat6_ip := os.getenv("SNAT6_TO_SOURCE"):
        snat6_ipo = ipaddress.ip_address(snat6_ip)
        if type(snat6_ipo) is ipaddress.IPv6Address:
            tasks.append(asyncio.create_task(service.snat6(snat6_ip)))

    try:
        await service.stop_event.wait()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await service.before_exit()

    return service.exit_code
