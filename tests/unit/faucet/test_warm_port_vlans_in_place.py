#!/usr/bin/env python3

"""Unit tests run as PYTHONPATH=../../.. python3 ./test_warm_port_vlans_in_place.py."""

# Copyright (C) 2015 Research and Innovation Advanced Network New Zealand Ltd.
# Copyright (C) 2015--2019 The Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import copy
import re
import unittest

from os_ken.lib.packet import slow
from os_ken.ofproto import ofproto_v1_3 as ofp

from clib.fakeoftable import CONTROLLER_PORT
from clib.valve_test_lib import FAUCET_MAC
from faucet import config_parser_util
from faucet import valve_of

from tests.unit.faucet.test_warm_vlan_ports import ValveWarmVLANPortsTestBase


class ValveWarmPortVLANsInPlaceTestBase(ValveWarmVLANPortsTestBase):
    """Warm start a change to the VLANs of a port, changing the port in place.

    A port that changes only in the VLANs it carries keeps its learned hosts,
    and its flows, on each VLAN it carries as it did.
    """

    def warm_start(self, config):
        """Warm start config, and return every flowmod it sent."""
        self.config = config
        ofmsgs = self.update_config(
            config_parser_util.yaml_dump(config), reload_type="warm"
        )[self.DP_ID]
        return [ofmsg for ofmsg in ofmsgs if valve_of.is_flowmod(ofmsg)]

    def cached_hosts(self):
        """Return the hosts of HOSTS learned on their port of the new config."""
        dp = self.valves_manager.valves[self.DP_ID].dp
        cached = set()
        for (port, vid), (mac, _) in self.HOSTS.items():
            if vid not in dp.vlans or port not in dp.ports:
                continue
            entry = dp.vlans[vid].cached_host(mac)
            if entry is not None and entry.port == dp.ports[port]:
                cached.add((port, vid))
        return cached

    def hosts_but(self, *gone):
        """Return the keys of HOSTS but those in gone."""
        return {key for key in self.HOSTS if key not in gone}

    @staticmethod
    def flowmod_vid(ofmsg):
        """Return the VID a flowmod matches (0 for untagged), or None."""
        vid = ofmsg.match.get("vlan_vid", None)
        if vid is None:
            return None
        if isinstance(vid, tuple):
            vid = vid[0]
        return vid & ~ofp.OFPVID_PRESENT

    def assert_vlans_untouched(self, flowmods, port, vids):
        """Assert flowmods add or delete no flow on vids, and none of port's
        flows on every VLAN at once."""
        self.assertFalse(
            [ofmsg for ofmsg in flowmods if self.flowmod_vid(ofmsg) in vids]
        )
        self.assertFalse(
            [
                ofmsg
                for ofmsg in flowmods
                if self.flowmod_vid(ofmsg) is None
                and port in (ofmsg.match.get("in_port", None), ofmsg.out_port)
            ]
        )

    def assert_port_deleted(self, flowmods, port):
        """Assert flowmods delete port's flows on every VLAN at once, as when
        the port is deleted and added again."""
        self.assertTrue(
            [
                ofmsg
                for ofmsg in flowmods
                if valve_of.is_flowdel(ofmsg)
                and self.flowmod_vid(ofmsg) is None
                and ofmsg.match.get("in_port", None) == port
            ]
        )

    def assert_routes_via_cached_nexthops(self):
        """Assert every route on the switch sends to a next hop still cached."""
        valve = self.valves_manager.valves[self.DP_ID]
        cached = set()
        # pylint: disable=protected-access
        for route_manager in valve._route_manager_by_ipv.values():
            for vlan in valve.dp.vlans.values():
                for ip_gw in route_manager._vlan_nexthop_cache(vlan):
                    eth_dst = route_manager._cached_nexthop_eth_dst(vlan, ip_gw)
                    if eth_dst is not None:
                        cached.add(str(eth_dst).lower())
        routed = {
            eth_dst.lower()
            for line in self.flows().splitlines()
            if "dec_nw_ttl" in line
            for eth_dst in re.findall(r"set_eth_dst ([0-9a-fA-F:]{17})", line)
        }
        self.assertLessEqual(routed, cached)

    def assert_forwarded(self, src, dst):
        """Assert a packet from one host of HOSTS to another on its VLAN goes
        to the other's port alone, and not to FAUCET to learn the sender."""
        (src_port, vid), (dst_port, _) = src, dst
        match = {
            "in_port": src_port,
            "eth_src": self.HOSTS[src][0],
            "eth_dst": self.HOSTS[dst][0],
            "eth_type": 0x800,
            "ipv4_src": self.HOSTS[src][1],
            "ipv4_dst": self.HOSTS[dst][1],
        }
        native_vlan = self.interfaces(self.config)[src_port].get("native_vlan")
        if native_vlan is None or self.config["vlans"][native_vlan]["vid"] != vid:
            match["vlan_vid"] = vid | ofp.OFPVID_PRESENT
        outputs = self.network.tables[self.DP_ID].get_port_outputs(match)
        self.assertEqual({dst_port}, set(outputs), msg=(src, dst))
        self.assertNotIn(CONTROLLER_PORT, outputs)

    def assert_kept_as_cold(self, kept):
        """Assert the switch's flows, with no host learned again, are those of
        a cold start that learned the hosts kept."""
        warm = self.flows()
        self.teardown_valves()
        self.network = None
        self.setup_valves(config_parser_util.yaml_dump(self.config))
        self.learn({key: host for key, host in self.HOSTS.items() if key in kept})
        self.assertEqual(self.flows(), warm)


class ValveWarmPortVLANsInPlaceTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test a trunk whose VLANs change keeps its hosts on the VLANs it keeps."""

    def test_trunk_gains_vlan(self):
        """Test a network added on a trunk keeps every host it had."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3])
        flowmods = self.warm_start(config)
        self.assertEqual(set(self.HOSTS), self.cached_hosts())
        self.assert_vlans_untouched(flowmods, 3, {0x300, 0x400})
        self.assert_forwarded((4, 0x300), (3, 0x300))
        self.assert_forwarded((3, 0x400), (4, 0x400))
        self.assert_kept_as_cold(set(self.HOSTS))

    def test_trunks_gain_vlan(self):
        """Test a network added on every trunk keeps every host they had."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3, 4])
        flowmods = self.warm_start(config)
        self.assertEqual(set(self.HOSTS), self.cached_hosts())
        for port in (3, 4):
            self.assert_vlans_untouched(flowmods, port, {0x300, 0x400})
        self.assert_forwarded((3, 0x300), (5, 0x300))
        self.assert_kept_as_cold(set(self.HOSTS))

    def test_trunk_gains_vlan_and_acl(self):
        """Test a trunk gaining a VLAN and a port ACL keeps its hosts."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3])
        self.interfaces(config)[3]["acls_in"] = ["allow-ipv4"]
        self.warm_start(config)
        self.assertEqual(set(self.HOSTS), self.cached_hosts())
        self.assert_forwarded((4, 0x400), (3, 0x400))
        self.assert_kept_as_cold(set(self.HOSTS))

    def test_trunk_gains_vlan_and_mirror(self):
        """Test a trunk gaining a VLAN as another port starts mirroring it is
        deleted and added again, so that all its VLANs mirror."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3])
        self.interfaces(config)[7] = {"mirror": [3], "output_only": True}
        self.warm_start(config)
        self.assertEqual(self.hosts_but((3, 0x300), (3, 0x400)), self.cached_hosts())
        self.assert_relearned_as_cold()

    def test_trunk_loses_vlan(self):
        """Test a trunk losing a VLAN expires only its hosts on that VLAN."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[4]["tagged_vlans"] = ["clients1"]
        flowmods = self.warm_start(config)
        self.assertNotIn((4, 0x400), self.cached_hosts())
        self.assertIn((4, 0x300), self.cached_hosts())
        self.assert_vlans_untouched(flowmods, 4, {0x300})
        self.assert_forwarded((3, 0x300), (4, 0x300))
        self.assert_relearned_as_cold()

    def test_network_removed(self):
        """Test a network removed from every trunk expires only its hosts."""
        config = copy.deepcopy(self.config)
        del config["vlans"]["clients2"]
        for router in ("clients2-uplink", "clients2-servers"):
            del config["routers"][router]
        for port in (3, 4):
            self.interfaces(config)[port]["tagged_vlans"] = ["clients1"]
        flowmods = self.warm_start(config)
        kept = self.hosts_but((3, 0x400), (4, 0x400))
        self.assertEqual(kept, self.cached_hosts())
        for port in (3, 4):
            self.assert_vlans_untouched(flowmods, port, {0x300})
        self.assert_forwarded((4, 0x300), (3, 0x300))
        self.assert_kept_as_cold(kept)

    def test_trunk_retags_vlan(self):
        """Test a trunk carrying a VLAN untagged instead expires its hosts on
        that VLAN alone."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[3] = {
            "native_vlan": "clients1",
            "tagged_vlans": ["clients2"],
        }
        flowmods = self.warm_start(config)
        self.assertNotIn((3, 0x300), self.cached_hosts())
        self.assertIn((3, 0x400), self.cached_hosts())
        self.assert_vlans_untouched(flowmods, 3, {0x400})
        self.assert_forwarded((3, 0x400), (4, 0x400))
        self.assert_relearned_as_cold()

    def test_trunk_gains_and_loses_untagged_vlan(self):
        """Test a trunk gaining an untagged VLAN, and losing it again, keeps
        its hosts on its tagged VLANs."""
        for native_vlan in ("clients3", None):
            config = copy.deepcopy(self.config)
            if "clients3" not in config["vlans"]:
                self.add_clients3(config, [])
            interface = self.interfaces(config)[3]
            interface.pop("native_vlan", None)
            if native_vlan:
                interface["native_vlan"] = native_vlan
            flowmods = self.warm_start(config)
            self.assertIn((3, 0x300), self.cached_hosts())
            self.assertIn((3, 0x400), self.cached_hosts())
            self.assert_vlans_untouched(flowmods, 3, {0x300, 0x400})
            self.assert_forwarded((4, 0x400), (3, 0x400))
        self.assert_relearned_as_cold()

    def test_vlan_acl_change(self):
        """Test the ports of a VLAN gaining an ACL keep every host."""
        config = copy.deepcopy(self.config)
        config["vlans"]["clients1"]["acls_in"] = ["allow-ipv4"]
        self.warm_start(config)
        self.assertEqual(set(self.HOSTS), self.cached_hosts())
        self.assert_forwarded((3, 0x300), (4, 0x300))
        self.assert_kept_as_cold(set(self.HOSTS))

    def test_vlan_own_change(self):
        """Test the trunks of a VLAN whose own config changes keep their hosts
        on their other VLANs."""
        config = copy.deepcopy(self.config)
        config["vlans"]["clients1"]["max_hosts"] = 100
        flowmods = self.warm_start(config)
        self.assertEqual(
            {key for key in self.HOSTS if key[1] != 0x300}, self.cached_hosts()
        )
        for port in (3, 4):
            self.assert_vlans_untouched(flowmods, port, {0x400})
        self.assert_forwarded((3, 0x400), (4, 0x400))
        self.assert_relearned_as_cold()

    def test_vlan_vid_change(self):
        """Test a VLAN whose VID changes, its routers listing it by name, gets
        the connected subnets of the VLANs it routes with on its new VID, as
        its trunks keep their hosts on their other VLANs."""
        config = copy.deepcopy(self.config)
        config["vlans"]["clients1"]["vid"] = 0x500
        flowmods = self.warm_start(config)
        kept = {key for key in self.HOSTS if key[1] != 0x300}
        self.assertEqual(kept, self.cached_hosts())
        for port in (3, 4):
            self.assert_vlans_untouched(flowmods, port, {0x400})
        self.assert_kept_as_cold(kept)

    def test_trunk_own_change(self):
        """Test a trunk whose own config changes otherwise expires its hosts."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[3]["max_hosts"] = 100
        self.warm_start(config)
        self.assertEqual(self.hosts_but((3, 0x300), (3, 0x400)), self.cached_hosts())
        self.assert_relearned_as_cold()

    def test_trunk_gains_vlan_as_learn_timeout_changes(self):
        """Test a trunk gaining a VLAN as the DP's learn timeout changes keeps
        no host whose flows were made with the old timeout, and routes through
        no next hop the reload expires, whether the DP warm or cold starts."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3])
        config["dps"]["s1"]["timeout"] = 3000
        self.config = config
        self.update_config(config_parser_util.yaml_dump(config), reload_type=None)
        self.assertFalse({(3, 0x300), (3, 0x400)} & self.cached_hosts())
        self.assert_routes_via_cached_nexthops()
        self.assert_relearned_as_cold()

    def parse_dp(self, config):
        """Return the DP config parses to, without applying it."""
        with open(self.config_file, "w", encoding="utf-8") as config_file:
            config_file.write(config_parser_util.yaml_dump(config))
        for new_dp in self.valves_manager.parse_configs(self.config_file):
            if new_dp.dp_id == self.DP_ID:
                return new_dp
        return None

    def test_learn_settings_change_changes_no_port_in_place(self):
        """Test no port changes in place as any of the DP's learn settings
        changes.

        The settings faucet derives from the timeout are set to what it
        derives, so that a change of the timeout alone changes no other.
        """
        pinned = copy.deepcopy(self.config)
        pinned["dps"]["s1"].update(
            {
                "cache_update_guard_time": 150,
                "learn_jitter": 51,
                "learn_ban_timeout": 51,
            }
        )
        self.update_config(config_parser_util.yaml_dump(pinned), reload_type=None)
        valve = self.valves_manager.valves[self.DP_ID]
        no_vlan_changes = (set(), set(), set())
        # pylint: disable=protected-access
        new_dp = self.parse_dp(pinned)
        self.assertIn(3, valve._port_vlans_changes(new_dp, {3}, no_vlan_changes))
        for key, value in (
            ("timeout", 3000),
            ("cache_update_guard_time", 100),
            ("learn_jitter", 20),
            ("idle_dst", False),
            ("use_idle_timeout", True),
            ("learn_ban_timeout", 30),
        ):
            with self.subTest(key=key):
                config = copy.deepcopy(pinned)
                config["dps"]["s1"][key] = value
                new_dp = self.parse_dp(config)
                self.assertFalse(
                    valve._port_vlans_changes(new_dp, {3}, no_vlan_changes)
                )


class ValveWarmPortVLANsInPlaceUntagMissTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test a trunk that counts untagged packets it drops changing its
    untagged VLAN."""

    def base_config(self):
        config = super().base_config()
        for port in (3, 4):
            self.interfaces(config)[port]["count_untag_vlan_miss"] = True
        return config

    def test_trunk_gains_and_loses_untagged_vlan(self):
        """Test the trunk's drop flow for untagged packets follows its
        untagged VLAN."""
        for native_vlan in ("clients3", None):
            config = copy.deepcopy(self.config)
            if "clients3" not in config["vlans"]:
                self.add_clients3(config, [])
            interface = self.interfaces(config)[3]
            interface.pop("native_vlan", None)
            if native_vlan:
                interface["native_vlan"] = native_vlan
            self.warm_start(config)
            self.assertIn((3, 0x400), self.cached_hosts())
            self.assert_relearned_as_cold()


class ValveWarmPortVLANsInPlaceEgressTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test a trunk's egress flows follow the VLANs it carries."""

    def base_config(self):
        config = super().base_config()
        config["dps"]["s1"]["egress_pipeline"] = True
        return config

    def test_trunk_gains_vlan(self):
        """Test a trunk gaining a VLAN gets an egress flow for it alone."""
        config = copy.deepcopy(self.config)
        self.add_clients3(config, [3])
        flowmods = self.warm_start(config)
        self.assert_vlans_untouched(flowmods, 3, {0x300, 0x400})
        self.assert_kept_as_cold(set(self.HOSTS))

    def test_trunk_loses_vlan(self):
        """Test a trunk losing a VLAN loses its egress flow for it alone."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[4]["tagged_vlans"] = ["clients1"]
        flowmods = self.warm_start(config)
        self.assert_vlans_untouched(flowmods, 4, {0x300})
        self.assert_relearned_as_cold()

    def test_trunk_retags_vlan(self):
        """Test a trunk carrying a VLAN untagged instead pops its tag."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[3] = {
            "native_vlan": "clients1",
            "tagged_vlans": ["clients2"],
        }
        self.warm_start(config)
        self.assert_relearned_as_cold()


class ValveWarmPortVLANsInPlaceARPResponderTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test the switch's ARP responder for a trunk whose untagged VLAN changes."""

    def base_config(self):
        config = super().base_config()
        config["dps"]["s1"]["arp_responder"] = True
        return config

    def test_trunk_gains_and_loses_untagged_vlan(self):
        """Test the trunk is answered untagged on its untagged VLAN alone."""
        for native_vlan in ("clients3", None):
            config = copy.deepcopy(self.config)
            if "clients3" not in config["vlans"]:
                self.add_clients3(config, [])
            interface = self.interfaces(config)[3]
            interface.pop("native_vlan", None)
            if native_vlan:
                interface["native_vlan"] = native_vlan
            self.warm_start(config)
            self.assertIn((3, 0x300), self.cached_hosts())
            self.assert_relearned_as_cold()


class ValveWarmPortVLANsLACPTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test an LACP port whose VLANs change is deleted and added again."""

    HOSTS = {
        **ValveWarmVLANPortsTestBase.HOSTS,
        (6, 0x300): ("00:00:00:06:03:00", "10.11.0.6"),
    }

    def base_config(self):
        config = super().base_config()
        self.interfaces(config)[6] = {"tagged_vlans": ["clients1"], "lacp": 1}
        return config

    def learn(self, hosts):
        """Bring up LACP on port 6 first, so that it forwards."""
        self.rcv_packet(
            6,
            0,
            {
                "actor_system": "0e:00:00:00:00:02",
                "partner_system": FAUCET_MAC,
                "eth_dst": slow.SLOW_PROTOCOL_MULTICAST,
                "eth_src": "0e:00:00:00:00:02",
                "actor_state_synchronization": 1,
            },
        )
        super().learn(hosts)

    def test_lacp_port_gains_vlan(self):
        """Test an LACP port gaining a VLAN is deleted and added again, as
        before."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[6]["tagged_vlans"] = ["clients1", "clients2"]
        flowmods = self.warm_start(config)
        self.assert_port_deleted(flowmods, 6)
        self.assertIn((3, 0x300), self.cached_hosts())


class ValveWarmPortVLANsStackTestCase(ValveWarmPortVLANsInPlaceTestBase):
    """Test a trunk of a stacked datapath is deleted and added again."""

    def base_config(self):
        config = super().base_config()
        config["dps"]["s1"]["stack"] = {"priority": 1}
        self.interfaces(config)[8] = {"stack": {"dp": "s2", "port": 1}}
        config["dps"]["s2"] = {
            "dp_id": 2,
            "hardware": "Open vSwitch",
            "interfaces": {
                1: {"stack": {"dp": "s1", "port": 8}},
                2: {"native_vlan": "clients1"},
            },
        }
        return config

    def test_trunk_loses_vlan(self):
        """Test a trunk losing a VLAN expires all its hosts, as before."""
        config = copy.deepcopy(self.config)
        self.interfaces(config)[4]["tagged_vlans"] = ["clients1"]
        flowmods = self.warm_start(config)
        self.assert_port_deleted(flowmods, 4)
        self.assertNotIn((4, 0x300), self.cached_hosts())
        self.assertIn((5, 0x300), self.cached_hosts())


if __name__ == "__main__":
    unittest.main()  # pytype: disable=module-attr
