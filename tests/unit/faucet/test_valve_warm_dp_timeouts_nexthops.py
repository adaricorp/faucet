#!/usr/bin/env python3

"""Unit tests run as PYTHONPATH=../../.. python3 ./test_valve_warm_dp_timeouts_nexthops.py."""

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
import unittest

from tests.unit.faucet.test_warm_vlan_ports import ValveWarmVLANPortsTestBase


class ValveWarmDPTimeoutsNextHopsTestCase(ValveWarmVLANPortsTestBase):
    """Test the next hops a warm start that changes the DP's timeout expires."""

    def port_expired_gws(self):
        """Return the next hops each VLAN notes as expired with a port."""
        valve = self.valves_manager.valves[self.DP_ID]
        return {
            (vlan.vid, port_no): gws
            for vlan in valve.dp.vlans.values()
            for by_port in vlan.dyn_port_expired_gws_by_ipv.values()
            for port_no, gws in by_port.items()
            if gws
        }

    def cached_nexthops(self):
        """Return how many next hops the route managers have cached."""
        valve = self.valves_manager.valves[self.DP_ID]
        # pylint: disable=protected-access
        return sum(
            len(route_manager._vlan_nexthop_cache(vlan))
            for route_manager in valve._route_manager_by_ipv.values()
            for vlan in valve.dp.vlans.values()
        )

    def test_up_ports_keep_no_expired_nexthops(self):
        """Test the warm start notes no next hop as expired with a port
        that stays up.

        It expires the next hops of every port it adds again. A note of
        one is for when its port comes back up, and these ports never went
        down, so a note would stay until their next link up, which would
        request the next hop again.
        """
        self.assertTrue(self.cached_nexthops())
        self.assertEqual({}, self.port_expired_gws())
        config = copy.deepcopy(self.config)
        config["dps"]["s1"]["timeout"] = 3000
        self.warm_start(config)
        self.assertFalse(self.cached_nexthops())
        self.assertEqual({}, self.port_expired_gws())


if __name__ == "__main__":
    unittest.main()  # pytype: disable=module-attr
