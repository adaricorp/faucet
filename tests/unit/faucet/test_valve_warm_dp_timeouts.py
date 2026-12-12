#!/usr/bin/env python3

"""Unit tests for warm starts that change the datapath's timeouts."""

# Copyright (C) 2015 Research and Innovation Advanced Network New Zealand Ltd.
# Copyright (C) 2015--2019 The Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import unittest

from clib.valve_test_lib import DP1_CONFIG, ValveTestBases


class ValveWarmDPTimeoutsDisabledPortTestCase(ValveTestBases.ValveTestNetwork):
    """Test a warm start that changes the DP's timeout leaves a disabled port off."""

    CONFIG = """
dps:
    s1:
%s
        timeout: %u
        interfaces:
            p1:
                number: 1
                native_vlan: 0x100
            p2:
                number: 2
                native_vlan: 0x100
            p3:
                number: 3
                native_vlan: 0x100
                enabled: false
"""

    def setUp(self):
        """Set up a DP with every port up, p3 among them though disabled."""
        self.setup_valves(self.CONFIG % (DP1_CONFIG, 300))

    def outputs(self, port):
        """Return the ports a broadcast in on port is output to."""
        return self.network.tables[self.DP_ID].get_port_outputs(
            {
                "in_port": port,
                "vlan_vid": 0,
                "eth_src": "0e:00:00:00:01:%02x" % port,
                "eth_dst": "ff:ff:ff:ff:ff:ff",
                "eth_type": 0x0806,
            }
        )

    def test_disabled_port_stays_off(self):
        """Test the warm start adds no flows for a disabled port that is up.

        It adds again the switching flows of every unchanged port that is
        up, and a disabled port gets none, as when it is added.
        """
        self.assertFalse(self.outputs(3))
        self.assertTrue(self.outputs(1))
        self.update_config(self.CONFIG % (DP1_CONFIG, 3000), reload_type="warm")
        self.assertFalse(self.outputs(3))
        self.assertTrue(self.outputs(1))


if __name__ == "__main__":
    unittest.main()  # pytype: disable=module-attr
