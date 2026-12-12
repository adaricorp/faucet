"""Implementation of Valve learning layer 2/3 switch."""

# pylint: disable=too-many-lines

# Copyright (C) 2013 Nippon Telegraph and Telephone Corporation.
# Copyright (C) 2015 Brad Cowie, Christopher Lorier and Joe Stringer.
# Copyright (C) 2015 Research and Education Advanced Network New Zealand Ltd.
# Copyright (C) 2015--2019 The Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import ctypes
import difflib
import gc
import logging

from collections import defaultdict, deque

from faucet import tfm_pipeline
from faucet import valve_acl
from faucet import valve_of
from faucet import valve_packet
from faucet import valve_route
from faucet import valve_switch
from faucet import valve_table
from faucet import valve_util
from faucet import valve_pipeline
from faucet.valve_manager_base import ValveManagerBase
from faucet.valve_coprocessor import CoprocessorManager
from faucet.valve_lldp import ValveLLDPManager
from faucet.valve_outonly import OutputOnlyManager
from faucet.valve_stack import ValveStackManager


class PortVLANsChange:  # pylint: disable=too-few-public-methods
    """How a port that changes only in its VLANs is changed in place."""

    __slots__ = [
        "del_vlans",
        "add_vids",
        "untagged",
        "acls_changed",
        "retagged_vids",
    ]

    def __init__(self, del_vlans, add_vids, untagged, acls_changed, retagged_vids):
        # VLANs of the running config to delete the port's flows and hosts on.
        self.del_vlans = del_vlans
        # VIDs of the new config's VLANs to add the port's flows on.
        self.add_vids = add_vids
        # True if the port's untagged VLAN changes.
        self.untagged = untagged
        # True if the port's own ACLs change.
        self.acls_changed = acls_changed
        # VIDs the port carries in both configs, tagged in one and untagged
        # in the other.
        self.retagged_vids = retagged_vids


# TODO: has to be here to avoid eventlet monkey patch in faucet_dot1x.
class Dot1xManager(ValveManagerBase):
    """Dot1x protocol manager.
    Has to be here to avoid eventlet monkey patch in faucet_dot1x"""

    def __init__(self, dot1x, dp_id, dot1x_ports, nfv_sw_port):
        self.dot1x = dot1x
        self.dp_id = dp_id
        self.dot1x_ports = dot1x_ports
        self.nfv_sw_port = nfv_sw_port

    def del_port(self, port):
        ofmsgs = []
        if port.dot1x:
            ofmsgs.extend(self.dot1x.port_down(self.dp_id, port, self.nfv_sw_port))
        return ofmsgs

    def add_port(self, port):
        ofmsgs = []
        if port == self.nfv_sw_port:
            ofmsgs.extend(
                self.dot1x.nfv_sw_port_up(
                    self.dp_id, self.dot1x_ports(), self.nfv_sw_port
                )
            )
        elif port.dot1x:
            ofmsgs.extend(self.dot1x.port_up(self.dp_id, port, self.nfv_sw_port))
        return ofmsgs


class ValveLogger:
    """Logger for a Valve that adds DP ID."""

    def __init__(self, logger, dp_id, dp_name):
        self.logger = logger
        self.dp_id = dp_id
        self.dp_name = dp_name

    def _dpid_prefix(self, log_msg):
        """Add DP ID prefix to log message."""
        return " ".join((valve_util.dpid_log(self.dp_id), self.dp_name, log_msg))

    def debug(self, log_msg):
        """Log debug level message."""
        self.logger.debug(self._dpid_prefix(log_msg))

    def debug_enabled(self):
        """Return True if debug level messages are logged."""
        return self.logger.isEnabledFor(logging.DEBUG)

    def info(self, log_msg):
        """Log info level message."""
        self.logger.info(self._dpid_prefix(log_msg))

    def error(self, log_msg):
        """Log error level message."""
        self.logger.error(self._dpid_prefix(log_msg))

    def warning(self, log_msg):
        """Log warning level message."""
        self.logger.warning(self._dpid_prefix(log_msg))


class _SentBundle:
    """A bundle sent ahead of the one in flight, or left unread when its connection ended."""

    __slots__ = ["restart_type", "bundle_id", "ryu_dp", "open_xid", "commit_xid"]

    def __init__(
        self, restart_type, bundle_id, ryu_dp, open_xid, commit_xid
    ):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self.restart_type = restart_type
        self.bundle_id = bundle_id
        self.ryu_dp = ryu_dp
        self.open_xid = open_xid
        self.commit_xid = commit_xid


class Valve:
    """Generates the messages to configure a datapath as a l2 learning switch.

    Vendor specific implementations may require sending configuration flows.
    This can be achieved by inheriting from this class and overwriting the
    function switch_features."""

    __slots__ = [
        "_atomic_cold_start_failed",
        "_atomic_warm_start_failed",
        "_bundle_commit_xid",
        "_bundle_dp",
        "_bundle_id",
        "_bundle_next_send",
        "_bundle_open",
        "_bundle_open_xid",
        "_bundle_resend",
        "_bundles_ahead",
        "_bundles_unread",
        "_bundles_lost",
        "_connecting_dp",
        "_coprocessor_manager",
        "_dot1x_manager",
        "_last_advertise_sec",
        "_last_fast_advertise_sec",
        "_last_lldp_advertise_sec",
        "_last_packet_in_sec",
        "_packet_in_count_sec",
        "_port_desc_parts",
        "_port_highwater",
        "_route_manager_by_eth_type",
        "_route_manager_by_ipv",
        "_lldp_manager",
        "_managers",
        "_output_only_manager",
        "switch_manager",
        "stack_manager",
        "acl_manager",
        "dot1x",
        "dp",
        "logger",
        "logname",
        "metrics",
        "notifier",
        "stale_root",
        "ofchannel_logger",
        "pipeline",
        "recent_ofmsgs",
    ]

    DEC_TTL = True
    USE_BARRIERS = True
    STATIC_TABLE_IDS = False
    GROUPS = True
    # Cold start bundles lost in a row before a switch is cold started
    # without one, and likewise for warm starts.
    ATOMIC_COLD_START_MAX_LOST = 3
    ATOMIC_WARM_START_MAX_LOST = 3
    # After a bundle's commit, or an unbundled send of more flow messages
    # than this, faucet hands the memory it has freed back to the OS.
    TRIM_AFTER_FLOW_MSGS = 10000

    def __init__(self, dp, logname, metrics, notifier, dot1x):
        self.dot1x = dot1x
        self.dp = dp
        self.logname = logname
        self.metrics = metrics
        self.notifier = notifier
        self.ofchannel_logger = None
        self.logger = None
        self.recent_ofmsgs = deque(maxlen=32)
        self.stale_root = False
        # A switch that refused a bundle, or lost too many in a row, to a
        # disconnection or (a warm start's) to its bundle idle timeout, is
        # cold (or warm) started without one from then on, for the life of
        # this process.
        self._atomic_cold_start_failed = False
        self._atomic_warm_start_failed = False
        self._bundle_id = 0
        # The restart type ("cold" or "warm") of the next send_flows() to
        # bundle, if any.
        self._bundle_next_send = None
        # The restart type of the bundle sent, from sending it until the
        # switch answers its commit, or discards a warm start's bundle that
        # faucet sends again, or the connection it was sent on is gone.
        self._bundle_open = None
        # The connection (os_ken Datapath) the bundle in flight was sent on.
        self._bundle_dp = None
        # The xids of the bundle's open and commit, which the switch's
        # answers to them carry.
        self._bundle_open_xid = None
        self._bundle_commit_xid = None
        # A warm start's flow mods, to send again should the switch refuse
        # or discard its bundle, until faucet changes the switch's flows
        # again.
        self._bundle_resend = None
        # Bundles sent before the one in flight, on its connection, that the
        # switch has yet to answer, the oldest first. The switch reads each
        # one's commit before the next one's open, so commits them in turn.
        self._bundles_ahead = []
        # Bundles whose connection faucet itself ended after sending their
        # commit, until faucet reads the switch's answer to them, or that
        # connection's end. The switch may have committed them.
        self._bundles_unread = []
        self._bundles_lost = {"cold": 0, "warm": 0}
        # The connection (os_ken Datapath) that sent switch features, until
        # faucet cold starts it.
        self._connecting_dp = None
        self._packet_in_count_sec = None
        self._last_packet_in_sec = None
        self._last_advertise_sec = None
        self._last_fast_advertise_sec = None
        self._last_lldp_advertise_sec = None
        self._port_desc_parts = []
        self.dp_init()

    def _port_vlan_labels(self, port, vlan):
        return dict(self.dp.port_labels(port.number), vlan=vlan.vid)

    def _inc_var(self, var, labels=None, val=1):
        if labels is None:
            labels = self.dp.base_prom_labels()
        self.metrics.inc_var(var, labels, val)

    def _set_var(self, var, val, labels=None):
        if labels is None:
            labels = self.dp.base_prom_labels()
        metrics_var = getattr(self.metrics, var)
        metrics_var.labels(**labels).set(val)

    def _set_port_var(self, var, val, port):
        self._set_var(var, val, labels=self.dp.port_labels(port.number))

    def _inc_port_var(self, var, port, val=1):
        self._inc_var(var, labels=self.dp.port_labels(port.number), val=val)

    def _remove_var(self, var, labels=None):
        if labels is None:
            labels = self.dp.base_prom_labels()
        metrics_var = getattr(self.metrics, var)
        label_values = [
            labels[key] for key in metrics_var._labelnames
        ]  # pylint: disable=protected-access
        metrics_var.remove(*label_values)

    def _rehome_learned_hosts(self):
        """Point learned hosts and next hops at this config's ports.

        A VLAN shares its learned hosts and next hops with the previous
        config's VLAN (Conf.merge_dyn), and each holds its port: so the
        previous config's ports, and through them the rest of that config,
        stay alive until each host is learned again.
        """
        ports = self.dp.ports
        for vlan in self.dp.vlans.values():
            entries = list(vlan.dyn_host_cache.values())
            for neigh_cache in vlan.dyn_neigh_cache_by_ipv.values():
                entries.extend(neigh_cache.values())
            for entry in entries:
                port = entry.port
                if port is None:
                    continue
                new_port = ports.get(port.number, None)
                if new_port is not None and new_port is not port:
                    entry.port = new_port

    def close_logs(self):
        """Explicitly close any active loggers."""
        if self.logger is not None:
            valve_util.close_logger(self.logger.logger)
        valve_util.close_logger(self.ofchannel_logger)

    def _new_switch_manager(self):
        """Return a switch manager for the config, for the switch as it is."""
        switch_manager = valve_switch.valve_switch_factory(
            self.logger, self.dp, self.pipeline, self.stack_manager
        )
        old_switch_manager = getattr(self, "switch_manager", None)
        if old_switch_manager is not None:
            # The switch keeps the flood flows added for the previous config.
            switch_manager.flood_flow_ports = old_switch_manager.flood_flow_ports
        return switch_manager

    def dp_init(self, new_dp=None, valves=None):
        """Initialize datapath state at connection/re/config time."""
        if new_dp:
            self._del_extra_ip_metrics(new_dp)
            self._keep_extra_ip_states(new_dp)
            dps = None
            if valves:
                dps = [valve.dp for valve in valves]
            new_dp.clone_dyn_state(self.dp, dps)
            self.dp = new_dp
            self._rehome_learned_hosts()

        self.close_logs()
        self.logger = ValveLogger(
            logging.getLogger(self.logname + ".valve"), self.dp.dp_id, self.dp.name
        )
        self.ofchannel_logger = None
        self._packet_in_count_sec = 0
        self._last_packet_in_sec = 0
        self._last_advertise_sec = 0
        self._last_fast_advertise_sec = 0
        self._last_lldp_advertise_sec = 0
        self._route_manager_by_ipv = {}
        self._route_manager_by_eth_type = {}
        self._port_highwater = {}

        self.dp.reset_refs()
        for vlan_vid in self.dp.vlans.keys():
            self._port_highwater[vlan_vid] = {}
            for port_number in self.dp.ports.keys():
                self._port_highwater[vlan_vid][port_number] = 0

        self._output_only_manager = OutputOnlyManager(
            self.dp.tables["vlan"], self.dp.highest_priority
        )
        self._dot1x_manager = None
        if self.dp.dot1x and self.dp.dot1x_ports():
            nfv_sw_port = self.dp.ports[self.dp.dot1x["nfv_sw_port"]]
            self._dot1x_manager = Dot1xManager(
                self.dot1x, self.dp.dp_id, self.dp.dot1x_ports, nfv_sw_port
            )

        self.pipeline = valve_pipeline.ValvePipeline(self.dp)
        self.acl_manager = None
        if self.dp.has_acls:
            self.acl_manager = valve_acl.ValveAclManager(
                self.dp.tables.get("port_acl"),
                self.dp.tables.get("vlan_acl"),
                self.dp.tables.get("egress_acl"),
                self.pipeline,
                self.dp.meters,
                self.dp.dp_acls,
            )

        self.stack_manager = None
        if self.dp.stack:
            self.stack_manager = ValveStackManager(
                self.logger,
                self.dp,
                self.dp.stack,
                self.dp.tunnel_acls,
                self.acl_manager,
                self.dp.tables["eth_dst"],
            )

        self._lldp_manager = ValveLLDPManager(
            self.dp.tables["vlan"],
            self.dp.highest_priority,
            self.logger,
            self.notify,
            self._inc_var,
            self._set_var,
            self._set_port_var,
            self.stack_manager,
        )

        self.switch_manager = self._new_switch_manager()
        self._coprocessor_manager = None
        copro_table = self.dp.tables.get("copro", None)
        if copro_table:
            self._coprocessor_manager = CoprocessorManager(
                self.dp.ports,
                copro_table,
                self.dp.tables["vlan"],
                self.dp.tables["eth_src"],
                self.switch_manager.output_table,
                self.dp.low_priority,
                self.dp.high_priority,
            )
        for ipv, route_manager_class, neighbor_timeout in (
            (4, valve_route.ValveIPv4RouteManager, self.dp.arp_neighbor_timeout),
            (6, valve_route.ValveIPv6RouteManager, self.dp.nd_neighbor_timeout),
        ):
            fib_table_name = "ipv%u_fib" % ipv
            if fib_table_name not in self.dp.tables:
                continue
            fib_table = self.dp.tables[fib_table_name]
            proactive_learn = getattr(self.dp, "proactive_learn_v%u" % ipv)
            route_manager = route_manager_class(
                self.logger,
                self.notify,
                self.dp.global_vlan,
                neighbor_timeout,
                self.dp.max_hosts_per_resolve_cycle,
                self.dp.max_host_fib_retry_count,
                self.dp.max_resolve_backoff_time,
                proactive_learn,
                self.DEC_TTL,
                self.dp.multi_out,
                fib_table,
                self.dp.tables["vip"],
                self.pipeline,
                self.dp.routers,
                self.stack_manager,
                arp_responder=self.dp.arp_responder,
                inc_var=self._inc_var,
                set_var=self._set_var,
                remove_var=self._remove_var,
                prom_labels=self.dp.base_prom_labels(),
            )
            self._route_manager_by_ipv[route_manager.IPV] = route_manager
            for vlan in self.dp.vlans.values():
                if vlan.faucet_vips_by_ipv(route_manager.IPV):
                    route_manager.active = True
                    vips_str = list(
                        str(vip) for vip in vlan.faucet_vips_by_ipv(route_manager.IPV)
                    )
                    self.logger.info(
                        "IPv%u routing is active on %s with VIPs %s"
                        % (route_manager.IPV, vlan, vips_str)
                    )
            for eth_type in route_manager.CONTROL_ETH_TYPES:
                self._route_manager_by_eth_type[eth_type] = route_manager
        self._managers = tuple(
            manager
            for manager in (
                self.pipeline,
                self.switch_manager,
                self.acl_manager,
                self.stack_manager,
                self._lldp_manager,
                self._route_manager_by_ipv.get(4),
                self._route_manager_by_ipv.get(6),
                self._coprocessor_manager,
                self._output_only_manager,
                self._dot1x_manager,
            )
            if manager is not None
        )

    def notify(self, event_dict):
        """Send an event notification."""
        self.notifier.notify(self.dp.dp_id, self.dp.name, event_dict)

    def switch_features(self, msg):
        """Send configuration flows necessary for the switch implementation.

        Args:
            msg (OFPSwitchFeatures): msg sent from switch.

        Vendor specific configuration should be implemented here.
        """
        # A new connection: a bundle sent on an earlier one is gone with it.
        self._end_connection_bundle()
        self._connecting_dp = msg.datapath if msg is not None else None
        ofmsgs = [
            valve_of.faucet_config(),
            valve_of.faucet_async(
                packet_in=False, notify_flow_removed=False, port_status=False
            ),
            valve_of.desc_stats_request(),
        ]
        # With an atomic cold start, the switch keeps forwarding on its
        # flows until the cold start replaces them all at once.
        if not self._atomic_cold_start():
            ofmsgs.extend(self._delete_all_valve_flows())
        return ofmsgs

    def _atomic_cold_start(self):
        """Return True if a cold start replaces the flows in one bundle."""
        return self.dp.atomic_cold_start and not self._atomic_cold_start_failed

    def _atomic_warm_start(self):
        """Return True if a warm start changes the flows in one bundle."""
        return self.dp.atomic_warm_start and not self._atomic_warm_start_failed

    def _reset_atomic_start_status(self):
        self._set_var("dp_atomic_cold_start", int(self._atomic_cold_start()))
        self._set_var("dp_atomic_warm_start", int(self._atomic_warm_start()))

    def _disable_atomic_start(self, restart_type):
        """Cold or warm start without a bundle from now on."""
        if restart_type == "warm":
            self._atomic_warm_start_failed = True
        else:
            self._atomic_cold_start_failed = True
        self._reset_atomic_start_status()

    def awaiting_bundle(self):
        """Return True while the switch is yet to answer a start's bundle."""
        return self._bundle_open is not None

    def _end_bundle(self):
        """Forget the bundle in flight, and return its restart type."""
        restart_type = self._bundle_open
        self._bundle_open = None
        self._bundle_dp = None
        self._bundle_open_xid = None
        self._bundle_commit_xid = None
        self._bundle_resend = None
        return restart_type

    def _bundles_in_flight(self):
        """Forget every bundle in flight, and return them, the oldest first."""
        bundles = self._bundles_ahead
        self._bundles_ahead = []
        if self._bundle_open is not None:
            bundles.append(
                _SentBundle(
                    self._bundle_open,
                    self._bundle_id,
                    self._bundle_dp,
                    self._bundle_open_xid,
                    self._bundle_commit_xid,
                )
            )
        self._end_bundle()
        return bundles

    def _end_connection_bundle(self, closing=False):
        """Forget the cold or warm starts' bundles, as their connection has ended.

        Args:
            closing (bool): True if faucet itself is ending the connection.
        """
        self._bundle_next_send = None
        # faucet has handled what an earlier connection it ended received
        # before it ended, so an answer to a bundle on it is not coming.
        self._settle_unread_bundles()
        lost = []
        for bundle in self._bundles_in_flight():
            if closing and bundle.commit_xid is not None:
                # The switch may have committed the bundle, and its answer may
                # be waiting to be handled: the connection's messages received
                # before it ends still are, after this.
                self._bundles_unread.append(bundle)
                self.logger.info(
                    "ending the connection before reading the switch's answer "
                    "to the commit of the %s start's bundle %u"
                    % (bundle.restart_type, bundle.bundle_id)
                )
            else:
                lost.append(bundle)
        self._count_lost_bundles(lost)

    def _settle_unread_bundles(self):
        """Count unread bundles lost, though not toward those lost in a row."""
        # Whether the switch committed them is unknown, and faucet ending the
        # connection says nothing of the switch, so they neither count toward
        # the bundles lost in a row nor start their count again. The cold
        # start that follows replaces their flows either way.
        for bundle in self._bundles_unread:
            self.logger.warning(
                "faucet ended the connection before it read the switch's answer "
                "to the commit of the %s start's bundle %u, so it may or may not "
                "have been committed" % (bundle.restart_type, bundle.bundle_id)
            )
            self._inc_var("faucet_%s_start_bundles_lost" % bundle.restart_type)
            self._inc_var("faucet_%s_start_bundles_abandoned" % bundle.restart_type)
        self._bundles_unread = []

    @staticmethod
    def _answered_bundle(bundles, msg, timeout=False, same_dp=True):
        """Return the bundle of bundles whose commit (or with timeout, open) msg answers."""
        for bundle in bundles:
            xid = bundle.open_xid if timeout else bundle.commit_xid
            if (
                xid is not None
                and msg.xid == xid
                and (not same_dp or msg.datapath is bundle.ryu_dp)
            ):
                return bundle
        return None

    def _unread_bundle_error(self, msg):
        """Handle the switch's error answering an unread bundle, if it does.

        Returns:
            bool: True if msg answered an unread bundle.
        """
        bundle = None
        if valve_of.is_bundle_timeout(msg):
            bundle = self._answered_bundle(self._bundles_unread, msg, timeout=True)
        timed_out = bundle is not None
        if bundle is None:
            bundle = self._answered_bundle(self._bundles_unread, msg)
        if bundle is None:
            return False
        self._bundles_unread.remove(bundle)
        self._inc_var("of_errors")
        error = "OFError type %s code %s" % (
            msg.type,
            getattr(msg, "exp_type", msg.code),
        )
        if timed_out:
            # What it commits under the bundle's id is not the bundle.
            self.logger.error(
                "switch discarded the %s start's bundle %u before its commit "
                "(%s), on the connection faucet has since ended"
                % (bundle.restart_type, bundle.bundle_id, error)
            )
            self._count_lost_bundle(bundle.restart_type)
            return True
        self._inc_var("faucet_%s_start_bundles_refused" % bundle.restart_type)
        self._disable_atomic_start(bundle.restart_type)
        self.logger.error(
            "switch refused the %s start's bundle %u (%s), on the connection "
            "faucet has since ended" % (bundle.restart_type, bundle.bundle_id, error)
        )
        return True

    def _ahead_bundle_error(self, msg):
        """Handle the switch's error answering a bundle ahead, if it does.

        A bundle sent since changed the flows the bundle ahead was built to
        leave, so the switch has neither: faucet reconnects, to cold start.

        Returns:
            bool: True if msg answered a bundle ahead.
        """
        bundle = None
        if valve_of.is_bundle_timeout(msg):
            bundle = self._answered_bundle(self._bundles_ahead, msg, timeout=True)
        timed_out = bundle is not None
        if bundle is None:
            bundle = self._answered_bundle(self._bundles_ahead, msg, same_dp=False)
        if bundle is None:
            return False
        self._inc_var("of_errors")
        error = "OFError type %s code %s" % (
            msg.type,
            getattr(msg, "exp_type", msg.code),
        )
        if timed_out:
            # Lost when the connection ends; what the switch commits under
            # its id is not the bundle.
            bundle.open_xid = None
            bundle.commit_xid = None
            self.logger.error(
                "switch discarded the %s start's bundle %u before its commit "
                "(%s), and a later bundle changed the flows since: reconnecting "
                "to cold start" % (bundle.restart_type, bundle.bundle_id, error)
            )
            return True
        self._bundles_ahead.remove(bundle)
        self._inc_var("faucet_%s_start_bundles_refused" % bundle.restart_type)
        self._disable_atomic_start(bundle.restart_type)
        self.logger.error(
            "switch refused the %s start's bundle %u (%s), so it still has the "
            "flows from before it, which a later bundle changed: reconnecting to "
            "cold start" % (bundle.restart_type, bundle.bundle_id, error)
        )
        return True

    def _lose_bundle(self):
        """Count the bundles in flight lost, as the connection they went on has ended."""
        self._count_lost_bundles(self._bundles_in_flight())

    def _count_lost_bundles(self, bundles):
        """Count bundles lost with one connection, as one toward those in a row."""
        for bundle in bundles:
            # The switch discards a bundle it has not committed when the
            # connection goes, and forwards on its old flows meanwhile.
            self.logger.warning(
                "connection ended before the switch committed the %s start's "
                "bundle %u" % (bundle.restart_type, bundle.bundle_id)
            )
            self._inc_var("faucet_%s_start_bundles_lost" % bundle.restart_type)
        for restart_type in sorted({bundle.restart_type for bundle in bundles}):
            self._count_lost_bundle(restart_type, counted=True)

    def _count_lost_bundle(self, restart_type, counted=False):
        """Count a bundle the switch did not commit, toward those in a row."""
        self._bundles_lost[restart_type] += 1
        if not counted:
            self._inc_var("faucet_%s_start_bundles_lost" % restart_type)
        if restart_type == "warm":
            max_lost = self.ATOMIC_WARM_START_MAX_LOST
            verb = "change"
        else:
            max_lost = self.ATOMIC_COLD_START_MAX_LOST
            verb = "replace"
        if self._bundles_lost[restart_type] >= max_lost:
            self._disable_atomic_start(restart_type)
            self.logger.error(
                "%u %s start bundles in a row were not committed, so %s "
                "starts %s the flows without a bundle from now on"
                % (self._bundles_lost[restart_type], restart_type, restart_type, verb)
            )

    def ofchannel_log(self, ofmsgs):
        """Log OpenFlow messages in text format to debugging log."""
        if self.dp is None:
            return
        if self.dp.ofchannel_log is None:
            return
        if self.ofchannel_logger is None:
            self.ofchannel_logger = valve_util.get_logger(
                self.dp.ofchannel_log, self.dp.ofchannel_log, logging.DEBUG, 0
            )
        log_prefix = "%u %s" % (len(ofmsgs), valve_util.dpid_log(self.dp.dp_id))
        for i, ofmsg in enumerate(ofmsgs, start=1):
            self.ofchannel_logger.debug("%u/%s %s", i, log_prefix, ofmsg)

    def dot1x_event(self, event_dict):
        self.notify({"DOT1X": event_dict})

    def floods_to_root(self):
        """Return True if our dp floods (only) to root switch"""
        return self.switch_manager.floods_to_root(self.dp)

    def _delete_all_valve_flows(self):
        """Delete all flows from all FAUCET tables."""
        ofmsgs = [valve_table.wildcard_table.flowdel()]
        if self.dp.all_meters or self.dp.packetin_pps or self.dp.slowpath_pps:
            ofmsgs.append(valve_of.meterdel())
        if self.dp.group_table:
            ofmsgs.append(self.dp.groups.delete_all())
        return ofmsgs

    @staticmethod
    def _pipeline_flows():
        return []

    def _add_default_drop_flows(self):
        """Add default drop rules on all FAUCET tables."""
        ofmsgs = []
        for table in self.dp.tables.values():
            miss_table_name = table.table_config.miss_goto
            if miss_table_name:
                miss_table = self.dp.tables[miss_table_name]
                ofmsgs.append(
                    table.flowmod(
                        priority=self.dp.lowest_priority,
                        inst=(table.goto_miss(miss_table),),
                    )
                )
            else:
                ofmsgs.append(table.flowdrop(priority=self.dp.lowest_priority))
        return ofmsgs

    def _add_packetin_meter(self):
        """Add rate limiting of packetin in pps (not supported by many DPs)."""
        if self.dp.packetin_pps:
            return [valve_of.controller_pps_meteradd(pps=self.dp.packetin_pps)]
        return []

    def _add_slowpath_meter(self):
        """Add rate limiting of slowpath in pps (not supported by many DPs)."""
        if self.dp.slowpath_pps:
            return [valve_of.slowpath_pps_meteradd(pps=self.dp.slowpath_pps)]
        return []

    def _add_default_flows(self):
        """Configure datapath with necessary default tables and rules."""
        ofmsgs = []
        ofmsgs.extend(self._delete_all_valve_flows())
        ofmsgs.extend(self._add_packetin_meter())
        ofmsgs.extend(self._add_slowpath_meter())
        if self.dp.meters:
            for meter in self.dp.meters.values():
                ofmsgs.append(meter.entry_msg)
        ofmsgs.extend(self._add_default_drop_flows())
        return ofmsgs

    def add_vlan(self, vlan, cold_start=False):
        """Configure a VLAN."""
        self.logger.info("Configuring %s" % vlan)
        ofmsgs = []
        if vlan.reserved_internal_vlan:
            return ofmsgs
        for manager in self._managers:
            ofmsgs.extend(manager.add_vlan(vlan, cold_start))
        return ofmsgs

    def add_vlans(self, vlans, cold_start=False):
        ofmsgs = []
        for vlan in vlans:
            ofmsgs.extend(self.add_vlan(vlan, cold_start=cold_start))
        return ofmsgs

    def del_vlan(self, vlan, dp_vlan_refs, keep_routing=False):
        """Delete a configured VLAN.

        With keep_routing, the route managers keep the VLAN's flows and next
        hops, as a warm start adds the VLAN back with the same routing.
        """
        self.logger.info("Delete VLAN %s" % vlan)
        ofmsgs = []
        route_managers = self._route_manager_by_ipv.values()
        for manager in self._managers:
            if keep_routing and manager in route_managers:
                continue
            ofmsgs.extend(manager.del_vlan(vlan, dp_vlan_refs[manager]))
        expired_hosts = list(vlan.dyn_host_cache.values())
        for entry in expired_hosts:
            self._update_expired_host(entry, vlan)
        # On a warm start this is the previous config's VLAN. If only its
        # ports changed, the new config's VLAN shares its caches, so clear
        # them in place: the VLAN's hosts must be learned again, as their
        # flows have been deleted.
        vlan.clear_caches(keep_neighbours=keep_routing)
        return ofmsgs

    def del_vlans(self, vlans, dp_vlans, keep_routing_vids=frozenset()):
        ofmsgs = []
        # Gather what each manager reference counts against once, rather
        # than rescanning every VLAN on the DP for each VLAN deleted.
        dp_vlan_refs = {
            manager: manager.dp_vlan_refs(dp_vlans) for manager in self._managers
        }
        for vlan in vlans:
            ofmsgs.extend(
                self.del_vlan(
                    vlan, dp_vlan_refs, keep_routing=vlan.vid in keep_routing_vids
                )
            )
        return ofmsgs

    def _get_all_configured_port_nos(self):
        ports = set(self.dp.non_vlan_ports())
        for vlan in self.dp.vlans.values():
            ports.update(set(vlan.get_ports()))
        ports = {port.number for port in ports}
        return ports

    @staticmethod
    def _get_ports_status(discovered_up_port_nos, all_configured_port_nos):
        port_status = {
            port_no: (port_no in discovered_up_port_nos)
            for port_no in all_configured_port_nos
        }
        all_up_port_nos = {port_no for port_no, status in port_status.items() if status}
        return (port_status, all_up_port_nos)

    def _always_up_port_nos(self):
        """Return the configured ports treated as up whatever the switch reports."""
        return {
            port.number for port in self.dp.ports.values() if not port.opstatus_reconf
        }

    def _cold_start_ports_and_vlans(self, now, discovered_up_port_nos):
        """Add all configured and discovered ports and VLANs at cold start time."""
        discovered_up_port_nos = discovered_up_port_nos.union(
            self._always_up_port_nos()
        )

        # Record whether every configured port is up, even one that is not
        # added because it has no VLAN: a warm start that gives it a VLAN
        # adds it only if it is known to be up.
        port_status, all_up_port_nos = self._get_ports_status(
            discovered_up_port_nos, self.dp.ports.keys()
        )
        all_up_port_nos &= self._get_all_configured_port_nos()

        for port_no, status in port_status.items():
            self._set_port_status(port_no, status, now)
        self.notify({"PORTS_STATUS": port_status})

        ofmsgs = []
        ofmsgs.extend(self._add_default_flows())
        for manager in self._managers:
            ofmsgs.extend(manager.initialise_tables())
        ofmsgs.append(
            valve_of.faucet_async(
                packet_in=True,
                port_status=True,
                notify_flow_removed=self.dp.use_idle_timeout,
            )
        )
        ofmsgs.extend(
            self.ports_add(all_up_port_nos, cold_start=True, log_msg="configured")
        )
        ofmsgs.extend(self.add_vlans(self.dp.vlans.values(), cold_start=True))
        return ofmsgs

    def ofdescstats_handler(self, body):
        """Handle OF DP description."""
        labels = dict(
            self.dp.base_prom_labels(),
            mfr_desc=valve_util.utf8_decode(body.mfr_desc),
            hw_desc=valve_util.utf8_decode(body.hw_desc),
            sw_desc=valve_util.utf8_decode(body.sw_desc),
            serial_num=valve_util.utf8_decode(body.serial_num),
            dp_desc=valve_util.utf8_decode(body.dp_desc),
        )
        self._set_var("of_dp_desc_stats", self.dp.dp_id, labels=labels)

    def _set_port_status(self, port_no, port_status, now):
        """Set port operational status."""
        if port_status:
            self.dp.dyn_up_port_nos.add(port_no)
        else:
            self.dp.dyn_up_port_nos -= set([port_no])
        port = self.dp.ports.get(port_no, None)
        if port is None:
            return
        self._set_port_var("port_status", port_status, port)
        port.dyn_update_time = now

    _port_status_codes = {
        valve_of.ofp.OFPPR_ADD: "ADD",
        valve_of.ofp.OFPPR_DELETE: "DELETE",
        valve_of.ofp.OFPPR_MODIFY: "MODIFY",
    }

    @classmethod
    def _decode_port_status(cls, reason):
        """Humanize the port status reason code."""

        return cls._port_status_codes.get(reason, "UNKNOWN")

    def port_desc_stats_reply_handler(
        self, port_desc_stats, _other_valves, now, more=False
    ):
        """Return OpenFlow messages bringing port state in line with a port
        description reply, once all of it has arrived.

        Args:
            port_desc_stats (list): port descriptions in this reply, or in
                this part of one too large for a single message.
            _other_valves (list): other running Valves.
            now (float): current epoch time.
            more (bool): True if further parts of this reply follow.
        Returns:
            dict: OpenFlow messages by Valve.
        """
        # A reply split across messages describes a slice of the switch's
        # ports in each. A port missing from one slice is in another, so
        # the ports are judged only against the whole reply.
        self._port_desc_parts.extend(port_desc_stats)
        if more:
            return {}
        port_desc_stats = self._port_desc_parts
        self._port_desc_parts = []

        ofmsgs = []

        self.logger.info("port desc stats")

        # There are 4 cases to handle
        #
        # For the phys ports we have no config for
        #  if the phys state is different, fabricate MODIFY port
        # For the ports that we have config for
        #  if the state has not changed, skip
        #  otherwise if the phys port is present
        #    if the port was phys down, fabricate ADD port
        #    else fabricate MODIFY port to phys state
        #  else the phys port is not present
        #    if the port was phys up, fabricate DELETE port
        #

        def _fabricate(port_no, reason, status):
            self.logger.info(
                "Port %s fabricating %s status %s"
                % (port_no, Valve._decode_port_status(reason), status)
            )

            _ofmsgs_by_valve = self.port_status_handler(
                port_no,
                reason,
                0 if status else valve_of.ofp.OFPPS_LINK_DOWN,
                _other_valves,
                now,
            )
            if self in _ofmsgs_by_valve:
                ofmsgs.extend(_ofmsgs_by_valve[self])

        curr_dyn_port_nos = set(desc.port_no for desc in port_desc_stats)
        curr_dyn_port_nos -= set([valve_of.ofp.OFPP_LOCAL])

        prev_dyn_up_port_nos = set(self.dp.dyn_up_port_nos)
        curr_dyn_up_port_nos = set(
            desc.port_no
            for desc in port_desc_stats
            if valve_of.port_status_from_state(desc.state)
        )
        # A port configured to ignore its operational status is up from the
        # cold start on, and a reply saying otherwise must not take it down.
        curr_dyn_up_port_nos.update(self._always_up_port_nos())

        conf_port_nos = set(self.dp.ports.keys())

        no_conf_port_nos = curr_dyn_port_nos - conf_port_nos

        if conf_port_nos != curr_dyn_port_nos:
            self.logger.info(
                "delta in known ports: conf %s dyn %s"
                % (conf_port_nos, curr_dyn_port_nos)
            )
        if prev_dyn_up_port_nos != curr_dyn_up_port_nos:
            self.logger.info(
                "delta in up state: %s => %s"
                % (prev_dyn_up_port_nos, curr_dyn_up_port_nos)
            )

        # Ports we have no config for
        for port_no in no_conf_port_nos:
            prev_up = port_no in prev_dyn_up_port_nos
            curr_up = port_no in curr_dyn_up_port_nos
            if prev_up != curr_up:
                _fabricate(port_no, valve_of.ofp.OFPPR_MODIFY, curr_up)

        # Ports we have config for
        for port_no in conf_port_nos:
            prev_up = port_no in prev_dyn_up_port_nos
            curr_up = port_no in curr_dyn_up_port_nos

            # Skip ports that have not changed
            if prev_up == curr_up:
                continue

            if port_no in curr_dyn_port_nos:
                if not prev_up:
                    _fabricate(port_no, valve_of.ofp.OFPPR_ADD, True)
                else:
                    _fabricate(port_no, valve_of.ofp.OFPPR_MODIFY, curr_up)
            else:
                _fabricate(port_no, valve_of.ofp.OFPPR_DELETE, False)

        ofmsgs_by_valve = {self: ofmsgs}
        return ofmsgs_by_valve

    def port_status_handler(self, port_no, reason, state, _other_valves, now):
        """Return OpenFlow messages responding to port operational status change."""

        port_status = valve_of.port_status_from_state(state)
        self.notify(
            {
                "PORT_CHANGE": {
                    "port_no": port_no,
                    "reason": Valve._decode_port_status(reason),
                    "state": state,
                    "status": port_status,
                }
            }
        )
        self._set_port_status(port_no, port_status, now)

        # Until datapath_connect() cold starts the DP, adding every port that
        # is up, flows for one port can only be thrown away, and building
        # them for a port with many VLANs takes seconds.
        if not self.dp.dyn_running:
            return {}
        if not self.dp.port_no_valid(port_no):
            return {}
        port = self.dp.ports[port_no]
        if not port.opstatus_reconf:
            return {}
        if reason not in Valve._port_status_codes:
            self.logger.warning(
                "Unhandled port status %s/state %s for %s" % (reason, state, port)
            )
            return {}

        ofmsgs_by_valve = {self: []}
        new_port_status = reason == valve_of.ofp.OFPPR_ADD or (
            reason == valve_of.ofp.OFPPR_MODIFY and port_status
        )
        blocked_down_state = (state & valve_of.ofp.OFPPS_BLOCKED) or (
            state & valve_of.ofp.OFPPS_LINK_DOWN
        )
        live_state = state & valve_of.ofp.OFPPS_LIVE
        decoded_reason = Valve._decode_port_status(reason)
        state_description = "%s up status %s reason %s state %s" % (
            port,
            port_status,
            decoded_reason,
            state,
        )
        ofmsgs = []
        if new_port_status != port.dyn_phys_up:
            self.logger.info("status change: %s" % state_description)
            if new_port_status:
                ofmsgs = self.port_add(port_no)
            else:
                ofmsgs = self.port_delete(
                    port_no, keep_cache=True, other_valves=_other_valves
                )
        else:
            self.logger.info("status did not change: %s" % state_description)
            if new_port_status:
                if blocked_down_state:
                    self.logger.info(
                        "%s state down or blocked despite status up, setting to status down"
                        % port
                    )
                    ofmsgs = self.port_delete(
                        port_no, keep_cache=True, other_valves=_other_valves
                    )
                if not live_state:
                    self.logger.info(
                        "%s state OFPPS_LIVE reset, ignoring in expectation of port down"
                        % port
                    )
        ofmsgs_by_valve[self].extend(ofmsgs)
        return ofmsgs_by_valve

    def advertise(self, now, _other_values):
        """Called periodically to advertise services (eg. IPv6 RAs)."""
        if (
            not self.dp.advertise_interval
            or now - self._last_advertise_sec < self.dp.advertise_interval
        ):
            return {}
        self._last_advertise_sec = now

        ofmsgs = []
        for route_manager in self._route_manager_by_ipv.values():
            for vlan in self.dp.vlans.values():
                ofmsgs.extend(route_manager.advertise(vlan))
        if ofmsgs:
            return {self: ofmsgs}
        return {}

    def _send_lldp_beacon_on_port(self, port, now):
        chassis_id = str(self.dp.faucet_dp_mac)
        ttl = min(
            self.dp.lldp_beacon.get("send_interval", self.dp.DEFAULT_LLDP_SEND_INTERVAL)
            * 3,
            2**16 - 1,
        )
        org_tlvs = [
            (tlv["oui"], tlv["subtype"], tlv["info"])
            for tlv in port.lldp_beacon["org_tlvs"]
        ]
        org_tlvs.extend(valve_packet.faucet_lldp_tlvs(self.dp))
        org_tlvs.extend(valve_packet.faucet_lldp_stack_state_tlvs(self.dp, port))
        system_name = port.lldp_beacon["system_name"]
        if not system_name:
            system_name = self.dp.lldp_beacon.get("system_name", self.dp.name)
        lldp_beacon_pkt = valve_packet.lldp_beacon(
            self.dp.faucet_dp_mac,
            chassis_id,
            port.number,
            ttl,
            org_tlvs=org_tlvs,
            system_name=system_name,
            port_descr=port.lldp_beacon["port_descr"],
        )
        port.dyn_last_lldp_beacon_time = now
        return valve_of.packetout(port.number, bytes(lldp_beacon_pkt.data))

    def fast_advertise(self, now, _other_valves):
        """Called periodically to send LLDP/LACP packets."""
        # NOTE: The beacon service is specifically NOT to support conventional R/STP.
        #   It is intended to facilitate physical troubleshooting (e.g.
        #       a standard cable tester can display OF port information).
        #   It is used also by stacking to verify stacking links.
        # TODO: In the stacking case, provide an authentication scheme for the probes
        #   so they cannot be forged.
        if (
            not self.dp.fast_advertise_interval
            or now - self._last_fast_advertise_sec < self.dp.fast_advertise_interval
        ):
            return {}
        self._last_fast_advertise_sec = now

        ofmsgs = []
        for port in self.dp.lacp_active_ports:
            ofmsgs.extend(self.switch_manager.lacp_advertise(port))

        lldp_send_interval = self.dp.lldp_beacon.get("send_interval")
        if (
            not lldp_send_interval
            or now - self._last_lldp_advertise_sec >= lldp_send_interval
        ):
            ports = self.dp.lldp_beacon_send_ports(now)
            ofmsgs.extend([self._send_lldp_beacon_on_port(port, now) for port in ports])
            self._last_lldp_advertise_sec = now

        if ofmsgs:
            return {self: ofmsgs}
        return {}

    def fast_state_expire(self, now, other_valves):
        """Called periodically to verify the state of stack ports."""
        if self.dp.lldp_beacon:
            for port in self.dp.ports.values():
                if port.dyn_lldp_beacon_recv_state:
                    age = now - port.dyn_lldp_beacon_recv_time
                    if age > self.dp.lldp_beacon["send_interval"] * port.max_lldp_lost:
                        self.logger.info("LLDP for %s inactive after %us" % (port, age))
                        port.dyn_lldp_beacon_recv_state = None
        return self._lldp_manager.update_stack_link_state(
            self.dp.stack_ports(), now, self, other_valves
        )

    def _reset_dp_status(self):
        self._set_var("dp_status", int(self.dp.dyn_running))

    def datapath_connect(self, now, discovered_up_ports, ryu_dp=None):
        """Handle Ryu datapath connection event and provision pipeline.

        Args:
            now (float): current epoch time.
            discovered_up_ports (set): datapath port numbers that are up.
            ryu_dp (ryu.controller.controller.Datapath): the connection, if known.
        Returns:
            list: OpenFlow messages to send to datapath.
        """
        if (
            self._bundle_open is not None
            and ryu_dp is not None
            and ryu_dp is not self._bundle_dp
        ):
            # A switch that connects again before its old connection is seen
            # to end has that connection replaced, with no disconnection: the
            # bundle sent on it went with it. os_ken closes the old connection
            # before it passes on the new one, and passes on nothing the old
            # one receives after, so faucet has already handled any answer to
            # the bundle.
            self._lose_bundle()
        self.logger.info("Cold start configuring DP")
        self.notify({"DP_CHANGE": {"reason": "cold_start"}})
        ofmsgs = self._cold_start_ports_and_vlans(now, discovered_up_ports)
        # A port that changes state between the port description these ports
        # came from and the switch acting on our async config sends a status
        # nobody receives. Asking again, after that config, catches it.
        ofmsgs.append(valve_of.port_desc_stats_request())
        self._port_desc_parts = []
        self.dp.cold_start(now)
        self._inc_var("of_dp_connections")
        self._reset_dp_status()
        self.logger.info(self.dp.pipeline_str())
        # These are sent next, by send_flows(), which bundles them.
        if self._atomic_cold_start():
            self._bundle_next_send = "cold"
        # The old connection's cold start, handled after the new one's switch
        # features, leaves the new one yet to be cold started.
        if ryu_dp is None or ryu_dp is self._connecting_dp:
            self._connecting_dp = None
        return ofmsgs

    def datapath_disconnect(self, now, closing=False):
        """Handle Ryu datapath disconnection event.

        Args:
            now (float): current epoch time.
            closing (bool): True if faucet itself is ending the connection.
        """
        self.logger.warning("datapath down")
        self.notify({"DP_CHANGE": {"reason": "disconnect"}})
        self.dp.dyn_running = False
        self._port_desc_parts = []
        self._inc_var("of_dp_disconnections")
        self._reset_dp_status()
        self._end_connection_bundle(closing=closing)
        self.ports_delete(self.dp.ports.keys(), now=now)

    def _port_delete_flows_state(
        self, port, keep_cache=False, expire_vids=None, managers=None
    ):
        """Delete flows/state for a port."""
        ofmsgs = []
        for route_manager in self._route_manager_by_ipv.values():
            ofmsgs.extend(route_manager.expire_port_nexthops(port, vids=expire_vids))
        for manager in self._managers:
            if managers is not None and manager not in managers:
                continue
            ofmsgs.extend(manager.del_port(port))
        if not keep_cache:
            for vlan in port.vlans():
                for entry in port.hosts([vlan]):
                    self._update_expired_host(entry, vlan)
                vlan.clear_cache_hosts_on_port(port)
        return ofmsgs

    def ports_add(self, port_nums, cold_start=False, log_msg="up"):
        """Handle the addition of ports.

        Args:
            port_num (list): list of port numbers.
            cold_start (bool): True if configuring datapath from scratch.
        Returns:
            list: OpenFlow messages, if any.
        """
        ofmsgs = []
        vlans_with_ports_added = set()

        for port_num in port_nums:
            if not self.dp.port_no_valid(port_num):
                self.logger.info(
                    "Ignoring port:%u not present in configuration file" % port_num
                )
                continue
            port = self.dp.ports[port_num]
            port.dyn_phys_up = True
            self.logger.info("%s (%s) %s" % (port, port.description, log_msg))

            if not port.running():
                continue

            for manager in self._managers:
                ofmsgs.extend(manager.add_port(port))

            if port.lacp:
                ofmsgs.extend(self.lacp_update(port, False, cold_start=cold_start))

            if port.stack:
                port_vlans = self.dp.vlans.values()
            else:
                port_vlans = port.vlans()
            vlans_with_ports_added.update(set(port_vlans))

        # Only update flooding rules if not cold starting.
        if not cold_start:
            ofmsgs.extend(self.add_vlans(vlans_with_ports_added))
        return ofmsgs

    def port_add(self, port_num):
        """Handle addition of a single port.

        Args:
            port_num (list): list of port numbers.
        Returns:
            list: OpenFlow messages, if any.
        """
        return self.ports_add([port_num])

    def ports_delete(
        self,
        port_nums,
        log_msg="down",
        keep_cache=False,
        other_valves=None,
        now=None,
        expire_vids_by_port=None,
    ):
        """Handle the deletion of ports.

        Args:
            port_nums (list): list of port numbers.
            expire_vids_by_port (dict): VLAN IDs to expire next hops on, by
                port number (all VLANs of a port that is not present).
        Returns:
            list: OpenFlow messages, if any.
        """
        ofmsgs = []
        vlans_with_deleted_ports = set()
        if expire_vids_by_port is None:
            expire_vids_by_port = {}

        for port_num in port_nums:
            if not self.dp.port_no_valid(port_num):
                continue
            port = self.dp.ports[port_num]
            port.dyn_phys_up = False
            self.logger.info("%s (%s) %s" % (port, port.description, log_msg))

            # now is set to a time value only when ports_delete is called to flush
            if now:
                self._set_port_status(port_num, False, now)

            vlans_with_deleted_ports.update(set(port.vlans()))

            if port.lacp:
                ofmsgs.extend(self.lacp_update(port, False, other_valves=other_valves))
            else:
                ofmsgs.extend(
                    self._port_delete_flows_state(
                        port,
                        keep_cache=keep_cache,
                        expire_vids=expire_vids_by_port.get(port_num, None),
                    )
                )

        for vlan in vlans_with_deleted_ports:
            ofmsgs.extend(self.switch_manager.update_vlan(vlan))

        return ofmsgs

    def port_delete(self, port_num, keep_cache=False, other_valves=None):
        """Return flow messages that delete port from pipeline."""
        return self.ports_delete(
            [port_num], keep_cache=keep_cache, other_valves=other_valves
        )

    def _reset_lacp_status(self, port):
        lacp_state = port.actor_state()
        lacp_role = port.lacp_port_state()
        self._set_port_var("port_lacp_state", lacp_state, port)
        self._inc_port_var("port_lacp_state_change_count", port)
        self._set_port_var("lacp_port_id", port.lacp_port_id, port)
        self._set_port_var("port_lacp_role", lacp_role, port)
        self.notify(
            {
                "LAG_CHANGE": {
                    "port_no": port.number,
                    "state": lacp_state,
                    "role": lacp_role,
                }
            }
        )

    def lacp_update(
        self,
        port,
        lacp_up,
        now=None,
        lacp_pkt=None,
        other_valves=None,
        cold_start=False,
    ):
        """Update the port's LACP states and enables/disables pipeline processing.

        Args:
            port: The port the packet is being received on
            lacp_up (bool): Whether the lacp actor is up
            now (float): The current time
            lacp_pkt (PacketMeta): The received LACP packet
            other_valves (list): List of other valves (in the stack)
            cold_start (bool): Whether port is cold starting.
        Returns:
            ofmsgs
        """
        ofmsgs = []
        if cold_start:
            self.switch_manager.lacp_update_actor_state(
                port, lacp_up, now, lacp_pkt, cold_start=True
            )
            self.switch_manager.lacp_update_port_selection_state(
                port, self, other_valves, cold_start=True
            )
        updated = self.switch_manager.lacp_update_actor_state(
            port, lacp_up, now, lacp_pkt, cold_start=False
        )
        select_updated = self.switch_manager.lacp_update_port_selection_state(
            port, self, other_valves, cold_start=False
        )
        if updated or select_updated:
            self._reset_lacp_status(port)
            if port.is_port_selected() and port.is_actor_up():
                ofmsgs.extend(self.switch_manager.enable_forwarding(port))
                ofmsgs.extend(self.add_vlans(port.vlans()))
            else:
                ofmsgs.extend(self.switch_manager.disable_forwarding(port))
                if not cold_start:
                    ofmsgs.extend(self.switch_manager.del_port(port))
                    # Not a port going down: ports_delete() builds its VLANs
                    # once all of its ports are down, and in a warm start,
                    # flows added for the config being replaced would outlive
                    # the new config's deletes in the same batch.
                    if port.dyn_phys_up:
                        ofmsgs.extend(self.switch_manager.add_port(port))
                        ofmsgs.extend(self.add_vlans(port.vlans()))
        return ofmsgs

    def lldp_handler(self, now, pkt_meta, other_valves):
        """Handle an LLDP packet.

        Args:
            pkt_meta (PacketMeta): packet for control plane.
        """
        if pkt_meta.eth_type != valve_of.ether.ETH_TYPE_LLDP:
            return {}
        pkt_meta.reparse_all()
        lldp_pkt = valve_packet.parse_lldp(pkt_meta.pkt)
        if not lldp_pkt:
            return {}

        port = pkt_meta.port
        (
            remote_dp_id,
            remote_dp_name,
            remote_port_id,
            remote_port_state,
        ) = valve_packet.parse_faucet_lldp(lldp_pkt, self.dp.faucet_dp_mac)

        port.dyn_lldp_beacon_recv_time = now
        if port.dyn_lldp_beacon_recv_state != remote_port_state:
            chassis_id = str(self.dp.faucet_dp_mac)
            if remote_port_state:
                self.logger.info(
                    "LLDP on %s, %s from %s (remote %s, port %u) state %s"
                    % (
                        chassis_id,
                        port,
                        pkt_meta.eth_src,
                        valve_util.dpid_log(remote_dp_id),
                        remote_port_id,
                        port.stack_state_name(remote_port_state),
                    )
                )
            port.dyn_lldp_beacon_recv_state = remote_port_state

        peer_mac_src = self.dp.ports[port.number].lldp_peer_mac
        if peer_mac_src and peer_mac_src != pkt_meta.eth_src:
            self.logger.warning(
                "Unexpected LLDP peer. Received pkt from %s instead of %s"
                % (pkt_meta.eth_src, peer_mac_src)
            )
        ofmsgs_by_valve = {}
        if remote_dp_id and remote_port_id:
            self.logger.debug(
                "FAUCET LLDP on %s from %s (remote %s, port %u)"
                % (
                    port,
                    pkt_meta.eth_src,
                    valve_util.dpid_log(remote_dp_id),
                    remote_port_id,
                )
            )
            ofmsgs_by_valve.update(
                self._lldp_manager.verify_lldp(
                    port,
                    now,
                    self,
                    other_valves,
                    remote_dp_id,
                    remote_dp_name,
                    remote_port_id,
                    remote_port_state,
                )
            )
        else:
            self.logger.debug(
                "LLDP on %s from %s: %s" % (port, pkt_meta.eth_src, str(lldp_pkt))
            )
        return ofmsgs_by_valve

    @staticmethod
    def _control_plane_handler(now, pkt_meta, route_manager):
        """Handle a packet probably destined to FAUCET's route managers.

        For example, next hop resolution or ICMP echo requests.

        Args:
            pkt_meta (PacketMeta): packet for control plane.
            route_manager (ValveRouteManager): route manager for this eth_type.
        Returns:
            list: OpenFlow messages, if any.
        """
        if (
            pkt_meta.eth_dst == pkt_meta.vlan.faucet_mac
            or not valve_packet.mac_addr_is_unicast(pkt_meta.eth_dst)
            or pkt_meta.reason == valve_of.ofp.OFPR_INVALID_TTL
        ):
            return route_manager.control_plane_handler(now, pkt_meta)
        return []

    def rate_limit_packet_ins(self, now):
        """Return True if too many packet ins this second."""
        now_sec = int(now)
        if self._last_packet_in_sec != now_sec:
            self._last_packet_in_sec = now_sec
            self._packet_in_count_sec = 0
        self._packet_in_count_sec += 1
        if self.dp.ignore_learn_ins:
            if self._packet_in_count_sec % self.dp.ignore_learn_ins == 0:
                self._inc_var("of_ignored_packet_ins")
                return True
        return False

    def learn_host(self, now, pkt_meta, other_valves):
        """Possibly learn a host on a port.

        Args:
            now (float): current epoch time.
            pkt_meta (PacketMeta): PacketMeta instance for packet received.
            other_valves (list): all Valves other than this one.
        Returns:
            list: OpenFlow messages, if any.
        """
        stacked_other_valves = set()
        if self.stack_manager:
            stacked_other_valves = self.stack_manager.stacked_valves(other_valves)
        learn_port = self.switch_manager.edge_learn_port(stacked_other_valves, pkt_meta)
        if learn_port is not None:
            (
                learn_flows,
                previous_port,
                update_cache,
            ) = self.switch_manager.learn_host_on_vlan_ports(
                now,
                learn_port,
                pkt_meta.vlan,
                pkt_meta.eth_src,
                last_dp_coldstart_time=self.dp.dyn_last_coldstart_time,
            )
            if update_cache:
                pkt_meta.vlan.add_cache_host(pkt_meta.eth_src, learn_port, now)
                if pkt_meta.l3_pkt is None:
                    pkt_meta.reparse_ip()
                learn_log = "L2 learned on %s %s (%u hosts total)" % (
                    learn_port,
                    pkt_meta.log(),
                    pkt_meta.vlan.hosts_count(),
                )
                stack_descr = None
                if pkt_meta.port.stack:
                    stack_descr = pkt_meta.port.stack_descr()
                    learn_log += " from %s" % stack_descr
                previous_port_no = None
                if previous_port is not None:
                    previous_port_no = previous_port.number
                    if pkt_meta.port.number != previous_port_no:
                        learn_log += ", moved from %s" % previous_port
                        if previous_port.stack:
                            learn_log += " from %s" % previous_port.stack_descr()
                self.logger.info(learn_log)
                learn_labels = dict(
                    self.dp.base_prom_labels(),
                    vid=pkt_meta.vlan.vid,
                    eth_src=pkt_meta.eth_src,
                )
                self._set_var("learned_l2_port", learn_port.number, labels=learn_labels)
                l2_learn_msg = {
                    "port_no": learn_port.number,
                    "previous_port_no": previous_port_no,
                    "vid": pkt_meta.vlan.vid,
                    "eth_src": pkt_meta.eth_src,
                    "eth_dst": pkt_meta.eth_dst,
                    "eth_type": pkt_meta.eth_type,
                    "l3_src_ip": str(pkt_meta.l3_src),
                    "l3_dst_ip": str(pkt_meta.l3_dst),
                }
                if stack_descr:
                    l2_learn_msg.update({"stack_descr": stack_descr})
                self.notify({"L2_LEARN": l2_learn_msg})
            return learn_flows
        return []

    def parse_rcv_packet(
        self,
        reason,
        in_port,
        vlan_vid,
        eth_type,
        data,
        orig_len,
        pkt,
        eth_pkt,
        vlan_pkt,
    ):
        """Parse a received packet into a PacketMeta instance.

        Args:
            reason (int): reason for packet in message.
            in_port (int): port packet was received on.
            vlan_vid (int): VLAN VID of port packet was received on.
            eth_type (int): Ethernet type of packet.
            data (bytes): Raw packet data.
            orig_len (int): Original length of packet.
            pkt (ryu.lib.packet.packet): parsed packet received.
            ekt_pkt (ryu.lib.packet.ethernet): parsed Ethernet header.
            vlan_pkt (ryu.lib.packet.vlan): parsed VLAN Ethernet header.
        Returns:
            PacketMeta instance.
        """
        eth_src = eth_pkt.src
        eth_dst = eth_pkt.dst
        vlan = None
        if vlan_vid in self.dp.vlans:
            vlan = self.dp.vlans[vlan_vid]
        port = self.dp.ports[in_port]
        pkt_meta = valve_packet.PacketMeta(
            reason,
            data,
            orig_len,
            pkt,
            eth_pkt,
            vlan_pkt,
            port,
            vlan,
            eth_src,
            eth_dst,
            eth_type,
        )
        if vlan_vid == self.dp.global_vlan:
            vlan_vid = valve_packet.int_from_mac(pkt_meta.eth_dst)
            vlan = self.dp.vlans.get(vlan_vid, None)
            pkt_meta.vlan = vlan
            if vlan is not None:
                pkt_meta.eth_dst = vlan.faucet_mac
        return pkt_meta

    def parse_pkt_meta(self, msg):
        """Parse OF packet-in message to PacketMeta."""
        if not self.dp.dyn_running:
            return None
        if self.dp.strict_packet_in_cookie and self.dp.cookie != msg.cookie:
            self.logger.info("got packet in with unknown cookie %s" % msg.cookie)
            return None
        # Drop any packet we didn't specifically ask for
        if msg.reason not in (valve_of.ofp.OFPR_ACTION, valve_of.ofp.OFPR_INVALID_TTL):
            return None
        if not msg.match:
            return None
        in_port = msg.match["in_port"]
        if not in_port or not self.dp.port_no_valid(in_port):
            return None

        if not msg.data:
            return None
        # Truncate packet in data (OVS > 2.5 does not honor max_len)
        data = bytes(msg.data[: valve_of.MAX_PACKET_IN_BYTES])

        # eth/VLAN header only
        pkt, eth_pkt, eth_type, vlan_pkt, vlan_vid = valve_packet.parse_packet_in_pkt(
            data, max_len=valve_packet.ETH_VLAN_HEADER_SIZE
        )
        if pkt is None or eth_pkt is None:
            self.logger.info("unparseable packet from port %u" % in_port)
            return None
        if (
            vlan_vid is not None
            and vlan_vid not in self.dp.vlans
            and vlan_vid != self.dp.global_vlan
        ):
            self.logger.info("packet for unknown VLAN %u" % vlan_vid)
            return None
        pkt_meta = self.parse_rcv_packet(
            msg.reason,
            in_port,
            vlan_vid,
            eth_type,
            data,
            msg.total_len,
            pkt,
            eth_pkt,
            vlan_pkt,
        )
        if not valve_packet.mac_addr_is_unicast(pkt_meta.eth_src):
            self.logger.info(
                "packet with non-unicast eth_src %s port %u"
                % (pkt_meta.eth_src, in_port)
            )
            return None
        if valve_packet.mac_addr_all_zeros(pkt_meta.eth_src):
            self.logger.info(
                "packet with all zeros eth_src %s port %u" % (pkt_meta.eth_src, in_port)
            )
            return None
        if self.dp.stack and self.dp.stack.graph:
            if (
                not pkt_meta.port.stack
                and pkt_meta.vlan
                and pkt_meta.vlan not in pkt_meta.port.tagged_vlans
                and pkt_meta.vlan != pkt_meta.port.native_vlan
            ):
                self.logger.warning(
                    (
                        "packet from non-stack port number %u is not member of VLAN %u"
                        % (pkt_meta.port.number, pkt_meta.vlan.vid)
                    )
                )
                return None
        return pkt_meta

    def update_config_metrics(self):
        """Update table names for configuration."""
        self.metrics.reset_dpid(self.dp.base_prom_labels())
        self._reset_dp_status()
        self._reset_atomic_start_status()

        # Map table ids to table names
        tables = self.dp.tables.values()
        table_id_to_name = {table.table_id: table.name for table in tables}

        for table in tables:
            table_id = table.table_id
            next_tables = [table_id_to_name[t] for t in table.next_tables]

            # Also add table miss destination as possible next table, if set
            if table.table_config.miss_goto:
                miss_table = table.table_config.miss_goto
                if miss_table not in next_tables:
                    next_tables.append(miss_table)

            self._set_var(
                "faucet_config_table_names",
                table_id,
                labels=dict(
                    self.dp.base_prom_labels(),
                    table_name=table.name,
                    next_tables=",".join(next_tables),
                ),
            )

    def update_metrics(
        self, now, updated_port=None, rate_limited=False, updated_vlan=None
    ):
        """Update Gauge/metrics.

        Args:
            now (float): current epoch time.
            updated_port (Port): if not None, update only this port's VLANs.
            rate_limited (bool): skip VLANs updated within metrics_rate_limit_sec.
            updated_vlan (VLAN): with updated_port, update only this VLAN,
                if the port is on it, rather than every VLAN on the port.
                A port with a VLAN assigned by 802.1X still updates them all.
        """

        def _update_vlan(vlan, now, rate_limited):
            if vlan.dyn_last_updated_metrics_sec and rate_limited:
                if (
                    now - vlan.dyn_last_updated_metrics_sec
                    < self.dp.metrics_rate_limit_sec
                ):
                    return False
            vlan_labels = dict(self.dp.base_prom_labels(), vlan=vlan.vid)
            self._set_var("vlan_hosts_learned", vlan.hosts_count(), labels=vlan_labels)
            self._set_var(
                "vlan_learn_bans", vlan.dyn_learn_ban_count, labels=vlan_labels
            )
            for ipv in vlan.ipvs():
                self._set_var(
                    "vlan_neighbors",
                    vlan.neigh_cache_count_by_ipv(ipv),
                    labels=dict(vlan_labels, ipv=ipv),
                )
            return True

        def _update_port(vlan, port):
            port_vlan_labels = self._port_vlan_labels(port, vlan)
            port_vlan_hosts_learned = port.hosts_count(vlans=[vlan])
            self._set_port_var("port_learn_bans", port.dyn_learn_ban_count, port)
            self._set_var(
                "port_vlan_hosts_learned",
                port_vlan_hosts_learned,
                labels=port_vlan_labels,
            )
            highwater = self._port_highwater[vlan.vid][port.number]
            stats_stale = vlan.dyn_host_cache_stats_stale.get(port.number, True)
            # No change in hosts learned on this VLAN, don't re-export MACs.
            if highwater == port_vlan_hosts_learned and not stats_stale:
                return
            if highwater > port_vlan_hosts_learned:
                for i in range(port_vlan_hosts_learned, highwater + 1):
                    self._set_var("learned_macs", 0, dict(port_vlan_labels, n=i))
            self._port_highwater[vlan.vid][port.number] = port_vlan_hosts_learned
            port_vlan_hosts = port.hosts(vlans=[vlan])
            assert port_vlan_hosts_learned == len(port_vlan_hosts)
            # TODO: make MAC table updates less expensive.
            for i, entry in enumerate(sorted(port_vlan_hosts)):
                self._set_var(
                    "learned_macs", entry.eth_src_int, dict(port_vlan_labels, n=i)
                )
            vlan.dyn_host_cache_stats_stale[port.number] = False

        if updated_port:
            # metric_update skips the native VLAN of a port that 802.1X has
            # assigned another VLAN, so such a port updates all its VLANs.
            if updated_vlan is None or updated_port.dyn_dot1x_native_vlan is not None:
                vlans = updated_port.vlans()
            elif (
                updated_vlan is updated_port.native_vlan
                or updated_vlan.port_is_tagged(updated_port)
            ):
                vlans = (updated_vlan,)
            else:
                vlans = ()
            for vlan in vlans:
                if not vlan.reserved_internal_vlan and _update_vlan(
                    vlan, now, rate_limited
                ):
                    _update_port(vlan, updated_port)
                    vlan.dyn_last_updated_metrics_sec = now
        else:
            for vlan in self.dp.vlans.values():
                if not vlan.reserved_internal_vlan and _update_vlan(
                    vlan, now, rate_limited
                ):
                    for port in vlan.get_ports():
                        _update_port(vlan, port)
                    vlan.dyn_last_updated_metrics_sec = now

    def _non_vlan_rcv_packet(self, now, other_valves, pkt_meta):
        self._inc_var("of_non_vlan_packet_ins")
        if pkt_meta.port.lacp:
            lacp_ofmsgs_by_valve = self.switch_manager.lacp_handler(
                now, pkt_meta, self, other_valves, self.lacp_update
            )
            if lacp_ofmsgs_by_valve:
                return lacp_ofmsgs_by_valve
        # TODO: verify LLDP message (e.g. org-specific authenticator TLV)
        return self.lldp_handler(now, pkt_meta, other_valves)

    def router_rcv_packet(self, now, pkt_meta):
        """Process packets destined for router or run resolver.

        Args:
            now (float): current epoch time.
            pkt_meta (PacketMeta): packet for control plane.
        Returns:
            list: OpenFlow messages.
        """
        if not pkt_meta.vlan.faucet_vips:
            return []
        route_manager = self._route_manager_by_eth_type.get(pkt_meta.eth_type, None)
        if not (route_manager and route_manager.active):
            return []
        pkt_meta.reparse_ip()
        if not pkt_meta.l3_pkt:
            return []
        control_plane_ofmsgs = self._control_plane_handler(now, pkt_meta, route_manager)
        ofmsgs = []
        if control_plane_ofmsgs:
            ofmsgs.extend(control_plane_ofmsgs)
        elif pkt_meta.reason == valve_of.ofp.OFPR_ACTION:
            ofmsgs.extend(route_manager.add_host_fib_route_from_pkt(now, pkt_meta))
            # No CPN activity, run resolver.
            ofmsgs.extend(
                route_manager.resolve_gateways(pkt_meta.vlan, now, resolve_all=False)
            )
            ofmsgs.extend(
                route_manager.resolve_expire_hosts(
                    pkt_meta.vlan, now, resolve_all=False
                )
            )
        return ofmsgs

    def _vlan_rcv_packet(self, now, other_valves, pkt_meta):
        """Handle packet with VLAN tag across all Valves.

        Args:
            now (float): current epoch time.
            other_valves (list): all Valves other than this one.
            pkt_meta (PacketMeta): packet for control plane.
        Returns:
            dict: OpenFlow messages, if any by Valve.
        """
        self._inc_var("of_vlan_packet_ins")
        ban_rules = self.switch_manager.ban_rules(pkt_meta)
        if ban_rules:
            return {self: ban_rules}
        ofmsgs_by_valve = self.switch_manager.learn_host_from_pkt(
            self, now, pkt_meta, other_valves
        )
        return ofmsgs_by_valve

    def rcv_packet(self, now, other_valves, pkt_meta):
        """Handle a packet from the dataplane (eg to re/learn a host).

        The packet may be sent to us also in response to FAUCET
        initiating IPv6 neighbor discovery, or ARP, to resolve
        a nexthop.

        Args:
            other_valves (list): all Valves other than this one.
            pkt_meta (PacketMeta): packet for control plane.
        Returns:
            dict: OpenFlow messages, if any by Valve.
        """
        self.dp.dyn_last_packet_in_time = now
        if pkt_meta.vlan is None:
            return self._non_vlan_rcv_packet(now, other_valves, pkt_meta)
        return self._vlan_rcv_packet(now, other_valves, pkt_meta)

    def _lacp_state_expire(self, now, _other_valves):
        """Expire controller state for LACP.

        Args:
            now (float): current epoch time.
            _other_valves (list): all Valves other than this one.
        Return:
            dict: OpenFlow messages, if any by Valve.
        """
        ofmsgs_by_valve = defaultdict(list)
        for lag, ports_up in self.dp.lags_up().items():
            for port in ports_up:
                lacp_age = now - port.dyn_lacp_updated_time
                if lacp_age > self.dp.lacp_timeout:
                    self.logger.info(
                        "LAG %s %s expired (age %u)" % (lag, port, lacp_age)
                    )
                    ofmsgs_by_valve[self].extend(
                        self.lacp_update(
                            port, False, now=now, other_valves=_other_valves
                        )
                    )
        return ofmsgs_by_valve

    def state_expire(self, now, other_valves):
        """Expire controller caches/state (e.g. hosts learned).

        Args:
            now (float): current epoch time.
            other_valves (list): all Valves other than this one.
        Return:
            dict: OpenFlow messages, if any by Valve.
        """
        ofmsgs_by_valve = defaultdict(list)
        if self.dp.dyn_running:
            ofmsgs_by_valve.update(self._lacp_state_expire(now, other_valves))
            for vlan in self.dp.vlans.values():
                expired_hosts = self.switch_manager.expire_hosts_from_vlan(vlan, now)
                if not self.dp.idle_dst:
                    for entry in expired_hosts:
                        ofmsgs_by_valve[self].extend(
                            self.switch_manager.delete_host_from_vlan(
                                entry.eth_src, vlan
                            )
                        )
                for entry in expired_hosts:
                    self._update_expired_host(entry, vlan)
                for route_manager in self._route_manager_by_ipv.values():
                    ofmsgs_by_valve[self].extend(
                        route_manager.resolve_expire_hosts(vlan, now)
                    )
        return ofmsgs_by_valve

    def _update_expired_host(self, entry, vlan):
        learn_labels = dict(
            self.dp.base_prom_labels(), vid=vlan.vid, eth_src=entry.eth_src
        )
        self._remove_var("learned_l2_port", labels=learn_labels)
        self.notify(
            {
                "L2_EXPIRE": {
                    "port_no": entry.port.number,
                    "vid": vlan.vid,
                    "eth_src": entry.eth_src,
                }
            }
        )

    def _pipeline_diff(self, new_dp):
        old_pipeline = self.dp.pipeline_str().splitlines()
        new_pipeline = new_dp.pipeline_str().splitlines()
        differ = difflib.Differ()
        diff = "\n".join(differ.compare(old_pipeline, new_pipeline))
        self.logger.info("pipeline change: %s" % diff)

    def _pipeline_change(self, new_dp):
        if new_dp:
            # With OVS/soft pipelines, only a change in allocated tables is significant.
            if self.dp.hardware != new_dp.hardware:
                return True
            old_table_ids = self.dp.pipeline_tableids()
            new_table_ids = new_dp.pipeline_tableids()
            if old_table_ids != new_table_ids:
                self.logger.info(
                    "table IDs changed, old %s new %s" % (old_table_ids, new_table_ids)
                )
                return True
        return False

    def _expire_scope_vids(self, new_dp, changed_vids):
        """Return the VLAN IDs whose next hops a warm start expires.

        Those of the VLANs whose routing changes, and of every VLAN that can
        share FIB flows with one of them: if their subnets overlap (hosts on
        both could have the same address, and so share a host route), or if
        they route the same destination (expiring one gateway deletes the
        route flow they share).

        Args:
            new_dp (DP): new dataplane configuration.
            changed_vids (set): VLAN IDs whose routing changes.
        Returns:
            set: VLAN IDs.
        """
        changed_vlans = [
            dp.vlans[vid]
            for dp in (self.dp, new_dp)
            for vid in changed_vids
            if vid in dp.vlans
        ]
        changed_subnets = set()
        changed_ip_dsts = set()
        for vlan in changed_vlans:
            changed_subnets.update(vip.network for vip in vlan.faucet_vips)
            for ipv in vlan.ipvs():
                changed_ip_dsts.update(vlan.routes_by_ipv(ipv))
        expire_vids = set(changed_vids)
        for vlan in self.dp.vlans.values():
            if vlan.vid in expire_vids:
                continue
            if any(
                vip.network.overlaps(subnet)
                for vip in vlan.faucet_vips
                for subnet in changed_subnets
            ) or any(
                ip_dst in changed_ip_dsts
                for ipv in vlan.ipvs()
                for ip_dst in vlan.routes_by_ipv(ipv)
            ):
                expire_vids.add(vlan.vid)
        return expire_vids

    def _kept_routing_vids(
        self, new_dp, changed_vids, deleted_vids, changed_acl_vids, routers_change
    ):
        """Return the changed VLAN IDs whose routing a warm start keeps.

        A VLAN is changed when a port joins or leaves it, as well as when its
        own config changes. One whose own config is unchanged, and that is
        routed with the same VLANs as before, routes as it did: the new
        config's VLAN shares its caches (see Conf.merge_dyn()), and its FIB
        flows and the routes via its next hops are still right. So they are
        kept, unless the VLAN can share FIB flows with a VLAN whose routing
        does change (see _expire_scope_vids()). A VLAN whose ACLs alone
        change routes as it did too.

        Not a VLAN with an LACP port, though: a warm start deletes every port
        of a changed VLAN, and deleting an LACP port expires none of its next
        hops (see lacp_update()). Nor any VLAN of a stacked datapath, where a
        host can move to another stack port with the topology.

        Args:
            new_dp (DP): new dataplane configuration.
            changed_vids (set): changed VLAN IDs.
            deleted_vids (set): deleted VLAN IDs.
            changed_acl_vids (set): VLAN IDs whose ACLs alone changed.
            routers_change (tuple): _routers_change() of the running config.
        Returns:
            tuple: the VLAN IDs whose routing is kept, and _expire_scope_vids()
                of the others.
        """
        if self.dp.stack or new_dp.stack:
            return (
                set(),
                self._expire_scope_vids(
                    new_dp, changed_vids | deleted_vids | changed_acl_vids
                ),
            )
        old_peers = new_peers = {}
        if routers_change is not None:
            old_peers = routers_change[0]
            new_peers = valve_route.ValveRouteManager.routed_peers(new_dp.routers)
        lacp_vids = {
            vlan.vid
            for port in self.dp.ports.values()
            if port.lacp
            for vlan in port.vlans()
        }
        kept_vids = {
            vid
            for vid in changed_vids - lacp_vids
            if self.dp.vlans[vid].ignore_subconf(
                new_dp.vlans[vid],
                ignore_keys=["acls_in", "description", "faucet_extra_ips"],
            )
            and old_peers.get(vid, set()) == new_peers.get(vid, set())
        }
        while True:
            expire_vids = self._expire_scope_vids(
                new_dp, (changed_vids - kept_vids) | deleted_vids
            )
            if not kept_vids & expire_vids:
                return (kept_vids, expire_vids)
            kept_vids -= expire_vids

    def _extra_ip_changes(self, new_dp):
        """Return the faucet_extra_ips each VLAN in both configs loses and gains.

        They are applied address by address, on a VLAN whose config is
        otherwise unchanged too, so that one is added or removed without
        changing the VLAN's other flows.

        Args:
            new_dp (DP): new dataplane configuration.
        Returns:
            dict: by VLAN ID, the addresses removed and the addresses added.
        """
        extra_ip_changes = {}
        for vid, vlan in self.dp.vlans.items():
            new_vlan = new_dp.vlans.get(vid, None)
            if new_vlan is None:
                continue
            removed = vlan.faucet_extra_ips - new_vlan.faucet_extra_ips
            added = new_vlan.faucet_extra_ips - vlan.faucet_extra_ips
            if removed or added:
                self.logger.info(
                    "VLAN %s faucet_extra_ips added %s, removed %s"
                    % (
                        vid,
                        ", ".join(str(ipa) for ipa in sorted(added)) or "none",
                        ", ".join(str(ipa) for ipa in sorted(removed)) or "none",
                    )
                )
                extra_ip_changes[vid] = (removed, added)
        return extra_ip_changes

    def _del_extra_ip_metrics(self, new_dp):
        """Remove the metrics of the faucet_extra_ips that a new config no
        longer lists on their VLAN, however it is applied. Those still listed
        keep theirs, through a change to the VLAN as well.

        Args:
            new_dp (DP): new dataplane configuration.
        """
        for vid, vlan in self.dp.vlans.items():
            removed = vlan.faucet_extra_ips
            new_vlan = new_dp.vlans.get(vid, None)
            if new_vlan is not None:
                removed = removed - new_vlan.faucet_extra_ips
            if removed:
                for route_manager in self._route_manager_by_ipv.values():
                    route_manager.del_extra_ip_metrics(vlan, removed)

    def _keep_extra_ip_states(self, new_dp):
        """Keep whether the switch answers for each of the faucet_extra_ips
        that a new config still lists on their VLAN, however it is applied.

        Args:
            new_dp (DP): new dataplane configuration.
        """
        for vid, vlan in self.dp.vlans.items():
            new_vlan = new_dp.vlans.get(vid, None)
            if new_vlan is not None:
                for route_manager in self._route_manager_by_ipv.values():
                    route_manager.keep_extra_ip_states(vlan, new_vlan)

    def _changed_port_expire_vids(self, new_dp, changed_ports, expire_vids):
        """Return the VLAN IDs to expire next hops on, for changed ports.

        A port whose own config did not change is changed only because of its
        VLANs, or the stack or mirroring around it. Next hops learned on its
        other VLANs are still reachable through it, so they are kept. So are
        those on a port whose own config changed only in which VLANs it
        carries, or in its ACLs, on each VLAN it carries as it did, tagged or
        untagged. Ports whose own config changed otherwise are left out, so
        next hops on all their VLANs are expired.

        Args:
            new_dp (DP): new dataplane configuration.
            changed_ports (set): changed port numbers.
            expire_vids (set): _expire_scope_vids() of the VLANs whose routing
                changes.
        Returns:
            dict: VLAN IDs to expire next hops on, by port number.
        """
        expire_vids_by_port = {}
        for port_num in changed_ports:
            port = self.dp.ports.get(port_num, None)
            new_port = new_dp.ports.get(port_num, None)
            if port is None or new_port is None:
                continue
            if port.ignore_subconf(new_port, ignore_keys=["description"]):
                kept_vids = {vlan.vid for vlan in new_port.vlans()}
            elif port.ignore_subconf(
                new_port,
                ignore_keys=["acls_in", "description", "native_vlan", "tagged_vlans"],
            ):
                kept_vids = {vlan.vid for vlan in port.tagged_vlans} & {
                    vlan.vid for vlan in new_port.tagged_vlans
                }
                if (
                    port.native_vlan is not None
                    and new_port.native_vlan is not None
                    and port.native_vlan.vid == new_port.native_vlan.vid
                ):
                    kept_vids.add(port.native_vlan.vid)
            else:
                continue
            expire_vids_by_port[port_num] = {
                vlan.vid
                for vlan in port.vlans()
                if vlan.vid in expire_vids or vlan.vid not in kept_vids
            }
        return expire_vids_by_port

    @staticmethod
    def _port_vlans_in_place(dp, port):
        """Return True if a port of dp can change its VLANs in place."""
        if dp.stack or (dp.dot1x and port.number == dp.dot1x["nfv_sw_port"]):
            return False
        if port.lacp or port.stack or port.dot1x:
            return False
        if port.output_only or port.coprocessor:
            return False
        return bool(port.vlans())

    @staticmethod
    def _port_vlan_modes(port):
        """Return whether a port carries each of its VLANs tagged, by VID."""
        modes = {vlan.vid: True for vlan in port.tagged_vlans}
        if port.native_vlan is not None:
            modes[port.native_vlan.vid] = False
        return modes

    @staticmethod
    def _learn_settings(dp):
        """Return the DP settings that a learned host's flows are made with."""
        return (
            dp.timeout,
            dp.learn_jitter,
            dp.cache_update_guard_time,
            dp.idle_dst,
            dp.use_idle_timeout,
            dp.learn_ban_timeout,
        )

    def _port_vlans_changes(self, new_dp, changed_ports, vlan_changes):
        """Return which changed ports to change in place, and how.

        A port whose own config changes only in which VLANs it carries, and
        perhaps in its ACLs, or that is changed only because of the VLANs it
        carries, keeps its flows and learned hosts on each VLAN it carries as
        it did, tagged or untagged, unless that VLAN changes. Only its flows
        on its other VLANs are deleted and added. LACP, stack, 802.1X, output
        only and coprocessor ports, and the ports of a stacked DP, are deleted
        and added again instead, as is every port when the DP's settings for
        learned hosts' flows change.

        Args:
            new_dp (DP): new dataplane configuration.
            changed_ports (set): changed port numbers.
            vlan_changes (tuple): changed, deleted and changed ACL only VLAN IDs.
        Returns:
            dict: PortVLANsChange by port number.
        """
        changed_vids, deleted_vids, changed_acl_vlans = vlan_changes
        port_changes = {}
        if self._learn_settings(self.dp) != self._learn_settings(new_dp):
            return port_changes
        for port_num in changed_ports:
            port = self.dp.ports.get(port_num, None)
            new_port = new_dp.ports.get(port_num, None)
            if port is None or new_port is None:
                continue
            if not (
                self._port_vlans_in_place(self.dp, port)
                and self._port_vlans_in_place(new_dp, new_port)
                and port.mirror == new_port.mirror
                and port.ignore_subconf(
                    new_port,
                    ignore_keys=[
                        "acls_in",
                        "description",
                        "native_vlan",
                        "tagged_vlans",
                    ],
                )
            ):
                continue
            modes = self._port_vlan_modes(port)
            new_modes = self._port_vlan_modes(new_port)
            moved_vids = {
                vid
                for vid in modes.keys() | new_modes.keys()
                if modes.get(vid, None) != new_modes.get(vid, None)
            }
            del_vids = moved_vids | changed_vids | deleted_vids
            add_vids = moved_vids | changed_vids | changed_acl_vlans
            port_changes[port_num] = PortVLANsChange(
                [vlan for vlan in port.vlans() if vlan.vid in del_vids],
                {vid for vid in new_modes if vid in add_vids},
                {vid for vid, tagged in modes.items() if not tagged}
                != {vid for vid, tagged in new_modes.items() if not tagged},
                list(port.acls_in or []) != list(new_port.acls_in or []),
                {vid for vid in moved_vids if vid in modes and vid in new_modes},
            )
        return port_changes

    def _del_port_vlans_in_place(self, port_changes, expire_vids_by_port):
        """Return flows deleting what ports changed in place no longer have.

        Args:
            port_changes (dict): _port_vlans_changes().
            expire_vids_by_port (dict): VLAN IDs to expire next hops on, by
                port number.
        Returns:
            list: OpenFlow messages.
        """
        ofmsgs = []
        for port_num, change in sorted(port_changes.items()):
            port = self.dp.ports[port_num]
            for route_manager in self._route_manager_by_ipv.values():
                ofmsgs.extend(
                    route_manager.expire_port_nexthops(
                        port, vids=expire_vids_by_port.get(port_num, None)
                    )
                )
            for manager in self._managers:
                ofmsgs.extend(
                    manager.del_port_vlans(port, change.del_vlans, change.untagged)
                )
            for vlan in change.del_vlans:
                for entry in port.hosts([vlan]):
                    self._update_expired_host(entry, vlan)
                vlan.clear_cache_hosts_on_port(port)
        return ofmsgs

    @staticmethod
    def _rehome_port_hosts(port):
        """Point the hosts and next hops kept on a port at its new config."""
        for vlan in port.vlans():
            for entry in vlan.cached_hosts_on_port(port):
                entry.port = port
            for neigh_cache in vlan.dyn_neigh_cache_by_ipv.values():
                for entry in neigh_cache.values():
                    if entry.port is not None and entry.port.number == port.number:
                        entry.port = port

    @staticmethod
    def _vids_str(vids):
        vids = [str(vid) for vid in sorted(vids)]
        if len(vids) > 5:
            vids[5:] = ["..."]
        return ", ".join(vids) or "none"

    def _add_port_vlans_in_place(self, port_changes, up_port_nos, built_vids):
        """Return flows adding what ports changed in place now have.

        Args:
            port_changes (dict): _port_vlans_changes().
            up_port_nos (set): numbers of the ports that are up.
            built_vids (set): IDs of the VLANs whose flows are added anyway.
        Returns:
            list: OpenFlow messages.
        """
        ofmsgs = []
        retagged_vids = set()
        for port_num, change in sorted(port_changes.items()):
            port = self.dp.ports[port_num]
            self._rehome_port_hosts(port)
            retagged_vids.update(change.retagged_vids)
            self.logger.info(
                "%s (%s) VLANs changed in place, %u hosts kept"
                " (flows deleted on VIDs %s, added on VIDs %s)"
                % (
                    port,
                    port.description,
                    port.hosts_count(),
                    self._vids_str(vlan.vid for vlan in change.del_vlans),
                    self._vids_str(change.add_vids),
                )
            )
            if port_num not in up_port_nos or not port.running():
                continue
            add_vlans = [self.dp.vlans[vid] for vid in sorted(change.add_vids)]
            for manager in self._managers:
                ofmsgs.extend(manager.add_port_vlans(port, add_vlans, change.untagged))
            if change.acls_changed and self.acl_manager:
                ofmsgs.extend(self.acl_manager.cold_start_port(port))
        # A VLAN floods tagged or untagged to a port as the port carries it.
        retagged_vids -= built_vids
        if retagged_vids:
            ofmsgs.extend(
                self.add_vlans([self.dp.vlans[vid] for vid in sorted(retagged_vids)])
            )
        return ofmsgs

    def _routers_change(self, new_dp):
        """Return how new_dp changes which VLANs route with which, if it does.

        What each VLAN has from the VLANs it stops routing with is read now,
        from the running config, before a warm start deletes any port or VLAN
        and so expires the hosts and next hops learned on them.

        Args:
            new_dp (DP): new dataplane configuration.
        Returns:
            tuple: routed_peers() of the running config, and its
                withdraw_lost_peers() by IP version; or None if the routers
                do not change which VLANs route with which.
        """
        if new_dp.routers == self.dp.routers:
            return None
        old_peers = valve_route.ValveRouteManager.routed_peers(self.dp.routers)
        new_peers = valve_route.ValveRouteManager.routed_peers(new_dp.routers)
        if old_peers == new_peers:
            return None
        gained = {
            vid for vid, peers in new_peers.items() if peers - old_peers.get(vid, set())
        }
        lost = {
            vid for vid, peers in old_peers.items() if peers - new_peers.get(vid, set())
        }
        vids = [str(vid) for vid in sorted(gained | lost)]
        if len(vids) > 5:
            vids[5:] = ["..."]
        self.logger.info(
            "routed VLAN pairs changed: %u VLANs gained peers, %u lost peers (VIDs %s)"
            % (len(gained), len(lost), ", ".join(vids))
        )
        withdrawals = {
            ipv: route_manager.withdraw_lost_peers(
                self.dp.vlans, new_peers, new_dp.vlans.keys()
            )
            for ipv, route_manager in self._route_manager_by_ipv.items()
        }
        return (old_peers, withdrawals)

    def _replay_gained_peers(self, routers_change):
        """Return flows for what each VLAN gets from the VLANs it starts routing with.

        Args:
            routers_change (tuple): _routers_change() of the running config.
        Returns:
            list: OpenFlow messages.
        """
        ofmsgs = []
        if routers_change is None:
            return ofmsgs
        old_peers, withdrawals = routers_change
        for ipv, route_manager in self._route_manager_by_ipv.items():
            ofmsgs.extend(
                route_manager.replay_gained_peers(
                    self.dp.vlans, old_peers, withdrawals.pop(ipv, {})
                )
            )
        # A FIB table is added or removed only with the pipeline, which cold
        # starts, but should an IP version stop being routed, all of its
        # withdrawals are deleted.
        for withdrawn in withdrawals.values():
            for vid_withdrawn in withdrawn.values():
                ofmsgs.extend(vid_withdrawn.values())
        return ofmsgs

    def _apply_config_changes(self, new_dp, changes, valves=None):
        """Apply any detected configuration changes.

        Args:
            new_dp: (DP): new dataplane configuration.
            changes (tuple) of:
                deleted_ports (set): deleted port numbers.
                changed_ports (set): changed port numbers.
                added_ports (set): added port numbers.
                changed_acl_ports (set): changed ACL only port numbers.
                added_routers (set): added routers.
                deleted_routers (set): deleted routers.
                changed_routers (set): changed routers.
                added_vids (set): added VLAN IDs.
                deleted_vids (set): deleted VLAN IDs.
                changed_vids (set): changed VLAN IDs.
                changed_acl_vlans (set): changed ACL only VLAN IDs.
                all_ports_changed (bool): True if all ports changed.
                all_meters_changed (bool): True if all meters changed.
                deleted_meters: (set): deleted meter numbers.
                added_meters: (set): added meter numbers.
                changed_meters: (set): changed meter numbers.
                dp_config_changed (bool): True if DP config changed.
                dp_timeouts_changed (bool): True if DP timeout configuration changed.
            valves (list): List of other running valves
        Returns:
            tuple:
                restart_type (string or None)
                ofmsgs (list): OpenFlow messages.
        """
        (
            deleted_ports,
            changed_ports,
            added_ports,
            changed_acl_ports,
            added_routers,
            deleted_routers,
            changed_routers,
            added_vids,
            deleted_vids,
            changed_vids,
            changed_acl_vlans,
            all_ports_changed,
            _,
            deleted_meters,
            added_meters,
            changed_meters,
            _,
            dp_timeouts_changed,
        ) = changes
        restart_type = "cold"
        ofmsgs = []

        # If pipeline or all ports changed, default to cold start.
        if self._pipeline_change(new_dp):
            self.dp_init(new_dp, valves)
            return restart_type, ofmsgs

        if all_ports_changed:
            self.logger.info("all ports changed")
            self.dp_init(new_dp, valves)
            return restart_type, ofmsgs

        # A routers change is applied pair by pair below, and is a change only
        # if it changes which VLANs route with which.
        router_changes = (added_routers, deleted_routers, changed_routers)
        restart_type = None
        for change in changes:
            if change and all(change is not routers for routers in router_changes):
                restart_type = "warm"
                break

        # A change to which VLANs route with which is applied pair by pair.
        routers_change = self._routers_change(new_dp)
        if routers_change is not None:
            restart_type = "warm"

        # So is a change to the faucet_extra_ips of a VLAN.
        extra_ip_changes = self._extra_ip_changes(new_dp)
        if extra_ip_changes:
            restart_type = "warm"

        # Nothing changed, nothing to check.
        if restart_type is None:
            self.dp_init(new_dp)
            return restart_type, ofmsgs

        # A VLAN changed only through its ports, and one whose ACLs alone
        # change, keeps its routing.
        kept_routing_vids, expire_vids = self._kept_routing_vids(
            new_dp, changed_vids, deleted_vids, changed_acl_vlans, routers_change
        )
        if deleted_ports:
            ofmsgs.extend(self.ports_delete(deleted_ports))
        in_place = {}
        if changed_ports:
            expire_vids_by_port = self._changed_port_expire_vids(
                new_dp, changed_ports, expire_vids
            )
            in_place = self._port_vlans_changes(
                new_dp, changed_ports, (changed_vids, deleted_vids, changed_acl_vlans)
            )
            ofmsgs.extend(self._del_port_vlans_in_place(in_place, expire_vids_by_port))
            ofmsgs.extend(
                self.ports_delete(
                    changed_ports - in_place.keys(),
                    expire_vids_by_port=expire_vids_by_port,
                )
            )
        if deleted_vids:
            deleted_vlans = [self.dp.vlans[vid] for vid in deleted_vids]
            ofmsgs.extend(self.del_vlans(deleted_vlans, new_dp.vlans.values()))
        # TODO: optimize for all meters being erased
        if changed_meters:
            # If a meter changed meter IDs, delete the old ID first and consider
            # the change, an add.
            for meter_key in changed_meters:
                old_meter = self.dp.meters.get(meter_key, None)
                new_meter = new_dp.meters.get(meter_key, None)
                if old_meter and new_meter:
                    deleted_meters.add(meter_key)
                    added_meters.add(meter_key)
        if self.acl_manager:
            if deleted_meters:
                ofmsgs.extend(self.acl_manager.del_meters(deleted_meters))

        if changed_vids:
            changed_vlans = [self.dp.vlans[vid] for vid in changed_vids]
            ofmsgs.extend(
                self.del_vlans(
                    changed_vlans,
                    new_dp.vlans.values(),
                    keep_routing_vids=kept_routing_vids,
                )
            )
        # The flows for the faucet_extra_ips a VLAN loses go as they were
        # added, by the running config.
        for vid, (removed, _) in sorted(extra_ip_changes.items()):
            for route_manager in self._route_manager_by_ipv.values():
                ofmsgs.extend(route_manager.del_extra_ips(self.dp.vlans[vid], removed))

        self.dp_init(new_dp, valves)

        if self.acl_manager:
            if added_meters:
                ofmsgs.extend(self.acl_manager.add_meters(added_meters))
        if added_ports or changed_ports:
            # As on a cold start, add only the ports on a VLAN, and stack,
            # output only and coprocessor ports: not a port with no VLAN.
            up_port_nos = self.dp.dyn_up_port_nos.intersection(
                self._get_all_configured_port_nos()
            )
            # Together, so the VLANs they share are built once, with all of
            # them up, rather than once with the added ones and again with
            # the changed ones too.
            ofmsgs.extend(
                self.ports_add(
                    [port for port in added_ports if port in up_port_nos]
                    + [
                        port
                        for port in changed_ports
                        if port in up_port_nos and port not in in_place
                    ]
                )
            )
            ofmsgs.extend(
                self._add_port_vlans_in_place(
                    in_place, up_port_nos, added_vids | changed_vids
                )
            )
        if self.acl_manager:
            if changed_acl_ports:
                for port_num in changed_acl_ports:
                    port = self.dp.ports[port_num]
                    ofmsgs.extend(self.acl_manager.cold_start_port(port))
            if changed_acl_vlans:
                for vid in changed_acl_vlans:
                    vlan = self.dp.vlans[vid]
                    ofmsgs.extend(
                        self.acl_manager.del_vlan(vlan, self.dp.vlans.values())
                    )
                    ofmsgs.extend(self.acl_manager.add_vlan(vlan, False))
        if added_vids:
            added_vlans = [self.dp.vlans[vid] for vid in added_vids]
            ofmsgs.extend(self.add_vlans(added_vlans, cold_start=True))
        if changed_vids:
            changed_vlans = {self.dp.vlans[vid] for vid in changed_vids}
            ofmsgs.extend(self.add_vlans(changed_vlans, cold_start=False))
        if dp_timeouts_changed and self.switch_manager:
            for port in self.dp.ports.values():
                if not self.dp.port_no_valid(port.number):
                    continue
                if port.number in added_ports or port.number in changed_ports:
                    continue
                if port.number not in self.dp.dyn_up_port_nos:
                    continue
                # A disabled port gets no flows, as when it is added.
                if not port.running():
                    continue
                ofmsgs.extend(
                    self._port_delete_flows_state(port, managers=[self.switch_manager])
                )
                ofmsgs.extend(self.switch_manager.add_port(port))
                # The port stays up, so forget the next hops just expired
                # with it, which are requested again when a port comes up.
                for vlan in port.vlans():
                    for ipv in self._route_manager_by_ipv:
                        vlan.pop_port_expired_gws(port, ipv)
        for vid in added_vids | (changed_vids - kept_routing_vids):
            # Other VLANs in the same router keep their resolved next hops,
            # so install their routes on the added or changed VLAN too.
            vlan = self.dp.vlans[vid]
            for route_manager in self._route_manager_by_ipv.values():
                if vid in added_vids:
                    # And their connected subnets, which add_vlans() leaves
                    # out of an added VLAN as on a cold start: a port changed
                    # in place does not add the VLANs it gains again.
                    ofmsgs.extend(route_manager.add_routed_vlan_subnets(vlan))
                ofmsgs.extend(route_manager.add_routed_vlan_routes(vlan))
        ofmsgs.extend(self._replay_gained_peers(routers_change))
        # A changed VLAN was added back with all its faucet_extra_ips.
        for vid, (_, added) in sorted(extra_ip_changes.items()):
            if vid in changed_vids:
                continue
            for route_manager in self._route_manager_by_ipv.values():
                ofmsgs.extend(route_manager.add_extra_ips(self.dp.vlans[vid], added))
        if self.stack_manager:
            ofmsgs.extend(self.stack_manager.add_tunnel_acls())
        return restart_type, ofmsgs

    def reload_config(self, _now, new_dp, valves=None):
        """Reload configuration new_dp.

        Following config changes are currently supported:
            - Port config: support all available configs
                  (e.g. native_vlan, acl_in) & change operations
                  (add, delete, modify) a port
            - ACL config:support any modification, currently reload all
                  rules belonging to an ACL
            - VLAN config: enable, disable routing, etc...

        Args:
            now (float): current epoch time.
            new_dp (DP): new dataplane configuration.
            valves (list): List of all valves
        Returns:
            ofmsgs (list): OpenFlow messages.
        """
        restart_type, ofmsgs = self._apply_config_changes(
            new_dp, self.dp.get_config_changes(self.logger, new_dp), valves
        )
        if restart_type is not None:
            self._inc_var("faucet_config_reload_%s" % restart_type)
            self.logger.info("%s starting" % restart_type)
            if restart_type == "cold":
                self.logger.info(
                    "forcing DP reconnection to ensure ports are synchronized"
                )
                ofmsgs = None
            elif restart_type == "warm":
                # DP not currently up, so no messages to send.
                if not self.dp.dyn_running:
                    ofmsgs = []
                elif ofmsgs and self._atomic_warm_start():
                    # These are sent next, by send_flows(), which bundles them.
                    self._bundle_next_send = "warm"
        self.notify({"CONFIG_CHANGE": {"restart_type": restart_type}})
        return ofmsgs

    def _warm_reconfig_port_native_vlans(self, port, new_dyn_dot1x_native_vlan):
        ofmsgs = []
        old_vlan = port.dyn_dot1x_native_vlan
        ofmsgs.extend(self.switch_manager.del_port(port))
        port.dyn_dot1x_native_vlan = new_dyn_dot1x_native_vlan
        for vlan in {old_vlan, port.dyn_dot1x_native_vlan, port.native_vlan} - {None}:
            vlan.reset_ports(self.dp.ports.values())
            ofmsgs.extend(self.switch_manager.update_vlan(vlan))
        ofmsgs.extend(self.switch_manager.add_port(port))
        return ofmsgs

    def add_dot1x_native_vlan(self, port_num, vlan_name):
        ofmsgs = []
        port = self.dp.ports[port_num]
        vlans = [vlan for vlan in self.dp.vlans.values() if vlan.name == vlan_name]
        if vlans:
            vlan = vlans[0]
            ofmsgs.extend(self._warm_reconfig_port_native_vlans(port, vlan))
        return ofmsgs

    def del_dot1x_native_vlan(self, port_num):
        ofmsgs = []
        port = self.dp.ports[port_num]
        if port.dyn_dot1x_native_vlan is not None:
            ofmsgs.extend(self._warm_reconfig_port_native_vlans(port, None))
        return ofmsgs

    def router_vlan_for_ip_gw(self, vlan, ip_gw):
        route_manager = self._route_manager_by_ipv[ip_gw.version]
        return route_manager.router_vlan_for_ip_gw(vlan, ip_gw)

    def add_route(self, vlan, ip_gw, ip_dst):
        """Add route to VLAN routing table."""
        route_manager = self._route_manager_by_ipv[ip_dst.version]
        return route_manager.add_route(vlan, ip_gw, ip_dst)

    def del_route(self, vlan, ip_dst):
        """Delete route from VLAN routing table."""
        route_manager = self._route_manager_by_ipv[ip_dst.version]
        return route_manager.del_route(vlan, ip_dst)

    def resolve_gateways(self, now, _other_valves):
        """Call route managers to re/resolve gateways, and to probe for and
        announce faucet_extra_ips.

        Returns:
            dict: OpenFlow messages, if any by Valve.
        """
        ofmsgs = []
        if self.dp.dyn_running:
            # Probes for faucet_extra_ips wait for the switch to send packet
            # ins after a cold start, as until then answers could be lost.
            # Any packet in will do: the probes follow the cold start's flows
            # to the switch, so only packet ins need to reach FAUCET again.
            live = self.dp.packet_in_since_cold_start()
            for route_manager in self._route_manager_by_ipv.values():
                for vlan in self.dp.vlans.values():
                    ofmsgs.extend(route_manager.resolve_gateways(vlan, now))
                    ofmsgs.extend(route_manager.extra_ips_due(vlan, now, live))
        if ofmsgs:
            return {self: ofmsgs}
        return {}

    def oferror(self, msg):
        """Correlate OFError message with flow we sent, if any.

        Args:
            msg (ryu.controller.ofp_event.EventOFPMsgBase): message from datapath.
        Returns:
            list: OpenFlow messages to send in reply, or None to reconnect.
                A switch keeps its previous flows when it refuses a bundle,
                and may apply part of one it discards on its bundle idle
                timeout. Either way faucet sends a warm start's flow mods
                again, unless it has changed flows since, and otherwise
                reconnects, to cold start.
        """
        if self._unread_bundle_error(msg):
            return []
        if self._ahead_bundle_error(msg):
            return None
        # A flow mod in the bundle that the switch cannot apply is answered
        # with its own error, as it would be without a bundle; the switch
        # applies none of the bundle only if it fails the commit.
        if self._answers_bundle_commit(msg):
            return self._refused_bundle(msg)
        # Any other error that answers the bundle's open leaves the commit to
        # tell: a switch that refuses the open refuses the commit too, and one
        # that makes a new bundle of the adds after it makes it of them all.
        if self._bundle_timed_out(msg):
            return self._discarded_bundle(msg)
        orig_msgs = [
            orig_msg for orig_msg in self.recent_ofmsgs if orig_msg.xid == msg.xid
        ]
        error_txt = msg
        if orig_msgs:
            error_txt = "%s caused by %s" % (error_txt, orig_msgs[0])
        error_type = "UNKNOWN"
        error_code = "UNKNOWN"
        try:
            error_tuple = valve_of.OFERROR_TYPE_CODE[msg.type]
            error_type = error_tuple[0]
            error_code = error_tuple[1][msg.code]
        except KeyError:
            pass
        if self.dp.group_table:
            # Unlike flows, adding an overwriting group (same group_id) is considered an error.
            # This "error" is expected with groups and redundant controllers, as one controller
            # may delete another's groups while they synchronize with new network state.
            if (
                msg.type == valve_of.ofp.OFPET_GROUP_MOD_FAILED
                and msg.code == valve_of.ofp.OFPGMFC_GROUP_EXISTS
            ):
                return []

            # We output a flow referencing a group, that a redundant
            # controller deleted before sending its own copy of this flow.
            if (
                msg.type == valve_of.ofp.OFPET_BAD_ACTION
                and msg.code == valve_of.ofp.OFPBAC_BAD_OUT_GROUP
            ):
                return []
        if (
            msg.type == valve_of.ofp.OFPET_METER_MOD_FAILED
            and msg.code == valve_of.ofp.OFPMMFC_METER_EXISTS
        ):
            # Same scenario as groups.
            return []
        self._inc_var("of_errors")
        self.logger.error(
            "OFError type: %s code: %s %s" % (error_type, error_code, error_txt)
        )
        return []

    @staticmethod
    def _unbundled(flow_msgs):
        """Return a bundle's flow mods, if any, to send again without it."""
        if flow_msgs is not None:
            for flow_msg in flow_msgs:
                # Each went in the bundle itself, and kept its bundle add's xid.
                flow_msg.xid = None
                flow_msg.buf = None
        return flow_msgs

    def _refused_bundle(self, msg):
        """Handle the switch failing a bundle's commit, so applying none of it.

        Args:
            msg (ryu.controller.ofp_event.EventOFPMsgBase): the commit's error.
        Returns:
            list: a warm start's flow mods to send again without a bundle,
                or None to reconnect, and cold start.
        """
        flow_msgs = self._unbundled(self._bundle_resend)
        restart_type = self._end_bundle()
        self._inc_var("faucet_%s_start_bundles_refused" % restart_type)
        self._inc_var("of_errors")
        self._disable_atomic_start(restart_type)
        error = "OFError type %s code %s" % (
            msg.type,
            getattr(msg, "exp_type", msg.code),
        )
        if restart_type == "cold":
            self.logger.error(
                "switch refused the cold start's bundle %u (%s), so it still has "
                "its previous flows: reconnecting to cold start without a bundle"
                % (self._bundle_id, error)
            )
            return None
        if flow_msgs is None:
            self.logger.error(
                "switch refused the warm start's bundle %u (%s), so it still has "
                "its previous flows, which faucet has changed since: reconnecting "
                "to cold start" % (self._bundle_id, error)
            )
            return None
        # The switch has the flows the warm start was built to change, so
        # sending them without a bundle is what faucet would have done.
        self.logger.error(
            "switch refused the warm start's bundle %u (%s), so it still has its "
            "previous flows: sending the warm start's flow mods again without a "
            "bundle" % (self._bundle_id, error)
        )
        return flow_msgs

    def vid_merge_table_ids(self):
        """Return the IDs of the tables whose deletes of VLAN IDs can be merged.

        Open vSwitch takes a masked VLAN ID in a delete in any table, and a
        table whose config matches VLAN IDs without a mask has no flow that
        matches one with a mask: faucet makes none, which ValveTable.flowmod()
        asserts of each flow it makes, as it does the rest of the table's
        config. An ACL table's config is its ACLs', so is left out.
        """
        if self.dp.hardware != "Open vSwitch":
            return frozenset()
        return frozenset(
            table.table_id
            for table_name, table in self.dp.tables.items()
            if table_name not in ("port_acl", "vlan_acl", "egress_acl")
            and table.match_types
            and table.match_types.get("vlan_vid", None) is False
        )

    def prepare_send_flows(self, flow_msgs):
        """Prepare to send flows to datapath.

        Args:
            flow_msgs (list): OpenFlow messages to send.
        """
        if flow_msgs is None:
            return flow_msgs
        reordered_flow_msgs = valve_of.valve_flowreorder(
            flow_msgs,
            use_barriers=self.USE_BARRIERS,
            vid_merge_table_ids=self.vid_merge_table_ids(),
        )
        self.ofchannel_log(reordered_flow_msgs)
        self._inc_var("of_flowmsgs_sent", val=len(reordered_flow_msgs))
        self.recent_ofmsgs.extend(reordered_flow_msgs)
        return reordered_flow_msgs

    def _answers_bundle_commit(self, msg):
        """Return True if msg answers the commit of the bundle in flight."""
        return (
            self._bundle_commit_xid is not None and msg.xid == self._bundle_commit_xid
        )

    def _bundle_timed_out(self, msg):
        """Return True if msg is the switch discarding the bundle in flight.

        The switch discards a bundle that receives no message for its bundle
        idle timeout, and answers the bundle's open with a timeout error.
        Each connection numbers its messages from its own xid, so only an
        answer on the connection the bundle was sent on is the bundle's.
        """
        return (
            self._bundle_open_xid is not None
            and msg.xid == self._bundle_open_xid
            and msg.datapath is self._bundle_dp
            and valve_of.is_bundle_timeout(msg)
        )

    def _discarded_bundle(self, msg):
        """Handle the switch discarding a bundle on its idle timeout.

        Args:
            msg (ryu.controller.ofp_event.EventOFPMsgBase): the timeout error,
                which answers the bundle's open.
        Returns:
            list: a warm start's flow mods to send again without a bundle,
                or None to reconnect, and cold start.
        """
        # The switch then makes a new bundle of any add that names the same
        # id, so a commit after that applies only what was sent after the
        # timeout: the switch may apply part of the cold or warm start, and
        # has not committed the bundle faucet sent.
        flow_msgs = self._unbundled(self._bundle_resend)
        restart_type = self._bundle_open
        self._inc_var("of_errors")
        error = "OFError type %s code %s" % (msg.type, msg.exp_type)
        if flow_msgs is not None:
            # faucet queued all of the bundle, its commit too, before it
            # handles any answer to it, and the connection sends in order, so
            # these reach the switch after whatever it commits of the bundle.
            # Their deletes go before their adds, so whatever part of them the
            # switch has applied, they leave it with the flows the warm start
            # was built to have.
            self._end_bundle()
            self.logger.error(
                "switch discarded the warm start's bundle %u before its commit "
                "(%s), as no message reached it for the switch's bundle idle "
                "timeout, so it may apply part of it: sending the warm start's "
                "flow mods again without a bundle" % (self._bundle_id, error)
            )
            self._count_lost_bundle(restart_type)
            return flow_msgs
        # Reconnecting cold starts the switch, and the bundle is counted lost
        # when the connection ends, as for any other bundle the switch did
        # not commit.
        self._bundle_open_xid = None
        # What the switch commits under the bundle's id is not the bundle.
        self._bundle_commit_xid = None
        self.logger.error(
            "switch discarded the %s start's bundle %u before its commit (%s), "
            "as no message reached it for the switch's bundle idle timeout; it "
            "may apply part of it, so reconnecting to cold start"
            % (restart_type, self._bundle_id, error)
        )
        return None

    def bundle_ctrl_reply(self, msg):
        """Record the switch committing a cold or warm start's bundle."""
        if msg.type != valve_of.ofp.ONF_BCT_COMMIT_REPLY:
            return
        on_ended = ""
        bundle = self._answered_bundle(self._bundles_unread, msg)
        if bundle is not None:
            self._bundles_unread.remove(bundle)
            on_ended = ", on the connection faucet has since ended"
        else:
            bundle = self._answered_bundle(self._bundles_ahead, msg, same_dp=False)
            if bundle is not None:
                self._bundles_ahead.remove(bundle)
        if bundle is not None:
            restart_type = bundle.restart_type
        elif self._answers_bundle_commit(msg):
            restart_type = self._end_bundle()
        else:
            return
        self._bundles_lost[restart_type] = 0
        self._inc_var("faucet_%s_start_bundles_committed" % restart_type)
        self.logger.info(
            "switch committed the %s start's bundle %u%s"
            % (restart_type, msg.bundle_id, on_ended)
        )
        _trim_memory()

    def _bundle_discarded(self):
        """Return True if the switch discarded a bundle in flight, so faucet reconnects."""
        return self._bundle_commit_xid is None or any(
            bundle.commit_xid is None for bundle in self._bundles_ahead
        )

    def _bundle_flow_msgs(self, flow_msgs, restart_type, ryu_dp):
        """Return a cold or warm start's flow_msgs in one atomic bundle, or None."""
        verb = "replaces" if restart_type == "cold" else "changes"
        if self._bundle_open is not None and (
            ryu_dp is not self._bundle_dp or self._bundle_discarded()
        ):
            # A bundle in flight on a connection being replaced, or one the
            # switch discarded, which faucet reconnects to cold start: were
            # the switch to refuse the first, faucet must know which flows it
            # kept, and the reconnect loses this one too.
            self.logger.info(
                "%s start %s the flows without a bundle, as the switch has yet "
                "to commit bundle %u" % (restart_type, verb, self._bundle_id)
            )
            return None
        if not any(valve_of.is_flowmod(flow_msg) for flow_msg in flow_msgs):
            return None
        if restart_type == "warm" and ryu_dp is self._connecting_dp:
            # A new connection that os_ken registered with no disconnection,
            # and faucet is yet to cold start: its cold start replaces these
            # flows, and a bundle of them would hold it out of its own
            # bundle until the switch committed them.
            self.logger.info(
                "warm start changes the flows without a bundle, as it goes to a "
                "new connection from the switch that is yet to be cold started"
            )
            return None
        bundle_id = (self._bundle_id + 1) % 2**32
        bundled = valve_of.bundle_ofmsgs_lazy(flow_msgs, bundle_id)
        if bundled is None:
            self.logger.warning(
                "%s start has group or meter changes, "
                "so it %s the flows without a bundle" % (restart_type, verb)
            )
            return None
        behind = ""
        if self._bundle_open is not None:
            # The switch commits the bundle in flight before it reads this
            # one's open, so commits each whole, in turn. Their flow mods,
            # sent since, leave nothing of it to send again.
            self._bundles_ahead.append(
                _SentBundle(
                    self._bundle_open,
                    self._bundle_id,
                    self._bundle_dp,
                    self._bundle_open_xid,
                    self._bundle_commit_xid,
                )
            )
            behind = ", behind bundle %u, which the switch has yet to commit" % (
                self._bundle_id
            )
        self._bundle_id = bundle_id
        if restart_type == "warm":
            self._bundle_resend = [
                flow_msg for flow_msg in flow_msgs if valve_of.is_flowmod(flow_msg)
            ]
        self.logger.info(
            "%s start %s the flows in one bundle (id %u, %u messages)%s"
            % (restart_type, verb, bundle_id, bundled[0], behind)
        )
        return bundled[1]

    def send_flows(self, ryu_dp, flow_msgs, now):
        """Send flows to datapath (or disconnect an OF session).

        Args:
            ryu_dp (ryu.controller.controller.Datapath): datapath.
            flow_msgs (list): OpenFlow messages to send.
        """

        def ryu_send_flows(local_flow_msgs):
            prepared_flow_msgs = self.prepare_send_flows(local_flow_msgs)
            if self._bundle_resend is not None and any(
                valve_of.is_flowmod(flow_msg)
                or valve_of.is_groupmod(flow_msg)
                or valve_of.is_metermod(flow_msg)
                for flow_msg in prepared_flow_msgs
            ):
                # Sent again after these, a refused or discarded warm
                # start's flow mods could undo them.
                self._bundle_resend = None
            restart_type = self._bundle_next_send
            self._bundle_next_send = None
            bundle = False
            if restart_type is not None:
                bundled_flow_msgs = self._bundle_flow_msgs(
                    prepared_flow_msgs, restart_type, ryu_dp
                )
                if bundled_flow_msgs is not None:
                    prepared_flow_msgs = bundled_flow_msgs
                    bundle = True
                    self._bundle_open = restart_type
                    self._bundle_dp = ryu_dp
                    self._inc_var("faucet_%s_start_bundles" % restart_type)
            for flow_msg in prepared_flow_msgs:
                flow_msg.datapath = ryu_dp
                if isinstance(flow_msg, valve_of.parser.ONFBundleAddMsg):
                    flow_msg.message.datapath = ryu_dp
                ryu_dp.send_msg(flow_msg)
                if bundle and isinstance(flow_msg, valve_of.parser.ONFBundleCtrlMsg):
                    if flow_msg.type == valve_of.ofp.ONF_BCT_OPEN_REQUEST:
                        self._bundle_open_xid = flow_msg.xid
                    elif flow_msg.type == valve_of.ofp.ONF_BCT_COMMIT_REQUEST:
                        self._bundle_commit_xid = flow_msg.xid
            if not bundle and len(prepared_flow_msgs) > self.TRIM_AFTER_FLOW_MSGS:
                _trim_memory()

        if flow_msgs is None:
            self.datapath_disconnect(now, closing=True)
            ryu_dp.close()
        else:
            ryu_send_flows(flow_msgs)

    def flow_timeout(self, now, table_id, match):
        """Call flow timeout message handler:

        Args:
            now (float): current epoch time.
            table_id (int): ID of table where flow was installed.
            match (dict): match conditions for expired flow.
        Returns:
            list: OpenFlow messages, if any.
        """
        return self.switch_manager.flow_timeout(now, table_id, match)


def _trim_memory():
    """Hand free heap memory back to the OS (glibc only).

    A large cold or warm start makes and frees millions of objects, and
    the allocator otherwise keeps what they held for the process. It does
    not collect garbage first: with a large config a full collection takes
    long enough to hold up the events faucet handles, and the messages a
    start sends need none to be freed.
    """
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except (OSError, AttributeError):
        pass


def collect_garbage():
    """Collect garbage, and hand the memory it frees back to the OS."""
    gc.collect()
    _trim_memory()


class TfmValve(Valve):
    """Valve implementation that uses OpenFlow send table features messages."""

    USE_OXM_IDS = True
    MAX_TABLE_ID = 0
    MIN_MAX_FLOWS = 0
    FILL_REQ = True

    def _pipeline_flows(self):
        return [
            valve_of.table_features(
                tfm_pipeline.load_tables(
                    self.dp,
                    self,
                    self.MAX_TABLE_ID,
                    self.MIN_MAX_FLOWS,
                    self.USE_OXM_IDS,
                    self.FILL_REQ,
                )
            )
        ]

    def _pipeline_change(self, new_dp):
        if new_dp:
            old_pipeline = self.dp.pipeline_str()
            new_pipeline = new_dp.pipeline_str()
            # TFM based pipelines, any pipeline change is significant.
            if old_pipeline != new_pipeline:
                self._pipeline_diff(new_dp)
                return True
        return False

    def _add_default_flows(self):
        ofmsgs = self._pipeline_flows()
        ofmsgs.extend(super()._add_default_flows())
        return ofmsgs


class OVSValve(Valve):
    """Valve implementation for OVS."""

    USE_BARRIERS = False


class OVSTfmValve(TfmValve):
    """Valve implementation for OVS."""

    # TODO: use OXMIDs acceptable to OVS.
    # TODO: dynamically determine tables/flows
    USE_BARRIERS = False
    USE_OXM_IDS = False
    MAX_TABLE_ID = 253
    MIN_MAX_FLOWS = 1000000


class ArubaValve(TfmValve):
    """Valve implementation for Aruba."""

    DEC_TTL = False
    # Aruba does not like empty miss instructions even if not used.
    FILL_REQ = False

    def _delete_all_valve_flows(self):
        ofmsgs = super()._delete_all_valve_flows()
        # Unreferenced group(s) from a previous config that used them,
        # can steal resources from regular flowmods. Unconditionally
        # delete all groups even if groups are not enabled to avoid this.
        ofmsgs.append(self.dp.groups.delete_all())
        return ofmsgs


class CiscoC9KValve(TfmValve):
    """Valve implementation for C9K."""


class AlliedTelesis(OVSValve):
    """Valve implementation for AT."""

    DEC_TTL = False


class NoviFlowValve(Valve):
    """Valve implementation for NoviFlow with static pipeline."""

    STATIC_TABLE_IDS = True
    USE_BARRIERS = True


SUPPORTED_HARDWARE = {
    "Generic": Valve,
    "GenericTFM": TfmValve,
    "Allied-Telesis": AlliedTelesis,
    "Aruba": ArubaValve,
    "CiscoC9K": CiscoC9KValve,
    "Lagopus": OVSValve,
    "Netronome": OVSValve,
    "NoviFlow": NoviFlowValve,
    "Open vSwitch": OVSValve,
    "Open vSwitch TFM": OVSTfmValve,
    "ZodiacFX": OVSValve,
    "ZodiacGX": OVSValve,
}


def valve_factory(dp):
    """Return a Valve object based dp's hardware configuration field.

    Args:
        dp (DP): DP instance with the configuration for this Valve.
    """
    if dp.hardware in SUPPORTED_HARDWARE:
        return SUPPORTED_HARDWARE[dp.hardware]
    return None
