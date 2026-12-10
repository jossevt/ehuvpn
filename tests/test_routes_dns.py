"""Fase 5 sin root: se simulan route/scutil y se comprueban órdenes y restauración."""

import os
import subprocess
import tempfile
import unittest

from fortivpn.routes_dns import (DNS_BACKUP_KEY, OWN_SERVICE, NetSetup,
                                 add_route_via_interface, parse_kv)

ROUTE_GET = """   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""
GLOBAL_IPV4 = """<dictionary> {
  PrimaryInterface : en0
  PrimaryService : 8F2A-SERVICE
  Router : 192.168.1.1
}
"""
DNS_DHCP = """<dictionary> {
  ServerAddresses : <array> {
    0 : 192.168.1.1
  }
}
"""


class FakeRun:
    def __init__(self, dns_exists=True, manual_dns=False, fail_on=None):
        self.calls = []
        self.dns_exists, self.manual_dns, self.fail_on = dns_exists, manual_dns, fail_on

    def __call__(self, args, input=None, check=True):
        self.calls.append((tuple(args), input))
        if self.fail_on and self.fail_on in " ".join(args):
            raise subprocess.CalledProcessError(1, args, "", "File exists")
        if args[:3] == ["route", "-n", "get"]:
            return ROUTE_GET
        if args == ["scutil"]:
            if "show State:/Network/Global/IPv4" in input:
                return GLOBAL_IPV4
            if "show State:/Network/Service/" in input:
                return DNS_DHCP if self.dns_exists else "  No such key\n"
            if "show Setup:" in input:
                return DNS_DHCP if self.manual_dns else "  No such key\n"
        return ""

    def cmds(self):
        return [" ".join(a) for a, _ in self.calls]

    def scutil_inputs(self):
        return [i for a, i in self.calls if a == ("scutil",)]


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.dir.name, "state.json")

    def tearDown(self):
        self.dir.cleanup()

    def net(self, run):
        return NetSetup(run=run, state_file=self.state, log=lambda m: None)


class Parse(unittest.TestCase):
    def test_route_get(self):
        d = parse_kv(ROUTE_GET)
        self.assertEqual((d["gateway"], d["interface"]), ("192.168.1.1", "en0"))
        self.assertNotIn("flags", d)

    def test_scutil(self):
        self.assertEqual(parse_kv(GLOBAL_IPV4)["PrimaryService"], "8F2A-SERVICE")

    def test_refuse_gateway_route(self):
        with self.assertRaisesRegex(ValueError, "bucle"):
            add_route_via_interface("158.227.0.0/16", "utun6", "158.227.0.15", run=FakeRun())


class FullTunnel(Base):
    def apply(self, net):
        return net.apply("utun6", "158.227.0.15", ["10.10.13.107", "10.10.13.108"],
                         local_ip="10.254.65.13", peer_ip="10.0.8.20")

    def test_apply_order_and_restore(self):
        run = FakeRun()
        net = self.net(run)
        st = self.apply(net)
        cmds = run.cmds()
        i_host = cmds.index("route -n add -host 158.227.0.15 192.168.1.1")
        i_half = cmds.index("route -n add -net 0.0.0.0/1 -interface utun6")
        self.assertIn("route -n add -net 128.0.0.0/1 -interface utun6", cmds)
        self.assertLess(cmds.index("route -n get default"), i_host)
        self.assertLess(i_host, i_half)               # gateway ANTES que la ruta por defecto
        self.assertTrue(os.path.exists(self.state))
        self.assertEqual(net.load(), st)

        run.calls.clear()
        self.assertEqual(net.restore(), [])
        cmds = run.cmds()
        self.assertIn("route -n delete -host 158.227.0.15", cmds)
        self.assertIn("route -n delete -net 0.0.0.0/1", cmds)
        self.assertIn(f"remove {OWN_SERVICE}/DNS\nremove {OWN_SERVICE}/IPv4",
                      run.scutil_inputs()[0])
        self.assertFalse(os.path.exists(self.state))

    def test_own_service_bound_to_utun(self):
        run = FakeRun()
        self.apply(self.net(run))
        script = run.scutil_inputs()[-1]
        # IPv4 del servicio propio: ligado a la utun y primario
        for line in ("d.add InterfaceName utun6", "d.add Addresses * 10.254.65.13",
                     "d.add Router 10.0.8.20", "d.add OverridePrimary # 1",
                     f"set {OWN_SERVICE}/IPv4",
                     "d.add ServerAddresses * 10.10.13.107 10.10.13.108",
                     f"set {OWN_SERVICE}/DNS"):
            self.assertIn(line, script)
        self.assertLess(script.index("/IPv4"), script.index("ServerAddresses"))
        # no se toca el servicio del usuario (en0)
        self.assertNotIn("8F2A-SERVICE", script)
        self.assertNotIn("SupplementalMatchDomains", script)

    def test_legacy_state_restore(self):
        """Fichero de estado de la versión anterior (DNS dentro del servicio de en0)."""
        net = self.net(FakeRun())
        from fortivpn.routes_dns import SavedState
        old = SavedState(1, "utun6", "158.227.0.15", dns_service="8F2A-SERVICE",
                         dns_existed=True, dns_set=True)
        run = FakeRun()
        net.run = run
        net.restore(old)
        self.assertIn(f"get {DNS_BACKUP_KEY}\nset State:/Network/Service/8F2A-SERVICE/DNS",
                      run.scutil_inputs()[0])

    def test_failure_midway_restores_what_was_done(self):
        run = FakeRun(fail_on="128.0.0.0/1")
        net = self.net(run)
        with self.assertRaises(subprocess.CalledProcessError):
            net.apply("utun6", "158.227.0.15", ["10.10.13.107"])
        run.fail_on = None
        run.calls.clear()
        net.restore()                                  # usa lo apuntado hasta el fallo
        cmds = run.cmds()
        self.assertIn("route -n delete -host 158.227.0.15", cmds)
        self.assertIn("route -n delete -net 0.0.0.0/1", cmds)
        self.assertEqual(run.scutil_inputs(), [])      # el DNS no llegó a tocarse

    def test_restore_from_file_after_crash(self):
        self.net(FakeRun()).apply("utun6", "158.227.0.15", ["10.10.13.107"])
        run2 = FakeRun()                               # "otro proceso" (--down)
        net2 = self.net(run2)
        st = net2.load()
        self.assertEqual(st.orig_gateway, "192.168.1.1")
        net2.restore(st)
        self.assertIn("route -n delete -host 158.227.0.15", run2.cmds())
        self.assertFalse(os.path.exists(self.state))


class Split(Base):
    def test_split_routes_only(self):
        run = FakeRun()
        self.net(run).apply("utun6", "158.227.0.15", ["10.10.13.107"],
                            split_routes=["10.0.0.0/255.0.0.0"])
        cmds = run.cmds()
        self.assertIn("route -n add -net 10.0.0.0/8 -interface utun6", cmds)
        self.assertIn("route -n add -host 10.10.13.107 -interface utun6", cmds)
        self.assertFalse(any("0.0.0.0/1" in c for c in cmds))
        self.assertFalse(any("-host 158.227.0.15" in c for c in cmds))
        script = run.scutil_inputs()[-1]
        self.assertIn("d.add SupplementalMatchDomains * ehu.eus", script)
        self.assertNotIn("OverridePrimary", script)


if __name__ == "__main__":
    unittest.main()
