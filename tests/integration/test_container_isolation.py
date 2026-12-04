"""Is an inner (loopback-bound) SSH listener reachable from a CONTAINER? Uses an image that is ALREADY present locally (nothing is pulled).

Measured facts, not assumptions:
  * a container on the default bridge network cannot reach a listener bound to the host's 127.0.0.1;
  * a container started with --network host CAN. 'Bound to localhost' is therefore not a protection against anything that can
    start such a container (e.g. a member of the docker group), and the skill never claims it is.
Skipped when docker or the image is unavailable."""
import shutil
import socket
import subprocess
import unittest

IMAGE = "nginx:1.27-alpine"      # has busybox wget; used only as a tiny client


def docker_ok():
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def gateway():
    r = subprocess.run(["docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}"], capture_output=True, text=True, timeout=20)
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


@unittest.skipUnless(docker_ok(), "docker or the local image %s is not available: container isolation NOT tested" % IMAGE)
class Container(unittest.TestCase):
    def setUp(self):
        self.ls = socket.socket(); self.ls.bind(("127.0.0.1", 0)); self.ls.listen(5)
        self.port = self.ls.getsockname()[1]
        self.addCleanup(self.ls.close)

    def reach(self, host, net):
        # wget to a non-HTTP listener fails at the protocol level, but a CONNECT failure prints 'Connection refused' / times out
        r = subprocess.run(["docker", "run", "--rm", "--network", net, "--entrypoint", "sh", IMAGE, "-c", "nc -z -w 2 %s %d && echo REACHED || echo BLOCKED" % (host, self.port)],
                           capture_output=True, text=True, timeout=60)
        return "REACHED" in r.stdout

    def test_default_bridge_container_cannot_reach_host_loopback_listener(self):
        gw = gateway()
        self.assertIsNotNone(gw)
        self.assertFalse(self.reach(gw, "bridge"))

    def test_host_network_container_can_reach_it_so_loopback_is_not_isolation(self):
        self.assertTrue(self.reach("127.0.0.1", "host"))


if __name__ == "__main__":
    unittest.main()
