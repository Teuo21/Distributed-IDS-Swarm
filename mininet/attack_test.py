#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import Host
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def myNetwork():
    net = Mininet(topo=None, build=False)

    info('*** Add hosts\n')
    attacker = net.addHost('attacker', cls=Host, inNamespace=False)

    info('*** Starting network\n')
    net.start()

    info('*** Network ready! Attacker is successfully bound to host adapters.\n')
    info('*** Type "exit" or Ctrl+D to stop Mininet.\n')

    CLI(net)

    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    myNetwork()
