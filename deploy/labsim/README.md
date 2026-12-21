# Lab-sim Linux victim

A container that plays the Linux victim when the VirtualBox lab VMs (192.168.56.x) are not reachable. Response, containment and verification work on it the same way as on `linux-victim`: SSH as `soar`, UFW on iptables, local accounts, processes. That gives a **verified** MTTR (proposal §3.9: the action must be confirmed in the environment) on real Linux primitives.

It is not a substitute for the full lab. There is no Wazuh agent, no Windows host and no Samba AD, and the attacker is simulated (alerts are replayed, not produced by a real attack). Reports label these runs `linux-sim`.

```sh
sh deploy/labsim/make-key.sh                        # once: secrets/labsim_ed25519
# .env: VM_INVENTORY_EXTRA=[{"name":"linux-sim","host":"linux-sim","os":"linux","firewall":true,"ssh_key_path":"/app/ssh/labsim_ed25519"}]
docker compose --profile labsim up -d linux-sim
docker compose up -d                                 # agents/verification re-read the inventory
docker compose --profile tools run --rm bench --fixtures lab --linux-host linux-sim --benign
```

Safety: the container is only on the compose network, the `soar` account may run only the listed commands through sudo, and password login is off.